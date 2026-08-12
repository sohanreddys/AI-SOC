import httpx
import pytest
from fastapi.testclient import TestClient

from app.circuit_breaker import CircuitBreaker
from app.deps import get_explain_circuit_breaker, get_explain_client
from app.main import app


def _client_with_explain_backend(handler, *, breaker: CircuitBreaker | None = None, monkeypatch=None) -> TestClient:
    if monkeypatch is not None:
        # the router's retry backoff uses real time.sleep() -- tests
        # that exercise retries shouldn't have to actually wait for it.
        monkeypatch.setattr("app.routers.explain.time.sleep", lambda seconds: None)
    transport = httpx.MockTransport(handler)
    client = httpx.Client(base_url="http://explainable-ai:8002", transport=transport)
    app.dependency_overrides[get_explain_client] = lambda: client
    # Always overridden, defaulting to a fresh breaker per test: the real
    # dependency reads request.app.state.explain_circuit_breaker, which
    # only exists once the app's lifespan has run (TestClient(app) here
    # doesn't trigger it), so every test needs *some* override.
    app.dependency_overrides[get_explain_circuit_breaker] = lambda: (
        breaker if breaker is not None else CircuitBreaker("explainable-ai", failure_threshold=5, recovery_timeout=20.0)
    )
    return TestClient(app)


class TestExplainProxy:
    def test_proxies_successful_explanation(self):
        explanation = {"detection_id": "det-123", "risk_reasoning": {"total_risk_score": 95, "factors": []}}

        def handler(request: httpx.Request) -> httpx.Response:
            assert request.url.path == "/explain/det-123"
            return httpx.Response(200, json=explanation)

        client = _client_with_explain_backend(handler)
        response = client.get("/api/explain/det-123")
        assert response.status_code == 200
        assert response.json() == explanation

    def test_proxies_404_for_unknown_detection(self):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(404, json={"detail": "no detection found"})

        client = _client_with_explain_backend(handler)
        response = client.get("/api/explain/does-not-exist")
        assert response.status_code == 404

    def test_returns_503_when_explainable_ai_unreachable(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("connection refused to 10.0.4.7:8002 in container aisoc-explainable-ai-1", request=request)

        client = _client_with_explain_backend(handler, monkeypatch=monkeypatch)
        response = client.get("/api/explain/det-123")
        assert response.status_code == 503
        # the detail is a fixed, generic string -- never the raw exception,
        # which could leak internal hostnames/container names (see the
        # handler above) to whoever is looking at the dashboard.
        detail = response.json()["detail"]
        assert "connection refused" not in detail
        assert "10.0.4.7" not in detail
        assert detail == "explainable-ai service is currently unavailable — please try again shortly"

    def test_proxies_upstream_error_status(self):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text="internal error")

        client = _client_with_explain_backend(handler)
        response = client.get("/api/explain/det-123")
        assert response.status_code == 500

    def test_never_forwards_a_raw_5xx_body_to_the_client(self):
        # a plausible worst case: explainable-ai crashes with debug mode
        # on and its own framework prints a real traceback in the body.
        leaky_body = (
            'Traceback (most recent call last):\n  File "explainable_ai/pipeline.py", line 161, '
            "in _add_model_explanation\nKeyError: 'threat_classifier'"
        )

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text=leaky_body)

        client = _client_with_explain_backend(handler)
        response = client.get("/api/explain/det-123")
        assert response.status_code == 500
        detail = response.json()["detail"]
        assert "Traceback" not in detail
        assert "pipeline.py" not in detail
        assert "KeyError" not in detail

    def test_forwards_structured_4xx_detail_from_upstream(self):
        # explainable-ai's own deliberate, safe error contract (not
        # leaked internals) should still reach the client verbatim.
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(422, json={"detail": "detection_id must not be empty"})

        client = _client_with_explain_backend(handler)
        response = client.get("/api/explain/det-123")
        assert response.status_code == 422
        assert response.json()["detail"] == "detection_id must not be empty"


class TestRetryBehavior:
    def test_retries_on_transient_connection_error_then_succeeds(self, monkeypatch):
        attempts = []

        def handler(request: httpx.Request) -> httpx.Response:
            attempts.append(1)
            if len(attempts) < 2:
                raise httpx.ConnectError("connection refused", request=request)
            return httpx.Response(200, json={"detection_id": "det-123"})

        client = _client_with_explain_backend(handler, monkeypatch=monkeypatch)
        response = client.get("/api/explain/det-123")
        assert response.status_code == 200
        assert len(attempts) == 2

    def test_gives_up_after_max_attempts(self, monkeypatch):
        attempts = []

        def handler(request: httpx.Request) -> httpx.Response:
            attempts.append(1)
            raise httpx.ConnectError("connection refused", request=request)

        client = _client_with_explain_backend(handler, monkeypatch=monkeypatch)
        response = client.get("/api/explain/det-123")
        assert response.status_code == 503
        assert len(attempts) == 3  # 1 initial attempt + 2 retries

    def test_does_not_retry_on_a_real_error_response(self, monkeypatch):
        # a 500 (or any real status code) is a definitive answer, not a
        # transport failure -- retrying it would just hammer a backend
        # that already told us clearly what happened.
        attempts = []

        def handler(request: httpx.Request) -> httpx.Response:
            attempts.append(1)
            return httpx.Response(500, text="internal error")

        client = _client_with_explain_backend(handler, monkeypatch=monkeypatch)
        response = client.get("/api/explain/det-123")
        assert response.status_code == 500
        assert len(attempts) == 1


class TestCircuitBreakerIntegration:
    def test_open_circuit_short_circuits_without_calling_the_backend(self):
        breaker = CircuitBreaker("explainable-ai", failure_threshold=1, recovery_timeout=999.0)
        breaker.record_failure()  # already open before the request arrives

        calls = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(1)
            return httpx.Response(200, json={})

        client = _client_with_explain_backend(handler, breaker=breaker)
        response = client.get("/api/explain/det-123")
        assert response.status_code == 503
        assert calls == []  # the backend must never be touched while the circuit is open

    def test_repeated_failures_open_the_circuit_for_subsequent_requests(self, monkeypatch):
        breaker = CircuitBreaker("explainable-ai", failure_threshold=2, recovery_timeout=999.0)

        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("connection refused", request=request)

        client = _client_with_explain_backend(handler, breaker=breaker, monkeypatch=monkeypatch)
        client.get("/api/explain/det-1")
        client.get("/api/explain/det-2")

        calls = []

        def handler_after_open(request: httpx.Request) -> httpx.Response:
            calls.append(1)
            return httpx.Response(200, json={})

        transport = httpx.MockTransport(handler_after_open)
        app.dependency_overrides[get_explain_client] = lambda: httpx.Client(base_url="http://x", transport=transport)
        response = client.get("/api/explain/det-3")
        assert response.status_code == 503
        assert calls == []  # circuit opened after 2 failures -- the 3rd request never reaches the backend

    def test_successful_call_records_success_on_the_breaker(self):
        breaker = CircuitBreaker("explainable-ai", failure_threshold=1, recovery_timeout=999.0)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"detection_id": "det-123"})

        client = _client_with_explain_backend(handler, breaker=breaker)
        response = client.get("/api/explain/det-123")
        assert response.status_code == 200
        from app.circuit_breaker import CircuitState

        assert breaker.state == CircuitState.CLOSED

    def test_a_clean_404_does_not_count_as_a_circuit_failure(self):
        breaker = CircuitBreaker("explainable-ai", failure_threshold=1, recovery_timeout=999.0)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(404, json={"detail": "no detection found"})

        client = _client_with_explain_backend(handler, breaker=breaker)
        response = client.get("/api/explain/det-123")
        assert response.status_code == 404
        from app.circuit_breaker import CircuitState

        assert breaker.state == CircuitState.CLOSED  # a 404 means explainable-ai is working fine


def teardown_function():
    app.dependency_overrides.clear()
