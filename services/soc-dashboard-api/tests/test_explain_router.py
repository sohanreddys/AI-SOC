import httpx
import pytest
from fastapi.testclient import TestClient

from app.deps import get_explain_client
from app.main import app


def _client_with_explain_backend(handler) -> TestClient:
    transport = httpx.MockTransport(handler)
    client = httpx.Client(base_url="http://explainable-ai:8002", transport=transport)
    app.dependency_overrides[get_explain_client] = lambda: client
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

    def test_returns_503_when_explainable_ai_unreachable(self):
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("connection refused", request=request)

        client = _client_with_explain_backend(handler)
        response = client.get("/api/explain/det-123")
        assert response.status_code == 503
        assert "unreachable" in response.json()["detail"]

    def test_proxies_upstream_error_status(self):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text="internal error")

        client = _client_with_explain_backend(handler)
        response = client.get("/api/explain/det-123")
        assert response.status_code == 500


def teardown_function():
    app.dependency_overrides.clear()
