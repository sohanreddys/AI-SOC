import httpx
from fastapi.testclient import TestClient

from app.deps import get_soar_client
from app.main import app


def _client_with_soar_backend(handler) -> TestClient:
    transport = httpx.MockTransport(handler)
    client = httpx.Client(base_url="http://soar-engine:8010", transport=transport)
    app.dependency_overrides[get_soar_client] = lambda: client
    return TestClient(app)


class TestSoarProxy:
    def test_proxies_playbook_list(self):
        def handler(request: httpx.Request) -> httpx.Response:
            assert request.url.path == "/playbooks"
            return httpx.Response(200, json=[{"playbook_id": "pb1", "status": "enabled"}])

        client = _client_with_soar_backend(handler)
        response = client.get("/api/soar/playbooks")
        assert response.status_code == 200
        assert response.json() == [{"playbook_id": "pb1", "status": "enabled"}]

    def test_proxies_playbook_list_status_filter_as_query_param(self):
        def handler(request: httpx.Request) -> httpx.Response:
            assert request.url.params["status"] == "disabled"
            return httpx.Response(200, json=[])

        client = _client_with_soar_backend(handler)
        response = client.get("/api/soar/playbooks", params={"status": "disabled"})
        assert response.status_code == 200

    def test_proxies_playbook_creation_post_body(self):
        def handler(request: httpx.Request) -> httpx.Response:
            assert request.url.path == "/playbooks"
            assert request.method == "POST"
            return httpx.Response(200, json={"playbook_id": "pb1", "version": 1})

        client = _client_with_soar_backend(handler)
        response = client.post("/api/soar/playbooks", json={"yaml": "playbook_id: pb1\nname: x\nsteps: []", "author": "alice", "change_note": "init"})
        assert response.status_code == 200
        assert response.json()["version"] == 1

    def test_proxies_run_trigger(self):
        def handler(request: httpx.Request) -> httpx.Response:
            assert request.url.path == "/runs"
            return httpx.Response(200, json={"id": "run-1", "status": "completed"})

        client = _client_with_soar_backend(handler)
        response = client.post("/api/soar/runs", json={"playbook_id": "pb1", "detection": {}, "simulate": True})
        assert response.status_code == 200
        assert response.json()["status"] == "completed"

    def test_proxies_approve_step(self):
        def handler(request: httpx.Request) -> httpx.Response:
            assert request.url.path == "/steps/step-1/approve"
            return httpx.Response(200, json={"id": "step-1", "status": "approved"})

        client = _client_with_soar_backend(handler)
        response = client.post("/api/soar/steps/step-1/approve", json={"actor": "bob", "reason": "confirmed"})
        assert response.status_code == 200
        assert response.json()["status"] == "approved"

    def test_proxies_pending_approvals(self):
        def handler(request: httpx.Request) -> httpx.Response:
            assert request.url.path == "/approvals/pending"
            return httpx.Response(200, json=[{"id": "a1", "step_execution_id": "step-1"}])

        client = _client_with_soar_backend(handler)
        response = client.get("/api/soar/approvals/pending")
        assert response.status_code == 200
        assert len(response.json()) == 1

    def test_returns_503_when_soar_engine_unreachable(self):
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("connection refused", request=request)

        client = _client_with_soar_backend(handler)
        response = client.get("/api/soar/playbooks")
        assert response.status_code == 503
        assert "unreachable" in response.json()["detail"]

    def test_proxies_upstream_error_status(self):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(409, text="step is not awaiting approval")

        client = _client_with_soar_backend(handler)
        response = client.post("/api/soar/steps/step-1/reject", json={"actor": "bob"})
        assert response.status_code == 409


def teardown_function():
    app.dependency_overrides.clear()
