from __future__ import annotations

import pytest

from soar_engine.auth import require_bearer_token, warn_if_unauthenticated


class _FakeRequest:
    def __init__(self, header: str | None = None) -> None:
        self.headers = {"authorization": header} if header else {}


class TestRequireBearerToken:
    def test_allows_any_request_when_token_unset(self, monkeypatch):
        monkeypatch.delenv("AISOC_SOAR_ENGINE_TOKEN", raising=False)
        require_bearer_token(_FakeRequest())  # must not raise

    def test_rejects_missing_header_when_token_set(self, monkeypatch):
        monkeypatch.setenv("AISOC_SOAR_ENGINE_TOKEN", "secret123")
        from fastapi import HTTPException

        with pytest.raises(HTTPException) as exc_info:
            require_bearer_token(_FakeRequest())
        assert exc_info.value.status_code == 401

    def test_rejects_wrong_token(self, monkeypatch):
        monkeypatch.setenv("AISOC_SOAR_ENGINE_TOKEN", "secret123")
        from fastapi import HTTPException

        with pytest.raises(HTTPException):
            require_bearer_token(_FakeRequest("Bearer wrong-token"))

    def test_rejects_non_bearer_scheme(self, monkeypatch):
        monkeypatch.setenv("AISOC_SOAR_ENGINE_TOKEN", "secret123")
        from fastapi import HTTPException

        with pytest.raises(HTTPException):
            require_bearer_token(_FakeRequest("Basic secret123"))

    def test_accepts_correct_token(self, monkeypatch):
        monkeypatch.setenv("AISOC_SOAR_ENGINE_TOKEN", "secret123")
        require_bearer_token(_FakeRequest("Bearer secret123"))  # must not raise

    def test_rereads_env_var_per_call_not_cached(self, monkeypatch):
        monkeypatch.delenv("AISOC_SOAR_ENGINE_TOKEN", raising=False)
        require_bearer_token(_FakeRequest())  # unset -- allowed

        monkeypatch.setenv("AISOC_SOAR_ENGINE_TOKEN", "secret123")
        from fastapi import HTTPException

        with pytest.raises(HTTPException):
            require_bearer_token(_FakeRequest())  # now set -- same process, must enforce immediately


class TestWarnIfUnauthenticated:
    def test_logs_a_warning_when_unset(self, monkeypatch, caplog):
        monkeypatch.delenv("AISOC_SOAR_ENGINE_TOKEN", raising=False)
        with caplog.at_level("WARNING"):
            warn_if_unauthenticated()
        assert any("NO authentication" in r.message for r in caplog.records)

    def test_no_warning_when_set(self, monkeypatch, caplog):
        monkeypatch.setenv("AISOC_SOAR_ENGINE_TOKEN", "secret123")
        with caplog.at_level("WARNING"):
            warn_if_unauthenticated()
        assert not any("NO authentication" in r.message for r in caplog.records)


class TestServiceRoutesEnforceAuth:
    """End-to-end: the real FastAPI app, not the bare dependency function."""

    @pytest.fixture
    def client(self, isolated_env, monkeypatch):
        monkeypatch.setenv("AISOC_SOAR_ENGINE_TOKEN", "secret123")
        from fastapi.testclient import TestClient
        from soar_engine.service import app

        with TestClient(app) as c:
            yield c

    def test_health_needs_no_token(self, client):
        response = client.get("/health")
        assert response.status_code == 200

    def test_list_playbooks_rejects_unauthenticated_caller(self, client):
        response = client.get("/playbooks")
        assert response.status_code == 401

    def test_list_playbooks_accepts_correct_token(self, client):
        response = client.get("/playbooks", headers={"Authorization": "Bearer secret123"})
        assert response.status_code == 200

    def test_trigger_run_rejects_unauthenticated_caller(self, client):
        response = client.post("/runs", json={"playbook_id": "does-not-exist"})
        assert response.status_code == 401

    def test_approve_step_rejects_unauthenticated_caller(self, client):
        response = client.post("/steps/nonexistent/approve", json={"actor": "alice"})
        assert response.status_code == 401

    def test_audit_rejects_unauthenticated_caller(self, client):
        response = client.get("/audit")
        assert response.status_code == 401

    def test_existing_suite_still_passes_when_token_unset(self, isolated_env):
        # the existing test_service.py fixture never sends a token --
        # confirms the opt-in default (no token configured) keeps that
        # whole suite green, exactly like soc-dashboard-api's own
        # auth.py precedent.
        from fastapi.testclient import TestClient
        from soar_engine.service import app

        with TestClient(app) as c:
            response = c.get("/playbooks")
            assert response.status_code == 200
