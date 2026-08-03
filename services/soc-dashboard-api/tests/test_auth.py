"""Real tests for app/auth.py's bearer-token gate — added alongside the
enterprise security review (docs/ENTERPRISE_SECURITY_REVIEW.md §2.2),
which found the dashboard API had no authentication at all. These tests
exercise the actual FastAPI app through TestClient (real request/response
cycle, real dependency injection), not the auth functions in isolation,
so a regression in how the dependency is wired into main.py's routers
would be caught here the same way it would in production.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app.config import Paths
from app.data_store import DataStore
from app.deps import get_store
from app.main import app


@pytest.fixture
def demo_paths(tmp_path):
    return Paths(
        raw_events=tmp_path / "raw" / "events.jsonl",
        detections=tmp_path / "detections" / "detections.jsonl",
        normalized_events=tmp_path / "normalized" / "normalized_events.jsonl",
        ai_findings=tmp_path / "ai_findings" / "ai_findings.jsonl",
        analyst_reports=tmp_path / "analyst_reports" / "analyst_reports.jsonl",
    )


@pytest.fixture
def client(demo_paths):
    store = DataStore(demo_paths)
    app.dependency_overrides[get_store] = lambda: store
    yield TestClient(app)
    app.dependency_overrides.clear()


def test_no_token_configured_allows_unauthenticated_access(client, monkeypatch):
    monkeypatch.delenv("AISOC_API_TOKEN", raising=False)
    response = client.get("/api/stats/overview")
    assert response.status_code == 200


def test_token_configured_rejects_missing_authorization_header(client, monkeypatch):
    monkeypatch.setenv("AISOC_API_TOKEN", "s3cret-token")
    response = client.get("/api/stats/overview")
    assert response.status_code == 401


def test_token_configured_rejects_wrong_token(client, monkeypatch):
    monkeypatch.setenv("AISOC_API_TOKEN", "s3cret-token")
    response = client.get("/api/stats/overview", headers={"Authorization": "Bearer wrong-token"})
    assert response.status_code == 401


def test_token_configured_accepts_correct_bearer_token(client, monkeypatch):
    monkeypatch.setenv("AISOC_API_TOKEN", "s3cret-token")
    response = client.get("/api/stats/overview", headers={"Authorization": "Bearer s3cret-token"})
    assert response.status_code == 200


def test_token_gate_covers_every_data_router(client, monkeypatch):
    # Regression guard for the exact mistake this would be easy to make:
    # gating some routers via include_router(..., dependencies=_auth) but
    # forgetting one. Every one of these previously-unauthenticated
    # endpoints must now 401 without a token.
    monkeypatch.setenv("AISOC_API_TOKEN", "s3cret-token")
    endpoints = [
        "/api/alerts",
        "/api/stats/overview",
        "/api/stats/timeseries",
        "/api/stats/severity",
        "/api/stats/category",
        "/api/mitre/heatmap",
        "/api/network/graph",
        "/api/attackers/top",
        "/api/incidents/timeline",
        "/api/system/health",
    ]
    for path in endpoints:
        response = client.get(path)
        assert response.status_code == 401, f"{path} should require auth but returned {response.status_code}"


def test_healthz_and_ping_never_require_auth(client, monkeypatch):
    # Container orchestration has no way to supply a bearer token to a
    # HEALTHCHECK command — see main.py's /healthz docstring — so these
    # two must stay open even when a token is configured.
    monkeypatch.setenv("AISOC_API_TOKEN", "s3cret-token")
    assert client.get("/healthz").status_code == 200
    assert client.get("/api/ping").status_code == 200


def test_healthz_reveals_no_engine_status_detail(client, monkeypatch):
    # /healthz exists specifically so the *authenticated* /api/system/health
    # (real per-engine status, genuine recon value) doesn't have to be
    # left open just to satisfy a healthcheck.
    monkeypatch.delenv("AISOC_API_TOKEN", raising=False)
    body = client.get("/healthz").json()
    assert body == {"status": "ok"}


def test_token_comparison_is_not_prefix_matching(client, monkeypatch):
    # A naive `token.startswith(expected)` or substring check would let a
    # too-short guess through; confirm the real value is required exactly.
    monkeypatch.setenv("AISOC_API_TOKEN", "s3cret-token")
    response = client.get("/api/stats/overview", headers={"Authorization": "Bearer s3cret"})
    assert response.status_code == 401


class TestWebSocketAuth:
    """/ws/live can't use the HTTPException-based dependency the REST
    routers use (see app/auth.py's authorize_websocket docstring), so its
    Origin and token checks are tested against the real handshake path,
    not just the helper functions in isolation.
    """

    def test_no_token_configured_allows_connection(self, client, monkeypatch):
        monkeypatch.delenv("AISOC_API_TOKEN", raising=False)
        with client.websocket_connect("/ws/live"):
            pass

    def test_token_configured_rejects_connection_with_no_token(self, client, monkeypatch):
        from starlette.websockets import WebSocketDisconnect

        monkeypatch.setenv("AISOC_API_TOKEN", "s3cret-token")
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/ws/live"):
                pass

    def test_token_configured_rejects_connection_with_wrong_token(self, client, monkeypatch):
        from starlette.websockets import WebSocketDisconnect

        monkeypatch.setenv("AISOC_API_TOKEN", "s3cret-token")
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/ws/live?token=wrong"):
                pass

    def test_token_configured_accepts_connection_with_correct_token(self, client, monkeypatch):
        monkeypatch.setenv("AISOC_API_TOKEN", "s3cret-token")
        with client.websocket_connect("/ws/live?token=s3cret-token"):
            pass

    def test_disallowed_origin_is_rejected_even_without_a_token_configured(self, client, monkeypatch):
        # This is the specific gap the security review flagged: CORS
        # configuration alone cannot protect a WebSocket handshake, so
        # Origin has to be checked here regardless of whether a token is
        # set at all.
        from starlette.websockets import WebSocketDisconnect

        monkeypatch.delenv("AISOC_API_TOKEN", raising=False)
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/ws/live", headers={"origin": "https://evil.example"}):
                pass

    def test_allowed_origin_is_accepted(self, client, monkeypatch):
        monkeypatch.delenv("AISOC_API_TOKEN", raising=False)
        # Matches config.allowed_origins()'s default allowlist.
        with client.websocket_connect("/ws/live", headers={"origin": "http://localhost:5173"}):
            pass

    def test_same_origin_request_is_accepted_even_when_not_in_the_explicit_allowlist(self, client, monkeypatch):
        # Regression guard for a real bug caught in live verification: the
        # first version of this check only consulted allowed_origins(),
        # whose default is scoped to the local Vite dev-server origins
        # (http://localhost:5173) -- it silently rejected every real
        # connection made through the production nginx proxy, where the
        # browser's actual Origin is same-origin (e.g. "http://localhost",
        # no :5173) but was never in that dev-only default list. Origin
        # whose host:port matches the request's own Host header must be
        # accepted regardless of AISOC_CORS_ORIGINS -- same-origin is the
        # documented production topology (docker/nginx/nginx.conf serves
        # both the SPA and proxies /ws/ from one origin).
        monkeypatch.delenv("AISOC_API_TOKEN", raising=False)
        # TestClient's default Host header is "testserver" (verified via
        # a throwaway Starlette app that echoed request.headers["host"]).
        with client.websocket_connect("/ws/live", headers={"origin": "http://testserver"}):
            pass

    def test_absent_origin_header_is_not_treated_as_disallowed(self, client, monkeypatch):
        # Non-browser clients (this project's own docs examples, a CLI
        # tool) legitimately send no Origin header at all -- only a
        # present-but-disallowed Origin should be rejected.
        monkeypatch.delenv("AISOC_API_TOKEN", raising=False)
        with client.websocket_connect("/ws/live"):
            pass
