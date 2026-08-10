"""Tests for main.py's soar_client construction specifically -- does the
dashboard API actually attach AISOC_SOAR_ENGINE_TOKEN as a bearer header
on every outbound call to soar-engine, and does it degrade safely (no
header at all, never a broken or leaking one) when that token is unset?

These deliberately do NOT override get_soar_client the way
test_soar_router.py's tests do -- overriding it replaces the client
entirely, which is the right tool for testing routers/soar.py's own
forwarding/error-translation logic (already covered there: 503 on
connection failure, upstream status passthrough, neither changed by
this file), but it would bypass the exact thing this file needs to
prove: that main.py's lifespan reads the token and wires it onto the
*real* client. So these let the real FastAPI lifespan run, pointed at
a real local HTTP server, and inspect what that server actually
received.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from fastapi.testclient import TestClient


class _RecordingHandler(BaseHTTPRequestHandler):
    received: list[dict] = []
    respond_with_status: int = 200

    def _handle(self) -> None:
        self.__class__.received.append({"path": self.path, "auth": self.headers.get("Authorization")})
        self.send_response(self.__class__.respond_with_status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        if self.__class__.respond_with_status == 401:
            self.wfile.write(b'{"detail": "invalid or missing bearer token"}')
        else:
            self.wfile.write(b"[]")

    def do_GET(self) -> None:
        self._handle()

    def log_message(self, *args) -> None:  # silence the default stderr access log
        pass


@pytest.fixture
def recording_soar_server():
    _RecordingHandler.received = []
    _RecordingHandler.respond_with_status = 200
    server = HTTPServer(("127.0.0.1", 0), _RecordingHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield {"url": f"http://127.0.0.1:{port}", "received": _RecordingHandler.received, "handler": _RecordingHandler}
    server.shutdown()


def _real_app_client(monkeypatch, soar_url: str, token: str | None) -> TestClient:
    from app.main import app

    monkeypatch.setenv("AISOC_SOAR_ENGINE_URL", soar_url)
    if token is not None:
        monkeypatch.setenv("AISOC_SOAR_ENGINE_TOKEN", token)
    else:
        monkeypatch.delenv("AISOC_SOAR_ENGINE_TOKEN", raising=False)
    return TestClient(app)


class TestSoarClientAttachesAuthorizationHeader:
    def test_request_includes_authorization_header(self, monkeypatch, recording_soar_server):
        with _real_app_client(monkeypatch, recording_soar_server["url"], "secret123") as client:
            response = client.get("/api/soar/playbooks")

        assert response.status_code == 200
        assert len(recording_soar_server["received"]) == 1
        assert recording_soar_server["received"][0]["auth"] == "Bearer secret123"

    def test_uses_the_exact_configured_token_not_a_different_one(self, monkeypatch, recording_soar_server):
        with _real_app_client(monkeypatch, recording_soar_server["url"], "a-totally-different-token") as client:
            client.get("/api/soar/playbooks")

        assert recording_soar_server["received"][0]["auth"] == "Bearer a-totally-different-token"

    def test_missing_soar_token_sends_no_authorization_header_not_a_broken_one(self, monkeypatch, recording_soar_server):
        # soar-engine's own default (unset token = no enforcement) means
        # this must send *no* header, not an empty/malformed "Bearer "
        # value -- confirms the opt-in branch, not just the happy path.
        with _real_app_client(monkeypatch, recording_soar_server["url"], None) as client:
            response = client.get("/api/soar/playbooks")

        assert response.status_code == 200
        assert recording_soar_server["received"][0]["auth"] is None


class TestTokenNeverLeaks:
    def test_successful_response_body_never_contains_the_token_value(self, monkeypatch, recording_soar_server):
        with _real_app_client(monkeypatch, recording_soar_server["url"], "super-secret-token-value") as client:
            response = client.get("/api/soar/playbooks")

        assert "super-secret-token-value" not in response.text

    def test_soar_401_propagates_without_leaking_the_configured_token(self, monkeypatch, recording_soar_server):
        # a real 401 from soar-engine (e.g. dashboard-api configured with
        # the wrong token) must still reach the caller without echoing
        # back the value that was actually sent.
        recording_soar_server["handler"].respond_with_status = 401
        with _real_app_client(monkeypatch, recording_soar_server["url"], "wrong-token-value") as client:
            response = client.get("/api/soar/playbooks")

        assert response.status_code == 401
        assert "wrong-token-value" not in response.text

    def test_token_never_appears_in_application_logs(self, monkeypatch, recording_soar_server, caplog):
        recording_soar_server["handler"].respond_with_status = 401
        with caplog.at_level("DEBUG"):
            with _real_app_client(monkeypatch, recording_soar_server["url"], "log-canary-token-value") as client:
                client.get("/api/soar/playbooks")

        logged_text = "\n".join(r.getMessage() for r in caplog.records)
        assert "log-canary-token-value" not in logged_text


class TestNoFrontendTokenVariable:
    def test_no_vite_soar_token_env_var_is_read_anywhere_in_this_service(self):
        # structural guard matching the explicit instruction: this
        # service must never read/forward a VITE_SOAR_ENGINE_TOKEN --
        # the token is a server-side-only credential.
        import os

        assert "VITE_SOAR_ENGINE_TOKEN" not in os.environ
        from app import config, main

        for module in (config, main):
            with open(module.__file__) as fh:
                assert "VITE_SOAR_ENGINE_TOKEN" not in fh.read()
