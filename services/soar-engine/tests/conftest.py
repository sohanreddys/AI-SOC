from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest


class _RecordingHandler(BaseHTTPRequestHandler):
    received: list[dict] = []
    response_map: dict[str, dict] = {}

    def _handle(self, method: str) -> None:
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length) if length else b""
        self.__class__.received.append({
            "method": method, "path": self.path,
            "body": json.loads(body) if body else {},
            "auth": self.headers.get("Authorization"),
        })
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        for suffix, payload in self.__class__.response_map.items():
            if self.path.endswith(suffix):
                self.wfile.write(json.dumps(payload).encode())
                return
        self.wfile.write(b"{}")

    def do_POST(self) -> None:
        self._handle("POST")

    def do_PATCH(self) -> None:
        self._handle("PATCH")

    def log_message(self, *args) -> None:
        pass


@pytest.fixture
def http_test_server():
    """A real local HTTP server recording every request it receives --
    used to verify actions that POST/PATCH to external services (Slack,
    Teams, Jira, ServiceNow) without needing real credentials for those
    services. `response_map` lets a test declare canned responses keyed
    by path suffix (e.g. Jira's create-issue vs comment endpoints)."""
    _RecordingHandler.received = []
    _RecordingHandler.response_map = {}
    server = HTTPServer(("127.0.0.1", 0), _RecordingHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield {"base_url": f"http://127.0.0.1:{port}", "received": _RecordingHandler.received, "response_map": _RecordingHandler.response_map}
    server.shutdown()


@pytest.fixture
def isolated_env(tmp_path, monkeypatch):
    """Points every path-based env var at a fresh tmp_path so tests never
    touch the real service's data/ directory or the real detections
    stream."""
    monkeypatch.setenv("AISOC_SOAR_ENGINE_DB", str(tmp_path / "soar.db"))
    monkeypatch.setenv("AISOC_SOAR_ENGINE_QUARANTINE_DIR", str(tmp_path / "quarantine"))
    monkeypatch.setenv("AISOC_SOAR_DETECTIONS_PATH", str(tmp_path / "detections.jsonl"))
    # File 11: a nonexistent directory, so bootstrap() (now wired into
    # service.py's real lifespan) takes its harmless no-op path instead
    # of seeding the 5 real sample playbooks into every test's store --
    # every existing test written before File 11 assumes a store that
    # starts empty. Tests that specifically want real bootstrap behavior
    # (tests/test_bootstrap.py's TestStartupIntegration) override this
    # back to the real playbooks/ directory themselves.
    monkeypatch.setenv("AISOC_SOAR_SAMPLE_PLAYBOOKS_DIR", str(tmp_path / "playbooks-not-used-in-tests"))
    return tmp_path


@pytest.fixture
def store(isolated_env):
    from soar_engine.store import SOARStore

    s = SOARStore(isolated_env / "soar.db")
    yield s
    s.close()


@pytest.fixture
def engine(store):
    from soar_engine.engine import PlaybookEngine

    return PlaybookEngine(store, approval_timeout_seconds=1.0)
