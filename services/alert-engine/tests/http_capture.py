# A tiny real HTTP server (stdlib http.server, run in a background thread)
# used to test Slack/Discord/Webhook channels against actual HTTP requests
# instead of mocking httpx — the same "test against real infrastructure you
# control, never real external endpoints" approach used for the event
# pipeline's websocket tests and this project's local SMTP test server.

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer


class CapturingHTTPServer:
    def __init__(self, status: int = 200) -> None:
        self.requests: list[dict] = []
        self._status = status
        captured = self.requests
        status_code = status

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(length)
                captured.append({
                    "path": self.path,
                    "headers": dict(self.headers.items()),
                    "body": body,
                })
                self.send_response(status_code)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, format, *args):  # noqa: A002
                pass  # keep test output quiet

        self._server = HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._thread.join(timeout=2)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/webhook"
