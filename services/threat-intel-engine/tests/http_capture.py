# A tiny real HTTP server (stdlib http.server, background thread) that
# lets each test script exactly what a provider's real API would return
# for a given path/query/body — real HTTP requests over a real socket,
# never a mocked httpx.AsyncClient. General enough to stand in for every
# provider tested here: GET-with-query (AbuseIPDB), GET-with-path
# (VirusTotal, OTX), POST-form (URLHaus), and plain-text GET (OpenPhish).

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Callable
from urllib.parse import parse_qs, urlparse

Responder = Callable[[str, str, dict, bytes], tuple[int, bytes, str]]


class CapturingHTTPServer:
    def __init__(self, responder: Responder) -> None:
        self.requests: list[dict] = []
        captured = self.requests

        class Handler(BaseHTTPRequestHandler):
            def _handle(self, method: str) -> None:
                parsed = urlparse(self.path)
                query = {k: v[0] for k, v in parse_qs(parsed.query).items()}
                length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(length) if length else b""
                captured.append({
                    "method": method,
                    "path": parsed.path,
                    "query": query,
                    "headers": dict(self.headers.items()),
                    "body": body,
                })
                status, content, content_type = responder(method, parsed.path, query, body)
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.end_headers()
                self.wfile.write(content)

            def do_GET(self) -> None:  # noqa: N802
                self._handle("GET")

            def do_POST(self) -> None:  # noqa: N802
                self._handle("POST")

            def log_message(self, format, *args):  # noqa: A002
                pass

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
        return f"http://127.0.0.1:{self.port}"
