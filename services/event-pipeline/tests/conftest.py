from __future__ import annotations

import socket

from pipeline.models import Event


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_event(i: int, severity: str = "info", source: str = "test") -> Event:
    return Event.from_raw(
        source,
        source,
        {"id": str(i), "severity": severity, "host": "h1", "title": f"event {i}"},
    )
