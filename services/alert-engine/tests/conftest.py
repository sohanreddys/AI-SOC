from __future__ import annotations

import socket

from alert_engine.models import Alert


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_alert(
    i: int = 0,
    severity: str = "medium",
    host: str = "host-1",
    category: str = "port_scanning",
    source: str = "detection",
) -> Alert:
    return Alert.from_raw(
        source,
        {
            "detection_id": f"det-{i}",
            "severity": severity,
            "host": host,
            "category": category,
            "title": f"Alert {i}",
            "description": f"Synthetic alert {i} for testing",
        },
    )
