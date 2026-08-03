"""Loads collectors.yaml into typed config objects.

Design decision — one YAML file, not one env var per setting: this engine has
~9 collectors each with 2-6 tunable parameters (poll intervals, predicates,
watch paths, interface names). Environment variables don't nest, so they'd
either need a flat naming scheme (`PROCESS_MONITOR_POLL_INTERVAL_SECONDS`,
ugly and easy to typo) or a lot of custom parsing. YAML nests naturally and
is what an analyst tuning this on a live box will actually want to hand-edit.

Design decision — every collector is opt-in via `enabled: true/false` rather
than the code deciding: packet capture and the DiagnosticReports crash
collector need elevated privileges the other six don't. Being able to run
"everything except the two that need sudo" without touching Python is a
deployment-time decision, not a code-time one.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass
class SinkConfig:
    output_dir: str = "../../logs/raw"
    base_filename: str = "events"
    max_bytes: int = 50 * 1024 * 1024
    rotate_interval_seconds: int = 24 * 60 * 60
    backup_count: int = 14
    max_queue_size: int = 10_000
    console_mirror: bool = False


@dataclass
class EngineConfig:
    host_id: str = field(default_factory=socket.gethostname)
    log_level: str = "INFO"
    sink: SinkConfig = field(default_factory=SinkConfig)
    collectors: dict[str, dict[str, Any]] = field(default_factory=dict)

    def collector_enabled(self, name: str) -> bool:
        return bool(self.collectors.get(name, {}).get("enabled", False))

    def collector_options(self, name: str) -> dict[str, Any]:
        return self.collectors.get(name, {}).get("options", {})


def load_config(path: str | Path) -> EngineConfig:
    raw = yaml.safe_load(Path(path).read_text()) or {}

    sink_raw = raw.get("sink", {})
    sink = SinkConfig(**{k: v for k, v in sink_raw.items() if k in SinkConfig.__dataclass_fields__})

    host_id = raw.get("host_id") or socket.gethostname()
    if host_id == "auto":
        host_id = socket.gethostname()

    return EngineConfig(
        host_id=host_id,
        log_level=raw.get("log_level", "INFO"),
        sink=sink,
        collectors=raw.get("collectors", {}),
    )
