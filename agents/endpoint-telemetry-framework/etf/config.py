"""Loads config/plugins.yaml — same shape/conventions as
log-collection-engine/config/collectors.yaml on purpose, so an operator
already familiar with one reads the other for free (see
FOLDER_STRUCTURE.md).
"""

from __future__ import annotations

import os
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent.parent / "config" / "plugins.yaml"


@dataclass
class SinkConfig:
    output_dir: str = "../../logs/raw"
    base_filename: str = "etf_events"
    max_bytes: int = 50 * 1024 * 1024
    rotate_interval_seconds: int = 24 * 60 * 60
    backup_count: int = 14
    max_queue_size: int = 10_000
    console_mirror: bool = False


@dataclass
class DedupConfig:
    enabled: bool = True
    window_seconds: float = 5.0
    max_tracked: int = 50_000


@dataclass
class PersistenceDetectorConfig:
    enabled: bool = True
    window_seconds: float = 30.0
    max_tracked: int = 5_000


@dataclass
class CorrelationConfig:
    persistence_detector: PersistenceDetectorConfig = field(default_factory=PersistenceDetectorConfig)


@dataclass
class ESFConfig:
    prefer_real: bool = True


@dataclass
class ETFConfig:
    host_id: str
    log_level: str = "INFO"
    sink: SinkConfig = field(default_factory=SinkConfig)
    dedup: DedupConfig = field(default_factory=DedupConfig)
    correlation: CorrelationConfig = field(default_factory=CorrelationConfig)
    esf: ESFConfig = field(default_factory=ESFConfig)
    plugins: dict[str, dict[str, Any]] = field(default_factory=dict)

    def plugin_enabled(self, name: str) -> bool:
        return bool(self.plugins.get(name, {}).get("enabled", False))

    def plugin_options(self, name: str) -> dict[str, Any]:
        return self.plugins.get(name, {}).get("options", {})


def _resolve_host_id(raw: str | None) -> str:
    if not raw or raw == "auto":
        return socket.gethostname()
    return raw


def load_config(path: str | Path | None = None) -> ETFConfig:
    path = Path(path) if path else DEFAULT_CONFIG_PATH
    raw: dict[str, Any] = {}
    if path.exists():
        with open(path) as fh:
            raw = yaml.safe_load(fh) or {}

    sink_raw = raw.get("sink", {})
    dedup_raw = raw.get("dedup", {})
    esf_raw = raw.get("esf", {})
    persistence_raw = (raw.get("correlation", {}) or {}).get("persistence_detector", {}) or {}

    return ETFConfig(
        # AISOC_HOST_ID env var overrides the config file, matching every
        # other service's "env var overrides file config" convention in
        # this project (e.g. AISOC_LOGS_DIR).
        host_id=_resolve_host_id(os.environ.get("AISOC_HOST_ID") or raw.get("host_id")),
        log_level=os.environ.get("AISOC_LOG_LEVEL") or raw.get("log_level", "INFO"),
        sink=SinkConfig(
            output_dir=sink_raw.get("output_dir", SinkConfig.output_dir),
            base_filename=sink_raw.get("base_filename", SinkConfig.base_filename),
            max_bytes=sink_raw.get("max_bytes", SinkConfig.max_bytes),
            rotate_interval_seconds=sink_raw.get("rotate_interval_seconds", SinkConfig.rotate_interval_seconds),
            backup_count=sink_raw.get("backup_count", SinkConfig.backup_count),
            max_queue_size=sink_raw.get("max_queue_size", SinkConfig.max_queue_size),
            console_mirror=sink_raw.get("console_mirror", SinkConfig.console_mirror),
        ),
        dedup=DedupConfig(
            enabled=dedup_raw.get("enabled", DedupConfig.enabled),
            window_seconds=dedup_raw.get("window_seconds", DedupConfig.window_seconds),
            max_tracked=dedup_raw.get("max_tracked", DedupConfig.max_tracked),
        ),
        correlation=CorrelationConfig(
            persistence_detector=PersistenceDetectorConfig(
                enabled=persistence_raw.get("enabled", PersistenceDetectorConfig.enabled),
                window_seconds=persistence_raw.get("window_seconds", PersistenceDetectorConfig.window_seconds),
                max_tracked=persistence_raw.get("max_tracked", PersistenceDetectorConfig.max_tracked),
            ),
        ),
        esf=ESFConfig(prefer_real=esf_raw.get("prefer_real", ESFConfig.prefer_real)),
        plugins=raw.get("plugins", {}),
    )
