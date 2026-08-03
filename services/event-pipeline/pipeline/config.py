# Mirrors soc-dashboard-api/app/config.py's AISOC_LOGS_DIR convention so
# this pipeline points at the same Phase 2-6 output directory without any
# extra setup for someone who already has the rest of the system running.

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _repo_root() -> Path:
    # Safe against shallower layouts (e.g. a container image copying this
    # package to /app/pipeline instead of a full repo checkout, where
    # .parents[3] doesn't exist) -- falls back to cwd instead of raising
    # IndexError. Every container sets AISOC_LOGS_DIR explicitly anyway.
    parents = Path(__file__).resolve().parents
    return parents[3] if len(parents) > 3 else Path.cwd()


@dataclass(frozen=True, slots=True)
class SourceSpec:
    name: str
    path: Path


@dataclass(frozen=True, slots=True)
class PipelineConfig:
    sources: tuple[SourceSpec, ...]
    archive_path: Path
    ws_host: str = "127.0.0.1"
    ws_port: int = 8090
    metrics_interval_seconds: float = 10.0
    archive_flush_batch: int = 50
    archive_flush_interval_seconds: float = 2.0
    alert_severity_threshold: tuple[str, ...] = ("critical", "high")
    restart_backoff_seconds: float = 1.0
    restart_backoff_max_seconds: float = 30.0


def load_config() -> PipelineConfig:
    # `or`, not `.get(KEY, default)` -- the default argument is evaluated
    # eagerly even when the key is present, so this would call
    # _repo_root() (and, before the fix above, crash) on every
    # invocation regardless of whether AISOC_LOGS_DIR was actually set.
    logs_dir = Path(os.environ.get("AISOC_LOGS_DIR") or _repo_root() / "logs").expanduser()
    sources = (
        SourceSpec("collection", logs_dir / "raw_events.jsonl"),
        SourceSpec("normalization", logs_dir / "normalized_events.jsonl"),
        SourceSpec("detection", logs_dir / "detections.jsonl"),
        SourceSpec("ai-engine", logs_dir / "ai_findings.jsonl"),
        SourceSpec("llm-analyst", logs_dir / "analyst_reports.jsonl"),
    )
    return PipelineConfig(
        sources=sources,
        archive_path=logs_dir / "pipeline_archive.jsonl",
        ws_port=int(os.environ.get("AISOC_PIPELINE_WS_PORT", "8090")),
    )
