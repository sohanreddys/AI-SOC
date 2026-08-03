"""Where this API reads its data from — the six prior phases' JSONL output.

Design decision — this service reads files, it doesn't call the other six
services: by the time a dashboard exists, the pipeline's contract is
already the JSONL files each phase writes to `logs/`. A dashboard querying
each service's internals directly would mean six new coupling points; one
that reads the same files those services already write (and already
document as their public contract — see each phase's own README) needs
none. This is the same "communicate through the data contract, not code"
principle every phase since collection has followed.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

def _default_logs_dir() -> Path:
    # Only ever consulted when AISOC_LOGS_DIR is unset — every container
    # in docker-compose.yml sets it explicitly to /data/logs, so this path
    # exists purely for a local checkout run outside Docker. It used to be
    # computed once at import time via a hardcoded `.parents[3]`, which
    # assumed this file always lives exactly 3 directories below the repo
    # root — true for a local checkout (services/soc-dashboard-api/app/
    # config.py) but not inside the container image, where it's copied to
    # a shallower /app/app/config.py and `.parents[3]` doesn't exist at
    # all (a real IndexError this Dockerfile's own healthcheck caught).
    # Computed lazily and defensively now: fall back to the current
    # working directory's `logs/` if the repo layout assumption doesn't
    # hold, rather than crashing on import before AISOC_LOGS_DIR is even
    # checked.
    candidate = Path(__file__).resolve()
    parents = candidate.parents
    return parents[3] / "logs" if len(parents) > 3 else Path.cwd() / "logs"


@dataclass(frozen=True)
class Paths:
    raw_events: Path
    detections: Path
    normalized_events: Path
    ai_findings: Path
    analyst_reports: Path


def load_paths() -> Paths:
    logs_dir = Path(os.environ.get("AISOC_LOGS_DIR") or _default_logs_dir())
    return Paths(
        raw_events=logs_dir / "raw" / "events.jsonl",
        detections=logs_dir / "detections" / "detections.jsonl",
        normalized_events=logs_dir / "normalized" / "normalized_events.jsonl",
        ai_findings=logs_dir / "ai_findings" / "ai_findings.jsonl",
        analyst_reports=logs_dir / "analyst_reports" / "analyst_reports.jsonl",
    )


@dataclass(frozen=True)
class ModelMonitorPaths:
    registry_db: Path
    metrics_db: Path


def load_model_monitor_paths() -> ModelMonitorPaths:
    # services/model-monitor's own default data dir -- see
    # model_monitor/main.py's AISOC_MODEL_MONITOR_DATA_DIR. Both
    # services mount the same aisoc_model_monitor volume in
    # docker-compose.yml so this API can read what that one writes.
    data_dir = Path(os.environ.get("AISOC_MODEL_MONITOR_DATA_DIR", "/data/model_monitor"))
    return ModelMonitorPaths(registry_db=data_dir / "registry.db", metrics_db=data_dir / "metrics.db")


@dataclass(frozen=True)
class UEBAPaths:
    db: Path


def load_ueba_paths() -> UEBAPaths:
    # services/ueba-engine's own default DB location -- see
    # ueba_engine/config.py's AISOC_UEBA_ENGINE_DB (a single SQLite file,
    # unlike model-monitor's registry/metrics split above). Both services
    # mount the same aisoc_ueba_engine volume in docker-compose.yml so
    # this API can read what that one writes; the filename ("ueba.db")
    # must match the Dockerfile's AISOC_UEBA_ENGINE_DB, since this side
    # only gets the directory, not the exact file, from the environment.
    data_dir = Path(os.environ.get("AISOC_UEBA_ENGINE_DATA_DIR", "/data/ueba_engine"))
    return UEBAPaths(db=data_dir / "ueba.db")


# How often the in-memory store re-reads the JSONL files for new lines.
REFRESH_INTERVAL_SECONDS = float(os.environ.get("AISOC_REFRESH_INTERVAL", "5"))

# How often demo mode synthesizes a new alert, when no real detections file
# is present — see demo_data.py.
DEMO_TICK_INTERVAL_SECONDS = float(os.environ.get("AISOC_DEMO_TICK_INTERVAL", "8"))


def load_explainable_ai_url() -> str:
    # explainable-ai's own default port -- see explainable_ai/main.py's
    # module docstring ("Run with: uvicorn explainable_ai.main:app --port
    # 8002"). Unlike model-monitor's SQLite files, there's no shared
    # volume to read here: an explanation is computed on demand (SHAP +
    # an optional LLM call) when this route is hit, so this API reaches
    # explainable-ai over HTTP instead -- see app/routers/explain.py.
    return os.environ.get("AISOC_EXPLAINABLE_AI_URL", "http://explainable-ai:8002")


def load_soar_engine_url() -> str:
    # soar-engine's own default port (see soar_engine/service.py's module
    # docstring). Unlike model-monitor/ueba-engine's read-only SQLite
    # volumes, soar-engine's routes include real writes (approve/reject a
    # pending playbook step, trigger a run) -- the first write-capable
    # proxy in this API, see app/routers/soar.py -- so this always
    # forwards over HTTP rather than reading a shared file.
    return os.environ.get("AISOC_SOAR_ENGINE_URL", "http://soar-engine:8010")


def allowed_origins() -> list[str]:
    """Shared by both CORSMiddleware (main.py) and the WebSocket route's
    Origin check (routers/websocket.py). WebSocket handshakes are not
    subject to CORS/SOP the way fetch/XHR are, so CORSMiddleware alone
    never protects /ws/live — the enterprise security review (see
    ../../../docs/ENTERPRISE_SECURITY_REVIEW.md §2.2) flagged this as a
    real gap: any page in another browser tab could open a cross-origin
    WebSocket and silently receive the live alert feed. Reusing this exact
    list for both means there's only one place operators configure
    trusted origins, not two that can drift apart.
    """
    raw = os.environ.get("AISOC_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
    return [origin.strip() for origin in raw.split(",") if origin.strip()]
