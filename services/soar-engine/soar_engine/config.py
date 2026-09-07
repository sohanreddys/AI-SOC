"""Path conventions -- matches `detection-engineering-platform/config.py`
and `ueba-engine/ueba_engine/config.py`: an env var override, else a
`data/` directory at the service root (relative to this package file,
not the process's cwd)."""

from __future__ import annotations

import os
from pathlib import Path


def _service_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def detections_path() -> Path:
    """The real detections stream this engine triggers off of --
    `threat-detection-engine/main.py`'s own `--output-dir`/`--output-
    basename` defaults (`logs/detections/detections.jsonl`), confirmed
    by reading that module directly."""
    override = os.environ.get("AISOC_SOAR_DETECTIONS_PATH")
    if override:
        return Path(override)
    return _repo_root() / "logs" / "detections" / "detections.jsonl"


def sample_playbooks_dir() -> Path:
    """The shipped sample playbook YAML files (bootstrap.py, Phase 3
    File 11) -- `services/soar-engine/playbooks/` in local dev, copied
    to `/app/playbooks` by the Dockerfile (`COPY playbooks/
    ./playbooks/`) at the same path relative to `_service_root()`, so
    this resolves correctly in both environments with no Dockerfile
    change needed."""
    override = os.environ.get("AISOC_SOAR_SAMPLE_PLAYBOOKS_DIR")
    if override:
        return Path(override)
    return _service_root() / "playbooks"


def default_db_path() -> Path:
    override = os.environ.get("AISOC_SOAR_ENGINE_DB")
    if override:
        return Path(override)
    return _service_root() / "data" / "soar.db"


def default_quarantine_dir() -> Path:
    override = os.environ.get("AISOC_SOAR_ENGINE_QUARANTINE_DIR")
    if override:
        return Path(override)
    return _service_root() / "data" / "quarantine"


def slack_webhook_url() -> str | None:
    return os.environ.get("AISOC_SOAR_SLACK_WEBHOOK_URL")


def teams_webhook_url() -> str | None:
    return os.environ.get("AISOC_SOAR_TEAMS_WEBHOOK_URL")


def jira_config() -> dict[str, str | None]:
    return {
        "base_url": os.environ.get("AISOC_SOAR_JIRA_BASE_URL"),
        "email": os.environ.get("AISOC_SOAR_JIRA_EMAIL"),
        "api_token": os.environ.get("AISOC_SOAR_JIRA_API_TOKEN"),
        "project_key": os.environ.get("AISOC_SOAR_JIRA_PROJECT_KEY"),
    }


def servicenow_config() -> dict[str, str | None]:
    return {
        "instance_url": os.environ.get("AISOC_SOAR_SERVICENOW_INSTANCE_URL"),
        "username": os.environ.get("AISOC_SOAR_SERVICENOW_USERNAME"),
        "password": os.environ.get("AISOC_SOAR_SERVICENOW_PASSWORD"),
    }


def kafka_enabled() -> bool:
    """File 13: off by default -- the file-tail development path
    (detections_path() above) remains the default ingestion mechanism.
    Inspection found no existing producer in this repo actually
    publishes to the detections topic yet (threat-detection-engine only
    writes detections.jsonl; kafka-streaming-layer's own detection stage
    publishes elsewhere -- see File 13's final report), so defaulting
    this on would silently make soar-engine wait on a topic nothing
    feeds."""
    return os.environ.get("AISOC_KAFKA_ENABLED", "false").strip().lower() in ("1", "true", "yes", "on")


def kafka_bootstrap_servers() -> str:
    """Same variable name kafka-streaming-layer/streaming_sdk/config.py
    already established (AISOC_KAFKA_BOOTSTRAP_SERVERS) -- reused
    verbatim rather than inventing a second Kafka connection variable,
    even though the two services can't share code (see
    detection_source.py's own docstring)."""
    return os.environ.get("AISOC_KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")


def kafka_topic() -> str:
    """Defaults to the exact topic name kafka-streaming-layer/
    streaming_sdk/topics.py registers as DETECTIONS
    ("aisoc.detections.events") -- see detection_source.py's
    KAFKA_DEFAULT_TOPIC -- so a future real producer on that topic needs
    no soar-engine-side reconfiguration to be consumed."""
    return os.environ.get("AISOC_KAFKA_TOPIC", "aisoc.detections.events")


def kafka_consumer_group() -> str:
    return os.environ.get("AISOC_KAFKA_CONSUMER_GROUP", "soar-engine")


def kafka_dlq_topic() -> str | None:
    """None (the default) means KafkaDetectionSource derives
    "<topic>.dlq" itself, matching kafka-streaming-layer's own
    dlq_topic_for() naming convention. Only set this to override that
    derived name."""
    return os.environ.get("AISOC_KAFKA_DLQ_TOPIC") or None


def redis_url() -> str | None:
    """Same AISOC_REDIS_URL convention soc-dashboard-api's LiveNotifier
    already uses (see that service's app/live_notifier.py) -- one Redis
    service (docker-compose.yml's `redis`), one URL variable shared by
    both services, not a second AISOC_SOAR_REDIS_URL pointed at the
    same infrastructure. None (unset) means rate limiting degrades to
    its documented fallback -- see rate_limit.py's module docstring."""
    return os.environ.get("AISOC_REDIS_URL")


def rate_limit_enabled() -> bool:
    return os.environ.get("AISOC_SOAR_RATE_LIMIT_ENABLED", "true").strip().lower() not in ("0", "false", "no", "off")


def _parse_rate(raw: str) -> tuple[int, int]:
    """"<limit>/<window_seconds>", e.g. "10/60" -> 10 requests per 60
    seconds. Matches this project's plain-numeric-env-var convention
    (no "10/minute"-style DSL to parse) while staying human-readable."""
    limit_str, _, window_str = raw.partition("/")
    return int(limit_str), int(window_str)


def rate_limit_policies() -> dict[str, tuple[int, int]]:
    """One (limit, window_seconds) pair per RateLimitCategory (see
    rate_limit.py) -- defaults match Phase 3 File 7's engineering
    starting values: AUTH is a brute-force guard (tight), READ is the
    overwhelming majority of real traffic (generous), WRITE/APPROVE
    gate real mutations and destructive actions (tighter than READ,
    looser than AUTH)."""
    return {
        "auth": _parse_rate(os.environ.get("AISOC_SOAR_AUTH_RATE_LIMIT", "10/60")),
        "read": _parse_rate(os.environ.get("AISOC_SOAR_READ_RATE_LIMIT", "120/60")),
        "write": _parse_rate(os.environ.get("AISOC_SOAR_WRITE_RATE_LIMIT", "30/60")),
        "approve": _parse_rate(os.environ.get("AISOC_SOAR_APPROVAL_RATE_LIMIT", "20/60")),
    }


def worker_heartbeat_timeout_seconds() -> float:
    """File 10 -- how long TriggerWorker's tail loop can go without a
    heartbeat before /health reports it stale. Default is 30x
    file_tail.py's FileTailer poll_interval (0.5s, worker.py's actual
    tail-loop cadence) -- generous headroom against normal scheduling
    jitter while still catching a genuinely wedged loop (blocked I/O, a
    stuck synchronous engine call) well within the Docker healthcheck's
    own detection window (interval=10s, retries=3, start_period=10s;
    see docker-compose.yml's soar-engine healthcheck)."""
    return float(os.environ.get("AISOC_SOAR_WORKER_HEARTBEAT_TIMEOUT_SECONDS", "15"))


def allowed_origins() -> list[str]:
    """Reuses soc-dashboard-api's own AISOC_CORS_ORIGINS convention
    verbatim (see app/config.py's allowed_origins()) -- same env var,
    same parsing, same default -- rather than inventing a second CORS
    syntax or a SOAR-specific variable. The browser is not supposed to
    reach this service directly at all (see service.py's CORSMiddleware
    call site and soc-dashboard-api's authenticated proxy,
    app/routers/soar.py); this exists as defense-in-depth for if that
    network exposure ever changes, not as the primary control."""
    raw = os.environ.get("AISOC_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
    return [origin.strip() for origin in raw.split(",") if origin.strip()]
