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
