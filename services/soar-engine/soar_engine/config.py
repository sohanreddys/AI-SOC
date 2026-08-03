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
