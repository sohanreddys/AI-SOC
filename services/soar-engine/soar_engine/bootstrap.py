"""Populates a fresh SOARStore with the shipped sample playbooks
(`playbooks/*.yaml`) on startup, so TriggerWorker has real playbook
definitions to match detections against instead of an empty store --
Phase 3 File 11.

This is a one-time SEEDING mechanism, not a YAML -> database sync: an
existing `playbook_id` in the store always wins, unconditionally, even
if the shipped sample has since changed, even if the operator's version
is older, disabled, or has different conditions/actions/params -- see
`bootstrap()`'s own docstring. It runs synchronously inside service.py's
`lifespan()`, before `TriggerWorker.start()` -- an empty store at
worker-start time would silently miss any detection that arrived during
the gap between "worker polling" and "playbooks seeded".

Never creates a run, never calls `PlaybookEngine.start_run()`, never
executes an action -- this module only ever touches `SOARStore.
save_playbook()` through the existing store API, and every seeded
playbook is forced to `PlaybookStatus.DISABLED` regardless of what the
sample YAML's own (usually absent) `status:` field says, so an empty
deployment can never silently come up already able to execute a
destructive action automatically. An operator reviews and enables each
one explicitly through the authenticated `POST /playbooks/{id}/enable`
route.
"""

from __future__ import annotations

import dataclasses
import logging
from pathlib import Path
from typing import Any

from .auth import SYSTEM_SOAR_BOOTSTRAP_PRINCIPAL
from .config import sample_playbooks_dir
from .models import Playbook, PlaybookStatus
from .playbook_yaml import PlaybookYAMLError, parse_playbook_yaml
from .redaction import _is_sensitive_key
from .store import SOARStore

logger = logging.getLogger("soar_engine.bootstrap")


def _safe_error(exc: Exception) -> str:
    """A malformed-YAML exception message can, in principle, echo back
    raw parsed YAML content (see playbook_yaml.py's own f"...{s!r}"/
    f"...{c!r}" messages) -- if that content happened to include a
    credential-shaped field, the exception text itself could leak it
    into the bootstrap summary/logs. Reuses redaction.py's own
    sensitive-fragment matcher as a substring scan over the message text
    (not just a dict key, since this is a plain string) rather than
    inventing a second sensitive-field vocabulary."""
    text = str(exc)
    if _is_sensitive_key(text):
        return f"{type(exc).__name__} (message withheld -- may reference a sensitive-looking field name)"
    return f"{type(exc).__name__}: {text}"[:500]


def _find_sensitive_keys(value: Any, path: str = "") -> list[str]:
    """Recurses through a step's params the same way redaction.py's own
    redact() does, but to DETECT a sensitive-named field rather than
    replace it -- a real, hardcoded secret has no business shipping in a
    sample playbook at all, redacted or not."""
    found: list[str] = []
    if isinstance(value, dict):
        for key, sub_value in value.items():
            key_path = f"{path}.{key}" if path else str(key)
            if _is_sensitive_key(str(key)):
                found.append(key_path)
            found.extend(_find_sensitive_keys(sub_value, key_path))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found.extend(_find_sensitive_keys(item, f"{path}[{index}]"))
    return found


def _sensitive_param_fields(playbook: Playbook) -> list[str]:
    found: list[str] = []
    for step in playbook.steps:
        found.extend(f"{step.step_id}.{field}" for field in _find_sensitive_keys(step.params))
    return found


def bootstrap(store: SOARStore, *, playbooks_dir: Path | None = None) -> dict[str, list[dict[str, str]]]:
    """Seeds every `*.yaml` file in `playbooks_dir` (default: config.
    sample_playbooks_dir()) that isn't already present in the store, as
    `PlaybookStatus.DISABLED`, authored by
    `SYSTEM_SOAR_BOOTSTRAP_PRINCIPAL`. Files are discovered in sorted
    (deterministic) order.

    EXISTING PLAYBOOKS ALWAYS WIN: an ID already in the store is
    recorded as skipped and left completely untouched -- no new
    version, no status change, no audit event. This is deliberately not
    a YAML -> database reconciliation step (see module docstring); it
    is checked via the existing `SOARStore.get_playbook()` before
    `save_playbook()` is ever called for that ID, so the store's own
    "insert if absent, new version if present" behavior in
    `save_playbook()` never gets a chance to run for an existing ID.

    Per-file problems (invalid YAML, a validation failure, a sensitive-
    looking value in params) are caught, recorded, and do not stop the
    rest of the files from seeding. A failure from `save_playbook()`
    itself is deliberately NOT caught here -- that would mean the store
    is broken (not this file's content), and this project's convention
    (see worker.py's own infrastructure-failure-vs-per-item-failure
    split) is to propagate that rather than silently starting up as if
    healthy."""
    directory = playbooks_dir if playbooks_dir is not None else sample_playbooks_dir()
    seeded: list[dict[str, str]] = []
    skipped_existing: list[dict[str, str]] = []
    rejected_sensitive: list[dict[str, str]] = []
    failed: list[dict[str, str]] = []

    if not directory.is_dir():
        logger.warning("sample playbooks directory does not exist, nothing to bootstrap: %s", directory)
        return {"seeded": seeded, "skipped_existing": skipped_existing, "rejected_sensitive": rejected_sensitive, "failed": failed}

    for path in sorted(directory.glob("*.yaml")):
        try:
            source = path.read_text()
            playbook = parse_playbook_yaml(source)
        except (PlaybookYAMLError, OSError, UnicodeDecodeError) as exc:
            error = _safe_error(exc)
            logger.warning("bootstrap: skipping malformed sample playbook %s: %s", path.name, error)
            failed.append({"file": path.name, "error": error})
            continue

        sensitive = _sensitive_param_fields(playbook)
        if sensitive:
            fields = ", ".join(sensitive)
            logger.warning("bootstrap: refusing to seed %s (%s) -- sensitive-looking param field(s): %s", path.name, playbook.playbook_id, fields)
            rejected_sensitive.append({"file": path.name, "playbook_id": playbook.playbook_id, "fields": fields})
            continue

        if store.get_playbook(playbook.playbook_id) is not None:
            logger.info("bootstrap: %s (%s) already exists -- leaving it untouched", path.name, playbook.playbook_id)
            skipped_existing.append({"file": path.name, "playbook_id": playbook.playbook_id})
            continue

        # Forced DISABLED regardless of what the sample YAML's own
        # `status:` field says (parse_playbook_yaml defaults to ENABLED
        # when the field is absent, which every shipped sample
        # currently relies on) -- see module docstring.
        disabled_playbook = dataclasses.replace(playbook, status=PlaybookStatus.DISABLED)
        # save_playbook() is the existing store API (not raw SQL) and
        # already creates the "created" audit event itself, keyed off
        # `author` below -- deliberately outside the try/except above:
        # a failure here is the store's, not this file's content.
        store.save_playbook(disabled_playbook, source_yaml=source, author=SYSTEM_SOAR_BOOTSTRAP_PRINCIPAL, change_note="bootstrap: initial seed")
        logger.info("bootstrap: seeded %s (%s), disabled", path.name, playbook.playbook_id)
        seeded.append({"file": path.name, "playbook_id": playbook.playbook_id})

    logger.info(
        "bootstrap complete: seeded=%d skipped_existing=%d rejected_sensitive=%d failed=%d",
        len(seeded), len(skipped_existing), len(rejected_sensitive), len(failed),
    )
    return {"seeded": seeded, "skipped_existing": skipped_existing, "rejected_sensitive": rejected_sensitive, "failed": failed}
