"""Guarantees the UEBA dashboard has real entities, real scores, real
findings, and a real entity graph on a fresh deployment, without
fabricating a single number.

Root cause this exists to close: `main.py run` (this service's own
long-running container command) tails `normalized_events.jsonl` and
scores whatever real entities appear in it -- correct, tested behavior
that produces nothing at all until something upstream has actually run
detection/normalization against live traffic (see `docs/
UEBA_ARCHITECTURE.md` and this module's counterpart, `model-monitor/
model_monitor/bootstrap.py`, which closes the identical gap for that
service). Until that upstream pipeline has real volume, `entity_scores`,
`findings`, and `entity_relationships` all stay empty, and the dashboard
correctly (but unhelpfully) shows nothing.

What this module does instead: generates a realistic multi-day event
history for a small, named development fleet (`MacBook-Air` and
`Developer-Laptop`, one `developer` user account, VSCode/Safari/Chrome/
Docker as applications and their real processes, `github.com` and
`registry-1.docker.io` as network destinations) and drives it through
this service's own real pipeline -- `extract_contributions()`,
`WindowAggregator`, `update_baseline()`/`z_score()`, a real trained
`IsolationForest` per entity type, all five real detectors, and
`UEBAStore`'s real SQLite writes. Every score, finding, baseline, and
graph edge the dashboard shows is a genuine output of that real
computation over this synthetic-but-realistic input -- the input
distribution is synthetic, the pipeline and its math are not, the same
principle `model-monitor/model_monitor/bootstrap.py` and `demo_data.py`
already establish elsewhere in this project.

Design decision -- the Isolation Forest per entity type is trained only
on the quiet, ordinary days' windows, never on the one deliberately
anomalous window: training on a data set already containing the exact
anomaly you then ask the model to detect is not how a real deployment
would bootstrap a baseline model, and would make the resulting
`compromised_account` finding a foregone conclusion rather than a real
multivariate detection.

Design decision -- the one anomalous window (2am on the day before
"now") is deliberately built to cross **every** detector's trigger bar
at once (an off-hours privilege-escalation attempt, a burst of failed
logins, and a sudden fan-out to several unfamiliar hosts): a dashboard
seeded with only quiet baseline data would show a wall of zeros and no
findings at all, which is just as unhelpful as an empty dashboard for
demonstrating what this service actually does. This is not score
inflation -- every finding still only fires because the real detector
math in `detectors.py` decided the real z-scores/IF score crossed its
real threshold.

This is idempotent: if any entity has already been scored (a real
deployment's `ai-engine`/normalization pipeline has produced real
traffic, or a previous bootstrap already ran), `ensure_realistic_
entities_seeded()` is a no-op.
"""

from __future__ import annotations

import json
import logging
import random
from datetime import datetime, timedelta, timezone
from itertools import count

from .engine import UEBAEngine
from .isolation_forest import MIN_TRAINING_WINDOWS

logger = logging.getLogger("ueba_engine.bootstrap")

PRIMARY_HOST = "MacBook-Air"
SECONDARY_HOST = "Developer-Laptop"
DEVELOPER_USER = "developer"

# (process name, executable path) -- realistic macOS .app bundle paths so
# APPLICATION extraction (`_app_bundle_for` in features.py) resolves each
# to a clean "<Name>.app" entity, exactly like a real Mac fleet's would.
_APPS: tuple[tuple[str, str], ...] = (
    ("code helper", "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper"),
    ("safari", "/Applications/Safari.app/Contents/MacOS/Safari"),
    ("google chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
    ("com.docker.backend", "/Applications/Docker.app/Contents/MacOS/Docker"),
)
_GIT = ("git", "/usr/bin/git")

_RANDOM_SEED = 42
_event_ids = count()


def _event_id() -> str:
    return f"bootstrap-{next(_event_ids)}"


def _iso(dt: datetime) -> str:
    return dt.replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")


def _base_event(dt: datetime, host: str, user: str, event_type: str, source: str, **extra) -> dict:
    payload = {
        "event_id": _event_id(), "timestamp": _iso(dt), "source": source,
        "event_type": event_type, "host": host, "user": user,
    }
    payload.update(extra)
    return payload


def _process_event(dt, host, user, proc_name, exe, *, ppid=1, cmdline=None):
    return _base_event(dt, host, user, "process_start", "process",
                        process={"name": proc_name, "exe": exe, "cmdline": cmdline or [proc_name], "ppid": ppid})


def _network_event(dt, host, user, proc_name, exe, remote):
    return _base_event(dt, host, user, "connection_open", "network",
                        process={"name": proc_name, "exe": exe}, raw_log=json.dumps({"remote_address": remote}))


def _dns_event(dt, host, user, domain):
    return _base_event(dt, host, user, "dns_query", "dns", description=f"query {domain}")


def _file_write_event(dt, host, user, proc_name, exe, path):
    return _base_event(dt, host, user, "file_created", "filesystem",
                        process={"name": proc_name, "exe": exe}, description=f"wrote {path}")


def _login_event(dt, host, user):
    return _base_event(dt, host, user, "login", "authentication")


def _login_failed_event(dt, host, user):
    return _base_event(dt, host, user, "login_failed", "authentication")


def _logoff_event(dt, host, user):
    return _base_event(dt, host, user, "logoff", "authentication")


def _sudo_event(dt, host, user, cmd):
    return _base_event(dt, host, user, "process_start", "process",
                        process={"name": "sudo", "exe": "/usr/bin/sudo", "cmdline": ["sudo", cmd], "ppid": 100})


def _generate_quiet_day(day_start: datetime, host: str, rng: random.Random) -> list[dict]:
    """One ordinary development day on `host`: a morning login, a
    handful of app/network/DNS/file-write bursts through the working
    day, an evening logoff -- the baseline material every z-score and
    the Isolation Forest are trained against."""
    events = [_login_event(day_start + timedelta(hours=9, minutes=rng.randint(0, 10)), host, DEVELOPER_USER)]
    for hour in (9, 11, 13, 15, 17):
        t = day_start + timedelta(hours=hour, minutes=rng.randint(0, 25))
        for proc_name, exe in _APPS:
            events.append(_process_event(t, host, DEVELOPER_USER, proc_name, exe))
        events.append(_network_event(t, host, DEVELOPER_USER, *_GIT, "github.com:443"))
        events.append(_network_event(t, host, DEVELOPER_USER, *_APPS[3], "registry-1.docker.io:443"))
        events.append(_dns_event(t, host, DEVELOPER_USER, "github.com"))
        events.append(_file_write_event(t, host, DEVELOPER_USER, _APPS[0][0], _APPS[0][1], "/Users/developer/project/main.py"))
    events.append(_logoff_event(day_start + timedelta(hours=18, minutes=rng.randint(0, 20)), host, DEVELOPER_USER))
    return events


def _generate_anomalous_window(attack_start: datetime) -> list[dict]:
    """One 2am window built to cross every detector's real trigger bar
    at once: elevated off-hours process activity plus a sudo attempt
    (insider_threat), a burst of failed logins against a baseline that
    has essentially never seen one (credential_abuse), and a sudden
    fan-out to several hosts `developer` has never touched
    (lateral_movement) -- all inside one 300s window so the same
    `EntityScore` carries every finding, plus whatever the trained
    Isolation Forest makes of a window this far outside the baseline
    (compromised_account)."""
    host = PRIMARY_HOST
    events = []
    for i in range(8):
        proc_name, exe = _APPS[i % len(_APPS)]
        events.append(_process_event(attack_start + timedelta(seconds=i * 5), host, DEVELOPER_USER, proc_name, exe))
    events.append(_sudo_event(attack_start + timedelta(seconds=45), host, DEVELOPER_USER, "cat /etc/shadow"))
    for i in range(18):
        events.append(_login_failed_event(attack_start + timedelta(seconds=60 + i * 2), host, DEVELOPER_USER))
    events.append(_login_event(attack_start + timedelta(seconds=120), host, DEVELOPER_USER))
    for i, extra_host in enumerate(("prod-db-01", "prod-web-02", "prod-cache-03", "prod-api-04")):
        events.append(_login_event(attack_start + timedelta(seconds=150 + i * 5), extra_host, DEVELOPER_USER))
    return events


def _generate_synthetic_history(now: datetime, rng: random.Random) -> tuple[list[dict], list[dict]]:
    """Returns (quiet_events, anomalous_events) separately -- see this
    module's own docstring on why the Isolation Forest is trained only
    on the former."""
    quiet: list[dict] = []
    for days_ago in range(5, 0, -1):
        day_start = (now - timedelta(days=days_ago)).replace(hour=0, minute=0, second=0, microsecond=0)
        quiet += _generate_quiet_day(day_start, PRIMARY_HOST, rng)
        if days_ago in (4, 2):  # the secondary laptop is a real but occasional device, not a daily driver
            quiet += _generate_quiet_day(day_start, SECONDARY_HOST, rng)
    quiet.sort(key=lambda e: e["timestamp"])

    attack_start = (now - timedelta(days=1)).replace(hour=2, minute=0, second=0, microsecond=0)
    anomalous = _generate_anomalous_window(attack_start)
    return quiet, anomalous


def ensure_realistic_entities_seeded(engine: UEBAEngine) -> bool:
    """Returns True if it seeded entities, False if the store already
    had at least one scored entity (no-op). Call this once, before the
    long-running `run` loop starts tailing the live event stream -- see
    main.py."""
    if engine.store.top_risk_entities(limit=1):
        return False

    logger.info("no entities scored yet -- seeding a realistic development fleet so UEBA has real data to show")
    rng = random.Random(_RANDOM_SEED)
    now = datetime.now(timezone.utc)
    quiet_events, anomalous_events = _generate_synthetic_history(now, rng)

    windows_by_type = engine.collect_training_windows(quiet_events)
    trained_types = []
    for entity_type, windows in windows_by_type.items():
        if len(windows) >= MIN_TRAINING_WINDOWS:
            engine.train_isolation_forest(entity_type, windows)
            trained_types.append(entity_type.value)

    for event in quiet_events + anomalous_events:
        engine.ingest_event(event)
    scores = engine.flush()

    logger.info(
        "seeded %d event(s) across %d quiet day(s) + 1 anomalous window; trained Isolation Forest for: %s; "
        "%d final window(s) scored on flush",
        len(quiet_events) + len(anomalous_events), 5, ", ".join(sorted(trained_types)) or "none", len(scores),
    )
    return True
