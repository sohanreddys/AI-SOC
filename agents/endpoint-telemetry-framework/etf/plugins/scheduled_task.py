"""scheduled_task — watches the current user's crontab for real changes,
via periodic diffing.

Design decision — crontab, not launchd's own periodic/StartCalendarInterval
jobs: those launchd job types are already fully covered by launch_agent.py/
launch_daemon.py's plist watching (a scheduling key is just one more field
in a plist those plugins already observe the write of) — watching the same
plist files again here would just duplicate those two plugins' events,
not add a distinct signal. `crontab` is a genuinely separate, still-
supported-on-macOS scheduling mechanism with no plist and no watchdog-
observable write event of its own (cron's state lives inside
`/usr/lib/cron/tabs/<user>`, a root-owned location this collector can't
reliably watch unprivileged) — polling `crontab -l` periodically and
diffing its output is the practical way to observe it without root,
mirroring process_monitor.py's own poll-and-diff pattern.

MITRE mapping: T1053 (Scheduled Task/Job) — see
../correlation/persistence_detector.py's technique table.
"""

from __future__ import annotations

import subprocess
import time

from ..models import EventType, Severity
from ..plugin_base import CollectorPlugin, PluginManifest

_MANIFEST = PluginManifest(
    name="scheduled_task",
    source="scheduled_task",
    supported_platforms=frozenset({"darwin"}),
    requires_privilege=False,
    requires_esf=False,
    description="Crontab entry registration/removal for the current user, via poll-and-diff.",
)


def diff_crontab_lines(previous: set[str], current: set[str]) -> tuple[list[str], list[str]]:
    """Pure function, unit-tested independently of subprocess/threads."""
    added = sorted(current - previous)
    removed = sorted(previous - current)
    return added, removed


class ScheduledTaskPlugin(CollectorPlugin):
    manifest = _MANIFEST

    def run(self) -> None:
        poll_interval = float(self.config.get("poll_interval_seconds", 5.0))
        previous = self._read_crontab()

        while not self.should_stop:
            self._sleep_responsively(poll_interval)
            if self.should_stop:
                break
            current = self._read_crontab()
            added, removed = diff_crontab_lines(previous, current)
            for line in added:
                self.emit(
                    EventType.SCHEDULED_TASK_REGISTERED,
                    {"entry": line, "program_path": _extract_command(line)},
                    severity=Severity.HIGH,
                )
            for line in removed:
                self.emit(EventType.SCHEDULED_TASK_REMOVED, {"entry": line}, severity=Severity.MEDIUM)
            previous = current

    def _sleep_responsively(self, poll_interval: float, slice_seconds: float = 0.2) -> None:
        remaining = poll_interval
        while remaining > 0 and not self.should_stop:
            nap = min(slice_seconds, remaining)
            time.sleep(nap)
            remaining -= nap

    def _read_crontab(self) -> set[str]:
        try:
            result = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            return set()
        if result.returncode != 0:
            # "no crontab for <user>" is the expected, common case (exit 1) --
            # not an error worth logging on every poll.
            return set()
        return {
            line.strip() for line in result.stdout.splitlines()
            if line.strip() and not line.strip().startswith("#")
        }


def _extract_command(cron_line: str) -> str | None:
    """A crontab line is "min hour dom month dow command...". Best-effort
    extraction of just the command's first token (the executable) --
    returns None (never a wrong guess) if the line doesn't have the
    expected 5 schedule fields, matching this project's established
    "None over a guess" convention (see normalizer/mitre.py's
    extract_user_hint())."""
    parts = cron_line.split(maxsplit=5)
    if len(parts) < 6:
        return None
    command = parts[5].split()[0] if parts[5].split() else None
    return command
