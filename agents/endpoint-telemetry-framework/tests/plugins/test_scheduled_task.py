from __future__ import annotations

import threading
import time

from etf.models import EventType
from etf.plugins.scheduled_task import ScheduledTaskPlugin, _extract_command, diff_crontab_lines


def test_diff_detects_added_and_removed_lines():
    previous = {"0 0 * * * /usr/bin/backup.sh"}
    current = {"0 0 * * * /usr/bin/backup.sh", "*/5 * * * * /tmp/evil.sh"}
    added, removed = diff_crontab_lines(previous, current)
    assert added == ["*/5 * * * * /tmp/evil.sh"]
    assert removed == []


def test_diff_detects_removal():
    previous = {"0 0 * * * /usr/bin/backup.sh"}
    current: set[str] = set()
    added, removed = diff_crontab_lines(previous, current)
    assert added == []
    assert removed == ["0 0 * * * /usr/bin/backup.sh"]


def test_diff_is_stable_when_nothing_changed():
    lines = {"0 0 * * * /usr/bin/backup.sh"}
    added, removed = diff_crontab_lines(lines, set(lines))
    assert added == [] and removed == []


def test_extract_command_from_a_real_cron_line_shape():
    assert _extract_command("*/5 * * * * /tmp/evil.sh --flag") == "/tmp/evil.sh"


def test_extract_command_returns_none_for_malformed_line():
    assert _extract_command("not a valid cron line") is None


def test_source_and_manifest():
    assert ScheduledTaskPlugin.manifest.source == "scheduled_task"


def test_read_crontab_against_the_real_system_does_not_crash():
    # Read-only against whatever crontab (if any) actually exists on this
    # host -- deliberately never writes/modifies the real crontab (that
    # would be a destructive action outside this test's scope).
    plugin = ScheduledTaskPlugin(config={}, emit=lambda e: None, host_id="h1")
    result = plugin._read_crontab()
    assert isinstance(result, set)


def test_run_loop_emits_events_for_a_synthetic_crontab_change(monkeypatch):
    # Dependency-injects _read_crontab rather than touching the real
    # system crontab, matching this project's established caution around
    # destructive/state-modifying actions.
    events = []
    plugin = ScheduledTaskPlugin(config={"poll_interval_seconds": 0.1}, emit=events.append, host_id="h1")

    call_count = 0
    responses = [set(), {"*/5 * * * * /tmp/evil.sh"}, {"*/5 * * * * /tmp/evil.sh"}]

    def fake_read():
        nonlocal call_count
        value = responses[min(call_count, len(responses) - 1)]
        call_count += 1
        return value

    monkeypatch.setattr(plugin, "_read_crontab", fake_read)

    run_thread = threading.Thread(target=plugin.run, daemon=True)
    run_thread.start()
    time.sleep(0.35)
    plugin.stop()
    run_thread.join(timeout=2)

    registered = [e for e in events if e.event_type == EventType.SCHEDULED_TASK_REGISTERED]
    assert any(e.data["program_path"] == "/tmp/evil.sh" for e in registered)
