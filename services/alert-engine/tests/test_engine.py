# Engine orchestration tested against a lightweight in-memory
# RecordingChannel (channels themselves are already exercised against real
# local servers in test_channels.py) plus, for the file-tailing and command
# tests, a real temp file tailed by a real FileTailer — the same "test the
# orchestration in isolation, test the I/O boundaries for real" split used
# in event-pipeline's test suite.

from __future__ import annotations

import asyncio
import json

from alert_engine.config import AlertEngineConfig, SourceSpec, WebhookConfig
from alert_engine.engine import AlertEngine
from alert_engine.escalation import EscalationPolicy, EscalationStep
from alert_engine.models import Alert, AlertGroup, DeliveryResult

from .conftest import make_alert


class RecordingChannel:
    def __init__(self, name: str = "recording") -> None:
        self.name = name
        self.sent: list = []

    @property
    def configured(self) -> bool:
        return True

    async def send(self, item):
        self.sent.append(item)
        return DeliveryResult(self.name, True, "recorded")


def _config(tmp_path, **overrides) -> AlertEngineConfig:
    defaults = dict(
        sources=(SourceSpec("detection", tmp_path / "detections.jsonl"),),
        notifications_log_path=tmp_path / "notifications.jsonl",
        commands_path=tmp_path / "commands.jsonl",
        dedup_window_seconds=60.0,
        grouping_window_seconds=0.1,
        default_channels=("recording",),
    )
    defaults.update(overrides)
    return AlertEngineConfig(**defaults)


async def _cancel(task) -> None:
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass


# -- suppression / dedup / routing logic (no file I/O) --


async def test_suppressed_alert_never_reaches_grouper(tmp_path):
    config = _config(tmp_path)
    engine = AlertEngine(config, {"recording": RecordingChannel()})
    engine.suppression.suppress(host="h1", duration_seconds=60, reason="maintenance")

    await engine.handle_alert(make_alert(1, severity="medium", host="h1"))

    assert engine.grouper.pending_count == 0


async def test_duplicate_alert_within_window_is_not_re_added_to_grouper(tmp_path):
    config = _config(tmp_path)
    engine = AlertEngine(config, {"recording": RecordingChannel()})

    await engine.handle_alert(make_alert(1, severity="medium", host="h1", category="c1"))
    await engine.handle_alert(make_alert(2, severity="medium", host="h1", category="c1"))

    group = list(engine.grouper._pending.values())[0]
    assert group.count == 1  # second (duplicate) alert never reached the grouper


async def test_low_severity_alert_is_grouped_not_escalated(tmp_path):
    config = _config(tmp_path)
    engine = AlertEngine(config, {"recording": RecordingChannel()})

    await engine.handle_alert(make_alert(1, severity="medium", host="h1"))

    assert engine.grouper.pending_count == 1


async def test_critical_severity_bypasses_grouping_and_escalates(tmp_path):
    fired = []

    async def dispatch(alert, channels, index):
        fired.append((alert.alert_id, index))

    policy = EscalationPolicy(name="fast", steps=(EscalationStep(0.0, ("recording",)),))
    config = _config(tmp_path)
    engine = AlertEngine(config, {"recording": RecordingChannel()}, escalation_policy=policy)
    engine._escalation._dispatch = dispatch  # observe without re-plumbing channel wiring

    alert = make_alert(1, severity="critical", host="h1")
    await engine.handle_alert(alert)
    await asyncio.sleep(0.05)

    assert engine.grouper.pending_count == 0
    assert fired == [(alert.alert_id, 0)]


# -- flush loop / real dispatch through channels --


async def test_grouped_alerts_dispatch_to_default_channels_after_window(tmp_path):
    config = _config(tmp_path, grouping_window_seconds=0.1)
    channel = RecordingChannel()
    engine = AlertEngine(config, {"recording": channel})

    run_task = asyncio.create_task(engine.run())
    try:
        await engine.handle_alert(make_alert(1, severity="low", host="h1", category="port_scanning"))
        await engine.handle_alert(make_alert(2, severity="low", host="h1", category="persistence"))
        await asyncio.sleep(0.3)

        assert len(channel.sent) == 1
        assert isinstance(channel.sent[0], AlertGroup)
        assert channel.sent[0].count == 2
    finally:
        engine.stop()
        await asyncio.wait_for(run_task, timeout=2)


async def test_notifications_are_logged_to_disk(tmp_path):
    config = _config(tmp_path, grouping_window_seconds=0.1)
    channel = RecordingChannel()
    engine = AlertEngine(config, {"recording": channel})

    run_task = asyncio.create_task(engine.run())
    try:
        await engine.handle_alert(make_alert(1, severity="low", host="h1"))
        await asyncio.sleep(0.3)
    finally:
        engine.stop()
        await asyncio.wait_for(run_task, timeout=2)

    lines = config.notifications_log_path.read_text().strip().splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["results"][0]["success"] is True


# -- real file tailing end-to-end --


async def test_engine_picks_up_alerts_written_to_real_source_file(tmp_path):
    detections_path = tmp_path / "detections.jsonl"
    detections_path.write_text("")
    config = _config(tmp_path, grouping_window_seconds=0.1)
    channel = RecordingChannel()
    engine = AlertEngine(config, {"recording": channel})

    run_task = asyncio.create_task(engine.run())
    try:
        await asyncio.sleep(0.3)  # let the tailer attach
        with open(detections_path, "a") as fh:
            fh.write(json.dumps({"detection_id": "d1", "severity": "low", "host": "h1", "category": "c1"}) + "\n")
        await asyncio.sleep(0.5)

        assert len(channel.sent) == 1
    finally:
        engine.stop()
        await asyncio.wait_for(run_task, timeout=2)


async def test_ack_command_via_file_cancels_pending_escalation(tmp_path):
    detections_path = tmp_path / "detections.jsonl"
    detections_path.write_text("")
    # Step 1's delay is generously separated from the tail-poll latency (up
    # to ~0.2s per hop) on both sides of the acknowledgement, so this test
    # isn't racing the same clock it's trying to observe.
    policy = EscalationPolicy(
        name="test",
        steps=(EscalationStep(0.0, ("recording",)), EscalationStep(1.0, ("recording",))),
    )
    config = _config(tmp_path)
    channel = RecordingChannel()
    engine = AlertEngine(config, {"recording": channel}, escalation_policy=policy)

    run_task = asyncio.create_task(engine.run())
    try:
        await asyncio.sleep(0.3)
        with open(detections_path, "a") as fh:
            fh.write(json.dumps({"detection_id": "crit-1", "severity": "critical", "host": "h1", "category": "c1"}) + "\n")
        await asyncio.sleep(0.4)  # step 0 has fired
        assert len(channel.sent) == 1

        with open(config.commands_path, "a") as fh:
            fh.write(json.dumps({"action": "acknowledge", "alert_id": "crit-1"}) + "\n")
        await asyncio.sleep(1.2)  # past step 1's original due time if it hadn't been cancelled

        assert len(channel.sent) == 1  # still just step 0
    finally:
        engine.stop()
        await asyncio.wait_for(run_task, timeout=2)


async def test_suppress_command_via_file_suppresses_future_alerts(tmp_path):
    detections_path = tmp_path / "detections.jsonl"
    detections_path.write_text("")
    config = _config(tmp_path, grouping_window_seconds=0.1)
    channel = RecordingChannel()
    engine = AlertEngine(config, {"recording": channel})

    run_task = asyncio.create_task(engine.run())
    try:
        await asyncio.sleep(0.3)
        with open(config.commands_path, "a") as fh:
            fh.write(json.dumps({"action": "suppress", "host": "h1", "duration_seconds": 60, "reason": "test"}) + "\n")
        await asyncio.sleep(0.5)

        with open(detections_path, "a") as fh:
            fh.write(json.dumps({"detection_id": "d1", "severity": "low", "host": "h1", "category": "c1"}) + "\n")
        await asyncio.sleep(0.6)

        assert len(channel.sent) == 0
        lines = config.notifications_log_path.read_text().strip().splitlines()
        assert len(lines) == 1
        record = json.loads(lines[0])
        assert record["results"][0]["channel"] == "suppression"
    finally:
        engine.stop()
        await asyncio.wait_for(run_task, timeout=2)


async def test_out_of_policy_suppress_command_via_file_is_rejected_not_applied(tmp_path):
    # Regression guard for the exact Critical finding in
    # docs/ENTERPRISE_SECURITY_REVIEW.md §2.1: alert_commands.jsonl has no
    # authentication, so anything with write access to the shared logs
    # directory could inject an unscoped, indefinite suppress command.
    # This confirms the engine now rejects it (and keeps running) instead
    # of silently blinding every host/category forever.
    detections_path = tmp_path / "detections.jsonl"
    detections_path.write_text("")
    config = _config(tmp_path, grouping_window_seconds=0.1)
    channel = RecordingChannel()
    engine = AlertEngine(config, {"recording": channel})

    run_task = asyncio.create_task(engine.run())
    try:
        await asyncio.sleep(0.3)
        # No host, no category, no duration_seconds -- exactly the
        # "suppress everything, forever" command the review flagged.
        with open(config.commands_path, "a") as fh:
            fh.write(json.dumps({"action": "suppress", "reason": "malicious or malformed"}) + "\n")
        await asyncio.sleep(0.5)

        with open(detections_path, "a") as fh:
            fh.write(json.dumps({"detection_id": "d1", "severity": "medium", "host": "h1", "category": "c1"}) + "\n")
        await asyncio.sleep(0.6)

        # The engine is still alive and the alert was NOT suppressed --
        # it went through the normal grouped-delivery path instead.
        assert len(channel.sent) == 1
        assert engine.suppression.active_rules == ()
    finally:
        engine.stop()
        await asyncio.wait_for(run_task, timeout=2)


# -- background task supervision -- see docs/ENTERPRISE_SECURITY_REVIEW.md §1:
# before this existed, an unhandled exception in run()'s tail/flush/commands
# tasks silently and permanently killed that task with no recovery.


async def test_supervised_task_restarts_after_a_crash(tmp_path):
    config = _config(tmp_path)
    engine = AlertEngine(config, {"recording": RecordingChannel()})

    attempts = 0

    async def flaky() -> None:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise RuntimeError("simulated crash on first attempt")
        # Second attempt: run briefly, then exit cleanly like a real loop
        # would once engine._stop is set.
        await engine._stop.wait()

    task = asyncio.create_task(engine._supervised("flaky", flaky))
    try:
        # _supervised's initial backoff is 0.5s -- give it enough margin
        # to crash, back off, and restart before asserting.
        await asyncio.sleep(0.7)
        assert attempts == 2
        assert not task.done()  # restarted, not left dead
    finally:
        engine.stop()
        await asyncio.wait_for(task, timeout=2)


async def test_supervised_task_stops_cleanly_without_restarting_when_stop_is_set(tmp_path):
    config = _config(tmp_path)
    engine = AlertEngine(config, {"recording": RecordingChannel()})
    engine.stop()

    attempts = 0

    async def counting() -> None:
        nonlocal attempts
        attempts += 1
        raise RuntimeError("would crash forever if restarted")

    # _stop is already set, so the supervision loop's while-condition
    # should never even attempt to run the task body.
    await asyncio.wait_for(engine._supervised("counting", counting), timeout=2)
    assert attempts == 0


async def test_flush_loop_crash_does_not_permanently_stop_alert_delivery(tmp_path):
    # End-to-end regression guard, not just a unit test of _supervised:
    # confirms a real crash inside the real _flush_loop no longer kills
    # grouped-alert delivery for the rest of the process lifetime.
    config = _config(tmp_path, grouping_window_seconds=0.1)
    channel = RecordingChannel()
    engine = AlertEngine(config, {"recording": channel})

    real_dispatch = engine._dispatch_group
    call_count = 0

    async def flaky_dispatch(group):
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            raise RuntimeError("simulated failure dispatching the first group")
        await real_dispatch(group)

    engine._dispatch_group = flaky_dispatch

    run_task = asyncio.create_task(engine.run())
    try:
        await engine.handle_alert(make_alert(1, severity="medium", host="h1"))
        await asyncio.sleep(0.3)  # first flush tick: dispatch raises, _flush_loop crashes

        await engine.handle_alert(make_alert(2, severity="medium", host="h2"))
        # _supervised's initial backoff (0.5s) has to elapse before
        # _flush_loop restarts and its next tick can dispatch alert 2.
        await asyncio.sleep(0.8)

        assert call_count == 2
        assert len(channel.sent) == 1  # the second group made it through
    finally:
        engine.stop()
        await asyncio.wait_for(run_task, timeout=2)
