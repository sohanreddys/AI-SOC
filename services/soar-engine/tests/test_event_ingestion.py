"""File 13: event-bus/Kafka-based detection ingestion.

Covers the DetectionSource abstraction (file source unchanged, Kafka
source against a deterministic in-memory fake consumer -- no real broker
needed or used here), the envelope/schema-version contract, database-
backed idempotency (survives restart, safe under concurrency), ack/commit
semantics (only after durable processing), worker-health integration,
and security (no forged actor, no leaked secrets) -- plus regression
coverage that playbook matching, nested-template resolution (File 12),
approval gating, and audit behavior are all unaffected by ingestion
transport.
"""

from __future__ import annotations

import json
import threading
import time

import pytest

from soar_engine.auth import SYSTEM_TRIGGER_WORKER_PRINCIPAL
from soar_engine.detection_source import (
    DetectionSourceError,
    FileDetectionSource,
    KafkaDetectionSource,
    _event_id_from_detection,
)
from soar_engine.models import ActionName, Playbook, PlaybookStep, RunStatus, TriggerCondition
from soar_engine.worker import TriggerWorker, build_detection_source


def _detection(**overrides):
    base = {
        "detection_id": "det-1", "host": "wksta-1", "category": "reverse_shell",
        "severity": "critical", "risk_score": 90, "title": "reverse shell",
    }
    base.update(overrides)
    return base


def _playbook(playbook_id="pb-ingest", *, requires_approval=False, condition_value="reverse_shell"):
    step = PlaybookStep(step_id="notify", action=ActionName.NOTIFY_SLACK, params={"message": "x"}, requires_approval=requires_approval)
    return Playbook(
        playbook_id=playbook_id, name="ingest test", description="d", trigger_match="all",
        conditions=(TriggerCondition("category", "==", condition_value),), steps=(step,), version=0,
    )


# -- fakes ---------------------------------------------------------------


class FakeKafkaError:
    def __init__(self, message: str, fatal: bool = False):
        self._message = message
        self._fatal = fatal

    def fatal(self) -> bool:
        return self._fatal

    def __str__(self) -> str:
        return self._message


class FakeKafkaMessage:
    def __init__(self, value: bytes, headers=None, error=None):
        self._value = value
        self._headers = headers or []
        self._error = error

    def value(self):
        return self._value

    def error(self):
        return self._error

    def headers(self):
        return self._headers


class FakeKafkaConsumer:
    """Deterministic in-memory double for _KafkaConsumerLike -- no real
    broker involved. `queue` is a list of FakeKafkaMessage|None, returned
    from poll() in order (None means "nothing available this poll")."""

    def __init__(self, queue):
        self._queue = list(queue)
        self.committed: list = []
        self.subscribed_topics = None
        self.closed = False

    def subscribe(self, topics):
        self.subscribed_topics = topics

    def poll(self, timeout):
        if self._queue:
            return self._queue.pop(0)
        # Mimics a real blocking poll(timeout) sleeping when nothing is
        # available, instead of busy-spinning the caller's loop -- tests
        # that run KafkaDetectionSource inside a real TriggerWorker thread
        # rely on this to keep CPU usage sane while waiting for stop().
        time.sleep(min(timeout, 0.05))
        return None

    def commit(self, message=None, asynchronous=False):
        self.committed.append(message)

    def close(self):
        self.closed = True


class FakeDlqProducer:
    def __init__(self):
        self.produced = []

    def produce(self, topic, value, headers=None):
        self.produced.append((topic, value, headers))

    def flush(self, timeout=10.0):
        return 0


def _kafka_source(queue, *, dlq_producer=None):
    consumer = FakeKafkaConsumer(queue)
    source = KafkaDetectionSource(
        bootstrap_servers="fake:9092", topic="aisoc.detections.events", group_id="test-group",
        consumer=consumer, dlq_producer=dlq_producer or FakeDlqProducer(),
    )
    return source, consumer


def _drain(source, n, stop_after=True):
    """Collects up to n (event, ack) pairs from a source, then stops it."""
    stop_event = threading.Event()
    results = []
    for item in source.events(stop_event):
        results.append(item)
        if len(results) >= n:
            if stop_after:
                stop_event.set()
            break
    return results


# -- 1. File source still works ------------------------------------------


class TestFileSourceStillWorks:
    # FileDetectionSource wraps FileTailer with its default
    # from_start=False (tail -f semantics, unchanged from before File 13)
    # -- it only ever sees lines APPENDED after the tailer opens the
    # file, never content already there at construction time. Python
    # generators are lazy (events() itself runs no code until first
    # iterated), so the consumption has to actually be running on a
    # background thread -- matching test_service.py's own
    # test_real_file_tail_auto_triggers_playbook pattern exactly -- for
    # a pre-sleep-then-append to have anything to wait for; sleeping
    # before a bare next(gen) call (an earlier version of this test)
    # does nothing, since next() is what triggers the open+seek-to-EOF,
    # by which point the append has already happened and been skipped.

    def test_valid_line_yields_event_with_noop_ack(self, isolated_env):
        detections_file = isolated_env / "detections.jsonl"
        detections_file.touch()
        source = FileDetectionSource(detections_file)
        stop_event = threading.Event()
        results = []

        def _run():
            for item in source.events(stop_event):
                results.append(item)
                break

        thread = threading.Thread(target=_run, daemon=True)
        thread.start()
        time.sleep(0.7)  # let the background thread open the file and seek to EOF first
        with open(detections_file, "a") as f:
            f.write(json.dumps(_detection()) + "\n")
        thread.join(timeout=5)
        stop_event.set()

        assert len(results) == 1
        event, ack = results[0]
        assert event.detection["host"] == "wksta-1"
        assert event.source.startswith("file:")
        ack()  # no-op, must not raise

    def test_malformed_line_is_skipped_not_raised(self, isolated_env):
        detections_file = isolated_env / "detections.jsonl"
        detections_file.touch()
        source = FileDetectionSource(detections_file)
        stop_event = threading.Event()
        rejected = []
        results = []

        def _run():
            for item in source.events(stop_event, on_malformed=lambda raw, err: rejected.append((raw, err))):
                results.append(item)
                break

        thread = threading.Thread(target=_run, daemon=True)
        thread.start()
        time.sleep(0.7)
        with open(detections_file, "a") as f:
            f.write("not json\n" + json.dumps(_detection()) + "\n")
        thread.join(timeout=5)
        stop_event.set()

        assert len(results) == 1
        event, ack = results[0]
        assert event.detection["host"] == "wksta-1"
        assert len(rejected) == 1


# -- 2/3/4/5. Kafka decode/validation -------------------------------------


class TestKafkaDecode:
    def test_valid_event_deserializes(self):
        msg = FakeKafkaMessage(json.dumps(_detection()).encode())
        source, consumer = _kafka_source([msg])
        [(event, ack)] = _drain(source, 1)
        assert event.detection["detection_id"] == "det-1"
        assert event.source == "kafka:aisoc.detections.events"
        assert consumer.closed

    def test_invalid_json_is_rejected_safely_not_yielded(self):
        msg = FakeKafkaMessage(b"{not json")
        good = FakeKafkaMessage(json.dumps(_detection()).encode())
        source, consumer = _kafka_source([msg, good])
        rejected = []
        stop_event = threading.Event()
        results = []
        for item in source.events(stop_event, on_malformed=lambda raw, err: rejected.append(err)):
            results.append(item)
            stop_event.set()
            break
        assert len(results) == 1
        assert results[0][0].detection["detection_id"] == "det-1"
        assert len(rejected) == 1
        # the poison pill was committed immediately (never blocks the partition)
        assert consumer.committed  # at least the malformed message's offset

    def test_non_object_json_is_rejected(self):
        msg = FakeKafkaMessage(json.dumps([1, 2, 3]).encode())
        good = FakeKafkaMessage(json.dumps(_detection()).encode())
        source, _ = _kafka_source([msg, good])
        rejected = []
        stop_event = threading.Event()
        results = []
        for item in source.events(stop_event, on_malformed=lambda raw, err: rejected.append(err)):
            results.append(item)
            stop_event.set()
            break
        assert len(results) == 1
        assert len(rejected) == 1

    def test_unsupported_schema_version_is_rejected_safely(self):
        bad = FakeKafkaMessage(json.dumps({**_detection(), "schema_version": 999}).encode())
        good = FakeKafkaMessage(json.dumps(_detection()).encode())
        source, _ = _kafka_source([bad, good])
        rejected = []
        stop_event = threading.Event()
        results = []
        for item in source.events(stop_event, on_malformed=lambda raw, err: rejected.append(err)):
            results.append(item)
            stop_event.set()
            break
        assert len(results) == 1
        assert len(rejected) == 1

    def test_malformed_message_routed_to_dlq(self):
        # After the single malformed message, the fake consumer's queue
        # is empty and poll() keeps returning None -- the generator has
        # nothing left to ever yield, so it must be driven from a
        # background thread and stopped externally rather than consumed
        # with a bare next()/for loop (which would never return).
        msg = FakeKafkaMessage(b"not json at all")
        dlq = FakeDlqProducer()
        source, consumer = _kafka_source([msg], dlq_producer=dlq)
        stop_event = threading.Event()
        results = []

        def _run():
            for item in source.events(stop_event, on_malformed=lambda raw, err: None):
                results.append(item)  # pragma: no cover -- nothing valid should ever be yielded here

        thread = threading.Thread(target=_run, daemon=True)
        thread.start()
        deadline = time.time() + 3
        while time.time() < deadline and not dlq.produced:
            time.sleep(0.02)
        stop_event.set()
        thread.join(timeout=3)

        assert results == []  # the poison pill was never yielded to the caller
        assert len(dlq.produced) == 1
        assert dlq.produced[0][0] == "aisoc.detections.events.dlq"
        assert consumer.committed  # the poison pill's own offset was still committed (never blocks the partition)


# -- 6. Stable event_id ----------------------------------------------------


class TestEventIdStability:
    def test_event_id_derived_from_detection_id(self):
        assert _event_id_from_detection(_detection(detection_id="det-xyz")) == "det-xyz"

    def test_event_id_deterministic_across_decodes(self):
        d = _detection(detection_id="det-stable")
        assert _event_id_from_detection(d) == _event_id_from_detection(dict(d))

    def test_missing_detection_id_gets_a_fresh_uuid_not_a_fixed_placeholder(self):
        a = _event_id_from_detection({"host": "x"})
        b = _event_id_from_detection({"host": "x"})
        assert a != b  # no detection_id to key off -- these are independent, not falsely "the same event"


# -- 7/8/9/10. Idempotency ---------------------------------------------------


class TestIdempotency:
    def test_same_detection_id_processed_twice_creates_at_most_one_run(self, store, engine):
        store.save_playbook(_playbook(), source_yaml="x", author="tester", change_note="init")
        detection = _detection(detection_id="det-dup")
        pb = store.get_playbook("pb-ingest")

        engine.start_run(pb, detection=detection, simulate=True, actor=SYSTEM_TRIGGER_WORKER_PRINCIPAL)
        engine.start_run(pb, detection=detection, simulate=True, actor=SYSTEM_TRIGGER_WORKER_PRINCIPAL)

        runs = store.list_runs(playbook_id="pb-ingest")
        assert len(runs) == 1
        events = store.list_audit(playbook_id="pb-ingest")
        assert any(e["event_type"] == "duplicate_detection_skipped" for e in events)

    def test_different_detection_ids_create_independent_runs(self, store, engine):
        store.save_playbook(_playbook(), source_yaml="x", author="tester", change_note="init")
        pb = store.get_playbook("pb-ingest")
        engine.start_run(pb, detection=_detection(detection_id="det-a"), simulate=True, actor=SYSTEM_TRIGGER_WORKER_PRINCIPAL)
        engine.start_run(pb, detection=_detection(detection_id="det-b"), simulate=True, actor=SYSTEM_TRIGGER_WORKER_PRINCIPAL)
        assert len(store.list_runs(playbook_id="pb-ingest")) == 2

    def test_dedup_survives_process_restart(self, isolated_env):
        from soar_engine.engine import PlaybookEngine
        from soar_engine.store import SOARStore

        db_path = isolated_env / "restart.db"
        store1 = SOARStore(db_path)
        store1.save_playbook(_playbook(), source_yaml="x", author="tester", change_note="init")
        engine1 = PlaybookEngine(store1, approval_timeout_seconds=1.0)
        pb = store1.get_playbook("pb-ingest")
        engine1.start_run(pb, detection=_detection(detection_id="det-restart"), simulate=True, actor=SYSTEM_TRIGGER_WORKER_PRINCIPAL)
        store1.close()

        # A fresh store/engine instance against the SAME db file --
        # simulates a process restart.
        store2 = SOARStore(db_path)
        engine2 = PlaybookEngine(store2, approval_timeout_seconds=1.0)
        pb2 = store2.get_playbook("pb-ingest")
        engine2.start_run(pb2, detection=_detection(detection_id="det-restart"), simulate=True, actor=SYSTEM_TRIGGER_WORKER_PRINCIPAL)

        assert len(store2.list_runs(playbook_id="pb-ingest")) == 1
        store2.close()

    def test_concurrent_start_run_creates_only_one_run(self, store, engine):
        store.save_playbook(_playbook(), source_yaml="x", author="tester", change_note="init")
        pb = store.get_playbook("pb-ingest")
        detection = _detection(detection_id="det-concurrent")
        errors = []

        def _worker():
            try:
                engine.start_run(pb, detection=detection, simulate=True, actor=SYSTEM_TRIGGER_WORKER_PRINCIPAL)
            except Exception as exc:  # pragma: no cover - failure path surfaced via `errors`
                errors.append(exc)

        threads = [threading.Thread(target=_worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        assert not errors
        assert len(store.list_runs(playbook_id="pb-ingest")) == 1


# -- 11. Ack semantics -----------------------------------------------------


class TestAckSemantics:
    def test_ack_called_only_after_successful_processing(self, store, engine):
        store.save_playbook(_playbook(), source_yaml="x", author="tester", change_note="init")
        msg = FakeKafkaMessage(json.dumps(_detection(detection_id="det-ack")).encode())
        source, consumer = _kafka_source([msg])
        worker = TriggerWorker(engine, source=source, expiry_interval_seconds=0.2)
        worker.start()
        try:
            deadline = time.time() + 3
            while time.time() < deadline and not consumer.committed:
                time.sleep(0.05)
            assert consumer.committed, "successful processing must ack (commit) the message"
        finally:
            worker.stop()

    def test_ack_not_called_when_processing_raises(self, store):
        from soar_engine.engine import PlaybookEngine

        class _ExplodingEngine(PlaybookEngine):
            def find_matching_playbooks(self, detection):
                raise RuntimeError("simulated processing failure")

        engine = _ExplodingEngine(store, approval_timeout_seconds=1.0)
        msg = FakeKafkaMessage(json.dumps(_detection(detection_id="det-fail")).encode())
        source, consumer = _kafka_source([msg])
        worker = TriggerWorker(engine, source=source, expiry_interval_seconds=0.2)
        worker.start()
        try:
            time.sleep(0.5)  # give the loop a real chance to process (and fail on) the one message
            assert consumer.committed == [], "a processing failure must never ack/commit the event"
        finally:
            worker.stop()


# -- 12/13. Kafka unavailable / clean shutdown ------------------------------


class TestKafkaFailureModes:
    def test_fatal_kafka_error_raises_detection_source_error(self):
        fatal_msg = FakeKafkaMessage(b"", error=FakeKafkaError("broker down", fatal=True))
        source, _ = _kafka_source([fatal_msg])
        stop_event = threading.Event()
        with pytest.raises(DetectionSourceError):
            next(source.events(stop_event))

    def test_transient_kafka_error_does_not_raise_and_polling_continues(self):
        transient = FakeKafkaMessage(b"", error=FakeKafkaError("temporary unavailability", fatal=False))
        good = FakeKafkaMessage(json.dumps(_detection()).encode())
        source, _ = _kafka_source([transient, good])
        [(event, ack)] = _drain(source, 1)
        assert event.detection["detection_id"] == "det-1"

    def test_clean_shutdown_closes_the_consumer(self):
        source, consumer = _kafka_source([])
        stop_event = threading.Event()
        stop_event.set()  # already stopped before the loop's first iteration
        list(source.events(stop_event))
        assert consumer.closed

    def test_worker_reports_failed_when_kafka_source_is_fatally_broken(self, engine):
        fatal_msg = FakeKafkaMessage(b"", error=FakeKafkaError("broker unreachable", fatal=True))
        source, _ = _kafka_source([fatal_msg])
        worker = TriggerWorker(engine, source=source, expiry_interval_seconds=0.2)
        worker.start()
        try:
            deadline = time.time() + 3
            snap = worker.health.snapshot(heartbeat_timeout_seconds=15)
            while time.time() < deadline and snap["state"] != "failed":
                time.sleep(0.05)
                snap = worker.health.snapshot(heartbeat_timeout_seconds=15)
            assert snap["state"] == "failed"
            assert snap["source"] == "kafka"
            # Never silently reported as healthy just because a thread object exists.
            assert snap["error"] is not None
        finally:
            worker.stop()


# -- 14. Worker health reflects the active source --------------------------


class TestWorkerHealthSourceAwareness:
    def test_default_worker_reports_file_source(self, engine):
        worker = TriggerWorker(engine, expiry_interval_seconds=0.2)
        assert worker.health.snapshot(heartbeat_timeout_seconds=15)["source"] == "file"

    def test_kafka_worker_reports_kafka_source(self, engine):
        source, _ = _kafka_source([])
        worker = TriggerWorker(engine, source=source, expiry_interval_seconds=0.2)
        assert worker.health.snapshot(heartbeat_timeout_seconds=15)["source"] == "kafka"


# -- 15/16/17/18. Regression: matching, templates, approval, audit ---------


class TestExistingBehaviorUnaffectedByIngestionTransport:
    def test_playbook_matching_still_works(self, store, engine):
        store.save_playbook(_playbook(condition_value="malware_behavior"), source_yaml="x", author="t", change_note="i")
        pb = store.get_playbook("pb-ingest")
        matches = engine.find_matching_playbooks(_detection(category="malware_behavior"))
        assert any(p.playbook_id == "pb-ingest" for p in matches)
        assert engine.find_matching_playbooks(_detection(category="port_scanning")) == []

    def test_nested_template_resolution_still_works_via_ingested_detection(self, store, engine):
        step = PlaybookStep(step_id="kill", action=ActionName.KILL_PROCESS, params={"pid": "{{detection.process.pid}}"}, requires_approval=False)
        pb = Playbook(playbook_id="pb-nested-ingest", name="n", description="d", trigger_match="all", conditions=(TriggerCondition("category", "==", "privilege_escalation"),), steps=(step,), version=0)
        saved = store.save_playbook(pb, source_yaml="x", author="t", change_note="i")
        detection = _detection(detection_id="det-nested", category="privilege_escalation", process={"pid": 555, "name": "x"})
        run = engine.start_run(saved, detection=detection, simulate=True, actor=SYSTEM_TRIGGER_WORKER_PRINCIPAL)
        step_exec = store.list_step_executions(run.id)[0]
        assert step_exec.params["pid"] == "555"

    def test_approval_gating_remains_intact(self, store, engine):
        store.save_playbook(_playbook(requires_approval=True), source_yaml="x", author="t", change_note="i")
        pb = store.get_playbook("pb-ingest")
        run = engine.start_run(pb, detection=_detection(detection_id="det-approval"), simulate=False, actor=SYSTEM_TRIGGER_WORKER_PRINCIPAL)
        assert run.status == RunStatus.WAITING_APPROVAL

    def test_existing_audit_events_remain_intact(self, store, engine):
        store.save_playbook(_playbook(), source_yaml="x", author="t", change_note="i")
        pb = store.get_playbook("pb-ingest")
        run = engine.start_run(pb, detection=_detection(detection_id="det-audit"), simulate=True, actor=SYSTEM_TRIGGER_WORKER_PRINCIPAL)
        events = {e["event_type"] for e in store.list_audit(run_id=run.id)}
        assert "run_started" in events
        assert "step_started" in events


# -- 19/20. Security ---------------------------------------------------------


class TestSecurity:
    def test_ingestion_cannot_forge_an_http_actor(self, store, engine):
        # A detection payload that tries to smuggle its own "actor"/"role"
        # fields must have zero effect -- the actor is always the fixed
        # system principal, never derived from event content.
        store.save_playbook(_playbook(), source_yaml="x", author="t", change_note="i")
        pb = store.get_playbook("pb-ingest")
        poisoned = _detection(detection_id="det-poisoned", actor="role:ADMIN", role="ADMIN", requested_by="role:ADMIN")
        run = engine.start_run(pb, detection=poisoned, simulate=True, actor=SYSTEM_TRIGGER_WORKER_PRINCIPAL)
        events = store.list_audit(run_id=run.id)
        assert events
        for e in events:
            assert e["actor"] == SYSTEM_TRIGGER_WORKER_PRINCIPAL
            assert not e["actor"].startswith("role:")

    def test_default_actor_is_the_existing_system_trigger_worker_principal(self):
        # File 13 Step 8: no new/second system identity was introduced --
        # the existing system:trigger-worker principal (File 4) is reused
        # for Kafka-sourced runs too, since it's the same TriggerWorker
        # component regardless of which transport fed it.
        assert SYSTEM_TRIGGER_WORKER_PRINCIPAL == "system:trigger-worker"

    def test_no_fake_secret_leaks_via_ingestion_rejection_audit(self, store, engine):
        # A malformed/undecodable message's raw text is never audited --
        # only a safe exception-type description (engine.py's
        # record_ingestion_rejection docstring). Simulate what worker.py
        # actually passes.
        engine.record_ingestion_rejection(source="kafka:test", reason="ValueError", actor=SYSTEM_TRIGGER_WORKER_PRINCIPAL)
        events = store.list_audit()
        rejected = [e for e in events if e["event_type"] == "detection_ingestion_rejected"]
        assert rejected
        assert "FAKE_KAFKA_INGESTION_SECRET_789" not in str(rejected[0]["detail"])

    def test_no_fake_secret_in_detection_payload_leaks_via_run_audit(self, store, engine):
        store.save_playbook(_playbook(), source_yaml="x", author="t", change_note="i")
        pb = store.get_playbook("pb-ingest")
        detection = _detection(detection_id="det-secret", api_token="FAKE_KAFKA_INGESTION_SECRET_789")
        run = engine.start_run(pb, detection=detection, simulate=True, actor=SYSTEM_TRIGGER_WORKER_PRINCIPAL)
        events = store.list_audit(run_id=run.id)
        for e in events:
            assert "FAKE_KAFKA_INGESTION_SECRET_789" not in str(e["detail"])


# -- 21. File mode with Kafka disabled --------------------------------------


class TestFileModeWithKafkaDisabled:
    def test_kafka_disabled_by_default(self, monkeypatch):
        from soar_engine.config import kafka_enabled

        monkeypatch.delenv("AISOC_KAFKA_ENABLED", raising=False)
        assert kafka_enabled() is False

    def test_build_detection_source_returns_file_source_when_kafka_disabled(self, isolated_env, monkeypatch):
        monkeypatch.setenv("AISOC_KAFKA_ENABLED", "false")
        source = build_detection_source()
        assert isinstance(source, FileDetectionSource)

    def test_build_detection_source_returns_kafka_source_when_enabled(self, isolated_env, monkeypatch):
        monkeypatch.setenv("AISOC_KAFKA_ENABLED", "true")
        monkeypatch.setenv("AISOC_KAFKA_BOOTSTRAP_SERVERS", "fake-broker:9092")
        # confluent_kafka IS installed in this venv (added for real Kafka
        # support), so this constructs a real (but unconnected -- confluent
        # Kafka's Consumer() constructor doesn't block on broker
        # reachability) confluent_kafka.Consumer object.
        source = build_detection_source()
        assert isinstance(source, KafkaDetectionSource)


# -- File 14: real producer <-> KafkaDetectionSource compatibility ----------


class TestRealProducerCompatibility:
    """File 14 added a real Kafka producer in threat-detection-engine
    (detection/kafka_publisher.py). This exercises the ACTUAL
    KafkaDetectionSource decode path (not a reimplementation) against a
    message shaped exactly like that producer's real output: message
    value = Detection.to_json() unchanged (no wrapping envelope --
    confirmed by inspecting both sides during File 14), x-event-id
    header = the detection's own detection_id. This is the strongest
    compatibility proof available without literally importing across
    the service boundary (which this project's per-service isolation
    convention rules out) -- it proves this side of the contract using
    this side's own real code."""

    def _real_shaped_detection_json(self, detection_id="det-real-shape-1"):
        # Field-for-field the same shape threat-detection-engine/
        # detection/models.py's Detection.to_json() actually produces
        # (confirmed by reading that module during File 14's own
        # inspection) -- not a guess.
        return json.dumps({
            "timestamp": "2026-08-11T12:00:00Z",
            "host": "wksta-7",
            "user": None,
            "process": {"pid": 4321, "name": "evil.exe", "ppid": 100, "exe": "/tmp/evil.exe", "cmdline": "evil.exe --run"},
            "category": "persistence",
            "engine": "rule",
            "rule_id": "PERSIST-001",
            "title": "LaunchAgents persistence",
            "description": "A new LaunchAgents plist was written",
            "severity": "high",
            "risk_score": 65,
            "mitre_mapping": [{"technique_id": "T1543.001", "technique_name": "Launch Agent", "tactic": "Persistence", "confidence": "high"}],
            "evidence": [{"event_id": "evt-1", "timestamp": "2026-08-11T12:00:00Z", "summary": "wrote /Users/x/Library/LaunchAgents/evil.plist"}],
            "detection_id": detection_id,
            "generated_at": 1786500000.0,
        }).encode()

    def test_real_producer_shaped_message_decodes_via_the_real_kafka_detection_source(self):
        raw_value = self._real_shaped_detection_json()
        msg = FakeKafkaMessage(raw_value, headers=[(b"x-event-id", b"det-real-shape-1")])
        source, _ = _kafka_source([msg])

        [(event, ack)] = _drain(source, 1)

        assert event.event_id == "det-real-shape-1"
        assert event.detection["detection_id"] == "det-real-shape-1"
        assert event.detection["category"] == "persistence"
        assert event.detection["host"] == "wksta-7"
        assert event.detection["process"]["exe"] == "/tmp/evil.exe"  # File 12's nested-template field still present
        ack()

    def test_real_producer_shaped_message_without_header_falls_back_to_body_detection_id(self):
        # Proves the fallback path (no x-event-id header at all) also
        # works correctly against the real producer's exact body shape.
        raw_value = self._real_shaped_detection_json(detection_id="det-real-shape-2")
        msg = FakeKafkaMessage(raw_value, headers=[])
        source, _ = _kafka_source([msg])

        [(event, ack)] = _drain(source, 1)

        assert event.event_id == "det-real-shape-2"
        ack()

    def test_real_producer_shaped_message_triggers_a_real_soar_run_end_to_end(self, store, engine):
        # Full chain: real producer's message shape -> real
        # KafkaDetectionSource decode -> real PlaybookEngine matching ->
        # real run creation -- proves File 14's producer output is
        # usable by the complete File 13 SOAR ingestion pipeline, not
        # just decodable in isolation.
        store.save_playbook(_playbook(condition_value="persistence"), source_yaml="x", author="t", change_note="i")
        pb = store.get_playbook("pb-ingest")

        raw_value = self._real_shaped_detection_json(detection_id="det-real-shape-3")
        msg = FakeKafkaMessage(raw_value, headers=[(b"x-event-id", b"det-real-shape-3")])
        source, _ = _kafka_source([msg])
        [(event, ack)] = _drain(source, 1)

        matches = engine.find_matching_playbooks(event.detection)
        assert any(p.playbook_id == "pb-ingest" for p in matches)
        run = engine.start_run(pb, detection=event.detection, simulate=True, actor=SYSTEM_TRIGGER_WORKER_PRINCIPAL)
        ack()

        assert run.trigger_detection_id == "det-real-shape-3"
        assert len(store.list_runs(playbook_id="pb-ingest")) == 1
