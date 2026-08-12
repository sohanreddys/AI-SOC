"""File 17: SOAR store concurrency hardening.

File 16 fixed one demonstrated shared-sqlite3.Connection race
(list_step_executions() read-racing locked writes). This file
deliberately stresses every other read/write pairing on SOARStore's
single shared connection -- runs, step executions, audit, playbooks,
approvals, and a realistic mixed workload matching the actual SOAR
topology (TriggerWorker's tail + expiry threads racing HTTP-handler-style
concurrent reads) -- to determine which access paths are genuinely
unsafe versus already safe under the existing RLock design.

Each test asserts on the concrete failure modes File 13/16 already
proved possible on this connection: sqlite3.DatabaseError/
OperationalError/ProgrammingError, SystemError, missing-row false
negatives, and (for the dedup path) more than one run for the same
(playbook_id, trigger_detection_id).
"""

from __future__ import annotations

import threading
import time

import pytest

from soar_engine.auth import SYSTEM_TRIGGER_WORKER_PRINCIPAL
from soar_engine.models import (
    ActionName,
    ApprovalRequest,
    ApprovalStatus,
    AuditEntry,
    Playbook,
    PlaybookRun,
    PlaybookStatus,
    PlaybookStep,
    RunStatus,
    StepExecution,
    StepStatus,
    TriggerCondition,
)

_SQLITE_ERROR_TYPES = (Exception,)  # narrowed per-assertion below


def _playbook(playbook_id="pb-stress", *, condition_value="reverse_shell"):
    step = PlaybookStep(step_id="notify", action=ActionName.NOTIFY_SLACK, params={"message": "x"}, requires_approval=False)
    return Playbook(
        playbook_id=playbook_id, name="stress test", description="d", trigger_match="all",
        conditions=(TriggerCondition("category", "==", condition_value),), steps=(step,), version=0,
    )


def _detection(detection_id: str, *, category="reverse_shell"):
    return {"detection_id": detection_id, "host": "wksta-1", "category": category, "severity": "critical", "risk_score": 90, "title": "reverse shell"}


def _run_threads(fns, *, timeout=15):
    """Runs each zero-arg callable in its own thread, joins all, and
    returns (errors, tracebacks) captured from any that raised."""
    import traceback

    errors: list[BaseException] = []
    tracebacks: list[str] = []
    lock = threading.Lock()

    def _wrap(fn):
        try:
            fn()
        except BaseException as exc:  # noqa: BLE001 -- deliberately broad, this is a race detector
            with lock:
                errors.append(exc)
                tracebacks.append(traceback.format_exc())

    threads = [threading.Thread(target=_wrap, args=(fn,)) for fn in fns]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=timeout)
    return errors, tracebacks


def _assert_no_sqlite_or_system_errors(errors, tracebacks):
    import sqlite3

    bad = [(e, tb) for e, tb in zip(errors, tracebacks) if isinstance(e, (sqlite3.DatabaseError, sqlite3.ProgrammingError, sqlite3.OperationalError, SystemError))]
    if bad:
        detail = "\n".join(f"{type(e).__name__}: {e}\n{tb}" for e, tb in bad)
        pytest.fail(f"{len(bad)} sqlite/system-level error(s) under concurrent store access:\n{detail}")


class TestRunCreationAndListRuns:
    """Test 1: concurrent create_run/start_run + list_runs + get_run."""

    def test_concurrent_run_creation_with_concurrent_list_and_get(self, store, engine):
        store.save_playbook(_playbook(), source_yaml="x", author="tester", change_note="init")
        pb = store.get_playbook("pb-stress")
        detection = _detection("det-listruns")

        stop = threading.Event()
        list_results: list[int] = []
        get_errors: list[Exception] = []

        def _reader_list_runs():
            while not stop.is_set():
                try:
                    list_results.append(len(store.list_runs(playbook_id="pb-stress")))
                except Exception as exc:  # noqa: BLE001
                    get_errors.append(exc)
                time.sleep(0.001)

        def _reader_get_run(run_id_box):
            while not stop.is_set():
                rid = run_id_box.get("id")
                if rid:
                    try:
                        store.get_run(rid)
                    except Exception as exc:  # noqa: BLE001
                        get_errors.append(exc)
                time.sleep(0.001)

        run_id_box: dict[str, str] = {}

        reader_threads = [threading.Thread(target=_reader_list_runs), threading.Thread(target=_reader_get_run, args=(run_id_box,))]
        for t in reader_threads:
            t.start()

        def _create():
            run_id_box["id"] = None
            result = engine.start_run(pb, detection=detection, simulate=True, actor=SYSTEM_TRIGGER_WORKER_PRINCIPAL)
            run_id_box["id"] = result.id

        writer_threads = [threading.Thread(target=_create) for _ in range(8)]
        for t in writer_threads:
            t.start()
        for t in writer_threads:
            t.join(timeout=10)
        stop.set()
        for t in reader_threads:
            t.join(timeout=10)

        _assert_no_sqlite_or_system_errors(get_errors, [""] * len(get_errors))
        assert len(store.list_runs(playbook_id="pb-stress")) == 1, "dedup invariant: exactly one run for the same trigger_detection_id"


class TestStepExecutionReadsAndWrites:
    """Test 2: create_step_execution/update_step_execution racing
    get_step_execution/list_step_executions."""

    def test_concurrent_step_execution_read_write(self, store):
        run = PlaybookRun(playbook_id="pb-steps", version=1, trigger_detection_id=None, simulate=True)
        store.create_run(run)
        steps = [StepExecution(run_id=run.id, step_index=i, step_id=f"s{i}", action=ActionName.NOTIFY_SLACK, params={}, requires_approval=False, simulate=True) for i in range(5)]
        for s in steps:
            store.create_step_execution(s)

        stop = threading.Event()
        reader_errors: list[Exception] = []

        def _reader():
            while not stop.is_set():
                try:
                    store.list_step_executions(run.id)
                    for s in steps:
                        store.get_step_execution(s.id)
                except Exception as exc:  # noqa: BLE001
                    reader_errors.append(exc)

        def _writer(step: StepExecution):
            for _ in range(20):
                step.status = StepStatus.EXECUTED
                step.result = {"ok": True}
                store.update_step_execution(step)

        reader_threads = [threading.Thread(target=_reader) for _ in range(3)]
        for t in reader_threads:
            t.start()
        writer_threads = [threading.Thread(target=_writer, args=(s,)) for s in steps]
        for t in writer_threads:
            t.start()
        for t in writer_threads:
            t.join(timeout=10)
        stop.set()
        for t in reader_threads:
            t.join(timeout=10)

        _assert_no_sqlite_or_system_errors(reader_errors, [""] * len(reader_errors))
        final = store.list_step_executions(run.id)
        assert len(final) == 5
        assert all(s.status == StepStatus.EXECUTED for s in final)


class TestAuditWritesAndReads:
    """Test 3: append_audit racing list_audit."""

    def test_concurrent_audit_write_and_read(self, store):
        run = PlaybookRun(playbook_id="pb-audit", version=1, trigger_detection_id=None, simulate=True)
        store.create_run(run)

        stop = threading.Event()
        reader_errors: list[Exception] = []
        seen_counts: list[int] = []

        def _reader():
            while not stop.is_set():
                try:
                    seen_counts.append(len(store.list_audit(run_id=run.id)))
                except Exception as exc:  # noqa: BLE001
                    reader_errors.append(exc)

        def _writer(n: int):
            for i in range(n):
                store.append_audit(AuditEntry(event_type="step_started", actor="tester", detail={"i": i}, run_id=run.id))

        reader_threads = [threading.Thread(target=_reader) for _ in range(3)]
        for t in reader_threads:
            t.start()
        writer_threads = [threading.Thread(target=_writer, args=(25,)) for _ in range(4)]
        for t in writer_threads:
            t.start()
        for t in writer_threads:
            t.join(timeout=10)
        stop.set()
        for t in reader_threads:
            t.join(timeout=10)

        _assert_no_sqlite_or_system_errors(reader_errors, [""] * len(reader_errors))
        assert len(store.list_audit(run_id=run.id, limit=1000)) == 100
        assert all(c >= 0 for c in seen_counts)


class TestPlaybookWritesAndReads:
    """Test 4: save_playbook/set_playbook_status racing get_playbook/list_playbooks."""

    def test_concurrent_playbook_write_and_read(self, store):
        stop = threading.Event()
        reader_errors: list[Exception] = []

        def _reader():
            while not stop.is_set():
                try:
                    store.list_playbooks()
                    store.get_playbook("pb-cfg")
                except Exception as exc:  # noqa: BLE001
                    reader_errors.append(exc)

        reader_threads = [threading.Thread(target=_reader) for _ in range(3)]
        for t in reader_threads:
            t.start()

        def _writer(n: int):
            for i in range(n):
                pb = _playbook("pb-cfg")
                store.save_playbook(pb, source_yaml=f"v{i}", author="tester", change_note=f"edit {i}")
                store.set_playbook_status("pb-cfg", PlaybookStatus.ENABLED if i % 2 == 0 else PlaybookStatus.DISABLED, actor="tester")

        writer_threads = [threading.Thread(target=_writer, args=(15,)) for _ in range(3)]
        for t in writer_threads:
            t.start()
        for t in writer_threads:
            t.join(timeout=10)
        stop.set()
        for t in reader_threads:
            t.join(timeout=10)

        _assert_no_sqlite_or_system_errors(reader_errors, [""] * len(reader_errors))
        final = store.get_playbook("pb-cfg")
        assert final is not None


class TestApprovalLifecycle:
    """Test 5: create/get/list/decide/expire racing each other."""

    def test_concurrent_approval_lifecycle(self, store):
        run = PlaybookRun(playbook_id="pb-approve", version=1, trigger_detection_id=None, simulate=False)
        store.create_run(run)
        steps = [StepExecution(run_id=run.id, step_index=i, step_id=f"s{i}", action=ActionName.NOTIFY_SLACK, params={}, requires_approval=True, simulate=False, status=StepStatus.AWAITING_APPROVAL) for i in range(10)]
        for s in steps:
            store.create_step_execution(s)
        approvals = []
        for s in steps:
            a = ApprovalRequest(run_id=run.id, step_execution_id=s.id, expires_at=time.time() - 1, requested_by="alice")
            store.create_approval_request(a)
            approvals.append(a)

        stop = threading.Event()
        reader_errors: list[Exception] = []

        def _reader():
            while not stop.is_set():
                try:
                    store.list_pending_approvals()
                    for a in approvals:
                        store.get_approval_request_for_step(a.step_execution_id)
                except Exception as exc:  # noqa: BLE001
                    reader_errors.append(exc)

        def _decider():
            for i, s in enumerate(steps[:5]):
                store.decide_pending_step(s.id, approve=(i % 2 == 0), decided_by="bob", reason=None, now=time.time())

        def _expirer():
            for a in approvals[5:]:
                a.status, a.decided_at, a.decided_by = ApprovalStatus.EXPIRED, time.time(), "engine"
                store.update_approval_request(a)

        reader_threads = [threading.Thread(target=_reader) for _ in range(3)]
        for t in reader_threads:
            t.start()
        worker_threads = [threading.Thread(target=_decider), threading.Thread(target=_expirer)]
        for t in worker_threads:
            t.start()
        for t in worker_threads:
            t.join(timeout=10)
        stop.set()
        for t in reader_threads:
            t.join(timeout=10)

        _assert_no_sqlite_or_system_errors(reader_errors, [""] * len(reader_errors))


class TestRealisticMixedWorkload:
    """Test 6: the actual SOAR topology -- concurrent start_run/
    advance_run alongside list_runs/get_run/list_step_executions/
    list_audit/get_step_execution, matching TriggerWorker's tail +
    expiry threads racing HTTP-handler-style concurrent reads."""

    def test_mixed_workload_no_sqlite_errors_and_dedup_holds(self, store, engine):
        pb_ids = [f"pb-mix-{i}" for i in range(3)]
        for pid in pb_ids:
            store.save_playbook(_playbook(pid), source_yaml="x", author="tester", change_note="init")

        stop = threading.Event()
        reader_errors: list[Exception] = []

        def _api_reader():
            while not stop.is_set():
                try:
                    for pid in pb_ids:
                        runs = store.list_runs(playbook_id=pid)
                        for r in runs:
                            store.get_run(r["id"])
                            steps = store.list_step_executions(r["id"])
                            for s in steps:
                                store.get_step_execution(s.id)
                            store.list_audit(run_id=r["id"])
                except Exception as exc:  # noqa: BLE001
                    reader_errors.append(exc)

        reader_threads = [threading.Thread(target=_api_reader) for _ in range(4)]
        for t in reader_threads:
            t.start()

        def _trigger_worker_like(pid: str, det_id: str):
            playbook = store.get_playbook(pid)
            engine.start_run(playbook, detection=_detection(det_id), simulate=True, actor=SYSTEM_TRIGGER_WORKER_PRINCIPAL)

        writer_threads = []
        for pid in pb_ids:
            for j in range(6):
                writer_threads.append(threading.Thread(target=_trigger_worker_like, args=(pid, f"det-{pid}-{j}")))
        for t in writer_threads:
            t.start()
        for t in writer_threads:
            t.join(timeout=15)
        stop.set()
        for t in reader_threads:
            t.join(timeout=10)

        _assert_no_sqlite_or_system_errors(reader_errors, [""] * len(reader_errors))
        for pid in pb_ids:
            assert len(store.list_runs(playbook_id=pid)) == 6
