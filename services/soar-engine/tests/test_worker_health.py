"""File 10: TriggerWorker health/liveness. Covers WorkerHealth's state
machine directly (fast, deterministic) and the real TriggerWorker/two
background threads (proves the actual loops report in, not just the
state machine in isolation), plus GET /health's HTTP-level contract.
"""

from __future__ import annotations

import time

import pytest

from soar_engine.worker import TriggerWorker, WorkerHealth


class TestWorkerHealthStateMachine:
    def test_starts_in_starting_state(self):
        health = WorkerHealth()
        snap = health.snapshot(heartbeat_timeout_seconds=15)
        assert snap["state"] == "starting"
        assert snap["heartbeat_at"] is None
        assert snap["last_success_at"] is None
        assert snap["error"] is None
        assert snap["stale"] is False  # not RUNNING yet, so never "stale"

    def test_running_requires_both_loops_to_have_reported_in(self):
        health = WorkerHealth()
        health.heartbeat_tail()
        assert health.snapshot(heartbeat_timeout_seconds=15)["state"] == "starting"
        health.heartbeat_expiry()
        assert health.snapshot(heartbeat_timeout_seconds=15)["state"] == "running"

    def test_heartbeat_updates_the_reported_timestamp(self):
        health = WorkerHealth()
        health.heartbeat_tail()
        health.heartbeat_expiry()
        t1 = health.snapshot(heartbeat_timeout_seconds=15)["heartbeat_at"]
        time.sleep(0.05)
        health.heartbeat_tail()
        t2 = health.snapshot(heartbeat_timeout_seconds=15)["heartbeat_at"]
        assert t2 > t1

    def test_stale_detected_once_heartbeat_exceeds_timeout(self):
        health = WorkerHealth()
        health.heartbeat_tail()
        health.heartbeat_expiry()
        assert health.snapshot(heartbeat_timeout_seconds=15)["stale"] is False
        assert health.snapshot(heartbeat_timeout_seconds=0)["stale"] is True

    def test_last_success_only_updates_on_mark_tail_success(self):
        health = WorkerHealth()
        health.heartbeat_tail()
        assert health.snapshot(heartbeat_timeout_seconds=15)["last_success_at"] is None
        health.mark_tail_success()
        assert health.snapshot(heartbeat_timeout_seconds=15)["last_success_at"] is not None

    def test_mark_failed_sets_failed_state_with_a_safe_error_only(self):
        health = WorkerHealth()
        health.heartbeat_tail()
        health.heartbeat_expiry()
        health.mark_failed("tail", RuntimeError("secret db connection string leaked here"))
        snap = health.snapshot(heartbeat_timeout_seconds=15)
        assert snap["state"] == "failed"
        assert snap["error"] == "tail loop: RuntimeError in worker loop"
        assert "secret" not in snap["error"]
        assert "connection string" not in snap["error"]

    def test_failed_worker_reports_not_stale(self):
        # `stale` only means something for a RUNNING worker -- a FAILED
        # worker is already unambiguously unhealthy via `state` itself,
        # it doesn't also need `stale: true` to be understood as broken.
        health = WorkerHealth()
        health.mark_failed("tail", RuntimeError("x"))
        assert health.snapshot(heartbeat_timeout_seconds=15)["stale"] is False

    def test_graceful_shutdown_reaches_stopped_not_failed(self):
        health = WorkerHealth()
        health.heartbeat_tail()
        health.heartbeat_expiry()
        health.mark_stopping()
        assert health.snapshot(heartbeat_timeout_seconds=15)["state"] == "stopping"
        health.mark_tail_stopped()
        assert health.snapshot(heartbeat_timeout_seconds=15)["state"] == "stopping"  # still waiting on expiry
        health.mark_expiry_stopped()
        snap = health.snapshot(heartbeat_timeout_seconds=15)
        assert snap["state"] == "stopped"
        assert snap["error"] is None

    def test_stopped_and_failed_are_distinguishable(self):
        stopped = WorkerHealth()
        stopped.heartbeat_tail()
        stopped.heartbeat_expiry()
        stopped.mark_stopping()
        stopped.mark_tail_stopped()
        stopped.mark_expiry_stopped()

        failed = WorkerHealth()
        failed.mark_failed("expiry", RuntimeError("x"))

        assert stopped.snapshot(heartbeat_timeout_seconds=15)["state"] == "stopped"
        assert failed.snapshot(heartbeat_timeout_seconds=15)["state"] == "failed"
        assert stopped.snapshot(heartbeat_timeout_seconds=15)["error"] is None
        assert failed.snapshot(heartbeat_timeout_seconds=15)["error"] is not None

    def test_repeated_snapshot_calls_do_not_mutate_state(self):
        health = WorkerHealth()
        health.heartbeat_tail()
        health.heartbeat_expiry()
        s1 = health.snapshot(heartbeat_timeout_seconds=15)
        s2 = health.snapshot(heartbeat_timeout_seconds=15)
        s3 = health.snapshot(heartbeat_timeout_seconds=15)
        assert s1 == s2 == s3


class TestConfiguredHeartbeatTimeout:
    def test_default_is_15_seconds(self, monkeypatch):
        from soar_engine.config import worker_heartbeat_timeout_seconds

        monkeypatch.delenv("AISOC_SOAR_WORKER_HEARTBEAT_TIMEOUT_SECONDS", raising=False)
        assert worker_heartbeat_timeout_seconds() == 15.0

    def test_configurable_via_env_var(self, monkeypatch):
        from soar_engine.config import worker_heartbeat_timeout_seconds

        monkeypatch.setenv("AISOC_SOAR_WORKER_HEARTBEAT_TIMEOUT_SECONDS", "42")
        assert worker_heartbeat_timeout_seconds() == 42.0


class TestRealTriggerWorkerLoops:
    """Exercises the actual background threads (not just WorkerHealth in
    isolation) -- proves the heartbeat is genuinely wired into worker.py's
    own loops, per the brief's "must be updated from inside the actual
    worker loop" requirement."""

    def _wait_until_running(self, worker: TriggerWorker, timeout: float = 3.0) -> dict:
        deadline = time.time() + timeout
        snap = worker.health.snapshot(heartbeat_timeout_seconds=15)
        while time.time() < deadline and snap["state"] != "running":
            time.sleep(0.05)
            snap = worker.health.snapshot(heartbeat_timeout_seconds=15)
        return snap

    def test_real_worker_reaches_running_with_a_heartbeat(self, isolated_env, store, engine):
        worker = TriggerWorker(engine, expiry_interval_seconds=0.2)
        worker.start()
        try:
            snap = self._wait_until_running(worker)
            assert snap["state"] == "running"
            assert snap["heartbeat_at"] is not None
        finally:
            worker.stop()

    def test_worker_is_alive_but_stalled_is_not_reported_healthy(self, isolated_env, store, engine):
        # thread.is_alive() alone must never be treated as "healthy" --
        # the real tail thread is genuinely alive and idle-polling here
        # (no new detections arriving), and an absurdly tiny timeout
        # must still catch it as stale even though nothing crashed.
        worker = TriggerWorker(engine, expiry_interval_seconds=0.2)
        worker.start()
        try:
            self._wait_until_running(worker)
            assert worker._tail_thread.is_alive()
            snap = worker.health.snapshot(heartbeat_timeout_seconds=0.0000001)
            assert snap["stale"] is True
            assert worker._tail_thread.is_alive()  # still True -- proves staleness isn't derived from is_alive()
        finally:
            worker.stop()

    def test_graceful_shutdown_produces_stopped_not_failed(self, isolated_env, store, engine):
        worker = TriggerWorker(engine, expiry_interval_seconds=0.2)
        worker.start()
        self._wait_until_running(worker)
        worker.stop()

        deadline = time.time() + 3
        snap = worker.health.snapshot(heartbeat_timeout_seconds=15)
        while time.time() < deadline and snap["state"] != "stopped":
            time.sleep(0.05)
            snap = worker.health.snapshot(heartbeat_timeout_seconds=15)
        assert snap["state"] == "stopped"
        assert snap["error"] is None

    def test_tail_loop_exception_marks_worker_failed_with_safe_error(self, isolated_env, monkeypatch, store, engine):
        # Forces a real, uncaught exception out of FileTailer._open()
        # (a directory can't be opened for reading -- IsADirectoryError)
        # to prove the *outer* try/except in _tail_loop (not just the
        # existing per-detection one) converts this into a FAILED state
        # instead of silently killing the thread.
        bad_path = isolated_env / "detections-is-a-directory"
        bad_path.mkdir()
        monkeypatch.setenv("AISOC_SOAR_DETECTIONS_PATH", str(bad_path))

        worker = TriggerWorker(engine, expiry_interval_seconds=0.2)
        worker.start()
        try:
            deadline = time.time() + 3
            snap = worker.health.snapshot(heartbeat_timeout_seconds=15)
            while time.time() < deadline and snap["state"] != "failed":
                time.sleep(0.05)
                snap = worker.health.snapshot(heartbeat_timeout_seconds=15)
            assert snap["state"] == "failed"
            assert snap["error"] is not None
            assert snap["error"].startswith("tail loop:")
            assert "IsADirectoryError" in snap["error"]
        finally:
            worker.stop()


@pytest.fixture
def client(isolated_env):
    from fastapi.testclient import TestClient
    from soar_engine.service import app

    with TestClient(app) as c:
        yield c


class TestHealthEndpoint:
    def test_existing_response_compatibility(self, client):
        # test_service.py::test_health's own contract: 200, JSON body
        # with a "status" key -- must keep working unmodified.
        response = client.get("/health")
        assert response.status_code == 200
        assert response.json()["status"] == "ok"

    def test_response_includes_worker_detail(self, client):
        body = client.get("/health").json()
        assert "worker" in body
        assert body["worker"]["status"] in ("starting", "running")
        assert "heartbeat_at" in body["worker"]
        assert "last_success_at" in body["worker"]
        assert "stale" in body["worker"]

    def test_accessible_without_authentication(self, client):
        assert "Authorization" not in client.headers
        response = client.get("/health")
        assert response.status_code in (200, 503)  # never 401/403 -- no auth dependency at all

    def test_becomes_running_and_ok_once_worker_ticks(self, client):
        deadline = time.time() + 3
        body = client.get("/health").json()
        while time.time() < deadline and body["worker"]["status"] != "running":
            time.sleep(0.05)
            body = client.get("/health").json()
        assert body["worker"]["status"] == "running"
        assert body["status"] == "ok"

    def test_returns_503_when_worker_has_failed(self, isolated_env, monkeypatch):
        bad_path = isolated_env / "detections-is-a-directory"
        bad_path.mkdir()
        monkeypatch.setenv("AISOC_SOAR_DETECTIONS_PATH", str(bad_path))

        from fastapi.testclient import TestClient
        from soar_engine.service import app

        with TestClient(app) as c:
            deadline = time.time() + 3
            response = c.get("/health")
            body = response.json()
            while time.time() < deadline and body["worker"]["status"] != "failed":
                time.sleep(0.05)
                response = c.get("/health")
                body = response.json()
            assert body["worker"]["status"] == "failed"
            assert response.status_code == 503
            assert body["status"] == "unhealthy"
            # never a raw stack trace / exception string
            assert "Traceback" not in response.text

    def test_repeated_checks_do_not_change_running_status_by_themselves(self, client):
        self.test_becomes_running_and_ok_once_worker_ticks(client)
        statuses = [client.get("/health").json()["worker"]["status"] for _ in range(5)]
        assert all(s == "running" for s in statuses)
