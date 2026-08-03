"""kill_process needs no elevated privilege against a process the
caller owns, so unlike the pf/dscl-backed actions this one is fully
exercised for real: a disposable subprocess is spawned, really killed,
and its termination really confirmed."""

import subprocess
import time

from soar_engine.actions import ACTIONS
from soar_engine.models import ActionName

ACTION = ACTIONS[ActionName.KILL_PROCESS]


def test_simulate_mode():
    result = ACTION.execute({"pid": 99999999, "process_name": "fake"}, simulate=True)
    assert result.success and result.simulated


def test_real_kill_of_owned_process_and_zombie_reap_regression():
    """Regression test for a real bug live testing caught: a SIGKILL'd
    child of this process becomes a zombie (still visible to `os.kill(pid,
    0)`) until reaped, which made `confirmed_terminated` a false negative
    before `kill_process.py` added the `os.waitpid(..., WNOHANG)` reap."""
    proc = subprocess.Popen(["sleep", "30"])
    time.sleep(0.1)
    assert proc.poll() is None

    result = ACTION.execute({"pid": proc.pid, "process_name": "sleep"}, simulate=False)
    assert result.success is True
    assert result.detail["confirmed_terminated"] is True

    time.sleep(0.05)
    assert proc.poll() is not None  # our own reap already consumed the exit status


def test_nonexistent_pid():
    result = ACTION.execute({"pid": 999999}, simulate=False)
    assert result.success is False
    assert "no such process" in result.message


def test_permission_denied_pid_one():
    result = ACTION.execute({"pid": 1}, simulate=False)
    assert result.success is False
    assert "insufficient privileges" in result.message


def test_rollback_always_honestly_fails():
    result = ACTION.rollback({"pid": 1}, None)
    assert result.success is False
    assert "irreversible" in result.message
