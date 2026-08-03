import os
from pathlib import Path

from soar_engine.actions import ACTIONS
from soar_engine.models import ActionName

DISABLE = ACTIONS[ActionName.DISABLE_ACCOUNT]
QUARANTINE = ACTIONS[ActionName.QUARANTINE_FILE]


def test_disable_account_simulate():
    result = DISABLE.execute({"user": "nonexistent-fake-user-xyz"}, simulate=True)
    assert result.success and result.simulated


def test_disable_account_real_existence_check_needs_no_privilege():
    me = os.environ.get("USER") or os.environ.get("LOGNAME")
    result = DISABLE.execute({"user": me}, simulate=False)
    # the existence check (unprivileged) passes; the mutation (privileged) is what fails
    assert result.success is False
    assert "insufficient privileges" in result.message


def test_disable_account_nonexistent_user_detected_before_privilege_check():
    result = DISABLE.execute({"user": "nonexistent-fake-user-xyz"}, simulate=False)
    assert result.success is False
    assert "no such local account" in result.message


def test_disable_account_rollback_honestly_degrades_without_privilege():
    me = os.environ.get("USER") or os.environ.get("LOGNAME")
    result = DISABLE.rollback({"user": me}, {"user": me})
    assert result.success is False


def test_quarantine_file_full_round_trip(isolated_env):
    test_file = isolated_env / "malware.exe"
    test_file.write_text("totally not malware")
    os.chmod(test_file, 0o644)
    quarantine_dir = isolated_env / "quarantine"

    sim = QUARANTINE.execute({"path": str(test_file), "quarantine_dir": str(quarantine_dir)}, simulate=True)
    assert sim.success and sim.simulated
    assert test_file.exists()  # untouched in simulate mode

    result = QUARANTINE.execute({"path": str(test_file), "quarantine_dir": str(quarantine_dir)}, simulate=False)
    assert result.success is True
    assert not test_file.exists()
    qpath = Path(result.detail["quarantine_path"])
    assert qpath.exists()
    assert oct(qpath.stat().st_mode & 0o777) == "0o0"

    rollback = QUARANTINE.rollback({"path": str(test_file)}, result.rollback_token)
    assert rollback.success is True
    assert test_file.exists()
    assert oct(test_file.stat().st_mode & 0o777) == "0o644"
    assert test_file.read_text() == "totally not malware"


def test_quarantine_file_missing_file():
    result = QUARANTINE.execute({"path": "/nonexistent/path/does-not-exist.txt"}, simulate=False)
    assert result.success is False
    assert "no such file" in result.message
