"""`kill_process`: sends a real `SIGKILL` to a PID. Unlike the other
three "hard" actions, this one needs no elevated privilege to affect a
process the caller already owns -- `os.kill()` is the same real
syscall a shell's own `kill -9` uses.

Irreversible, honestly: see `models.py`'s `Reversibility` docstring.
`rollback()` exists (the `BaseAction` contract requires it) and always
returns `success=False` with a clear explanation -- there is no
operation that restores a terminated process's state, so pretending
otherwise here would be exactly the "fabricated success" this
project's conventions rule out.
"""

from __future__ import annotations

import os
import signal
import time
from typing import Any

from ..models import ActionName, ActionResult, RollbackResult
from .base import BaseAction

_TERMINATION_POLL_SECONDS = 0.05


class KillProcessAction(BaseAction):
    name = ActionName.KILL_PROCESS

    def execute(self, params: dict[str, Any], *, simulate: bool) -> ActionResult:
        raw_pid = params.get("pid")
        process_name = params.get("process_name")
        if raw_pid is None:
            return ActionResult(success=False, simulated=simulate, message="missing required param 'pid'", reversible=False)
        try:
            pid = int(raw_pid)
        except (TypeError, ValueError):
            return ActionResult(success=False, simulated=simulate, message=f"invalid pid: {raw_pid!r}", reversible=False)

        label = f"pid {pid}" + (f" ({process_name})" if process_name else "")

        if simulate:
            return ActionResult(
                success=True, simulated=True, message=f"[simulated] would send SIGKILL to {label}",
                detail={"pid": pid, "process_name": process_name}, rollback_token=None, reversible=False,
            )

        try:
            os.kill(pid, 0)  # existence + permission probe, no signal actually delivered
        except ProcessLookupError:
            return ActionResult(success=False, simulated=False, message=f"no such process: {label}", reversible=False)
        except PermissionError:
            return ActionResult(success=False, simulated=False, message=f"insufficient privileges to signal {label}", reversible=False)

        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            return ActionResult(success=False, simulated=False, message=f"{label} exited before it could be killed", reversible=False)
        except PermissionError:
            return ActionResult(success=False, simulated=False, message=f"insufficient privileges to kill {label}", reversible=False)

        time.sleep(_TERMINATION_POLL_SECONDS)
        try:
            # If `pid` happens to be a child of this process, a killed-
            # but-unreaped child is a zombie: it still has a live PID
            # entry, so `os.kill(pid, 0)` below would report it as
            # "alive" even though it's been signaled. `waitpid(...,
            # WNOHANG)` reaps it if it is our child; `ChildProcessError`
            # means it isn't, which is the common real case (SOAR
            # killing an unrelated process, not one it spawned) and the
            # OS removes an unrelated process from the table on its own
            # once it's actually gone -- no reaping needed there.
            os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            pass
        try:
            os.kill(pid, 0)
            confirmed_terminated = False
        except ProcessLookupError:
            confirmed_terminated = True
        except PermissionError:
            confirmed_terminated = True  # signal delivery succeeded; can't re-probe, but SIGKILL isn't ignorable

        return ActionResult(
            success=True, simulated=False, message=f"killed {label}",
            detail={"pid": pid, "process_name": process_name, "confirmed_terminated": confirmed_terminated},
            rollback_token=None, reversible=False,
        )

    def rollback(self, params: dict[str, Any], rollback_token: dict[str, Any] | None) -> RollbackResult:
        return RollbackResult(
            success=False,
            message="kill_process is irreversible: a terminated process cannot be un-killed. "
                    "If it needs to run again, that is a new action, not a rollback.",
        )
