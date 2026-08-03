"""`disable_account`: real macOS local-account disable via `dscl`'s
documented `AuthenticationAuthority` mechanism -- the same one macOS's
own System Preferences uses to disable a login without deleting the
account. Reversible -- rollback removes the same marker value.

`dscl . -read /Users/<user>` (existence check) needs no privilege and
is not routed through `run_privileged`; only the mutating `-append`/
`-delete` calls that actually change another account's directory
record need root.
"""

from __future__ import annotations

import subprocess
from typing import Any

from ..models import ActionName, ActionResult, RollbackResult
from .base import BaseAction
from ._privileged import privilege_message, run_privileged

DISABLED_MARKER = ";DisabledUser;"


def _account_exists(user: str) -> bool:
    try:
        proc = subprocess.run(["dscl", ".", "-read", f"/Users/{user}"], capture_output=True, text=True, timeout=5)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


class DisableAccountAction(BaseAction):
    name = ActionName.DISABLE_ACCOUNT

    def execute(self, params: dict[str, Any], *, simulate: bool) -> ActionResult:
        user = params.get("user")
        if not user:
            return ActionResult(success=False, simulated=simulate, message="missing required param 'user'")
        record_path = f"/Users/{user}"

        if simulate:
            return ActionResult(
                success=True, simulated=True, message=f"[simulated] would disable local account {user!r}",
                detail={"user": user, "record_path": record_path}, rollback_token={"user": user}, reversible=True,
            )

        if not _account_exists(user):
            return ActionResult(success=False, simulated=False, message=f"no such local account: {user!r}")

        append = run_privileged(["dscl", ".", "-append", record_path, "AuthenticationAuthority", DISABLED_MARKER])
        if not append.ok:
            return ActionResult(success=False, simulated=False, message=privilege_message(append), detail={"stderr": append.stderr})

        return ActionResult(
            success=True, simulated=False, message=f"disabled local account {user!r}",
            detail={"user": user}, rollback_token={"user": user}, reversible=True,
        )

    def rollback(self, params: dict[str, Any], rollback_token: dict[str, Any] | None) -> RollbackResult:
        user = (rollback_token or {}).get("user") or params.get("user")
        if not user:
            return RollbackResult(success=False, message="no user recorded to re-enable")
        remove = run_privileged(["dscl", ".", "-delete", f"/Users/{user}", "AuthenticationAuthority", DISABLED_MARKER])
        if not remove.ok:
            return RollbackResult(success=False, message=f"failed to re-enable {user!r}: {remove.stderr.strip()}", detail={"stderr": remove.stderr})
        return RollbackResult(success=True, message=f"re-enabled local account {user!r}")
