"""`quarantine_file`: moves a real file into a quarantine directory and
strips all permissions (`chmod 000`) so nothing can read, write, or
execute it until it's restored. Needs no elevated privilege beyond
whatever the caller already has over the file and the quarantine
directory -- unlike the three `pf`/`dscl`-backed actions, this one is
fully exercisable in this session's own live verification.

Reversible: rollback moves the file back to its original path and
restores its original permission bits, recorded in the `rollback_token`
at execution time.
"""

from __future__ import annotations

import os
import shutil
import uuid
from pathlib import Path
from typing import Any

from ..config import default_quarantine_dir
from ..models import ActionName, ActionResult, RollbackResult
from .base import BaseAction


class QuarantineFileAction(BaseAction):
    name = ActionName.QUARANTINE_FILE

    def execute(self, params: dict[str, Any], *, simulate: bool) -> ActionResult:
        path = params.get("path")
        if not path:
            return ActionResult(success=False, simulated=simulate, message="missing required param 'path'")
        quarantine_dir = Path(params.get("quarantine_dir") or default_quarantine_dir())

        if simulate:
            return ActionResult(
                success=True, simulated=True, message=f"[simulated] would quarantine {path} to {quarantine_dir}",
                detail={"path": path, "quarantine_dir": str(quarantine_dir)},
                rollback_token={"original_path": path}, reversible=True,
            )

        source = Path(path)
        if not source.exists():
            return ActionResult(success=False, simulated=False, message=f"no such file: {path}")
        if not source.is_file():
            return ActionResult(success=False, simulated=False, message=f"not a regular file: {path}")

        try:
            quarantine_dir.mkdir(parents=True, exist_ok=True)
            original_mode = source.stat().st_mode
            dest = quarantine_dir / f"{uuid.uuid4().hex}__{source.name}"
            shutil.move(str(source), str(dest))
            os.chmod(dest, 0o000)
        except OSError as exc:
            return ActionResult(success=False, simulated=False, message=f"failed to quarantine {path}: {exc}", detail={"error": str(exc)})

        return ActionResult(
            success=True, simulated=False, message=f"quarantined {path} -> {dest}",
            detail={"original_path": str(source), "quarantine_path": str(dest)},
            rollback_token={"original_path": str(source), "quarantine_path": str(dest), "original_mode": original_mode},
            reversible=True,
        )

    def rollback(self, params: dict[str, Any], rollback_token: dict[str, Any] | None) -> RollbackResult:
        token = rollback_token or {}
        original_path = token.get("original_path")
        quarantine_path = token.get("quarantine_path")
        original_mode = token.get("original_mode")
        if not original_path or not quarantine_path:
            return RollbackResult(success=False, message="missing quarantine state to restore (no rollback_token)")

        qpath = Path(quarantine_path)
        if not qpath.exists():
            return RollbackResult(success=False, message=f"quarantined file no longer present: {quarantine_path}")
        try:
            if original_mode is not None:
                os.chmod(qpath, original_mode)
            shutil.move(str(qpath), original_path)
        except OSError as exc:
            return RollbackResult(success=False, message=f"failed to restore {original_path}: {exc}", detail={"error": str(exc)})
        return RollbackResult(success=True, message=f"restored {original_path} from quarantine")
