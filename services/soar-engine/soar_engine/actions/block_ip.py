"""`block_ip`: adds an IP to a real macOS `pf` table scoped to this
service's own named anchor, dropping traffic to/from it. Reversible --
rollback removes the same address from the same table.

Real mechanism, not a fabricated one: `pfctl -a <anchor> -f -` loads
an anchor ruleset (`table <aisoc_soar_blocked> persist; block drop
quick from/to <aisoc_soar_blocked>`) scoped under this service's own
named anchor, so it never touches or replaces whatever ruleset the
host's own `/etc/pf.conf` already has loaded. `-T add`/`-T delete`
then just mutate table membership -- the actual blocking mechanism a
real macOS-based local response action would use.
"""

from __future__ import annotations

from typing import Any

from ..models import ActionName, ActionResult, RollbackResult
from .base import BaseAction
from ._privileged import privilege_message, run_privileged

ANCHOR_NAME = "aisoc-soar-blocklist"
TABLE_NAME = "aisoc_soar_blocked"


class BlockIPAction(BaseAction):
    name = ActionName.BLOCK_IP

    def execute(self, params: dict[str, Any], *, simulate: bool) -> ActionResult:
        ip = params.get("ip")
        if not ip:
            return ActionResult(success=False, simulated=simulate, message="missing required param 'ip'")

        if simulate:
            return ActionResult(
                success=True, simulated=True,
                message=f"[simulated] would block {ip} via pf anchor {ANCHOR_NAME!r} table {TABLE_NAME!r}",
                detail={"ip": ip, "anchor": ANCHOR_NAME, "table": TABLE_NAME},
                rollback_token={"ip": ip}, reversible=True,
            )

        anchor_content = (
            f"table <{TABLE_NAME}> persist\n"
            f"block drop quick from <{TABLE_NAME}> to any\n"
            f"block drop quick from any to <{TABLE_NAME}>\n"
        )
        load = run_privileged(["pfctl", "-a", ANCHOR_NAME, "-f", "/dev/stdin"], input_text=anchor_content)
        if not load.ok:
            return ActionResult(success=False, simulated=False, message=privilege_message(load), detail={"stderr": load.stderr})

        add = run_privileged(["pfctl", "-a", ANCHOR_NAME, "-t", TABLE_NAME, "-T", "add", ip])
        if not add.ok:
            return ActionResult(success=False, simulated=False, message=f"failed to add {ip} to block table: {add.stderr.strip()}", detail={"stderr": add.stderr})

        run_privileged(["pfctl", "-e"])  # idempotent -- "already enabled" is not a failure, intentionally not checked
        return ActionResult(
            success=True, simulated=False, message=f"blocked {ip} via pf anchor {ANCHOR_NAME!r}",
            detail={"ip": ip, "anchor": ANCHOR_NAME, "table": TABLE_NAME},
            rollback_token={"ip": ip}, reversible=True,
        )

    def rollback(self, params: dict[str, Any], rollback_token: dict[str, Any] | None) -> RollbackResult:
        ip = (rollback_token or {}).get("ip") or params.get("ip")
        if not ip:
            return RollbackResult(success=False, message="no IP recorded to unblock")
        remove = run_privileged(["pfctl", "-a", ANCHOR_NAME, "-t", TABLE_NAME, "-T", "delete", ip])
        if not remove.ok:
            return RollbackResult(success=False, message=f"failed to remove {ip} from block table: {remove.stderr.strip()}", detail={"stderr": remove.stderr})
        return RollbackResult(success=True, message=f"unblocked {ip}")
