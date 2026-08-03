"""`isolate_endpoint`: real network containment for a compromised host
via `pf` -- blocks all traffic except an explicit management allowlist
(default `["127.0.0.1"]`, overridable per playbook step). Reversible --
rollback flushes this service's own anchor, restoring normal access.

Scoped the same way `block_ip.py` is: a `pf` anchor named for this
service (`aisoc-soar-isolate`), loaded via `pfctl -a <anchor> -f -`,
never touching the host's own `/etc/pf.conf` ruleset directly.
"""

from __future__ import annotations

from typing import Any

from ..models import ActionName, ActionResult, RollbackResult
from .base import BaseAction
from ._privileged import privilege_message, run_privileged

ANCHOR_NAME = "aisoc-soar-isolate"
DEFAULT_ALLOWLIST = ("127.0.0.1",)


class IsolateEndpointAction(BaseAction):
    name = ActionName.ISOLATE_ENDPOINT

    def execute(self, params: dict[str, Any], *, simulate: bool) -> ActionResult:
        host = params.get("host")
        if not host:
            return ActionResult(success=False, simulated=simulate, message="missing required param 'host'")
        allowlist = list(params.get("allowlist_ips") or DEFAULT_ALLOWLIST)

        if simulate:
            return ActionResult(
                success=True, simulated=True,
                message=f"[simulated] would isolate {host}: block all traffic except {allowlist}",
                detail={"host": host, "allowlist_ips": allowlist, "anchor": ANCHOR_NAME},
                rollback_token={"host": host}, reversible=True,
            )

        rules = ["block all"]
        for ip in allowlist:
            rules.append(f"pass from {ip} to any")
            rules.append(f"pass from any to {ip}")
        anchor_content = "\n".join(rules) + "\n"

        load = run_privileged(["pfctl", "-a", ANCHOR_NAME, "-f", "/dev/stdin"], input_text=anchor_content)
        if not load.ok:
            return ActionResult(success=False, simulated=False, message=privilege_message(load), detail={"stderr": load.stderr})

        run_privileged(["pfctl", "-e"])  # idempotent -- not checked, mirrors block_ip.py's reasoning
        return ActionResult(
            success=True, simulated=False, message=f"isolated {host}: blocked all traffic except {allowlist}",
            detail={"host": host, "allowlist_ips": allowlist, "anchor": ANCHOR_NAME},
            rollback_token={"host": host}, reversible=True,
        )

    def rollback(self, params: dict[str, Any], rollback_token: dict[str, Any] | None) -> RollbackResult:
        host = (rollback_token or {}).get("host") or params.get("host")
        flush = run_privileged(["pfctl", "-a", ANCHOR_NAME, "-F", "all"])
        if not flush.ok:
            return RollbackResult(success=False, message=f"failed to restore network access for {host}: {flush.stderr.strip()}", detail={"stderr": flush.stderr})
        return RollbackResult(success=True, message=f"restored normal network access for {host}")
