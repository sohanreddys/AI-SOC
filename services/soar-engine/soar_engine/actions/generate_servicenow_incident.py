"""`generate_servicenow_incident`: real ServiceNow Table API incident
creation (`POST /api/now/table/incident`, Basic Auth -- the documented
baseline auth scheme for the Table API).

Rollback is `BEST_EFFORT`: an incident record can't be un-created, but
`PATCH`ing its `state` field to Resolved (`"6"`, ServiceNow's own
default out-of-box value for that state) is real and reversible in the
sense that it un-does *this action's* effect on the incident queue.
Stated honestly: ServiceNow's state choice-list values are commonly
customized per instance, so `"6"` is a documented default, not a
guarantee for every deployment -- the same honesty this project's
threat-intel OpenCTI integration already applies to "targets a stock
schema."

Design decision (Phase 3 File 8) -- same "server-side credential
reference" shape as open_jira_ticket.py's own File 8 change (see that
module's docstring for the full reasoning): `rollback_token` carries a
`config_ref` marker, not the real username/password. `rollback()`
re-fetches `servicenow_config()` itself instead of trusting a stored
credential.
"""

from __future__ import annotations

from typing import Any

import httpx

from ..config import servicenow_config
from ..models import ActionName, ActionResult, RollbackResult
from .base import BaseAction

_RESOLVED_STATE = "6"


def _describe_http_error(exc: httpx.HTTPError) -> str:
    response = getattr(exc, "response", None)
    if response is not None:
        return f"HTTP {response.status_code}"
    return f"{type(exc).__name__} (request failed)"


class GenerateServiceNowIncidentAction(BaseAction):
    name = ActionName.GENERATE_SERVICENOW_INCIDENT

    def execute(self, params: dict[str, Any], *, simulate: bool) -> ActionResult:
        short_description = params.get("short_description")
        if not short_description:
            return ActionResult(success=False, simulated=simulate, message="missing required param 'short_description'")
        description = params.get("description", "")
        urgency = str(params.get("urgency", "2"))

        config = servicenow_config()
        configured = all(config.get(k) for k in ("instance_url", "username", "password"))

        if simulate:
            return ActionResult(
                success=True, simulated=True, message=f"[simulated] would open ServiceNow incident: {short_description!r}",
                detail={"configured": configured}, rollback_token=None, reversible=False,
            )

        if not configured:
            return ActionResult(success=False, simulated=False, message="ServiceNow not configured (AISOC_SOAR_SERVICENOW_INSTANCE_URL/USERNAME/PASSWORD)")

        payload = {"short_description": short_description, "description": description or short_description, "urgency": urgency, "impact": urgency}
        try:
            with httpx.Client(timeout=10.0, auth=(config["username"], config["password"])) as client:
                response = client.post(f"{config['instance_url'].rstrip('/')}/api/now/table/incident", json=payload, headers={"Accept": "application/json"})
                response.raise_for_status()
                result = response.json().get("result", {})
        except httpx.HTTPError as exc:
            return ActionResult(success=False, simulated=False, message=_describe_http_error(exc))

        return ActionResult(
            success=True, simulated=False, message=f"opened ServiceNow incident {result.get('number')}",
            detail={"number": result.get("number"), "sys_id": result.get("sys_id")},
            # No username/password here -- see this module's docstring.
            # instance_url is not a secret (the ServiceNow instance's own
            # base URL), kept so rollback() targets the same instance
            # even if the configured URL is later changed.
            rollback_token={"sys_id": result.get("sys_id"), "instance_url": config["instance_url"], "config_ref": "servicenow:default"},
            reversible=False,
        )

    def rollback(self, params: dict[str, Any], rollback_token: dict[str, Any] | None) -> RollbackResult:
        token = rollback_token or {}
        sys_id = token.get("sys_id")
        if not sys_id:
            return RollbackResult(success=False, message="no ServiceNow sys_id recorded to resolve")

        # Re-fetch live config rather than trusting anything credential-
        # shaped in the token -- same call execute() makes. Works
        # equally for a token produced by the current code (which never
        # stores a raw credential at all) and a historical token from
        # before this fix (whose username/password, if still present,
        # are simply never read).
        config = servicenow_config()
        if not all(config.get(k) for k in ("username", "password")):
            return RollbackResult(success=False, message="ServiceNow not configured — cannot authenticate to resolve the incident")
        instance_url = token.get("instance_url") or config.get("instance_url")
        if not instance_url:
            return RollbackResult(success=False, message="no ServiceNow instance URL available for rollback")

        try:
            with httpx.Client(timeout=10.0, auth=(config["username"], config["password"])) as client:
                response = client.patch(
                    f"{instance_url.rstrip('/')}/api/now/table/incident/{sys_id}",
                    json={"state": _RESOLVED_STATE, "close_notes": "Reverted: this incident's triggering SOAR action was rolled back."},
                    headers={"Accept": "application/json"},
                )
                response.raise_for_status()
        except httpx.HTTPError as exc:
            return RollbackResult(success=False, message=_describe_http_error(exc))
        return RollbackResult(success=True, message=f"resolved ServiceNow incident (sys_id={sys_id})")
