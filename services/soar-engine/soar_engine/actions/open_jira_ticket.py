"""`open_jira_ticket`: real Jira Cloud REST API v3 issue creation
(`POST /rest/api/3/issue`, Basic Auth with an email + API token -- the
documented Jira Cloud auth scheme, not a bot OAuth app). The
description field uses Atlassian Document Format (ADF), the v3 API's
required rich-text shape -- a plain string in that field is rejected.

Rollback is `BEST_EFFORT`: a created issue can't be un-created, but
Jira's comment API always works regardless of a project's workflow
configuration. A *transition*-based rollback (moving the issue to a
"Closed" status) was considered and rejected here -- which transition
ID means "close" is workflow-specific per Jira project and would need
a discovery call (`GET .../transitions`) with no guaranteed match;
commenting is the one rollback action guaranteed to work the same way
on every Jira Cloud project, stated honestly as a real, scoped design
choice rather than a full workflow integration.
"""

from __future__ import annotations

from typing import Any

import httpx

from ..config import jira_config
from ..models import ActionName, ActionResult, RollbackResult
from .base import BaseAction


def _adf_paragraph(text: str) -> dict:
    return {"type": "doc", "version": 1, "content": [{"type": "paragraph", "content": [{"type": "text", "text": text}]}]}


def _describe_http_error(exc: httpx.HTTPError) -> str:
    response = getattr(exc, "response", None)
    if response is not None:
        return f"HTTP {response.status_code}"
    return f"{type(exc).__name__} (request failed)"


class OpenJiraTicketAction(BaseAction):
    name = ActionName.OPEN_JIRA_TICKET

    def execute(self, params: dict[str, Any], *, simulate: bool) -> ActionResult:
        summary = params.get("summary")
        if not summary:
            return ActionResult(success=False, simulated=simulate, message="missing required param 'summary'")
        description = params.get("description", "")
        issue_type = params.get("issue_type", "Task")

        config = jira_config()
        configured = all(config.get(k) for k in ("base_url", "email", "api_token", "project_key"))

        if simulate:
            return ActionResult(
                success=True, simulated=True, message=f"[simulated] would open Jira ticket: {summary!r}",
                detail={"configured": configured, "project_key": config.get("project_key")},
                rollback_token=None, reversible=False,
            )

        if not configured:
            return ActionResult(success=False, simulated=False, message="Jira not configured (AISOC_SOAR_JIRA_BASE_URL/EMAIL/API_TOKEN/PROJECT_KEY)")

        payload = {
            "fields": {
                "project": {"key": config["project_key"]},
                "summary": summary,
                "description": _adf_paragraph(description or summary),
                "issuetype": {"name": issue_type},
            }
        }
        try:
            with httpx.Client(timeout=10.0, auth=(config["email"], config["api_token"])) as client:
                response = client.post(f"{config['base_url'].rstrip('/')}/rest/api/3/issue", json=payload)
                response.raise_for_status()
                body = response.json()
        except httpx.HTTPError as exc:
            return ActionResult(success=False, simulated=False, message=_describe_http_error(exc))

        return ActionResult(
            success=True, simulated=False, message=f"opened Jira ticket {body.get('key')}",
            detail={"issue_key": body.get("key"), "issue_id": body.get("id")},
            rollback_token={"issue_key": body.get("key"), "base_url": config["base_url"], "email": config["email"], "api_token": config["api_token"]},
            reversible=False,
        )

    def rollback(self, params: dict[str, Any], rollback_token: dict[str, Any] | None) -> RollbackResult:
        token = rollback_token or {}
        issue_key = token.get("issue_key")
        if not issue_key:
            return RollbackResult(success=False, message="no Jira issue key recorded to comment on")
        try:
            with httpx.Client(timeout=10.0, auth=(token["email"], token["api_token"])) as client:
                response = client.post(
                    f"{token['base_url'].rstrip('/')}/rest/api/3/issue/{issue_key}/comment",
                    json={"body": _adf_paragraph("This ticket's triggering SOAR action was rolled back.")},
                )
                response.raise_for_status()
        except httpx.HTTPError as exc:
            return RollbackResult(success=False, message=_describe_http_error(exc))
        return RollbackResult(success=True, message=f"commented on {issue_key} noting rollback (ticket itself cannot be un-created)")
