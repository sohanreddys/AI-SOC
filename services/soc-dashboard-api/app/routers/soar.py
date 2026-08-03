"""Thin HTTP proxy to `soar-engine` -- the first *write*-capable proxy
in this API (every other router here is GET-only; confirmed by `grep
'@router.(post|put|patch|delete)'` across this directory before adding
this file). Approving a pending playbook step, rejecting one, or
manually triggering a run are real mutations against soar-engine's own
state, forwarded here rather than duplicated -- matching `explain.py`'s
existing "the other side already defines the real response shape, don't
re-mirror it into a second schema" reasoning, extended to request bodies
too: this router passes the JSON payload straight through rather than
re-declaring `soar_engine/service.py`'s own Pydantic request models a
second time.
"""

from __future__ import annotations

from typing import Any

import httpx
from fastapi import APIRouter, Body, Depends, HTTPException

from ..deps import get_soar_client

router = APIRouter(prefix="/api/soar", tags=["soar"])


def _forward(client: httpx.Client, method: str, path: str, **kwargs: Any) -> Any:
    try:
        response = client.request(method, path, **kwargs)
    except httpx.RequestError as exc:
        raise HTTPException(status_code=503, detail=f"soar-engine unreachable: {exc}") from exc
    if response.status_code >= 400:
        raise HTTPException(status_code=response.status_code, detail=response.text)
    return response.json()


@router.get("/playbooks")
def list_playbooks(status: str | None = None, client: httpx.Client = Depends(get_soar_client)) -> Any:
    return _forward(client, "GET", "/playbooks", params={"status": status} if status else None)


@router.get("/playbooks/{playbook_id}")
def get_playbook(playbook_id: str, version: int | None = None, client: httpx.Client = Depends(get_soar_client)) -> Any:
    return _forward(client, "GET", f"/playbooks/{playbook_id}", params={"version": version} if version is not None else None)


@router.get("/playbooks/{playbook_id}/versions")
def list_playbook_versions(playbook_id: str, client: httpx.Client = Depends(get_soar_client)) -> Any:
    return _forward(client, "GET", f"/playbooks/{playbook_id}/versions")


@router.post("/playbooks")
def save_playbook(payload: dict = Body(...), client: httpx.Client = Depends(get_soar_client)) -> Any:
    return _forward(client, "POST", "/playbooks", json=payload)


@router.post("/playbooks/{playbook_id}/enable")
def enable_playbook(playbook_id: str, payload: dict = Body(...), client: httpx.Client = Depends(get_soar_client)) -> Any:
    return _forward(client, "POST", f"/playbooks/{playbook_id}/enable", json=payload)


@router.post("/playbooks/{playbook_id}/disable")
def disable_playbook(playbook_id: str, payload: dict = Body(...), client: httpx.Client = Depends(get_soar_client)) -> Any:
    return _forward(client, "POST", f"/playbooks/{playbook_id}/disable", json=payload)


@router.post("/playbooks/{playbook_id}/rollback")
def rollback_playbook(playbook_id: str, payload: dict = Body(...), client: httpx.Client = Depends(get_soar_client)) -> Any:
    return _forward(client, "POST", f"/playbooks/{playbook_id}/rollback", json=payload)


@router.get("/runs")
def list_runs(playbook_id: str | None = None, status: str | None = None, limit: int = 100, client: httpx.Client = Depends(get_soar_client)) -> Any:
    params = {k: v for k, v in {"playbook_id": playbook_id, "status": status, "limit": limit}.items() if v is not None}
    return _forward(client, "GET", "/runs", params=params)


@router.get("/runs/{run_id}")
def get_run(run_id: str, client: httpx.Client = Depends(get_soar_client)) -> Any:
    return _forward(client, "GET", f"/runs/{run_id}")


@router.post("/runs")
def trigger_run(payload: dict = Body(...), client: httpx.Client = Depends(get_soar_client)) -> Any:
    return _forward(client, "POST", "/runs", json=payload)


@router.post("/runs/{run_id}/rollback")
def rollback_run(run_id: str, payload: dict = Body(...), client: httpx.Client = Depends(get_soar_client)) -> Any:
    return _forward(client, "POST", f"/runs/{run_id}/rollback", json=payload)


@router.get("/approvals/pending")
def list_pending_approvals(client: httpx.Client = Depends(get_soar_client)) -> Any:
    return _forward(client, "GET", "/approvals/pending")


@router.post("/steps/{step_execution_id}/approve")
def approve_step(step_execution_id: str, payload: dict = Body(...), client: httpx.Client = Depends(get_soar_client)) -> Any:
    return _forward(client, "POST", f"/steps/{step_execution_id}/approve", json=payload)


@router.post("/steps/{step_execution_id}/reject")
def reject_step(step_execution_id: str, payload: dict = Body(...), client: httpx.Client = Depends(get_soar_client)) -> Any:
    return _forward(client, "POST", f"/steps/{step_execution_id}/reject", json=payload)


@router.get("/audit")
def list_audit(run_id: str | None = None, playbook_id: str | None = None, limit: int = 200, client: httpx.Client = Depends(get_soar_client)) -> Any:
    params = {k: v for k, v in {"run_id": run_id, "playbook_id": playbook_id, "limit": limit}.items() if v is not None}
    return _forward(client, "GET", "/audit", params=params)
