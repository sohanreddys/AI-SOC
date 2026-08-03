"""FastAPI app: wiring + the background worker that drives triggered
playbook runs. Mirrors `soc-dashboard-api/app/main.py`'s own lifespan-
managed-background-task shape (see that module's `_live_update_loop` /
`lifespan`) -- the one prior precedent in this codebase for a FastAPI
app that is *also* a continuously-running engine, not just an on-demand
compute service like `explainable-ai`.

Every route here is real: `soc-dashboard-api` has never had a write-
capable route before this project (confirmed by grep across its
routers) -- approving or rejecting a pending playbook step is a real
mutation, proxied through from there rather than invented as a second,
parallel API surface.

Run with:

    uvicorn soar_engine.service:app --port 8010
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from dataclasses import asdict
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from .engine import PlaybookEngine
from .models import Playbook, PlaybookRun, PlaybookStatus, RunStatus, StepExecution
from .playbook_yaml import PlaybookYAMLError, parse_playbook_yaml
from .store import SOARStore
from .worker import TriggerWorker

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-8s %(name)s: %(message)s")
logger = logging.getLogger("soar_engine.service")


def _playbook_dict(pb: Playbook) -> dict[str, Any]:
    return {
        "playbook_id": pb.playbook_id, "name": pb.name, "description": pb.description,
        "trigger_match": pb.trigger_match, "version": pb.version, "status": pb.status.value,
        "conditions": [{"field": c.field, "operator": c.operator, "value": c.value} for c in pb.conditions],
        "steps": [{"step_id": s.step_id, "action": s.action.value, "params": s.params, "requires_approval": s.requires_approval, "description": s.description} for s in pb.steps],
    }


def _run_dict(run: PlaybookRun) -> dict[str, Any]:
    return {
        "id": run.id, "playbook_id": run.playbook_id, "version": run.version, "trigger_detection_id": run.trigger_detection_id,
        "simulate": run.simulate, "status": run.status.value, "started_at": run.started_at, "completed_at": run.completed_at,
    }


def _step_dict(step: StepExecution) -> dict[str, Any]:
    return {
        "id": step.id, "run_id": step.run_id, "step_index": step.step_index, "step_id": step.step_id, "action": step.action.value,
        "params": step.params, "requires_approval": step.requires_approval, "simulate": step.simulate, "status": step.status.value,
        "result": step.result, "error": step.error, "approved_by": step.approved_by, "approved_at": step.approved_at,
        "executed_at": step.executed_at, "rolled_back_at": step.rolled_back_at,
    }


class SavePlaybookRequest(BaseModel):
    yaml: str
    author: str
    change_note: str = ""


class StatusChangeRequest(BaseModel):
    actor: str


class RollbackPlaybookRequest(BaseModel):
    to_version: int
    author: str


class TriggerRunRequest(BaseModel):
    playbook_id: str
    detection: dict[str, Any] = {}
    simulate: bool = True


class DecisionRequest(BaseModel):
    actor: str
    reason: str | None = None


class RollbackRunRequest(BaseModel):
    actor: str


@asynccontextmanager
async def lifespan(app: FastAPI):
    store = SOARStore()
    engine = PlaybookEngine(store)
    app.state.store = store
    app.state.engine = engine
    worker = TriggerWorker(engine)
    worker.start()
    app.state.worker = worker
    logger.info("soar-engine ready — tailing detections, watching approvals")
    yield
    worker.stop()
    store.close()


app = FastAPI(title="AI-SOAR Engine", version="1.0.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


def _store(app_: FastAPI) -> SOARStore:
    return app_.state.store


def _engine(app_: FastAPI) -> PlaybookEngine:
    return app_.state.engine


@app.get("/health")
def health() -> dict[str, Any]:
    return {"status": "ok"}


@app.get("/playbooks")
def list_playbooks(status: str | None = None) -> list[dict[str, Any]]:
    status_enum = PlaybookStatus(status) if status else None
    return _store(app).list_playbooks(status=status_enum)


@app.get("/playbooks/{playbook_id}")
def get_playbook(playbook_id: str, version: int | None = None) -> dict[str, Any]:
    pb = _store(app).get_playbook(playbook_id, version=version)
    if pb is None:
        raise HTTPException(404, f"no such playbook: {playbook_id}")
    return _playbook_dict(pb)


@app.get("/playbooks/{playbook_id}/versions")
def list_playbook_versions(playbook_id: str) -> list[dict[str, Any]]:
    return _store(app).list_playbook_versions(playbook_id)


@app.post("/playbooks")
def save_playbook(request: SavePlaybookRequest) -> dict[str, Any]:
    try:
        playbook = parse_playbook_yaml(request.yaml)
    except PlaybookYAMLError as exc:
        raise HTTPException(422, str(exc)) from exc
    saved = _store(app).save_playbook(playbook, source_yaml=request.yaml, author=request.author, change_note=request.change_note)
    return _playbook_dict(saved)


@app.post("/playbooks/{playbook_id}/enable")
def enable_playbook(playbook_id: str, request: StatusChangeRequest) -> dict[str, Any]:
    _store(app).set_playbook_status(playbook_id, PlaybookStatus.ENABLED, actor=request.actor)
    return {"playbook_id": playbook_id, "status": "enabled"}


@app.post("/playbooks/{playbook_id}/disable")
def disable_playbook(playbook_id: str, request: StatusChangeRequest) -> dict[str, Any]:
    _store(app).set_playbook_status(playbook_id, PlaybookStatus.DISABLED, actor=request.actor)
    return {"playbook_id": playbook_id, "status": "disabled"}


@app.post("/playbooks/{playbook_id}/rollback")
def rollback_playbook(playbook_id: str, request: RollbackPlaybookRequest) -> dict[str, Any]:
    rolled = _store(app).rollback_playbook(playbook_id, to_version=request.to_version, author=request.author)
    if rolled is None:
        raise HTTPException(404, f"no such playbook/version: {playbook_id} v{request.to_version}")
    return _playbook_dict(rolled)


@app.get("/runs")
def list_runs(playbook_id: str | None = None, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
    status_enum = RunStatus(status) if status else None
    return _store(app).list_runs(playbook_id=playbook_id, status=status_enum, limit=limit)


@app.get("/runs/{run_id}")
def get_run(run_id: str) -> dict[str, Any]:
    run = _store(app).get_run(run_id)
    if run is None:
        raise HTTPException(404, f"no such run: {run_id}")
    steps = _store(app).list_step_executions(run_id)
    return {**run, "steps": [_step_dict(s) for s in steps]}


@app.post("/runs")
def trigger_run(request: TriggerRunRequest) -> dict[str, Any]:
    playbook = _store(app).get_playbook(request.playbook_id)
    if playbook is None:
        raise HTTPException(404, f"no such playbook: {request.playbook_id}")
    run = _engine(app).start_run(playbook, detection=request.detection or None, simulate=request.simulate, actor="api")
    return _run_dict(run)


@app.post("/runs/{run_id}/rollback")
def rollback_run(run_id: str, request: RollbackRunRequest) -> dict[str, Any]:
    if _store(app).get_run(run_id) is None:
        raise HTTPException(404, f"no such run: {run_id}")
    results = _engine(app).rollback_run(run_id, actor=request.actor)
    return {"run_id": run_id, "results": results}


@app.get("/approvals/pending")
def list_pending_approvals() -> list[dict[str, Any]]:
    return [asdict(a) | {"status": a.status.value} for a in _store(app).list_pending_approvals()]


@app.post("/steps/{step_execution_id}/approve")
def approve_step(step_execution_id: str, request: DecisionRequest) -> dict[str, Any]:
    try:
        step = _engine(app).approve_step(step_execution_id, actor=request.actor, reason=request.reason)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    return _step_dict(step)


@app.post("/steps/{step_execution_id}/reject")
def reject_step(step_execution_id: str, request: DecisionRequest) -> dict[str, Any]:
    try:
        step = _engine(app).reject_step(step_execution_id, actor=request.actor, reason=request.reason)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    return _step_dict(step)


@app.get("/audit")
def list_audit(run_id: str | None = None, playbook_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
    return _store(app).list_audit(run_id=run_id, playbook_id=playbook_id, limit=limit)
