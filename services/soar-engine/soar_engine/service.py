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

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from .auth import Permission, current_principal, require_permission, warn_if_unauthenticated
from .bootstrap import bootstrap
from .config import allowed_origins, rate_limit_enabled, rate_limit_policies, redis_url, worker_heartbeat_timeout_seconds
from .engine import PlaybookEngine
from .models import AuditEntry, Playbook, PlaybookRun, PlaybookStatus, RunStatus, StepExecution
from .playbook_yaml import PlaybookYAMLError, parse_playbook_yaml
from .rate_limit import RateLimitCategory, RateLimitPolicy, RateLimiter
from .redaction import redact
from .store import SOARStore
from .worker import TriggerWorker

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-8s %(name)s: %(message)s")
logger = logging.getLogger("soar_engine.service")


def _playbook_dict(pb: Playbook) -> dict[str, Any]:
    # redact(): a playbook step's params are author-supplied (see
    # playbook_yaml.py) and can legitimately include a literal
    # webhook_url (notify_slack/notify_teams accept one as a param,
    # falling back to AISOC_SOAR_*_WEBHOOK_URL only when absent -- see
    # those actions' own execute()) -- Phase 3 File 8, docs/
    # ENTERPRISE_SECURITY_REVIEW_II.md's secret-exposure finding.
    return redact({
        "playbook_id": pb.playbook_id, "name": pb.name, "description": pb.description,
        "trigger_match": pb.trigger_match, "version": pb.version, "status": pb.status.value,
        "conditions": [{"field": c.field, "operator": c.operator, "value": c.value} for c in pb.conditions],
        "steps": [{"step_id": s.step_id, "action": s.action.value, "params": s.params, "requires_approval": s.requires_approval, "description": s.description} for s in pb.steps],
    })


def _run_dict(run: PlaybookRun) -> dict[str, Any]:
    return {
        "id": run.id, "playbook_id": run.playbook_id, "version": run.version, "trigger_detection_id": run.trigger_detection_id,
        "simulate": run.simulate, "status": run.status.value, "started_at": run.started_at, "completed_at": run.completed_at,
    }


def _step_dict(step: StepExecution) -> dict[str, Any]:
    # redact(): step.result.rollback_token is where open_jira_ticket.py/
    # generate_servicenow_incident.py used to store real Jira/ServiceNow
    # credentials (Phase 3 File 8 changed those two actions to store a
    # config_ref instead -- see their own docstrings -- but this
    # still protects any historical row from before that fix, plus
    # step.params for the same webhook_url case _playbook_dict() above
    # handles). rollback_run() (engine.py) reads the *unredacted*
    # step.result directly from the store, never through this function
    # -- redaction only ever happens at this external-response boundary.
    return redact({
        "id": step.id, "run_id": step.run_id, "step_index": step.step_index, "step_id": step.step_id, "action": step.action.value,
        "params": step.params, "requires_approval": step.requires_approval, "simulate": step.simulate, "status": step.status.value,
        "result": step.result, "error": step.error, "approved_by": step.approved_by, "approved_at": step.approved_at,
        "executed_at": step.executed_at, "rolled_back_at": step.rolled_back_at,
    })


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
    warn_if_unauthenticated()
    store = SOARStore()
    # File 11 -- seeds the shipped sample playbooks (disabled) before
    # TriggerWorker ever starts polling, so an empty store never misses
    # a detection that arrives in the gap between "worker running" and
    # "playbooks seeded". Synchronous and blocking by construction (this
    # whole function runs to completion before `yield`, i.e. before the
    # app starts serving) -- no separate ordering mechanism needed. Only
    # touches SOARStore.save_playbook(); never creates a run or executes
    # an action. See bootstrap.py's own docstring for the full
    # existing-playbooks-always-win / disabled-by-default contract.
    bootstrap(store)
    engine = PlaybookEngine(store)
    app.state.store = store
    app.state.engine = engine
    worker = TriggerWorker(engine)
    worker.start()
    app.state.worker = worker
    # File 7 -- brute-force guarding on auth attempts plus per-principal
    # ceilings on read/write/approval traffic. Redis-backed (shared
    # across replicas) when AISOC_REDIS_URL is configured and reachable;
    # otherwise degrades per-category -- see rate_limit.py's module
    # docstring for exactly which categories fail open (a bounded,
    # process-local fallback) vs fail closed (503) when Redis is down.
    policies = {RateLimitCategory(k): RateLimitPolicy(limit=v[0], window_seconds=v[1]) for k, v in rate_limit_policies().items()}
    app.state.rate_limiter = RateLimiter(redis_url=redis_url(), enabled=rate_limit_enabled(), policies=policies)
    logger.info("soar-engine ready — tailing detections, watching approvals")
    yield
    worker.stop()
    store.close()
    app.state.rate_limiter.close()


app = FastAPI(title="AI-SOAR Engine", version="1.0.0", lifespan=lifespan)
# The browser is not supposed to reach this service directly at all --
# soc-dashboard-api's authenticated proxy (app/routers/soar.py) is the
# only intended path, and File 5 already removed soar-engine's Docker
# host port -- so this is defense-in-depth for if that network exposure
# ever changes, not the primary control. Reuses soc-dashboard-api's own
# AISOC_CORS_ORIGINS convention verbatim (see config.allowed_origins())
# rather than a wildcard or a second CORS variable. allow_credentials
# stays False, matching that same precedent: every route here is
# bearer-token authenticated (see auth.py), never cookie-based, so
# credentialed cross-origin requests have nothing to authenticate with.
# Methods/headers are the actual minimum this API uses (confirmed by
# grep: every route is GET or POST; the only headers any route reads
# are Authorization and Content-Type) -- OPTIONS is required for the
# CORS preflight itself, not a route this API serves.
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

# Each route below (except /health) requires the specific permission its
# operation actually needs -- a no-op (open) when no role token is
# configured at all, enforced the moment any one is (see auth.py's
# require_permission / Role / Permission). Replaces the old blanket
# "any valid token" gate: this service can trigger real playbook runs
# and approve/execute destructive actions, so a caller who can only
# read must not also be able to do those things
# (docs/ENTERPRISE_SECURITY_REVIEW_II.md §2, C1 — the original finding
# this whole security-gate phase closes).
_read = [Depends(require_permission(Permission.SOAR_READ))]
_playbook_write = [Depends(require_permission(Permission.SOAR_PLAYBOOK_WRITE))]
_execute = [Depends(require_permission(Permission.SOAR_EXECUTE))]
_approve = [Depends(require_permission(Permission.SOAR_APPROVE))]
_audit_read = [Depends(require_permission(Permission.SOAR_AUDIT))]


def _store(app_: FastAPI) -> SOARStore:
    return app_.state.store


def _engine(app_: FastAPI) -> PlaybookEngine:
    return app_.state.engine


def _deny_if_self_approval(step_execution_id: str, http_request: Request) -> None:
    """Self-approval prevention (File 4): the authenticated approver must
    not be the same trusted principal that caused this approval request
    to exist. Comparison uses ONLY server-resolved principals --
    current_principal() (from the bearer token File 3 already
    authenticated) and ApprovalRequest.requested_by (set at creation
    time by PlaybookEngine._pause_for_approval, itself from whichever
    authenticated principal triggered the run) -- never the request
    body's `actor`, which is exactly what an attacker controls; using it
    for this comparison would be the "if actor != requested_by" security
    theater the brief explicitly warns against.

    A no-op (no denial) when there is nothing trustworthy to compare:
    auth fully open (current_principal is None), or the stored
    requested_by is unknown (a legacy pre-migration row, or a run
    started before a trusted principal existed to record). Either way
    this can only ever reject a *provable* match, never fabricate one.
    """
    principal = current_principal(http_request)
    if principal is None:
        return
    approval = _store(app).get_approval_request_for_step(step_execution_id)
    if approval is None or approval.requested_by is None or approval.requested_by != principal:
        return

    logger.warning("self-approval denied: principal=%s step_execution_id=%s", principal, step_execution_id)
    try:
        run_row = _store(app).get_run(approval.run_id)
        _store(app).append_audit(AuditEntry(
            event_type="approval_denied", actor=principal, run_id=approval.run_id, step_execution_id=step_execution_id,
            playbook_id=run_row["playbook_id"] if run_row else None,
            # File 9: both principals now recorded, not just the
            # attempted approver (actor above) -- an investigator
            # reading this row alone can already see who requested the
            # approval and who then tried (and failed) to grant it,
            # without a second lookup.
            detail={"reason": "self_approval", "requested_by": approval.requested_by, "attempted_approver": principal},
        ))
    except Exception:
        logger.exception("failed to record self-approval-denial audit event — continuing to deny the request")
    raise HTTPException(403, "cannot approve or reject an approval you triggered yourself")


@app.get("/health")
def health() -> JSONResponse:
    # File 10 -- distinguishes "the HTTP process can respond" (all this
    # endpoint used to check) from "TriggerWorker is actually tailing
    # detections and expiring approvals," using only state the worker's
    # own loops report about themselves (worker.py's WorkerHealth) --
    # never thread.is_alive() alone, which stays True for a wedged loop.
    # Stays unauthenticated (no dependencies=) like before: this is the
    # one endpoint an external liveness/readiness prober needs to reach
    # without a token, and it exposes no playbook/run/audit data.
    worker: TriggerWorker = app.state.worker
    snapshot = worker.health.snapshot(heartbeat_timeout_seconds=worker_heartbeat_timeout_seconds())
    # starting/running (not stale) are the only non-error states -- a
    # freshly booted worker hasn't had a chance to heartbeat yet, which
    # is expected, not a failure. stopping/stopped/failed/stale are all
    # "this worker is not currently doing its job" states a liveness
    # prober should act on.
    healthy = snapshot["state"] in ("starting", "running") and not snapshot["stale"]
    worker_body: dict[str, Any] = {
        "status": snapshot["state"],
        "started_at": snapshot["started_at"],
        "heartbeat_at": snapshot["heartbeat_at"],
        "last_success_at": snapshot["last_success_at"],
        "stale": snapshot["stale"],
    }
    if snapshot["error"]:
        worker_body["error"] = snapshot["error"]
    body = {"status": "ok" if healthy else "unhealthy", "worker": worker_body}
    return JSONResponse(content=body, status_code=200 if healthy else 503)


@app.get("/playbooks", dependencies=_read)
def list_playbooks(status: str | None = None) -> list[dict[str, Any]]:
    status_enum = PlaybookStatus(status) if status else None
    return _store(app).list_playbooks(status=status_enum)


@app.get("/playbooks/{playbook_id}", dependencies=_read)
def get_playbook(playbook_id: str, version: int | None = None) -> dict[str, Any]:
    pb = _store(app).get_playbook(playbook_id, version=version)
    if pb is None:
        raise HTTPException(404, f"no such playbook: {playbook_id}")
    return _playbook_dict(pb)


@app.get("/playbooks/{playbook_id}/versions", dependencies=_read)
def list_playbook_versions(playbook_id: str) -> list[dict[str, Any]]:
    return _store(app).list_playbook_versions(playbook_id)


@app.post("/playbooks", dependencies=_playbook_write)
def save_playbook(request: SavePlaybookRequest) -> dict[str, Any]:
    try:
        playbook = parse_playbook_yaml(request.yaml)
    except PlaybookYAMLError as exc:
        raise HTTPException(422, str(exc)) from exc
    saved = _store(app).save_playbook(playbook, source_yaml=request.yaml, author=request.author, change_note=request.change_note)
    return _playbook_dict(saved)


@app.post("/playbooks/{playbook_id}/enable", dependencies=_playbook_write)
def enable_playbook(playbook_id: str, request: StatusChangeRequest) -> dict[str, Any]:
    _store(app).set_playbook_status(playbook_id, PlaybookStatus.ENABLED, actor=request.actor)
    return {"playbook_id": playbook_id, "status": "enabled"}


@app.post("/playbooks/{playbook_id}/disable", dependencies=_playbook_write)
def disable_playbook(playbook_id: str, request: StatusChangeRequest) -> dict[str, Any]:
    _store(app).set_playbook_status(playbook_id, PlaybookStatus.DISABLED, actor=request.actor)
    return {"playbook_id": playbook_id, "status": "disabled"}


@app.post("/playbooks/{playbook_id}/rollback", dependencies=_playbook_write)
def rollback_playbook(playbook_id: str, request: RollbackPlaybookRequest) -> dict[str, Any]:
    rolled = _store(app).rollback_playbook(playbook_id, to_version=request.to_version, author=request.author)
    if rolled is None:
        raise HTTPException(404, f"no such playbook/version: {playbook_id} v{request.to_version}")
    return _playbook_dict(rolled)


@app.get("/runs", dependencies=_read)
def list_runs(playbook_id: str | None = None, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
    status_enum = RunStatus(status) if status else None
    return _store(app).list_runs(playbook_id=playbook_id, status=status_enum, limit=limit)


@app.get("/runs/{run_id}", dependencies=_read)
def get_run(run_id: str) -> dict[str, Any]:
    run = _store(app).get_run(run_id)
    if run is None:
        raise HTTPException(404, f"no such run: {run_id}")
    steps = _store(app).list_step_executions(run_id)
    return {**run, "steps": [_step_dict(s) for s in steps]}


@app.post("/runs", dependencies=_execute)
def trigger_run(request: TriggerRunRequest, http_request: Request) -> dict[str, Any]:
    playbook = _store(app).get_playbook(request.playbook_id)
    if playbook is None:
        raise HTTPException(404, f"no such playbook: {request.playbook_id}")
    # The authenticated principal (require_permission already resolved
    # it onto request.state), not a client-supplied field -- this is
    # what File 4's self-approval prevention later compares an approver
    # against as `requested_by` (see PlaybookEngine._pause_for_approval).
    # Falls back to the pre-RBAC "api" label only when no role token is
    # configured anywhere (fully open dev mode -- current_principal
    # returns None there), preserving that mode's existing audit output.
    actor = current_principal(http_request) or "api"
    run = _engine(app).start_run(playbook, detection=request.detection or None, simulate=request.simulate, actor=actor)
    return _run_dict(run)


@app.post("/runs/{run_id}/rollback", dependencies=_execute)
def rollback_run(run_id: str, request: RollbackRunRequest) -> dict[str, Any]:
    if _store(app).get_run(run_id) is None:
        raise HTTPException(404, f"no such run: {run_id}")
    results = _engine(app).rollback_run(run_id, actor=request.actor)
    return {"run_id": run_id, "results": results}


@app.get("/approvals/pending", dependencies=_read)
def list_pending_approvals() -> list[dict[str, Any]]:
    return [asdict(a) | {"status": a.status.value} for a in _store(app).list_pending_approvals()]


@app.post("/steps/{step_execution_id}/approve", dependencies=_approve)
def approve_step(step_execution_id: str, request: DecisionRequest, http_request: Request) -> dict[str, Any]:
    _deny_if_self_approval(step_execution_id, http_request)
    # The authenticated principal is the trusted approver identity when
    # one exists -- request.actor is only ever used as a fallback label
    # in fully-open dev mode (current_principal is None there), never as
    # the authoritative approver once RBAC is actually enforced.
    actor = current_principal(http_request) or request.actor
    try:
        step = _engine(app).approve_step(step_execution_id, actor=actor, reason=request.reason)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    return _step_dict(step)


@app.post("/steps/{step_execution_id}/reject", dependencies=_approve)
def reject_step(step_execution_id: str, request: DecisionRequest, http_request: Request) -> dict[str, Any]:
    _deny_if_self_approval(step_execution_id, http_request)
    actor = current_principal(http_request) or request.actor
    try:
        step = _engine(app).reject_step(step_execution_id, actor=actor, reason=request.reason)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    return _step_dict(step)


@app.get("/audit", dependencies=_audit_read)
def list_audit(run_id: str | None = None, playbook_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
    # redact(): engine.py's own audit `detail` payloads never include
    # raw step.result/params today (verified by inspection, Phase 3
    # File 8) -- this is a defensive backstop at the response boundary,
    # not a sign the write path is unsafe, so a future engine.py change
    # can't silently start leaking a credential through this route.
    return redact(_store(app).list_audit(run_id=run_id, playbook_id=playbook_id, limit=limit))
