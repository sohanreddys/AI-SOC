"""FastAPI app: wiring, CORS, and the background loop that drives live updates.

Run with:

    uvicorn app.main:app --reload --port 8000
"""

from __future__ import annotations

import asyncio
import logging
import os
from contextlib import asynccontextmanager

import httpx
from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .auth import require_bearer_token, warn_if_unauthenticated
from .circuit_breaker import CircuitBreaker
from .config import (
    DEMO_TICK_INTERVAL_SECONDS,
    REFRESH_INTERVAL_SECONDS,
    allowed_origins,
    load_explainable_ai_url,
    load_model_monitor_paths,
    load_paths,
    load_soar_engine_url,
    load_ueba_paths,
)
from .data_store import DataStore
from .live_notifier import LiveNotifier
from .model_monitor_reader import ModelMonitorReader
from .routers import alerts, attackers, explain, health, incidents, mitre, model_monitoring, network, soar, stats, ueba, websocket
from .ueba_reader import UEBAReader

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-8s %(name)s: %(message)s")
logger = logging.getLogger("dashboard.main")


async def _live_update_loop(app: FastAPI) -> None:
    store: DataStore = app.state.store
    notifier: LiveNotifier = app.state.notifier
    while True:
        interval = DEMO_TICK_INTERVAL_SECONDS if store.is_demo else REFRESH_INTERVAL_SECONDS
        await asyncio.sleep(interval)
        try:
            new_detections = [store.inject_demo_tick()] if store.is_demo else store.refresh()
            for detection in new_detections:
                await notifier.publish({"type": "new_alert", "data": store.enrich(detection)})
        except Exception:
            logger.exception("live update loop iteration failed — continuing")


@asynccontextmanager
async def lifespan(app: FastAPI):
    warn_if_unauthenticated()
    app.state.store = DataStore(load_paths())
    logger.info("data store ready — demo mode: %s", app.state.store.is_demo)
    mm_paths = load_model_monitor_paths()
    app.state.model_monitor_reader = ModelMonitorReader(mm_paths.registry_db, mm_paths.metrics_db)
    app.state.ueba_reader = UEBAReader(load_ueba_paths().db)
    # A real SHAP explanation plus an optional live Claude call can
    # genuinely take a few seconds -- see explainable-ai's own README on
    # why this is on-demand compute, not a cached read -- so this timeout
    # is deliberately longer than a typical proxied call.
    app.state.explain_client = httpx.Client(base_url=load_explainable_ai_url(), timeout=30.0)
    # Guards the explain_client above -- see app/circuit_breaker.py and
    # app/routers/explain.py's own docstring on why a proxy to an
    # on-demand-compute backend needs one: without it, every request
    # during an explainable-ai outage pays the full 30s timeout
    # individually, which can exhaust this process's sync-route thread
    # pool under real load. 5 consecutive failures opens the circuit;
    # 20s (well under a typical container restart) before the next
    # caller gets to probe it again.
    app.state.explain_circuit_breaker = CircuitBreaker("explainable-ai", failure_threshold=5, recovery_timeout=20.0)
    # soar-engine's own routes are all fast, synchronous store/engine
    # operations (no SHAP/LLM compute in the request path the way
    # explain_client's timeout accounts for) -- a shorter timeout so a
    # genuinely unreachable soar-engine fails fast instead of holding a
    # dashboard request open for 30s.
    # soar-engine now requires its own bearer token on every route except
    # /health (see that service's own auth.py, added in the previous
    # phase) -- attached here as a *default* header on the shared client
    # so every existing call site in routers/soar.py authenticates
    # automatically, without that router (or the browser, which never
    # sees this value) needing to know a token exists at all. Same
    # opt-in-when-unset degrade as everywhere else in this project: no
    # env var set here means no Authorization header sent, which matches
    # soar-engine's own "unset token = no enforcement" default, so an
    # unconfigured local dev stack keeps working unchanged. The moment an
    # operator sets AISOC_SOAR_ENGINE_TOKEN on soar-engine's side, the
    # identical value must be set here too (see docker-compose.yml) or
    # every proxied call starts failing with a real 401.
    soar_headers = {}
    soar_token = os.environ.get("AISOC_SOAR_ENGINE_TOKEN")
    if soar_token:
        soar_headers["Authorization"] = f"Bearer {soar_token}"
    app.state.soar_client = httpx.Client(base_url=load_soar_engine_url(), timeout=15.0, headers=soar_headers)
    app.state.notifier = LiveNotifier(os.environ.get("AISOC_REDIS_URL"))
    await app.state.notifier.start()
    task = asyncio.create_task(_live_update_loop(app))
    yield
    task.cancel()
    app.state.explain_client.close()
    app.state.soar_client.close()
    await app.state.notifier.stop()


app = FastAPI(title="AI-SOC Dashboard API", version="1.0.0", lifespan=lifespan)

# Same-origin in production (the edge nginx serves both the SPA and this
# API — see docker/nginx/nginx.conf), so CORS isn't in the request path
# there at all; this only matters for local dev (Vite's dashboard on
# :5173, this API on :8000) or a deployment that deliberately serves the
# SPA from a different origin than the API, which AISOC_CORS_ORIGINS
# supports without changing the code. allow_credentials is only meaningful
# once this API has a cookie-based session (it doesn't today — auth is a
# bearer token, never a cookie), kept False so a future misconfiguration
# to AISOC_CORS_ORIGINS=* can't combine with credentialed access.
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins(),
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Every router below serves real SOC data (alert content, host/process
# names, MITRE mappings, network topology) and is gated behind
# require_bearer_token — a no-op when AISOC_API_TOKEN is unset (see
# app/auth.py), enforced when it's set. websocket.router is deliberately
# NOT included here: /ws/live checks the token itself (query param, since
# browsers can't set a WebSocket Authorization header) so it can close
# the connection with a clear policy-violation code instead of the
# HTTPException this dependency raises for plain HTTP routes.
_auth = [Depends(require_bearer_token)]
app.include_router(alerts.router, dependencies=_auth)
app.include_router(stats.router, dependencies=_auth)
app.include_router(mitre.router, dependencies=_auth)
app.include_router(network.router, dependencies=_auth)
app.include_router(attackers.router, dependencies=_auth)
app.include_router(incidents.router, dependencies=_auth)
app.include_router(health.router, dependencies=_auth)
app.include_router(model_monitoring.router, dependencies=_auth)
app.include_router(ueba.router, dependencies=_auth)
app.include_router(explain.router, dependencies=_auth)
app.include_router(soar.router, dependencies=_auth)
app.include_router(websocket.router)


@app.get("/api/ping")
def ping() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/healthz")
def healthz() -> dict[str, str]:
    """Unauthenticated liveness probe for container orchestration.

    Deliberately separate from /api/system/health (which is now
    authenticated): that endpoint reports per-engine status detail — real
    reconnaissance value for an attacker — while this one only confirms
    the process is up, matching what Docker's HEALTHCHECK actually needs.
    """
    return {"status": "ok"}
