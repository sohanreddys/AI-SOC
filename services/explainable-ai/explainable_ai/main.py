"""FastAPI service: `GET /explain/{detection_id}` -- the on-demand,
request/response shape this capability actually needs (compute a real
SHAP explanation and, optionally, a real LLM call, for one specific
alert an analyst just clicked into), unlike `feature-store`/
`model-monitor`'s passive SQLite-write-then-read integration -- this is
why explainable-ai runs its own service rather than writing to a shared
file another service polls. `soc-dashboard-api` proxies to this service
(see that service's `app/routers/explain.py`) so the frontend still only
talks to one API origin.

Run with: `uvicorn explainable_ai.main:app --port 8002`
"""

from __future__ import annotations

import logging

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from .config import load_settings
from .historical_comparison import OfflineFeatureStore
from .detection_lookup import find_detection_and_event
from .pipeline import ExplanationEngine

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("explainable_ai.main")

app = FastAPI(title="AI-SOC Explainable AI", version="1.0.0")


@app.exception_handler(Exception)
async def _unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Last line of defense against a stack trace reaching the client.
    `pipeline.py`'s own layers each degrade individual sections to a
    `warnings` entry rather than raising (see `_add_model_explanation`'s
    and `_add_historical_comparison`'s docstrings), and the route below
    wraps its own call in a try/except with the same generic-detail
    contract -- this handler exists purely as the backstop for whatever
    those two miss (a bug in a section neither of them guards, a
    completely unrelated framework-level error), so *no* code path in
    this service can ever return a response containing exception
    internals. The full exception, with traceback, still goes to the
    structured log -- this only controls what crosses the network.
    """
    logger.error(
        "unhandled exception for %s %s: %s", request.method, request.url.path, type(exc).__name__, exc_info=True,
    )
    return JSONResponse(status_code=500, content={"detail": "internal error while generating explanation"})


@app.on_event("startup")
def _startup() -> None:
    settings = load_settings()
    offline_store = None
    if settings.feature_store_db.exists():
        from feature_store.config import OfflineStoreSettings

        offline_store = OfflineFeatureStore(OfflineStoreSettings(sqlite_path=settings.feature_store_db))
    else:
        logger.warning(
            "feature-store database not found at %s -- historical comparison will be unavailable "
            "until feature-store has written some data there", settings.feature_store_db,
        )

    app.state.settings = settings
    app.state.engine = ExplanationEngine(models_dir=settings.models_dir, offline_store=offline_store)
    logger.info("explainable-ai ready — models_dir=%s feature_store=%s", settings.models_dir, bool(offline_store))


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/explain/{detection_id}")
def explain(detection_id: str) -> dict:
    settings = app.state.settings
    detections_path = settings.logs_dir / "detections" / "detections.jsonl"
    normalized_path = settings.logs_dir / "normalized" / "normalized_events.jsonl"

    logger.info("explain request received for detection_id=%s", detection_id)

    detection, normalized_event = find_detection_and_event(detections_path, normalized_path, detection_id)
    if detection is None:
        logger.info("no detection found for detection_id=%s", detection_id)
        raise HTTPException(status_code=404, detail=f"no detection found with id {detection_id!r}")

    # Explicit, local backstop in addition to the module-level handler
    # above: this is the one call in the whole request that can still
    # raise (every path inside ExplanationEngine.explain() that this
    # service's own code controls already degrades to a `warnings` entry
    # -- see pipeline.py) -- catching it here lets the log carry the
    # detection_id this specific request was for, which the generic
    # handler above can't know.
    try:
        explanation = app.state.engine.explain(detection, normalized_event)
    except Exception:
        logger.error("explanation generation failed for detection_id=%s", detection_id, exc_info=True)
        raise HTTPException(status_code=500, detail="internal error while generating explanation") from None

    return explanation.to_dict()
