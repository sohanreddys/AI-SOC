"""Thin HTTP proxy to `explainable-ai`'s `GET /explain/{detection_id}` —
the pattern `explainable_ai/main.py`'s own module docstring describes:
generating an explanation is real-time compute (SHAP + an optional LLM
call), not something this API can read off a shared volume the way it
reads `model-monitor`'s SQLite stores, so this route forwards the request
instead. The response body is passed through as-is on success rather
than mirrored into a Pydantic schema here — `AlertExplanation.to_dict()`
on the other side already defines the real shape; duplicating it into a
second, independently-maintained schema is exactly the kind of drift
risk this project avoids everywhere else.

Design decision — a short retry loop plus a circuit breaker, not just a
bare `client.get()`: `docker-compose.yml`'s own comment on this route
already documents that a request arriving before explainable-ai has
finished starting up is expected to degrade to a 503, not fail the
whole dashboard API's startup — the gap that left open is that nothing
ever bridged that window with a retry, so *every* transient blip (a
container mid-restart, one slow LLM call) surfaced immediately. Two
retries with a short fixed backoff covers that without turning a
genuinely-down backend into a multi-second hang; the circuit breaker
(see `app/circuit_breaker.py`) then protects this process's own thread
pool once failures repeat, by rejecting further calls immediately
instead of letting every request pay the full client timeout.

Design decision — every client-facing error detail is a fixed, generic
string; the real exception/response body only ever goes to the
structured log. An upstream 5xx body is not a contract this API
controls (explainable-ai could be running behind a debug-mode ASGI
server, a language-runtime error page, anything) — passing it through
verbatim risks leaking an internal stack trace to whoever's looking at
the dashboard. The one exception is a structured 4xx `{"detail": ...}"`
explainable-ai deliberately returns (e.g. its own 404) -- that's this
service's own documented, safe error contract, not leaked internals.
"""

from __future__ import annotations

import logging
import time

import httpx
from fastapi import APIRouter, Depends, HTTPException

from ..circuit_breaker import CircuitBreaker, CircuitOpenError
from ..deps import get_explain_circuit_breaker, get_explain_client

logger = logging.getLogger("dashboard.explain")

router = APIRouter(prefix="/api/explain", tags=["explain"])

_MAX_ATTEMPTS = 3  # one initial attempt + two retries
_RETRY_BACKOFF_SECONDS = (0.25, 0.75)
_GENERIC_UNREACHABLE_DETAIL = "explainable-ai service is currently unavailable — please try again shortly"
_GENERIC_UPSTREAM_ERROR_DETAIL = "explainable-ai service returned an unexpected error"


def _fetch_with_retries(client: httpx.Client, detection_id: str) -> httpx.Response:
    """Attempts the upstream call up to `_MAX_ATTEMPTS` times, retrying
    only on `httpx.RequestError` (connection failures, timeouts — the
    transient, retry-worthy failures) and never on a response that came
    back with a real status code, which is a definitive answer, not a
    transport failure."""
    last_error: httpx.RequestError | None = None
    for attempt in range(1, _MAX_ATTEMPTS + 1):
        try:
            return client.get(f"/explain/{detection_id}")
        except httpx.RequestError as exc:
            last_error = exc
            logger.warning(
                "explain proxy attempt %d/%d failed for detection_id=%s: %s",
                attempt, _MAX_ATTEMPTS, detection_id, type(exc).__name__,
            )
            if attempt < _MAX_ATTEMPTS:
                time.sleep(_RETRY_BACKOFF_SECONDS[attempt - 1])
    assert last_error is not None
    raise last_error


@router.get("/{detection_id}")
def explain(
    detection_id: str,
    client: httpx.Client = Depends(get_explain_client),
    breaker: CircuitBreaker = Depends(get_explain_circuit_breaker),
) -> dict:
    try:
        breaker.before_call()
    except CircuitOpenError as exc:
        logger.warning(
            "explain proxy short-circuited for detection_id=%s: circuit open, retry_after=%.1fs",
            detection_id, exc.retry_after_seconds,
        )
        raise HTTPException(status_code=503, detail=_GENERIC_UNREACHABLE_DETAIL) from exc

    try:
        response = _fetch_with_retries(client, detection_id)
    except httpx.RequestError as exc:
        breaker.record_failure()
        logger.error(
            "explain proxy exhausted retries for detection_id=%s: %s", detection_id, type(exc).__name__, exc_info=True,
        )
        raise HTTPException(status_code=503, detail=_GENERIC_UNREACHABLE_DETAIL) from exc

    if response.status_code == 404:
        breaker.record_success()  # a clean 404 is explainable-ai working correctly, not a failure
        raise HTTPException(status_code=404, detail=f"no detection found with id {detection_id!r}")

    if response.status_code != 200:
        breaker.record_failure()
        logger.error(
            "explain proxy got upstream status %d for detection_id=%s, body=%r",
            response.status_code, detection_id, response.text[:2000],
        )
        detail = _safe_upstream_detail(response)
        raise HTTPException(status_code=response.status_code, detail=detail)

    breaker.record_success()
    return response.json()


def _safe_upstream_detail(response: httpx.Response) -> str:
    """Only ever forwards explainable-ai's own structured `{"detail":
    ...}` error contract for 4xx responses -- everything else (a bare
    5xx, an unparseable body, an unexpected framework error page) is
    replaced with a fixed generic message so a misbehaving upstream can
    never leak internals through this proxy."""
    if 400 <= response.status_code < 500:
        try:
            body = response.json()
        except ValueError:
            return _GENERIC_UPSTREAM_ERROR_DETAIL
        detail = body.get("detail") if isinstance(body, dict) else None
        if isinstance(detail, str):
            return detail
    return _GENERIC_UPSTREAM_ERROR_DETAIL
