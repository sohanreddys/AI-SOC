"""Thin HTTP proxy to `explainable-ai`'s `GET /explain/{detection_id}` —
the pattern `explainable_ai/main.py`'s own module docstring describes:
generating an explanation is real-time compute (SHAP + an optional LLM
call), not something this API can read off a shared volume the way it
reads `model-monitor`'s SQLite stores, so this route forwards the request
instead. The response body is passed through as-is rather than mirrored
into a Pydantic schema here — `AlertExplanation.to_dict()` on the other
side already defines the real shape; duplicating it into a second,
independently-maintained schema is exactly the kind of drift risk this
project avoids everywhere else.
"""

from __future__ import annotations

import httpx
from fastapi import APIRouter, Depends, HTTPException

from ..deps import get_explain_client

router = APIRouter(prefix="/api/explain", tags=["explain"])


@router.get("/{detection_id}")
def explain(detection_id: str, client: httpx.Client = Depends(get_explain_client)) -> dict:
    try:
        response = client.get(f"/explain/{detection_id}")
    except httpx.RequestError as exc:
        raise HTTPException(
            status_code=503, detail=f"explainable-ai service unreachable: {exc}"
        ) from exc

    if response.status_code == 404:
        raise HTTPException(status_code=404, detail=f"no detection found with id {detection_id!r}")
    if response.status_code != 200:
        raise HTTPException(status_code=response.status_code, detail=response.text)

    return response.json()
