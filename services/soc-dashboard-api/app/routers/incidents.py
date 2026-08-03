from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from ..data_store import DataStore
from ..deps import get_store
from ..schemas import IncidentClusterSummary

router = APIRouter(prefix="/api/incidents", tags=["incidents"])


@router.get("/timeline", response_model=list[IncidentClusterSummary])
def timeline(
    window_seconds: float = Query(3600.0, ge=60, le=86400),
    store: DataStore = Depends(get_store),
) -> list[IncidentClusterSummary]:
    return store.incident_timeline(window_seconds=window_seconds)
