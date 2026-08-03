from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query

from ..data_store import DataStore
from ..deps import get_store
from ..schemas import Alert, AlertListResponse

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


@router.get("", response_model=AlertListResponse)
def list_alerts(
    severity: str | None = Query(None, description="Filter by severity: info|low|medium|high|critical"),
    category: str | None = Query(None, description="Filter by threat category"),
    host: str | None = Query(None, description="Filter by host"),
    search: str | None = Query(None, description="Free-text search over title/description/host"),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    store: DataStore = Depends(get_store),
) -> AlertListResponse:
    items, total = store.list_alerts(
        severity=severity, category=category, host=host, search=search, limit=limit, offset=offset
    )
    return AlertListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get("/{alert_id}", response_model=Alert)
def get_alert(alert_id: str, store: DataStore = Depends(get_store)) -> Alert:
    alert = store.get_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"no alert with id '{alert_id}'")
    return alert
