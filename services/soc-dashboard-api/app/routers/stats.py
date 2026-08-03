from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from ..data_store import DataStore
from ..deps import get_store
from ..schemas import CategoryCount, OverviewStats, SeverityCount, TimeseriesPoint

router = APIRouter(prefix="/api/stats", tags=["stats"])


@router.get("/overview", response_model=OverviewStats)
def overview(store: DataStore = Depends(get_store)) -> OverviewStats:
    return store.overview_stats()


@router.get("/timeseries", response_model=list[TimeseriesPoint])
def timeseries(
    hours: int = Query(48, ge=1, le=24 * 30),
    bucket_minutes: int = Query(60, ge=5, le=1440),
    store: DataStore = Depends(get_store),
) -> list[TimeseriesPoint]:
    return store.timeseries(hours=hours, bucket_minutes=bucket_minutes)


@router.get("/severity", response_model=list[SeverityCount])
def severity(store: DataStore = Depends(get_store)) -> list[SeverityCount]:
    return store.severity_counts()


@router.get("/category", response_model=list[CategoryCount])
def category(store: DataStore = Depends(get_store)) -> list[CategoryCount]:
    return store.category_counts()
