from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from ..data_store import DataStore
from ..deps import get_store
from ..schemas import TopAttacker

router = APIRouter(prefix="/api/attackers", tags=["attackers"])


@router.get("/top", response_model=list[TopAttacker])
def top(limit: int = Query(10, ge=1, le=50), store: DataStore = Depends(get_store)) -> list[TopAttacker]:
    return store.top_attackers(limit=limit)
