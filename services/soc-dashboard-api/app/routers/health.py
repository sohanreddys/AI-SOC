from __future__ import annotations

from fastapi import APIRouter, Depends

from ..data_store import DataStore
from ..deps import get_store
from ..schemas import SystemHealthResponse

router = APIRouter(prefix="/api/system", tags=["system"])


@router.get("/health", response_model=SystemHealthResponse)
def health(store: DataStore = Depends(get_store)) -> SystemHealthResponse:
    return store.system_health()
