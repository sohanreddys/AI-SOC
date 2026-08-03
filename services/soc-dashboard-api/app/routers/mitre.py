from __future__ import annotations

from fastapi import APIRouter, Depends

from ..data_store import DataStore
from ..deps import get_store
from ..schemas import MitreHeatmapCell

router = APIRouter(prefix="/api/mitre", tags=["mitre"])


@router.get("/heatmap", response_model=list[MitreHeatmapCell])
def heatmap(store: DataStore = Depends(get_store)) -> list[MitreHeatmapCell]:
    return store.mitre_heatmap()
