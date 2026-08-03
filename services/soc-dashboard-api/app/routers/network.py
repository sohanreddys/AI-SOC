from __future__ import annotations

from fastapi import APIRouter, Depends

from ..data_store import DataStore
from ..deps import get_store
from ..schemas import NetworkGraph

router = APIRouter(prefix="/api/network", tags=["network"])


@router.get("/graph", response_model=NetworkGraph)
def graph(store: DataStore = Depends(get_store)) -> NetworkGraph:
    return store.network_graph()
