from __future__ import annotations

import time

from fastapi import APIRouter, Depends, Query

from ..deps import get_ueba_reader
from ..schemas import EntityRiskInfo, EntityScoreInfo, UEBAEntityGraph, UEBAFindingInfo
from ..ueba_reader import UEBAReader

router = APIRouter(prefix="/api/ueba", tags=["ueba"])


@router.get("/graph", response_model=UEBAEntityGraph)
def entity_graph(
    window_hours: float = Query(168.0, ge=1.0, le=24 * 90.0),
    limit: int = Query(300, ge=1, le=2000),
    reader: UEBAReader = Depends(get_ueba_reader),
) -> UEBAEntityGraph:
    since = time.time() - window_hours * 3600.0
    return UEBAEntityGraph(**reader.entity_graph(since, limit))


@router.get("/entities", response_model=list[EntityRiskInfo])
def top_risk_entities(
    entity_type: str | None = Query(None),
    limit: int = Query(20, ge=1, le=200),
    reader: UEBAReader = Depends(get_ueba_reader),
) -> list[EntityRiskInfo]:
    return [EntityRiskInfo(**row) for row in reader.top_risk_entities(entity_type, limit)]


@router.get("/entities/{entity_type}/{entity_id}/scores", response_model=list[EntityScoreInfo])
def entity_score_history(
    entity_type: str,
    entity_id: str,
    limit: int = Query(100, ge=1, le=1000),
    reader: UEBAReader = Depends(get_ueba_reader),
) -> list[EntityScoreInfo]:
    return [EntityScoreInfo(**row) for row in reader.entity_score_history(entity_type, entity_id, limit)]


@router.get("/findings", response_model=list[UEBAFindingInfo])
def recent_findings(
    entity_type: str | None = Query(None),
    entity_id: str | None = Query(None),
    category: str | None = Query(None),
    limit: int = Query(100, ge=1, le=1000),
    reader: UEBAReader = Depends(get_ueba_reader),
) -> list[UEBAFindingInfo]:
    return [UEBAFindingInfo(**row) for row in reader.recent_findings(entity_type, entity_id, category, limit)]
