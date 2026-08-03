from __future__ import annotations

import time

from fastapi import APIRouter, Depends, Query

from ..deps import get_model_monitor_reader
from ..model_monitor_reader import ModelMonitorReader
from ..schemas import ConfidenceDistributionInfo, DriftReportInfo, MetricSnapshotInfo, ModelVersionInfo

router = APIRouter(prefix="/api/model-monitoring", tags=["model-monitoring"])


@router.get("/models", response_model=list[str])
def list_models(reader: ModelMonitorReader = Depends(get_model_monitor_reader)) -> list[str]:
    return reader.list_models()


@router.get("/models/{model_name}/versions", response_model=list[ModelVersionInfo])
def list_versions(
    model_name: str, reader: ModelMonitorReader = Depends(get_model_monitor_reader)
) -> list[ModelVersionInfo]:
    return [ModelVersionInfo(**v) for v in reader.list_versions(model_name)]


@router.get("/models/{model_name}/versions/{version}/metrics", response_model=list[MetricSnapshotInfo])
def metrics_history(
    model_name: str,
    version: int,
    limit: int = Query(50, ge=1, le=500),
    reader: ModelMonitorReader = Depends(get_model_monitor_reader),
) -> list[MetricSnapshotInfo]:
    return [MetricSnapshotInfo(**m) for m in reader.get_metrics_history(model_name, version, limit)]


@router.get("/models/{model_name}/versions/{version}/drift", response_model=list[DriftReportInfo])
def latest_drift(
    model_name: str, version: int, reader: ModelMonitorReader = Depends(get_model_monitor_reader)
) -> list[DriftReportInfo]:
    return [DriftReportInfo(**d) for d in reader.get_latest_drift(model_name, version)]


@router.get("/models/{model_name}/versions/{version}/confidence", response_model=ConfidenceDistributionInfo)
def confidence_distribution(
    model_name: str,
    version: int,
    window_seconds: float = Query(86400.0, ge=60.0, le=30 * 86400.0),
    reader: ModelMonitorReader = Depends(get_model_monitor_reader),
) -> ConfidenceDistributionInfo:
    since = time.time() - window_seconds
    return ConfidenceDistributionInfo(**reader.get_confidence_distribution(model_name, version, since))
