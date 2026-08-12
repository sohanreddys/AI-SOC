"""API response models. Kept deliberately close to Phase 4's `Detection`
shape (the dashboard's primary data source) rather than inventing a new
vocabulary — a field renamed here for no reason would be one more thing to
keep in sync with the pipeline that actually produces the data.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel


class MitreTechnique(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str
    confidence: str


class Evidence(BaseModel):
    event_id: str
    timestamp: str
    summary: str


class Alert(BaseModel):
    id: str
    timestamp: str
    host: str
    user: str | None = None
    process: dict[str, Any] | None = None
    category: str
    engine: str
    rule_id: str
    title: str
    description: str
    severity: str
    risk_score: int
    mitre_mapping: list[MitreTechnique] = []
    evidence: list[Evidence] = []
    false_positive_probability: float | None = None
    ai_summary: str | None = None


class AlertListResponse(BaseModel):
    items: list[Alert]
    total: int
    limit: int
    offset: int


class OverviewStats(BaseModel):
    total_alerts: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    avg_risk_score: float
    overall_risk_score: int
    active_hosts: int
    is_demo_data: bool
    last_updated: str | None


class TimeseriesPoint(BaseModel):
    bucket: str
    count: int
    avg_risk: float


class CategoryCount(BaseModel):
    category: str
    count: int


class SeverityCount(BaseModel):
    severity: str
    count: int


class MitreHeatmapCell(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str
    count: int


class TopAttacker(BaseModel):
    host: str
    alert_count: int
    max_risk_score: int
    categories: list[str]
    last_seen: str


class NetworkNode(BaseModel):
    id: str
    label: str
    type: str  # "host" | "remote"
    risk: int


class NetworkEdge(BaseModel):
    source: str
    target: str
    weight: int
    suspicious: bool


class NetworkGraph(BaseModel):
    nodes: list[NetworkNode]
    edges: list[NetworkEdge]


class IncidentClusterSummary(BaseModel):
    cluster_id: str
    host: str
    start_time: str
    end_time: str
    categories: list[str]
    max_severity: str
    max_risk_score: int
    detection_count: int
    alert_ids: list[str]


class ServiceHealth(BaseModel):
    service: str
    status: str  # "healthy" | "stale" | "unknown"
    last_event_at: str | None
    events_last_hour: int


class SystemHealthResponse(BaseModel):
    services: list[ServiceHealth]
    is_demo_data: bool


class ModelVersionInfo(BaseModel):
    model_name: str
    version: int
    artifact_path: str
    stage: str
    training_metrics: dict[str, float]
    canary_traffic_pct: float
    registered_at: float
    promoted_at: float | None


class MetricSnapshotInfo(BaseModel):
    window_start: float
    window_end: float
    n_samples: int
    precision: float
    recall: float
    f1: float
    roc_auc: float | None
    false_positive_rate: float
    false_negative_rate: float
    computed_at: float
    avg_latency_ms: float | None


class DriftReportInfo(BaseModel):
    drift_type: str
    score: float
    threshold: float
    is_drifting: bool
    detail: dict[str, Any]
    computed_at: float


class ConfidenceDistributionInfo(BaseModel):
    n_samples: int
    bin_edges: list[float]
    bin_counts: list[int]
    mean: float


class RiskFactorInfo(BaseModel):
    name: str
    points: float
    description: str


class UEBAFindingInfo(BaseModel):
    category: str
    entity_type: str
    entity_id: str
    title: str
    description: str
    severity_points: float
    evidence: dict[str, Any]
    detected_at: float


class EntityRiskInfo(BaseModel):
    entity_type: str
    entity_id: str
    total_score: float
    isolation_forest_score: float | None
    scored_at: float


class EntityScoreInfo(BaseModel):
    entity_type: str
    entity_id: str
    total_score: float
    isolation_forest_score: float | None
    z_scores: dict[str, float]
    factors: list[RiskFactorInfo]
    scored_at: float


class UEBAGraphNode(BaseModel):
    id: str
    entity_type: str
    entity_id: str
    total_score: float
    isolation_forest_score: float | None


class UEBAGraphEdge(BaseModel):
    source: str
    target: str
    weight: int
    last_seen: float


class UEBAEntityGraph(BaseModel):
    nodes: list[UEBAGraphNode]
    edges: list[UEBAGraphEdge]
