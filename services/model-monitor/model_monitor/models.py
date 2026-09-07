"""Core types every other module in this service builds on.

Design decision — `model_name` is a free-text key, not an enum tied to
`ai-engine`'s three current models (`log_classifier`, `threat_classifier`,
`anomaly_detector`): this service's job is monitoring *any* classifier
AI-SOC deploys, today's three or a future fourth. Nothing here imports
`ai-engine`'s model classes — see `retraining.py`'s docstring on the one
place a real, disclosed integration point to `ai-engine`'s training
pipeline exists, and why it's a callback, not an import.

Design decision — `PredictionRecord.true_label` is optional and usually
absent at write time: a prediction is logged the moment a model scores
an event, long before any analyst confirms or overturns it (if ever).
Metrics that need ground truth (precision/recall/F1/ROC-AUC/FPR/FNR)
only run over the subset of records a label has since been attached to
via `MonitoringService.record_ground_truth()` — see `pipeline.py`.
Treating "no label yet" as a wrong guess (e.g. defaulting to "benign")
would silently corrupt every metric computed from these records.
"""

from __future__ import annotations

import enum
import time
from dataclasses import dataclass, field
from typing import Any


class DeploymentStage(str, enum.Enum):
    STAGING = "staging"        # registered, not receiving any live traffic
    SHADOW = "shadow"          # scores every request in parallel; predictions logged, never served
    CANARY = "canary"          # serves a configurable percentage of live traffic
    PRODUCTION = "production"  # serves all traffic not routed to a canary
    ARCHIVED = "archived"      # retired -- kept for history/rollback, never receives traffic


class DriftType(str, enum.Enum):
    DATA = "data"            # input feature distribution shift vs. the training-time reference
    CONCEPT = "concept"      # the feature -> label relationship shift (measured via rolling performance decay)
    PREDICTION = "prediction"  # output/confidence distribution shift vs. the training-time reference


@dataclass(frozen=True, slots=True)
class ModelVersion:
    model_name: str
    version: int
    artifact_path: str
    stage: DeploymentStage
    #: Metrics computed on the held-out set at training time -- the
    #: baseline every later `MetricSnapshot` is judged against.
    training_metrics: dict[str, float] = field(default_factory=dict)
    #: Only meaningful when stage == CANARY: fraction of live traffic
    #: (0.0-1.0) this version receives; the remainder goes to whichever
    #: version is PRODUCTION. See deployment.py's CanaryRouter.
    canary_traffic_pct: float = 0.0
    registered_at: float = field(default_factory=time.time)
    promoted_at: float | None = None

    @property
    def key(self) -> tuple[str, int]:
        return (self.model_name, self.version)


@dataclass(slots=True)
class PredictionRecord:
    model_name: str
    version: int
    prediction_id: str
    predicted_label: str
    confidence: float
    stage: DeploymentStage
    #: The exact feature values this prediction was made from -- the
    #: raw material data-drift detection compares against the
    #: training-time reference distribution (see drift.py).
    features: dict[str, float] = field(default_factory=dict)
    true_label: str | None = None
    timestamp: float = field(default_factory=time.time)
    labeled_at: float | None = None
    #: Wall-clock inference time for this single prediction, in
    #: milliseconds -- captured at the same call site as `confidence`
    #: (the scoring path already knows both the instant it starts and
    #: the instant it has an answer), not reconstructed after the fact.
    #: Optional because not every caller measures it, and an absent
    #: latency should read as "not measured," not "instant." Placed
    #: last, not next to `confidence` where it conceptually belongs, so
    #: every existing positional `PredictionRecord(...)` call site (two
    #: in this module's own tests) keeps working unchanged -- this is a
    #: pure addition, not a reordering.
    latency_ms: float | None = None


@dataclass(slots=True)
class MetricSnapshot:
    model_name: str
    version: int
    window_start: float
    window_end: float
    n_samples: int
    precision: float
    recall: float
    f1: float
    roc_auc: float | None  # None when the window has <2 classes represented -- ROC-AUC is undefined, not zero
    false_positive_rate: float
    false_negative_rate: float
    computed_at: float = field(default_factory=time.time)


@dataclass(slots=True)
class DriftReport:
    model_name: str
    version: int
    drift_type: DriftType
    score: float
    threshold: float
    is_drifting: bool
    detail: dict[str, Any] = field(default_factory=dict)
    computed_at: float = field(default_factory=time.time)
