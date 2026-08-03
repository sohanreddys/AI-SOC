"""RetrainingTriggerEngine — evaluates a fixed, documented set of
retraining conditions and calls a caller-supplied hook when any fire.

Design decision — four independent rules, not one combined score: a
model can fail for genuinely different reasons (its own accuracy simply
degraded; the *input* it's seeing has shifted even though it's still
"accurate" on it so far; the *feature-label relationship* it learned no
longer holds; its *output* distribution has moved). Collapsing these
into one number would lose exactly the information an operator needs to
decide *what kind* of retraining response is appropriate (more data of
the same shape vs. entirely new labels vs. a different feature set) --
`RetrainingDecision.reasons` names each rule that actually fired, not
just "something's wrong."

Design decision — `on_trigger` is a callback, not a call into
`ai-engine.training.train_all()` directly: that function's real
signature (`train_all(events, detections, output_dir)`) needs a fresh
in-memory batch of events/detections this service has no access to
without duplicating `ai-engine`'s own data-loading logic -- the same
"real interface, honestly disclosed integration point" pattern already
used for `kafka-streaming-layer`'s `ai_stage`/`alert_stage` hooks (see
those modules' own docstrings for the identical reasoning). Wiring the
real call means the hook's implementation loads fresh
events/detections (from `logs/normalized/`, `logs/detections/`, or a
future `feature-store` export) and calls `train_all()` itself -- a
small, mechanical addition once that data-loading code exists, not a
different integration shape than what's here.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Callable

from .models import DriftReport, MetricSnapshot

logger = logging.getLogger("model_monitor.retraining")


@dataclass(slots=True)
class RetrainingDecision:
    model_name: str
    version: int
    triggered: bool
    reasons: list[str] = field(default_factory=list)
    evaluated_at: float = field(default_factory=time.time)


class RetrainingTriggerEngine:
    def __init__(
        self,
        min_f1: float = 0.6,
        min_precision: float = 0.5,
        min_recall: float = 0.5,
        on_trigger: Callable[[str, int, list[str]], None] | None = None,
    ) -> None:
        self.min_f1 = min_f1
        self.min_precision = min_precision
        self.min_recall = min_recall
        self.on_trigger = on_trigger

    def evaluate(
        self,
        model_name: str,
        version: int,
        latest_metrics: MetricSnapshot | None,
        drift_reports: list[DriftReport],
    ) -> RetrainingDecision:
        reasons: list[str] = []

        if latest_metrics is not None:
            if latest_metrics.f1 < self.min_f1:
                reasons.append(f"F1 {latest_metrics.f1:.3f} below minimum {self.min_f1:.3f}")
            if latest_metrics.precision < self.min_precision:
                reasons.append(f"precision {latest_metrics.precision:.3f} below minimum {self.min_precision:.3f}")
            if latest_metrics.recall < self.min_recall:
                reasons.append(f"recall {latest_metrics.recall:.3f} below minimum {self.min_recall:.3f}")

        for report in drift_reports:
            if report.is_drifting:
                reasons.append(
                    f"{report.drift_type.value} drift detected (score={report.score:.3f}, "
                    f"threshold={report.threshold:.3f})"
                )

        decision = RetrainingDecision(model_name=model_name, version=version, triggered=bool(reasons), reasons=reasons)

        if decision.triggered:
            logger.warning("retraining triggered for %s v%d: %s", model_name, version, "; ".join(reasons))
            if self.on_trigger is not None:
                self.on_trigger(model_name, version, reasons)
            else:
                logger.info("no on_trigger hook wired -- retraining decision logged but not acted on")

        return decision
