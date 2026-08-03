"""ShadowRouter and CanaryRouter — deciding which model version(s)
handle a given request, and whether a version's output actually gets
served or only observed.

Design decision — shadow scoring never influences what's returned to
the caller, structurally, not by convention: `ShadowRouter.route()`
returns the PRODUCTION version's prediction as the *served* result
unconditionally, and separately invokes every registered shadow
version's `score_fn` purely to log a `PredictionRecord` tagged
`stage=SHADOW`. A bug in a shadow candidate (a crash, a nonsensical
score) can never affect what a live detection pipeline actually
receives -- that's the entire point of shadow deployment as a
pre-production validation step, and it has to be true even when the
shadow model is actively broken, not just in the happy path. Shadow
scoring failures are caught and logged, never propagated.

Design decision — canary routing is real random assignment per
request, not sticky-by-entity: `CanaryRouter.route()` draws a fresh
`random.random()` for each call and compares it against the canary
version's `canary_traffic_pct`. This means the same host/event could in
principle be scored by different versions across two separate calls --
an accepted tradeoff for keeping the routing logic simple and
statistically unbiased (sticky-by-entity routing would need a stable
hash and a consistent-hashing ring, real complexity this project's
current scale doesn't yet justify -- named, honest follow-up, not
implemented here).
"""

from __future__ import annotations

import logging
import random
import time
import uuid
from dataclasses import dataclass
from typing import Callable

from .models import DeploymentStage, ModelVersion, PredictionRecord
from .registry import ModelRegistry

logger = logging.getLogger("model_monitor.deployment")

#: A version's scoring function: takes feature dict, returns (predicted_label, confidence).
ScoreFn = Callable[[dict[str, float]], tuple[str, float]]


@dataclass(slots=True)
class RoutedPrediction:
    served: PredictionRecord
    shadow_predictions: list[PredictionRecord]


class ShadowRouter:
    def __init__(self, registry: ModelRegistry, model_name: str, score_fns: dict[int, ScoreFn]) -> None:
        """`score_fns` maps version -> a callable that actually runs
        that version's model. This router doesn't load model artifacts
        itself (loading a `.joblib` file is `ai-engine`'s job, via
        whatever classifier class's own `.load()` -- see
        `LogClassifier.load()`/`ThreatClassifier.load()`/`AnomalyDetector.load()`);
        it only decides *which* loaded versions get called and how
        their outputs are labeled.
        """
        self.registry = registry
        self.model_name = model_name
        self.score_fns = score_fns

    def route(self, features: dict[str, float]) -> RoutedPrediction:
        production = self.registry.get_production_version(self.model_name)
        if production is None:
            raise RuntimeError(f"no PRODUCTION version registered for {self.model_name}")

        served = self._score(production, features, DeploymentStage.PRODUCTION)

        shadow_versions = self.registry.get_stage_versions(self.model_name, DeploymentStage.SHADOW)
        shadow_predictions: list[PredictionRecord] = []
        for version in shadow_versions:
            try:
                shadow_predictions.append(self._score(version, features, DeploymentStage.SHADOW))
            except Exception:
                # See this module's docstring -- a broken shadow
                # candidate must never affect the served result.
                logger.exception("shadow scoring failed for %s v%d", self.model_name, version.version)

        return RoutedPrediction(served=served, shadow_predictions=shadow_predictions)

    def _score(self, version: ModelVersion, features: dict[str, float], stage: DeploymentStage) -> PredictionRecord:
        score_fn = self.score_fns.get(version.version)
        if score_fn is None:
            raise KeyError(f"no score_fn registered for {self.model_name} v{version.version}")
        label, confidence = score_fn(features)
        return PredictionRecord(
            model_name=self.model_name, version=version.version, prediction_id=str(uuid.uuid4()),
            predicted_label=label, confidence=confidence, stage=stage, features=features,
        )


class CanaryRouter:
    def __init__(
        self, registry: ModelRegistry, model_name: str, score_fns: dict[int, ScoreFn], rng: random.Random | None = None
    ) -> None:
        self.registry = registry
        self.model_name = model_name
        self.score_fns = score_fns
        self._rng = rng or random.Random()

    def route(self, features: dict[str, float]) -> PredictionRecord:
        """Draws one random number; if it falls under a canary
        version's `canary_traffic_pct`, that canary serves this
        request. Otherwise (the common case, since canary percentages
        are normally small) the PRODUCTION version serves it. Multiple
        canaries split their combined percentage in registration order
        -- the first canary whose cumulative share the draw falls
        under wins.
        """
        production = self.registry.get_production_version(self.model_name)
        if production is None:
            raise RuntimeError(f"no PRODUCTION version registered for {self.model_name}")

        canaries = self.registry.get_stage_versions(self.model_name, DeploymentStage.CANARY)
        draw = self._rng.random()
        cumulative = 0.0
        for canary in canaries:
            cumulative += canary.canary_traffic_pct
            if draw < cumulative:
                return self._score(canary, features, DeploymentStage.CANARY)

        return self._score(production, features, DeploymentStage.PRODUCTION)

    def _score(self, version: ModelVersion, features: dict[str, float], stage: DeploymentStage) -> PredictionRecord:
        score_fn = self.score_fns.get(version.version)
        if score_fn is None:
            raise KeyError(f"no score_fn registered for {self.model_name} v{version.version}")
        label, confidence = score_fn(features)
        return PredictionRecord(
            model_name=self.model_name, version=version.version, prediction_id=str(uuid.uuid4()),
            predicted_label=label, confidence=confidence, stage=stage, features=features,
        )
