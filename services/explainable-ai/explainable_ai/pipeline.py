"""ExplanationEngine — the orchestrator every caller (the FastAPI route,
the CLI, tests) actually calls: `explain(detection, normalized_event)`
assembles every section `models.AlertExplanation` defines.

Design decision — rule/behavior detections and classical-model
predictions are explained as two related but independent signals, not
forced into one: `threat-detection-engine`'s rule/behavior engines are
what actually produced the alert (`detection.category`/`rule_id`), while
`ai-engine`'s `ThreatClassifier`/`LogClassifier` score the *same
underlying event* independently (see that engine's own pipeline
docstring: detections and classical-model scoring are two separate
input streams, not sequential stages). This engine explains the
detection's own reasoning (MITRE, risk, remediation, trigger) always,
and *additionally* explains what the classical model says about the
same event when a trained artifact and the original event are both
available — degrading honestly (a `warnings` entry, not a fabricated
SHAP result) when they aren't.

Design decision — the explained class is the detection's own category
when the model recognizes it, not blindly the model's own top
prediction: an analyst explaining "why did this get flagged as
persistence" wants to see what pushed the model toward *persistence*
specifically, even if persistence wasn't technically the model's single
highest-probability class. When the model's own top prediction
disagrees with the detection's category, that disagreement is itself
surfaced as a warning — real, useful information, not hidden.
"""

from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Any

from .decision_path import extract_decision_path
from .feature_importance import rank_combined
from .features import extract_event_features, to_vector
from .historical_comparison import EntityType, OfflineFeatureStore, compare_to_baseline, summarize_behavioral_deviation
from .llm_explainer import LLMExplainer, SummaryContext
from .mitre_explainer import explain_mitre_mapping
from .model_loader import ModelNotFoundError, load_model, model_available
from .models import AlertExplanation, FeatureContribution, new_explanation
from .remediation import get_remediation
from .risk_reasoning import explain_risk_score
from .shap_explainer import compute_shap_contributions

logger = logging.getLogger("explainable_ai.pipeline")

# Which classical model's label space is checked first for a match
# against the detection's own category -- ThreatClassifier's classes
# (port_scanning/persistence/etc.) map far more directly onto
# `ThreatCategory` than LogClassifier's (which classifies log-level
# severity/type, a different axis).
_MODEL_PREFERENCE = ["threat_classifier", "log_classifier"]

# Host-scoped feature-store features compared for historical/behavioral
# context, per detection category -- not every category benefits from
# the same comparison (a port-scan alert cares about network features,
# a persistence alert cares about file-write features).
_HISTORICAL_FEATURES_BY_CATEGORY: dict[str, list[str]] = {
    "persistence": ["file.persistence_path_write_count", "process.exec_count"],
    "credential_attack": ["auth.failed_login_count", "auth.attempt_count"],
    "port_scanning": ["network.distinct_remote_endpoints", "network.connection_open_count"],
    "data_exfiltration": ["network.connection_open_count", "network.distinct_remote_endpoints"],
    "privilege_escalation": ["privesc.sudo_success_count", "privesc.sudo_failure_count"],
}
_DEFAULT_HISTORICAL_FEATURES = ["host.event_count", "process.exec_count"]


class ExplanationEngine:
    def __init__(
        self,
        models_dir: str | Path,
        offline_store: "OfflineFeatureStore | None" = None,
        llm_explainer: LLMExplainer | None = None,
    ) -> None:
        self.models_dir = Path(models_dir)
        self.offline_store = offline_store
        self.llm_explainer = llm_explainer or LLMExplainer()
        self._model_cache: dict[str, Any] = {}

    def explain(self, detection: dict[str, Any], normalized_event: dict[str, Any] | None) -> AlertExplanation:
        started_at = time.monotonic()
        detection_id = detection.get("detection_id", "")
        rule_id = detection.get("rule_id", "")
        title = detection.get("title", "")
        category = detection.get("category", "")
        severity = detection.get("severity", "")
        host = detection.get("host", "")
        mitre_mapping = detection.get("mitre_mapping") or []
        evidence = detection.get("evidence") or []

        explanation = new_explanation(
            detection_id=detection_id,
            trigger_reason=f"{rule_id}: {title}" if rule_id else title,
        )

        # --- MITRE, risk, remediation: always available from the detection itself ---
        explanation.mitre_explanations = explain_mitre_mapping(mitre_mapping)
        explanation.risk_reasoning = explain_risk_score(
            total_risk_score=detection.get("risk_score", 0), severity=severity, mitre_mapping=mitre_mapping,
            engine=detection.get("engine", "rule"), evidence_count=len(evidence),
        )
        explanation.remediation = get_remediation(category)

        # --- classical-model explanation: SHAP, feature importance, decision path ---
        if normalized_event is not None:
            self._add_model_explanation(explanation, normalized_event, category, detection_id)
        else:
            explanation.warnings.append("original normalized event not found -- SHAP/feature-importance/decision-path unavailable")

        # --- historical comparison + behavioral deviation, via feature-store ---
        if self.offline_store is not None and host:
            self._add_historical_comparison(explanation, host, category)
        elif not host:
            explanation.warnings.append("detection has no host -- historical comparison unavailable")
        else:
            explanation.warnings.append("feature-store not configured -- historical comparison unavailable")

        # --- LLM (or template) analyst + executive summaries ---
        summaries = self.llm_explainer.generate(
            SummaryContext(
                detection_id=detection_id,
                trigger_reason=explanation.trigger_reason, category=category, severity=severity, host=host,
                top_features=explanation.feature_contributions[:5], historical_comparisons=explanation.historical_comparisons,
                behavioral_deviation_summary=explanation.behavioral_deviation_summary,
                mitre_explanations=explanation.mitre_explanations, risk_reasoning=explanation.risk_reasoning,
                remediation=explanation.remediation,
            )
        )
        explanation.analyst_summary = summaries.analyst_summary
        explanation.executive_summary = summaries.executive_summary
        explanation.llm_generated = summaries.llm_generated

        logger.info(
            "explanation for detection_id=%s completed in %.2fs (llm_generated=%s, warnings=%d)",
            detection_id, time.monotonic() - started_at, summaries.llm_generated, len(explanation.warnings),
        )
        return explanation

    def _add_model_explanation(
        self, explanation: AlertExplanation, normalized_event: dict[str, Any], category: str, detection_id: str,
    ) -> None:
        """Every step here (feature extraction, SHAP, decision-path) can
        raise on a malformed event or a corrupted/incompatible model
        artifact -- unlike `_add_historical_comparison`'s per-feature
        try/except, this section was previously unguarded, so any one of
        those failures propagated all the way up through `explain()` to
        `main.py`'s route with no handler. Same degrade-honestly
        contract as everywhere else in this engine: a failure here costs
        this one section of the explanation (a `warnings` entry), never
        the whole request."""
        try:
            self._compute_model_explanation(explanation, normalized_event, category)
        except Exception:
            logger.exception("model explanation failed for detection_id=%s category=%s", detection_id, category)
            explanation.warnings.append(
                "classical-model explanation failed unexpectedly -- SHAP/feature-importance/decision-path unavailable"
            )

    def _compute_model_explanation(self, explanation: AlertExplanation, normalized_event: dict[str, Any], category: str) -> None:
        loaded = self._first_available_model()
        if loaded is None:
            explanation.warnings.append("no trained model artifact available -- SHAP/feature-importance/decision-path unavailable")
            return

        features = extract_event_features(normalized_event)
        vector = to_vector(features)

        class_names = self._class_names(loaded)
        predicted_idx = self._predicted_class_index(loaded, vector)
        target_idx = predicted_idx
        if category in class_names:
            target_idx = class_names.index(category)
            if target_idx != predicted_idx:
                explanation.warnings.append(
                    f"{loaded.name}'s own top prediction ({class_names[predicted_idx]}) differs from this "
                    f"detection's category ({category}) -- explanation below is for '{category}' specifically."
                )
        else:
            explanation.warnings.append(f"{loaded.name} does not recognize category '{category}' -- explaining its own top prediction instead.")

        explanation.model_name = loaded.name
        explanation.model_confidence = self._class_confidence(loaded, vector, target_idx)

        contributions = compute_shap_contributions(loaded, vector, target_idx)
        explanation.feature_contributions = contributions

        path_result = extract_decision_path(loaded, vector, target_idx)
        explanation.decision_path = path_result.steps
        if path_result.tree_agreement_pct is not None:
            explanation.warnings.append(
                f"decision path shown is from one representative tree; {path_result.tree_agreement_pct:.0f}% "
                f"of the forest's trees agree with the explained class."
            )

    def _add_historical_comparison(self, explanation: AlertExplanation, host: str, category: str) -> None:
        feature_names = _HISTORICAL_FEATURES_BY_CATEGORY.get(category, _DEFAULT_HISTORICAL_FEATURES)
        comparisons = []
        for feature_name in feature_names:
            try:
                current = self.offline_store.get_as_of(EntityType.HOST, host, feature_name, 1, "1h")
                if current is None:
                    continue
                comparison = compare_to_baseline(
                    self.offline_store, EntityType.HOST, host, feature_name, 1, "1h", current.value,
                )
                comparisons.append(comparison)
            except Exception:
                logger.exception("historical comparison failed for feature=%s host=%s", feature_name, host)
        explanation.historical_comparisons = comparisons
        explanation.behavioral_deviation_summary = summarize_behavioral_deviation(comparisons)

    def _first_available_model(self):
        for name in _MODEL_PREFERENCE:
            if name in self._model_cache:
                return self._model_cache[name]
            if model_available(self.models_dir, name):
                try:
                    loaded = load_model(self.models_dir, name)
                    self._model_cache[name] = loaded
                    return loaded
                except ModelNotFoundError:
                    continue
        return None

    @staticmethod
    def _class_names(loaded) -> list[str]:
        if loaded.label_encoder is not None:
            return list(loaded.label_encoder.classes_)
        return [str(c) for c in loaded.estimator.classes_]

    @staticmethod
    def _predicted_class_index(loaded, vector) -> int:
        proba = loaded.estimator.predict_proba(vector.reshape(1, -1))[0]
        import numpy as np

        return int(np.argmax(proba))

    @staticmethod
    def _class_confidence(loaded, vector, class_index: int) -> float:
        proba = loaded.estimator.predict_proba(vector.reshape(1, -1))[0]
        return float(proba[class_index])
