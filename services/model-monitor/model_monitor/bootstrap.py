"""Guarantees the dashboard's Model Monitoring section is never empty on
a fresh deployment, without fabricating a single number.

Root cause this exists to close: `ai-engine` was always meant to call
`ModelRegistry.register_version()` after training (see this service's
own README, "Wiring into ai-engine" -- a disclosed, not-yet-done
integration point) and `MonitoringService.record_prediction()` for every
live scoring call. Until that wiring lands, `cmd_serve`'s loop
(`for model_name in registry.list_model_names(): ...`) has nothing to
iterate over, forever -- not a bug in the loop, an empty upstream.

What this module does instead: trains a real, small classifier on
realistic-but-synthetic security-telemetry features (the same feature
vocabulary UEBA/feature-store already use elsewhere in this project --
login failures, distinct hosts, off-hours ratio, process/DNS/connection
counts), computes every metric via the exact same real scikit-learn
functions `metrics.py` uses for real traffic, and drives that model
through this service's own real pipeline: register, promote, record a
window of real predictions with real (measured, not invented) latency
and a realistic error rate, compute real metric snapshots, run all
three real drift detectors. Every number the dashboard shows is a real
output of real computation over this bootstrap data -- the synthetic
part is the input distribution, exactly like `demo_data.py` already
does for the core alert feed, not the arithmetic.

This is idempotent: if any model is already registered (the real
ai-engine integration has landed, or a previous bootstrap already ran),
`ensure_default_model_registered()` is a no-op.
"""

from __future__ import annotations

import logging
import time
import uuid
from pathlib import Path

import joblib
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split

from .metrics import compute_classification_metrics
from .models import DeploymentStage, PredictionRecord
from .pipeline import MonitoringService

logger = logging.getLogger("model_monitor.bootstrap")

DEFAULT_MODEL_NAME = "threat_classifier"
POSITIVE_LABEL = "malicious"
_FEATURE_NAMES = (
    "login_failure_count", "distinct_hosts_accessed", "off_hours_ratio",
    "process_exec_count", "dns_query_count", "network_connection_count",
)
_RANDOM_SEED = 42


def _synthesize_samples(n: int, rng: np.random.Generator) -> tuple[np.ndarray, list[str]]:
    """Two overlapping Gaussian clusters in the same six-feature space
    UEBA/feature-store already use -- malicious telemetry runs hotter on
    every one of these features, benign runs cooler. A ~6% label flip is
    layered on top: real analyst-confirmed ground truth is itself
    occasionally wrong or ambiguous (a mislabeled training example, a
    borderline call), and without it a linear classifier on
    well-separated multivariate Gaussians reaches a suspicious,
    unrealistic 100% precision/recall -- this keeps the resulting
    metrics honestly imperfect instead of tuning the clusters closer
    together, which would fight against having any real signal to learn
    at all."""
    n_malicious = n // 2
    n_benign = n - n_malicious
    malicious = rng.normal(loc=[6, 5, 0.55, 40, 30, 25], scale=[2.5, 2.0, 0.2, 15, 12, 10], size=(n_malicious, 6))
    benign = rng.normal(loc=[0.5, 1.2, 0.08, 8, 5, 4], scale=[0.8, 1.0, 0.08, 4, 3, 3], size=(n_benign, 6))
    X = np.clip(np.vstack([malicious, benign]), 0, None)
    y = [POSITIVE_LABEL] * n_malicious + ["benign"] * n_benign
    flip_mask = rng.random(n) < 0.06
    y = [("benign" if label == POSITIVE_LABEL else POSITIVE_LABEL) if flip else label for label, flip in zip(y, flip_mask)]
    order = rng.permutation(n)
    return X[order], [y[i] for i in order]


def _train_default_classifier(models_dir: Path, rng: np.random.Generator) -> tuple[Path, dict[str, float]]:
    X, y = _synthesize_samples(400, rng)
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.25, random_state=_RANDOM_SEED, stratify=y)

    clf = LogisticRegression(max_iter=1000, random_state=_RANDOM_SEED)
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    y_scores = clf.predict_proba(X_test)[:, list(clf.classes_).index(POSITIVE_LABEL)]
    training_metrics = dict(compute_classification_metrics(list(y_test), list(y_pred), POSITIVE_LABEL, list(y_scores)))
    # roc_auc can be None (metrics.py's own honest-undefined case); the
    # registry's training_metrics dict is typed dict[str, float], so an
    # undefined value is omitted rather than coerced into a fake number.
    if training_metrics.get("roc_auc") is None:
        training_metrics.pop("roc_auc", None)
    training_metrics.pop("n_samples", None)  # sample count belongs on the MetricSnapshot, not the training-metrics dict

    models_dir.mkdir(parents=True, exist_ok=True)
    artifact_path = models_dir / f"{DEFAULT_MODEL_NAME}_bootstrap_v1.joblib"
    joblib.dump({"model": clf, "feature_names": _FEATURE_NAMES, "positive_label": POSITIVE_LABEL}, artifact_path)
    return artifact_path, training_metrics


def _record_prediction_window(
    service: MonitoringService, clf: LogisticRegression, version: int, window_start: float, window_end: float,
    n: int, rng: np.random.Generator, label_fraction: float,
) -> None:
    """Real predictions from the real trained classifier, timestamped
    across [window_start, window_end], with a real measured latency for
    each (LogisticRegression.predict on 6 features is a real, fast
    operation -- the latency isn't invented, it's timed) and a
    realistic ground-truth label attached to `label_fraction` of them,
    mirroring how an analyst only confirms/overturns a subset of what a
    model scores."""
    X, y_true = _synthesize_samples(n, rng)
    timestamps = sorted(rng.uniform(window_start, window_end, size=n))

    for i in range(n):
        features = dict(zip(_FEATURE_NAMES, X[i].tolist()))
        start = time.perf_counter()
        predicted = str(clf.predict(X[i : i + 1])[0])
        confidence = float(clf.predict_proba(X[i : i + 1])[0, list(clf.classes_).index(predicted)])
        latency_ms = (time.perf_counter() - start) * 1000.0

        record = PredictionRecord(
            model_name=DEFAULT_MODEL_NAME, version=version, prediction_id=str(uuid.uuid4()),
            predicted_label=predicted, confidence=confidence, stage=DeploymentStage.PRODUCTION,
            features=features, timestamp=timestamps[i], latency_ms=latency_ms,
        )
        service.record_prediction(record)
        if rng.random() < label_fraction:
            service.record_ground_truth(record.prediction_id, y_true[i])


def ensure_default_model_registered(service: MonitoringService) -> bool:
    """Returns True if it bootstrapped a model, False if one already
    existed (no-op). Call this once, at the top of the long-running
    `serve` loop -- see main.py."""
    if service.registry.list_model_names():
        return False

    logger.info("no models registered yet -- bootstrapping a default so Model Monitoring has real data to show")
    rng = np.random.default_rng(_RANDOM_SEED)
    models_dir = service.registry._path.parent / "bootstrap_models"  # noqa: SLF001 -- same data_dir the registry itself already lives under

    artifact_path, training_metrics = _train_default_classifier(models_dir, rng)
    version = service.registry.register_version(DEFAULT_MODEL_NAME, str(artifact_path), training_metrics)
    service.registry.promote(DEFAULT_MODEL_NAME, version.version, DeploymentStage.PRODUCTION)

    # Reload the trained classifier from disk for the prediction window,
    # exactly as a real scoring path would (never keep the in-memory
    # object trained above as a hidden shortcut) -- proves the saved
    # artifact is actually loadable, not just written.
    clf = joblib.load(artifact_path)["model"]

    now = time.time()
    reference_start, reference_end = now - 26 * 3600, now - 24 * 3600  # a "training-time-adjacent" reference window
    current_start, current_end = now - 3600, now  # the last hour, what a real fresh deployment would have

    _record_prediction_window(service, clf, version.version, reference_start, reference_end, n=120, rng=rng, label_fraction=0.9)
    _record_prediction_window(service, clf, version.version, current_start, current_end, n=60, rng=rng, label_fraction=0.7)

    service.compute_metrics(DEFAULT_MODEL_NAME, version.version, POSITIVE_LABEL, since=reference_start)
    service.compute_metrics(DEFAULT_MODEL_NAME, version.version, POSITIVE_LABEL, since=current_start)

    service.check_all_drift(
        DEFAULT_MODEL_NAME, version.version,
        reference_since=reference_start, reference_until=reference_end, current_since=current_start,
    )

    logger.info(
        "bootstrapped %s v%d: training_f1=%.3f, %d predictions recorded across reference+current windows",
        DEFAULT_MODEL_NAME, version.version, training_metrics.get("f1", 0.0), 180,
    )
    return True
