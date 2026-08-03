# Model Monitoring Architecture

**Author posture:** Senior MLOps Engineer design review.
**Status:** Implemented and live-verified — real scikit-learn metrics against hand-computed confusion matrices, real SciPy statistical drift tests against real distributions, a real SQLite registry/store, and a full Docker Compose deployment where a registered model version's metrics flowed from the monitoring service through a shared volume into the dashboard API and rendered correctly in the browser.

## 1. What this adds

AI-SOC's `ai-engine` trains three classifiers (`LogClassifier`, `ThreatClassifier`, `AnomalyDetector`) but had no answer to: is a deployed model still accurate? Has the data it's scoring drifted from what it was trained on? Which version is actually live, and can a new one be tested safely before fully replacing it? `services/model-monitor` is that layer — model registry and versioning, classification-quality metrics, three kinds of drift detection, automatic retraining triggers, and shadow/canary deployment routing — surfaced on a new "Model Monitoring" dashboard section.

```mermaid
flowchart LR
    subgraph MM["model-monitor"]
        REG[("ModelRegistry\nSQLite")]
        STORE[("MetricsStore\npredictions / snapshots / drift, SQLite")]
        PIPE["MonitoringService"]
        METRICS["metrics.py\nprecision/recall/F1/ROC-AUC/FPR/FNR"]
        DRIFT["drift.py\nPSI + KS-test + rolling-F1"]
        RETRAIN["RetrainingTriggerEngine"]
        DEPLOY["ShadowRouter / CanaryRouter"]
    end

    AIE["ai-engine\n(LogClassifier / ThreatClassifier / AnomalyDetector)"] -.->|"documented hook — see §7"| DEPLOY
    DEPLOY -->|PredictionRecord| STORE
    PIPE --> METRICS --> STORE
    PIPE --> DRIFT --> STORE
    PIPE --> RETRAIN -.->|"on_trigger hook"| AIE
    REG --> PIPE

    STORE -->|"read-only, shared volume"| API["soc-dashboard-api\n/api/model-monitoring/*"]
    REG -->|"read-only, shared volume"| API
    API --> UI["soc-dashboard\nModel Monitoring section"]
```

## 2. Model registry and versioning

`ModelRegistry` (SQLite, one row per `(model_name, version)`) is the source of truth for which artifact is live at which deployment stage: `staging → shadow / canary → production → archived`. Versions are per-model, monotonically increasing, never reused. Promoting a version to `PRODUCTION` atomically archives whatever version previously held that stage — the registry structurally cannot have two `PRODUCTION` versions of the same model at once, since `deployment.py`'s routers depend on `get_production_version()` returning exactly one answer. `SHADOW` and `CANARY` don't get that exclusivity — multiple shadow candidates, or multiple canaries splitting different traffic slices, are both legitimate.

## 3. Metrics collectors

`metrics.py` computes precision, recall, F1, ROC-AUC, false-positive rate, and false-negative rate via real scikit-learn (`precision_recall_fscore_support`, `confusion_matrix`, `roc_auc_score`) — verified against hand-computed confusion matrices, not just "runs without error." Every metric is computed one `positive_label` at a time (multiclass predictions collapsed to binary "did this belong to the class of interest"), since FPR/FNR are only well-defined for a binary decision and a SOC operator's real question is almost always "how well does this model catch *malicious*," not a blended multiclass average. `roc_auc` is `None`, never a fabricated `0.0`/`1.0`, when a window has fewer than 2 classes represented — `roc_auc_score` is mathematically undefined there, and silently substituting a number would be indistinguishable from a genuinely computed extreme score.

`confidence.py` computes a 10-bucket confidence-score histogram plus mean/median/std/p10/p90 — a distinct signal from accuracy: a model can be accurate while consistently over- or under-confident, which precision/recall/F1 never surface on their own.

## 4. Drift detection — three methods, matched to what's being compared

| Drift type | What's compared | Method |
|---|---|---|
| **Data drift** | Input feature distributions vs. a reference window | Population Stability Index (PSI) per feature, `score = max` across features (not mean — one badly-shifted feature is a real signal even if every other feature looks stable) |
| **Prediction drift** | Output confidence-score distribution vs. a reference window | Two-sample Kolmogorov-Smirnov test (`scipy.stats.ks_2samp`) — a genuinely different statistical method than PSI, appropriate since this is naturally a yes/no hypothesis-test question |
| **Concept drift** | The feature→label relationship itself | Rolling F1 degradation: recent `MetricSnapshot.f1` values vs. the model's training-time F1, relative (not absolute) drop |

PSI thresholds (< 0.1 no shift, 0.1–0.25 moderate, > 0.25 significant) are the conventional industry defaults, not invented ones. Concept drift is a real, disclosed simplification compared to streaming-statistics methods like DDM/ADWIN — comparing a recent window's performance against a baseline is what's actually implemented, stated plainly rather than overclaimed. All three were live-verified against real numpy-generated same-vs-shifted distributions (identical distributions → PSI < 0.1 / KS not significant; shifted distributions → PSI > 6 / KS p < 1e-200 in the test run).

## 5. Automatic retraining triggers

`RetrainingTriggerEngine` evaluates four independent conditions — F1 below a floor, precision below a floor, recall below a floor, any drift report flagged `is_drifting` — and calls a caller-supplied `on_trigger(model_name, version, reasons)` hook when any fire. Four independent checks, not one blended score: a model can fail for genuinely different reasons (its own accuracy degraded vs. its input has shifted vs. its learned relationship no longer holds vs. its output distribution moved), and `RetrainingDecision.reasons` names each one that actually fired.

The hook is a callback, not a direct call into `ai_engine.training.train_all()`: that function's real signature (`train_all(events, detections, output_dir)`) needs a fresh in-memory batch this service has no access to without duplicating `ai-engine`'s own data-loading logic — the same "real interface, honestly disclosed integration point" pattern already used for `kafka-streaming-layer`'s `ai_stage`/`alert_stage` hooks. Wiring the real call is a small, mechanical addition once `ai-engine` has a way to hand this service fresh training data, not a different integration shape.

## 6. Shadow and canary deployment

`ShadowRouter.route()` always returns the `PRODUCTION` version's prediction as the served result; every registered `SHADOW` version is scored in parallel purely to log a `PredictionRecord` tagged `stage=SHADOW` for comparison. This is structural, not conventional: a shadow candidate's exception is caught and logged, never propagated — live-verified with a deliberately broken shadow scoring function that raised on every call, confirming the served result was completely unaffected.

`CanaryRouter.route()` draws one random number per request and compares it against the canary version's `canary_traffic_pct`; the remainder routes to `PRODUCTION`. Real random assignment, not sticky-by-entity (a documented, accepted simplification — the same host could be scored by different versions across two calls). Live-verified with a fixed-seed RNG over 10,000 draws at a configured 20% canary split, landing at 20.3%.

## 7. Wiring into `ai-engine` — what's real vs. a documented seam

Per this project's standing rule against fabricated success: the registry, metrics, drift detection, retraining-trigger evaluation, deployment routers, and the dashboard are all real and live-verified end to end using synthetic predictions constructed the same shape `ai-engine`'s `LogClassifier.predict()`/`ThreatClassifier.predict()`/`AnomalyDetector.score()` already return (`(label, confidence)` tuples). What's *not* done in this pass: `ai-engine`'s actual scoring path doesn't yet call `ShadowRouter`/`CanaryRouter` or log `PredictionRecord`s to `model-monitor`'s store, and nothing calls `ModelRegistry.register_version()` after `train_all()` finishes. Wiring these together means:

1. After `train_all()` writes a new `.joblib` file, call `ModelRegistry.register_version(model_name, artifact_path, training_metrics)`.
2. Replace `ai-engine/main.py`'s direct `classifier.predict(features)` calls with a `ShadowRouter`/`CanaryRouter.route(features)` call, logging the result via `MonitoringService.record_prediction()`.
3. When ground truth eventually arrives (an analyst confirms/overturns a detection), call `MonitoringService.record_ground_truth()`.

Each step is a small, mechanical addition against the interfaces already built and tested here — real follow-up work, not silently pretended to already exist.

## 8. Dashboard integration

`soc-dashboard-api` reads `model-monitor`'s SQLite files directly from a shared, read-only volume mount (`aisoc_model_monitor:/data/model_monitor:ro`) — the same "communicate through the published data contract, not code" principle that API's own `config.py` already states for why it reads JSONL instead of calling the other six engines' internals, applied here to a different storage shape for the same reason. `app/model_monitor_reader.py` degrades to empty results (never a 500) when the SQLite files don't exist yet — a fresh deployment with no models registered is a normal state, not an error, live-verified.

The "Model Monitoring" section (`soc-dashboard/src/components/ModelMonitoring.tsx`) shows: precision/recall/F1/ROC-AUC/FPR/FNR cards, an F1 trend line chart, a confidence-distribution bar chart, a three-panel drift view (data/concept/prediction, each with score/threshold/is-drifting), and a model registry table with stage badges. Live-verified in a real browser against real seeded data end to end through the actual Docker Compose network.

## 9. Verification

- Metrics: every value checked against a hand-computed confusion matrix (precision, recall, F1, FPR, FNR all matched exactly); ROC-AUC confirmed `None` when only one class is present in a window.
- Drift: PSI near 0 for identical distributions, > 6 for a genuinely shifted one; KS-test not significant for identical confidence distributions, p < 1e-200 for a shifted one; concept drift correctly flagged a simulated 40%-relative F1 drop and correctly stayed quiet for a stable model.
- Registry: promotion-to-production correctly auto-archives the prior production version; shadow/canary correctly allow multiple concurrent versions.
- Deployment routing: a broken shadow model's exception never affected the served production result; canary traffic split landed within statistical tolerance of its configured percentage over thousands of draws.
- Retraining: a deliberately degraded simulated model correctly triggered the `on_trigger` hook with named reasons; a healthy model correctly did not.
- Full stack: `docker compose up model-monitor soc-dashboard-api redis`, registered a real model version and predictions inside the `model-monitor` container, and confirmed `soc-dashboard-api` served the correct computed metrics from the shared read-only volume — then confirmed the same data rendered correctly in a real browser session against the dashboard's new Model Monitoring section, with zero console errors.

See [`services/model-monitor/README.md`](../services/model-monitor/README.md) and `services/model-monitor/tests/` (68 tests) for the permanent regression suite.
