# Model Monitor

MLOps monitoring for AI-SOC's ML models: registry and versioning,
precision/recall/F1/ROC-AUC/false-positive-rate/false-negative-rate,
confidence distribution, data/concept/prediction drift, automatic
retraining triggers, and shadow/canary deployment routing.

See [`../../docs/MODEL_MONITORING_ARCHITECTURE.md`](../../docs/MODEL_MONITORING_ARCHITECTURE.md)
for the full design writeup. This document covers running it and the
decisions specific to this service's own code.

## Wiring into `ai-engine`

This service's registry, metrics, drift detection, retraining triggers,
and deployment routers are all real and independently tested — what's
not done yet is `ai-engine` actually calling into them. Three small,
mechanical additions close that gap:

1. After `ai_engine/training.py`'s `train_all()` writes a new
   `.joblib`, call `ModelRegistry.register_version(model_name,
   artifact_path, training_metrics)`.
2. Replace `LogClassifier.predict()`/`ThreatClassifier.predict()`/
   `AnomalyDetector.score()` call sites with a `ShadowRouter`/
   `CanaryRouter.route(features)` call, and log the result via
   `MonitoringService.record_prediction()`.
3. When an analyst confirms or overturns a detection, call
   `MonitoringService.record_ground_truth()`.

Named, disclosed follow-up work — not silently pretended to already
exist. See the architecture doc's §7 for the full reasoning.

## Local development

```bash
cd services/model-monitor
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q tests/
```

68 tests, all real computation against real data — no external services
needed (real scikit-learn metrics against hand-computed confusion
matrices, real SciPy statistical drift tests against real numpy-
generated distributions, real SQLite registry/store).

## Running it

```bash
# What's registered
python -m model_monitor.main list --model-name threat_classifier

# Register a version and promote it
python -m model_monitor.main register --model-name threat_classifier \
  --artifact-path /data/models/threat_classifier.joblib --metrics '{"f1": 0.9}'
python -m model_monitor.main promote --model-name threat_classifier --version 1 --stage production

# Continuous monitoring loop -- what the Docker image runs by default
python -m model_monitor.main serve --interval-seconds 300
```

```bash
docker compose up -d redis model-monitor soc-dashboard-api
```

`serve` loops every 5 minutes (default) over every registered model's
`PRODUCTION` version: computes metrics from newly labeled predictions,
runs all three drift detectors, and evaluates retraining triggers.
Starts up cleanly with zero models registered — the common state until
`ai-engine` is wired to register trained versions here.

## Dashboard

`soc-dashboard-api` reads this service's SQLite files from a shared,
read-only Docker volume (`aisoc_model_monitor`) and exposes them at
`/api/model-monitoring/*`; the dashboard's "Model Monitoring" section
(`soc-dashboard/src/components/ModelMonitoring.tsx`) renders metric
cards, an F1 trend chart, a confidence-distribution histogram, a drift
panel, and the model registry table.

## Folder structure

```
model-monitor/
├── model_monitor/
│   ├── models.py       # DeploymentStage, ModelVersion, PredictionRecord, MetricSnapshot, DriftReport
│   ├── registry.py      # ModelRegistry -- SQLite, versioning, promotion, production exclusivity
│   ├── metrics.py        # precision/recall/F1/ROC-AUC/FPR/FNR via scikit-learn
│   ├── confidence.py      # confidence-score distribution histogram
│   ├── drift.py            # PSI (data/prediction) + KS-test (prediction) + rolling-F1 (concept)
│   ├── retraining.py        # RetrainingTriggerEngine -- 4 independent conditions + on_trigger hook
│   ├── deployment.py         # ShadowRouter, CanaryRouter
│   ├── store.py               # MetricsStore -- append-only SQLite history
│   ├── pipeline.py             # MonitoringService -- the orchestrator
│   └── main.py                  # CLI: register / promote / list / metrics / drift / evaluate-retraining / serve
├── Dockerfile
├── requirements.txt
├── pytest.ini
└── tests/                        # 68 tests, all real computation
```
