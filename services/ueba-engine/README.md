# UEBA Engine

User and Entity Behavior Analytics for AI-SOC: learns per-entity normal
behavior for users, devices, processes, applications, hosts, and network
destinations, and detects insider threats, compromised accounts,
credential abuse, lateral movement, and abnormal logins from real
statistical deviation against each entity's own learned baseline plus a
per-entity-type Isolation Forest.

See [`../../docs/UEBA_ARCHITECTURE.md`](../../docs/UEBA_ARCHITECTURE.md)
for the full design writeup — entity modeling, feature engineering, the
baseline/anomaly-model math, the five detectors, composite scoring, and
why impossible-travel detection is explicitly out of scope today. This
document covers running it and the decisions specific to this service's
own code.

## Local development

```bash
cd services/ueba-engine
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q tests/
```

87 tests, all real computation against real data — no external services
needed (a real online EWMA baseline against hand-verified convergence,
a real scikit-learn `IsolationForest` fit/score/save/load round-trip, a
real SQLite store, and a full synthetic attack scenario run through the
actual `UEBAEngine` orchestrator end to end).

## Running it

```bash
# Train each entity type's Isolation Forest from a historical event log
# (assumes the window it's given represents normal behavior -- see the
# architecture doc's honest-scope section).
python main.py --models-dir data/models train \
  --events-path /path/to/normalized_events.jsonl

# Replay an event log and print the resulting scores -- useful for
# manually verifying a scenario before trusting `run`.
python main.py score --events-path /path/to/normalized_events.jsonl

# Continuous mode -- tails the normalized event stream and scores every
# entity as its windows close. What the Docker image runs by default.
python main.py --models-dir data/models run \
  --events-path /path/to/normalized_events.jsonl --from-start
```

A cold start with no trained Isolation Forest model degrades to z-score-
only detection (`insider_threat`, `credential_abuse`, `lateral_movement`,
and the login-volume path of `abnormal_login` all work from the first
window with enough baseline history) — `compromised_account` needs a
trained model, since it's specifically the multivariate-anomaly signal.
Nothing crashes or silently no-ops on a missing model; `isolation_forest_score`
is just `None` until `train` has been run at least once.

## File layout

| File | Role |
|---|---|
| `ueba_engine/models.py` | `EntityType`, `DetectionCategory`, and every shared dataclass (`FeatureVector`, `FeatureBaseline`, `Finding`, `EntityScore`) |
| `ueba_engine/field_resolver.py` | Structured `raw_log` recovery, off-hours detection |
| `ueba_engine/features.py` | `extract_contributions()` — one event → per-entity feature deltas across all six entity types |
| `ueba_engine/window.py` | `WindowAggregator` — tumbling per-entity windows, emits a `FeatureVector` on close |
| `ueba_engine/baseline.py` | Online EWMA/EWM-variance baseline + z-score |
| `ueba_engine/isolation_forest.py` | `EntityAnomalyModel` — one Isolation Forest per entity type |
| `ueba_engine/detectors.py` | The five real detection-category functions |
| `ueba_engine/scoring.py` | `score_entity()` — combines findings + ambient statistical deviation into one 0-100 `EntityScore` |
| `ueba_engine/store.py` | `UEBAStore` — SQLite persistence (baselines, score timeseries, findings) |
| `ueba_engine/engine.py` | `UEBAEngine` — the orchestrator wiring every module above into one pipeline |
| `ueba_engine/file_tail.py` | `FileTailer` — tails the normalized event stream (5th copy of this project's shared tailer; see its own docstring) |
| `main.py` | CLI: `train`, `score`, `run` |

## Wiring into the dashboard

`soc-dashboard-api`'s `app/ueba_reader.py` reads this service's SQLite
store directly over a shared read-only Docker volume (`aisoc_ueba_engine`)
— the same pattern `model-monitor` already established, chosen because
this service continuously scores entities in the background rather than
computing on demand per HTTP request. `/api/ueba/entities`,
`/api/ueba/entities/{type}/{id}/scores`, and `/api/ueba/findings` back
the dashboard's UEBA section (risk-ranked entity table, per-entity
score-history chart, findings list).
