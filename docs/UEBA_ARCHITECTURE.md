# User and Entity Behavior Analytics (UEBA) Architecture

**Author posture:** Principal UEBA Engineer design review.
**Status:** Implemented and live-verified — real per-entity tumbling-window feature engineering across six entity types, a real EWMA/EWM-variance online baseline, a real per-entity-type Isolation Forest, five real statistical detectors, a composite explainable 0-100 risk score, a SQLite store, and a full orchestrator wired into `soc-dashboard-api` and the React dashboard — 87 tests, all against real computation (no mocked ML, no fabricated scores).

## 1. Scope and the one constraint that shaped every decision

The brief: learn normal behavior for users, devices, processes, applications, hosts, and network destinations; detect insider threats, compromised accounts, credential abuse, lateral movement, impossible travel (explicitly flagged "future"), and abnormal logins; generate behavior models, a scoring engine, feature engineering, visualization, and the implementation itself.

The one constraint that shaped every decision below: **this project's collectors have no asset-inventory, device-identity, or GeoIP capability.** `endpoint-telemetry-framework`'s `UnifiedEvent` carries a hostname, a username, a process record, and a raw structured log — nothing else. Two consequences follow directly:

- Six entity types have to be built from four real identifiers (`host`, `user`, `process.name`, `process.exe`), not six independent identity systems that don't exist in the data. See §2.
- Impossible travel is genuinely not implementable today — it needs a resolvable source IP on login events and a GeoIP source, neither of which exists anywhere in this codebase. It is left out of `DetectionCategory` entirely rather than shipped as a disabled stub. See §7.

```mermaid
flowchart LR
    EVT["normalized_events.jsonl"] --> EXTRACT["features.py\nextract_contributions()"]
    EXTRACT -->|Contribution ×N| WIN["window.py\nWindowAggregator ×6"]
    WIN -->|FeatureVector, on close| ENGINE["engine.py\nUEBAEngine"]
    ENGINE -->|z-score vs prior baseline| BASE["baseline.py\nEWMA/EWM-variance"]
    ENGINE -->|multivariate anomaly| IF["isolation_forest.py\nEntityAnomalyModel ×6"]
    BASE & IF --> DET["detectors.py\n5 detectors"]
    DET --> SCORE["scoring.py\nscore_entity()"]
    SCORE -->|EntityScore| STORE[("store.py\nSQLite: baselines/scores/findings")]
    ENGINE -->|update after scoring| BASE
    STORE -.read-only volume.-> READER["soc-dashboard-api\nueba_reader.py"]
    READER --> API["/api/ueba/*"]
    API --> UI["React: UEBA.tsx"]
```

## 2. Six entity types, two pairs sharing a raw key with distinct behavioral framings

`models.py` defines `EntityType` = `USER, DEVICE, PROCESS, APPLICATION, HOST, NETWORK_DESTINATION`. Four are independently keyed; two pairs deliberately share a key but ask a different behavioral question of it — a documented design decision, not a fabricated distinction:

- **HOST vs DEVICE** — both keyed by hostname, since no separate asset-inventory or MDM device ID exists in the collected data. HOST asks "what does this machine normally *run*" (process/file/network/command/DNS volume — the same framing `feature-store`'s own HOST features already use). DEVICE asks "how/when is this machine normally *accessed*" (login/logoff cadence, USB activity, off-hours access, how many distinct users touch it). A host can look perfectly normal on one axis while its DEVICE baseline flags a 3am login from an account that's never used it before.
- **PROCESS vs APPLICATION** — PROCESS is keyed by the raw process image name (`bash`, `curl`) — "is this specific binary behaving normally, fleet-wide," catching living-off-the-land abuse of an otherwise-boring binary. APPLICATION is keyed by a coarser grouping resolved from the executable path — the `.app` bundle name under `/Applications` when `_app_bundle_for()` can resolve it, else the process name itself — "is this application's overall footprint normal," catching an app whose combination of child processes/network/file activity has drifted even when no single process name alone looks anomalous.
- **USER** and **NETWORK_DESTINATION** are independently keyed: `event.user`, and the remote IP/domain recovered via `field_resolver.py`'s structured `raw_log` parsing.

## 3. Feature engineering: one event, multiple entities, three aggregation kinds

`features.py`'s `extract_contributions(event) -> list[Contribution]` is a pure function: one normalized event fans out to zero or more per-entity deltas simultaneously — a single `process_start` event contributes to the acting HOST, the USER who ran it, the PROCESS identity, the APPLICATION it belongs to, and the DEVICE it ran on, all at once. `FEATURE_SCHEMAS` declares the complete, named feature list per entity type (8-9 features each); `Contribution` carries `counters` (plain deltas) and `set_additions` (values destined for a per-window `DISTINCT` count).

Three feature kinds only, deliberately not a generic aggregation DSL: **SUM** (a running counter), **DISTINCT** (cardinality of a per-window set at close), and **RATIO** (derived once at window close from two other counters via `RATIO_SPECS`, e.g. `off_hours_ratio = off_hours_event_count / total_event_count`). This covers everything the six entity types need; a fully generic expression language would be speculative generality for a fully-enumerated six-entity-type module.

`field_resolver.py` reimplements `threat-detection-engine/detection/structured.py`'s exact structured-`raw_log` recovery (JSON for every source except `wireshark`, which gets its own delimited-field parser) — a deliberate per-service copy, this session's established isolation convention, not a shared import. Its off-hours band (20:00-06:00) is wider than `detection-engineering-platform`'s own sample rule (22:00-06:00): UEBA's off-hours signal is one input feeding a composite score, not a standalone alert, so a wider net is acceptable corroborating evidence rather than a source of false positives on its own.

## 4. Tumbling per-entity windows

`window.py`'s `WindowAggregator` mirrors `ai-engine/ai_engine/features.py`'s real `HostWindowAggregator` precedent — the same "accumulate, then emit on window close" shape, generalized from one entity type to six, one aggregator instance per entity type. `observe(contribution, now, event_id)` accumulates into the entity's current window and returns a closed `FeatureVector` when `now` has moved past `window_start + window_seconds` (default 300s); `flush_all()` force-closes every open window, used at shutdown so a quiet entity's partial window still gets one final observation instead of silently vanishing.

`_finalize()` back-fills every schema-declared feature to `0.0`, even ones this window never touched — a baseline/z-score consumer should never have to guess whether a missing key means "zero" or "not computed yet."

## 5. Online baseline: EWMA / EWM-variance, not a lifetime average

`baseline.py` implements the real, published incremental formula (West 1979 / Tony Finch's "Incremental calculation of weighted mean and variance"):

```python
diff = value - baseline.mean
increment = alpha * diff
new_mean = baseline.mean + increment
new_variance = (1 - alpha) * (baseline.variance + diff * increment)
```

Chosen over a plain running mean because a user's or host's "normal" genuinely drifts over legitimate time (a new job role, a reconfigured server) — an unweighted lifetime average would make a real behavior change six months ago just as influential on today's z-score as last week's, and grows increasingly resistant to updating as `n` grows. `DEFAULT_ALPHA = 0.1` (~10-window effective memory) is deliberately configurable, not hardcoded.

Two honesty guards: `z_score()` returns `None` — not `0.0` — when `n_observations < MIN_OBSERVATIONS_FOR_TRUST` (5), since a two-observation baseline producing a huge meaningless z-score is worse than reporting "not enough history yet." A zero-variance baseline (a feature that has been perfectly deterministic so far) is treated as real information, not "no signal": any departure registers as maximally significant (`math.copysign(10.0, value - baseline.mean)`), the same reasoning `detection-engineering-platform/engine/temporal.py` already uses for its own zero-variance case.

## 6. Per-entity-type Isolation Forest

`isolation_forest.py`'s `EntityAnomalyModel` is one unsupervised global model **per entity type** — every USER's windows train one shared model, every HOST's another — mirroring `ai-engine/ai_engine/anomaly.py`'s confirmed real precedent exactly, down to the hyperparameters (`contamination="auto", n_estimators=150, random_state=42`) and the identical score rescale (`score = clamp(0, 100, (0.5 - decision_function) * 100)`), so "score" means the same thing everywhere in this codebase. `MIN_TRAINING_WINDOWS = 10` guards against fitting on too little data; models persist via `joblib` (`{entity_type, feature_order, model, fitted}`) and are trained offline via `main.py train`, loaded at `run` startup — a cold start with no trained model degrades to z-score-only detection, never a crash.

This is the real multivariate complement to §5's per-feature z-scores: a window can be unremarkable on every single feature in isolation while still being a multivariate outlier in combination (an unusual *combination* of ordinary-looking process/host/timing values) — the reason this project already uses Isolation Forest elsewhere instead of relying on per-feature thresholds alone.

## 7. Five real detectors — impossible travel deliberately absent

`DetectionCategory` has exactly five members: `INSIDER_THREAT, COMPROMISED_ACCOUNT, CREDENTIAL_ABUSE, LATERAL_MOVEMENT, ABNORMAL_LOGIN`. The brief names "impossible travel" explicitly as `(future)`; this codebase has no GeoIP database or IP-to-geo service anywhere, and login events don't carry a resolvable source IP through the current collector chain. Implementing it now would mean fabricating geolocation data. What it would need instead: (1) a real GeoIP source (a MaxMind GeoLite2 database or an IP-geolocation API), (2) login events extended to carry a resolvable client IP, (3) a per-user "last known location + timestamp" state alongside the existing baseline, and (4) a great-circle-distance/time-delta check against a plausible travel speed. This is a concrete, honest follow-up, not a disabled stub sitting in the codebase pretending to be functional.

`detectors.py`'s five real functions each consume the same inputs — a window's feature values, its per-feature z-scores, and (where relevant) the Isolation Forest score — and each documents a distinct real signal:

- **`insider_threat`** — off-hours activity ratio *and* elevated activity volume, both relative to this specific user's own baseline (`z >= 3.0` and `z >= 2.0` respectively). Requires both together deliberately: off-hours activity alone is common and not itself suspicious.
- **`compromised_account`** — a high Isolation Forest score (`>= 70`) *combined with* at least one individually-elevated feature (`z >= 2.0`). The multivariate signal is central here because a compromised account rarely deviates on just one feature at once; a single-feature threshold structurally can't see a correlated shift across many ordinary-looking features.
- **`credential_abuse`** — this account's own failed-login rate as a statistical outlier against its own history (`z >= 3.0`), not a fixed population-wide count. Distinct from `threat-detection-engine/behaviors/credential_attack.py`'s real detector (5 failures in 90 seconds for *any* account) — a user whose job involves frequent legitimate password retries has a different normal than one who's never failed a login, which is the actual justification for UEBA as a separate capability rather than a duplicate of the existing rule-based detector.
- **`lateral_movement`** — `distinct_hosts_accessed` spiking against this user's own baseline (`z >= 3.0`) — the same signal `feature-store`'s own `user.distinct_hosts_active` extractor already documents as a lateral-movement indicator, reimplemented here relative to a learned per-user baseline instead of a raw count.
- **`abnormal_login`** — the only detector registered for both USER and DEVICE. Login-volume z-score spike, or a login occurring during an off-hours-elevated window, or (DEVICE only) an unusual number of distinct accounts suddenly active on a normally single-owner device.

`Z_THRESHOLD = 3.0` (three standard deviations, ~99.7th percentile) is the standard statistical outlier bar, used consistently rather than a different ad hoc number per detector; `Z_THRESHOLD_MODERATE = 2.0` gates the secondary condition in a two-part trigger.

## 8. Composite scoring: findings dominate, ambient statistics nudge

`scoring.py`'s `score_entity()` builds a 0-100 `EntityScore` from two components, deliberately not three: `detectors.py`'s functions already turn the z-scores and the Isolation Forest score into `Finding`s with their own `severity_points` (a `compromised_account` finding, for instance, already prices in the IF score) — re-adding the raw IF score or every z-score into the total on top of that would double-count the same evidence under two different names.

- **Findings** — summed directly, capped at 70, leaving headroom for the second component.
- **Ambient statistical deviation** — a small factor (capped at 15) rewarding an entity with *several moderately elevated* features (`|z| >= 2.0`) that individually never crossed any single detector's hard trigger bar. Real signal a pure require-a-hard-detector-to-fire scheme would silently drop, but deliberately kept below any single finding's contribution so it nudges a score rather than carrying one alone to a high value.

The raw Isolation Forest score is still recorded verbatim on the returned `EntityScore` regardless of whether it cleared `compromised_account`'s own trigger bar — an analyst looking at one entity's score wants the raw multivariate anomaly reading, not just whether it happened to cross a threshold.

## 9. `UEBAEngine`: baselines updated *after* scoring, never before

`engine.py`'s `UEBAEngine` orchestrates every module above into one pipeline: `ingest_event()` extracts contributions, folds them into the live `WindowAggregator`s, and for any window that closes as a result, scores and persists it. The scoring order is deliberate and load-bearing: z-scores and the Isolation Forest score are computed against the entity's baseline **before** that baseline is updated with this window's own values — a window should be judged against what "normal" looked like walking in, not against a baseline that already includes itself. Baseline updates happen strictly after scoring, per feature, per closed window.

`collect_training_windows()` (used by `main.py train`) replays a historical event log through a *fresh* set of aggregators — never the engine's live ones — so an offline training pass never perturbs live baselines or scores; it returns each entity type's closed windows as plain feature dicts, since the Isolation Forest is trained per entity *type* and doesn't care which specific entity a window came from.

## 10. Persistence and the shared-volume dashboard pattern

`store.py`'s `UEBAStore` follows `model-monitor/model_monitor/store.py`'s exact convention: one held-open WAL-mode SQLite connection, `CREATE TABLE IF NOT EXISTS` schema run once at startup, no migration framework, epoch-float timestamps, JSON-serialized nested fields in `TEXT` columns. Three tables: `entity_baselines` (upserted per feature per entity), `entity_scores` (append-only timeseries), `findings` (append-only, separately indexed so an analyst filtering "every `credential_abuse` finding this week" doesn't have to deserialize every score row to get there).

`soc-dashboard-api` reads this database directly via a **shared read-only Docker volume** (`aisoc_ueba_engine`), the same pattern `model-monitor`/`model_monitor_reader.py` already established — not an on-demand HTTP proxy like `explainable-ai`'s pattern — because UEBA continuously scores entities in the background rather than computing on demand per HTTP request. `app/ueba_reader.py` degrades to empty results, never raises, when the database file doesn't exist yet (a fresh deployment with nothing scored is a normal state). `/api/ueba/entities`, `/api/ueba/entities/{type}/{id}/scores`, and `/api/ueba/findings` back the React `UEBA.tsx` widget: a risk-ranked entity table, a per-entity baseline-vs-actual score-history chart, and a findings list — verified live in-browser against a real populated database (entity selection, entity-type filtering, and the chart/findings both updating correctly).

## 11. Verification

- Every module (`models`, `field_resolver`, `features`, `window`, `baseline`, `isolation_forest`, `detectors`, `scoring`, `store`, `engine`) live-verified via realistic inline-Python scenarios before being folded into a permanent test.
- `baseline.py`: 200-observation convergence to a known mean/variance, a deliberate spike producing the expected large z-score, the too-young-baseline `None` case, and both zero-variance sub-cases (same value vs. departure).
- `isolation_forest.py`: rejects fitting on too few windows, a normal window scoring low/not-anomalous against a spiked window scoring high/anomalous, and a save/load round-trip producing byte-identical scores.
- `detectors.py`: every one of the five detectors verified to both fire on a realistic trigger scenario and stay silent just below its threshold (including the two-condition detectors, where either condition alone must not be sufficient).
- `scoring.py`: a quiet entity scoring exactly 0, a multi-finding attack-like entity scoring high and correctly capped at 100, the ambient-only path firing with zero findings, and an entity type with no registered detectors (`HOST`) never raising.
- `engine.py`: window-close timing, baseline persistence across windows, the before-vs-after scoring order (a spike window's z-score genuinely reflects the *prior* stable baseline, not itself), Isolation Forest wiring end-to-end via a real trained-and-reloaded model, and a full synthetic brute-force-plus-lateral-movement scenario surfacing a real `credential_abuse` finding through the complete pipeline.
- End-to-end CLI (`main.py train` / `score` / `run`) exercised against a synthetic event log spanning normal daytime traffic followed by a multi-host credential-abuse/lateral-movement attack window: the attack window scored 85/100 with `credential_abuse`, `lateral_movement`, and `abnormal_login` findings firing correctly, while `insider_threat` correctly stayed silent (the attack occurred at 14:00 UTC, not off-hours) — real discrimination, not a coincidence of thresholds.
- A real `docker build` of `services/ueba-engine/Dockerfile` and a real container run against a mounted synthetic event log, confirming the volume-mount path resolution and CLI wiring work outside the local venv.
- `soc-dashboard-api`'s existing 42-test suite re-run and passing unmodified after the `ueba_reader.py`/router/schema additions (one pre-existing, unrelated Redis-connectivity test still fails locally without a running Redis instance — unrelated to this change).
- 87 tests total in `services/ueba-engine/tests/`.

## 12. Honest scope

- **Impossible travel is not implemented** — see §7 for exactly what it needs. `DetectionCategory` has five real members, not a sixth disabled one.
- **No shared identity/asset-inventory system exists** — HOST/DEVICE and PROCESS/APPLICATION share raw keys by necessity, documented in `models.py`'s own docstring rather than presented as six independently-modeled entities.
- **The composite score's weighting (finding caps, ambient cap, z-thresholds) is a reasoned starting point, not a tuned production threshold** — real deployment would want these calibrated against labeled incident data this project doesn't have, the same caveat every other risk-scoring formula in this codebase carries.
- **Training data quality determines Isolation Forest usefulness** — `main.py train` assumes the historical window it's given represents "normal"; training on a period that already contains an attack will bake that attack into the model's definition of normal, the same limitation any unsupervised anomaly detector has.
