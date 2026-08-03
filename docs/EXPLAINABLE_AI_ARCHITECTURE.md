# Explainable AI Architecture

**Author posture:** AI Research Engineer design review.
**Status:** Backend implemented and live-verified — real SHAP `TreeExplainer` attributions against real trained scikit-learn/XGBoost artifacts, a real decision-tree walk, real z-score historical comparison against a seeded `feature-store` SQLite database, the real `threat-detection-engine` risk formula reproduced exactly, and a live FastAPI service exercised end-to-end over real HTTP with realistic JSONL fixtures. 87 tests in `services/explainable-ai/tests/`. Dashboard/proxy wiring and the frontend UI are the remaining, explicitly tracked next steps (§8).

## 1. What this adds

Every other engine in this project produces a verdict — a detection, a risk score, a MITRE mapping, a classical-model prediction. None of them answer "why." An analyst staring at a `persistence` alert with `risk_score=95` has no way to see which signals actually drove that number, whether the underlying event looks like anything this host has done before, or what to do about it beyond the bare category name. `services/explainable-ai` is that layer: given a `detection_id`, it assembles one `AlertExplanation` covering the seven things the brief requires — trigger reason, feature contributions, historical comparison, behavioral deviation, MITRE narrative, risk-score decomposition, and remediation — plus SHAP, decision paths, and two natural-language summaries (SOC analyst / executive).

```mermaid
flowchart LR
    subgraph XAI["explainable-ai"]
        LOOKUP["detection_lookup.py\nJSONL scan"]
        FEAT["features.py\n(schema-parity copy of ai-engine)"]
        ML["model_loader.py + shap_explainer.py\n+ feature_importance.py + decision_path.py"]
        HIST["historical_comparison.py"]
        MITRE["mitre_explainer.py"]
        RISK["risk_reasoning.py\n(exact risk.py formula)"]
        REM["remediation.py"]
        LLM["llm_explainer.py\n(Claude, template fallback)"]
        ENGINE["ExplanationEngine\n(pipeline.py)"]
    end

    DET[("logs/detections/\ndetections.jsonl")] --> LOOKUP
    EVT[("logs/normalized/\nnormalized_events.jsonl")] --> LOOKUP
    LOOKUP --> ENGINE

    MODELS[("models/*.joblib\n(ai-engine artifacts, read-only)")] --> ML
    ENGINE --> FEAT --> ML --> ENGINE

    FS[("feature-store\nOfflineFeatureStore SQLite, read-only")] --> HIST
    ENGINE --> HIST --> ENGINE

    ENGINE --> MITRE --> ENGINE
    ENGINE --> RISK --> ENGINE
    ENGINE --> REM --> ENGINE
    ENGINE --> LLM --> ENGINE

    ENGINE -->|"AlertExplanation.to_dict()"| API["GET /explain/{detection_id}\nGET /healthz"]
    API -.->|"planned — see §8"| PROXY["soc-dashboard-api\n/api/explain/*"]
    PROXY -.-> UI["soc-dashboard\nExplanation panel"]
```

## 2. On-demand service, not a passive read

`feature-store` and `model-monitor` both follow the same shape: a background process writes rows to SQLite/Redis, and `soc-dashboard-api` reads that store directly off a shared read-only volume. `explainable-ai` doesn't fit that shape, because generating an explanation is a real-time compute operation — a SHAP `TreeExplainer` call and, when credentials are configured, a live Claude round-trip — triggered by one specific action: an analyst opening one specific alert. There's nothing to precompute for every detection ever written; explanations are computed for the one the analyst is looking at, when they look at it. So `explainable-ai` runs its own FastAPI service (`GET /explain/{detection_id}`) rather than writing to a file another service polls.

## 3. Schema-parity feature extraction

`explainable_ai/features.py` is a byte-for-byte reimplementation of `ai-engine/ai_engine/features.py`'s 23-feature `FEATURE_SCHEMA`, `extract_event_features()`, and `to_vector()` — the same per-service isolation convention every engine in this project follows, with one added correctness constraint no other reimplemented module in the project carries: column order must match `ai-engine`'s copy *exactly*, or every SHAP value and decision-path step this service computes would be silently attributed to the wrong feature name (index 5 meaning `is_process` here but `is_network` in the model that was actually trained on it). `tests/test_features_schema_parity.py` guards this directly — a test-only exception to the isolation convention, it imports `ai-engine`'s real `features.py` off disk and asserts exact equality of both `FEATURE_SCHEMA` and `extract_event_features()` output across four representative fixture events, so a schema change on one side that isn't mirrored on the other fails CI immediately instead of silently corrupting every explanation the service produces.

## 4. Model loading — thin joblib read, not a full import

`model_loader.py` reads `payload["model"]` / `payload["label_encoder"]` directly out of `ai-engine`'s `.joblib` artifacts, rather than importing `ai_engine.log_classifier.LogClassifier` / `ThreatClassifier`. Everything this service needs from a trained model — the fitted estimator SHAP and decision-path extraction walk — is the raw object those wrapper classes already store; importing `ai_engine` wholesale would mean installing its heaviest dependency (`sentence-transformers`, which pulls in `torch`) into this service to reach two attribute lookups. `ai-engine`'s own Dockerfile already flags itself as the heaviest image in the project for exactly this reason — this service specifically avoids inheriting that weight.

## 5. Real explainability, not approximated

| Capability | Method | Why this one |
|---|---|---|
| **Feature contribution ("which features contributed most")** | `shap.TreeExplainer` — exact, polynomial-time SHAP for tree ensembles | Not `KernelExplainer` (sampling-based, orders of magnitude slower for a model type `TreeExplainer` already handles exactly). Handles both SHAP return shapes across versions: legacy list-of-per-class-arrays and modern `(n_samples, n_features, n_classes)`. |
| **Feature importance** | `estimator.feature_importances_` (global) combined with per-alert SHAP (local) | Two different questions, kept distinct: "what this model generally relies on" vs. "what drove this one prediction" — never conflated into one number. |
| **Decision path ("why it was triggered", model side)** | Real tree-structure walk: sklearn's `tree_.feature/.threshold/.children_left/.children_right` for RandomForest; `Booster.trees_to_dataframe()` for XGBoost | Decision path answers "which literal if/else branches fired," a different question than SHAP's "which features contributed," even though both explain the same tree model. XGBoost's split convention (`<` for the "Yes" branch) differs from sklearn's (`<=`) and is handled explicitly, not assumed. |
| **Ensemble honesty** | `tree_agreement_pct` on every RandomForest decision path | A Random Forest's real prediction is a vote across 50–200 trees; no single tree's path is "the" reason for the ensemble's output. Walking tree 0 and disclosing what fraction of the whole forest agrees with the explained class is the honest way to show one concrete, readable path without overclaiming it's the full accounting. |

## 6. Historical comparison and behavioral deviation

`historical_comparison.py` imports `feature_store.models.EntityType` and `feature_store.offline_store.OfflineFeatureStore` directly — a documented cross-service exception to the per-service isolation convention, the same one `kafka-streaming-layer/streaming_sdk/adapters/normalizer_stage.py` already established (try a plain import first, fall back to `sys.path` injection of the sibling service directory for local dev). Re-deriving `OfflineFeatureStore`'s point-in-time SQL locally would mean a second copy of that query logic drifting out of sync with the real one, for a service whose entire job here is "explain what feature-store's own numbers already mean" — worth the exception in a way the smaller, simpler logic below (feature extraction, risk formula, MITRE narratives) isn't.

The baseline window explicitly excludes the most recent hour (`exclude_recent_seconds`) — comparing a host's current spike against a baseline that includes that same spike would dilute the very deviation being measured. `compare_to_baseline()` returns a z-score and a plain-English `deviation_label` ("insufficient history", "within normal range", or a magnitude/direction phrase with a ratio, e.g. "notably above this entity's typical value (4.5x typical)"); `summarize_behavioral_deviation()` collapses every feature comparison with `|z| >= 2` into one analyst-readable sentence, the top 3 sorted by magnitude.

## 7. Risk reasoning, MITRE narrative, and remediation — real formula, curated knowledge

`risk_reasoning.py` reimplements `threat-detection-engine/detection/risk.py`'s exact `RiskScorer.score()` constants and formula — `base(severity) + min(mitre_confidence_bonus, 25) + (10 if behavior engine) + min(evidence_bonus, 15)`, clamped 0–100 — decomposing a detection's already-computed `risk_score` back into the real factors that produced it, not an approximation. `mitre_explainer.py` carries a curated narrative table for the 14 technique IDs this project's own detection/behavior engines actually emit (the same scoping reasoning `threat-detection-engine/detection/mitre.py`'s own curated table gives, pending the dedicated `mitre-mapper` service `docs/FUTURE_SCOPE.md` already scopes for the full ATT&CK corpus), with a generic tactic-based fallback for anything outside that set. `remediation.py` covers all 10 real `ThreatCategory` values with 3–4 priority-ordered steps each (contain first, investigate second, harden last) plus a generic fallback — domain knowledge no model or statistic in this pipeline computes, so it's authored rather than derived.

## 8. LLM explainer — real call, honest degradation

`llm_explainer.py`'s `LLMExplainer` lazily constructs `anthropic.Anthropic()` (same pattern as `ai-engine/ai_engine/llm_client.py`'s `ClaudeClient`, reimplemented per-service) and attempts one real Claude call per alert producing both summaries in a single round trip, split on a `---` delimiter: a technical analyst summary naming specific features/numbers/techniques, and a plain-English executive summary with no jargon. Any failure — no credentials, a network error, a malformed response — falls back to a deterministic template built from the same computed data (top features, MITRE narratives, risk factors, remediation, behavioral-deviation summary). `AlertExplanation.llm_generated` is always set honestly, never assumed `True`: a caller needs to know whether it's looking at genuinely LLM-authored prose or a template, the same posture this field's own docstring states. This environment's `ANTHROPIC_API_KEY` is unset, so every explanation generated in local testing used the template path — verified correct, and separately verified that a real SDK call failure (a bare `TypeError` from `anthropic`'s `_validate_headers()`, not `anthropic.APIError`) is caught by the broader exception handler and degrades safely rather than crashing the pipeline.

## 9. Two related but independent explanation signals

`ExplanationEngine.explain()` (`pipeline.py`) explains a detection's own rule/behavior reasoning — MITRE, risk, remediation, trigger — always, from the detection record alone. It *additionally* explains what a classical ML model (`threat_classifier` preferred, `log_classifier` fallback) says about the *same underlying event*, when both a trained artifact and the original normalized event are available. These are deliberately not forced into one signal: `threat-detection-engine`'s rule/behavior engines are what actually produced the alert, while `ai-engine`'s classifiers score the same event independently (confirmed via `ai-engine`'s own pipeline docstring — detections and classical-model scoring are two separate input streams, not sequential stages). The explained class is the detection's own `category` when the model recognizes that label, not blindly the model's own top prediction — an analyst asking "why persistence" wants to see what pushed the model toward *persistence* specifically. When the model's own top prediction disagrees with the detection's category, that disagreement is surfaced as a `warnings` entry, not hidden.

Every other honest-degradation path in the pipeline works the same way: no trained model artifact → a warning, SHAP/decision-path sections empty; no original event found → a warning, model section empty; no host on the detection, or no `feature-store` configured → a warning, historical comparison empty. Nothing is fabricated to fill a gap.

## 10. Verification

- SHAP: verified against both a binary RandomForest and a multiclass (3-class) XGBoost model trained on real `extract_event_features()` output, for both SHAP return shapes.
- Decision path: RandomForest path verified against a real 3-step split sequence including a genuine tree-agreement disagreement case (`tree_agreement_pct=0.0%` caught live, not assumed); XGBoost path verified against a real 4-step split sequence with the correct `<`/`>=` branch convention.
- Historical comparison: real z-score=19.8 for a 45-vs-baseline-mean-9.97 spike correctly labeled "4.5x typical"; correct "within normal range" for a stable feature; correct "insufficient history" for an unseen entity.
- Risk reasoning: factor sums verified to exactly match the real formula, including the capped case (70+25+10+8=113, clamped to 100 upstream) and the exact-match uncapped case.
- Remediation: all 10 real `ThreatCategory` values verified to return ≥3 steps; unknown category verified to fall back correctly.
- LLM: template fallback verified to produce correct, grounded text from real computed data; a real Anthropic SDK failure mode verified to degrade safely without crashing.
- Full pipeline: end-to-end `ExplanationEngine.explain()` verified against a realistic persistence detection with every section populated correctly and internally consistent (e.g. `severity_rank` as the dominant SHAP contributor for a high-severity persistence event).
- Live HTTP: a real `uvicorn` server exercised over real HTTP with realistic JSONL fixtures — `GET /healthz` → 200, `GET /explain/{known_id}` → 200 with a risk total that exactly matches the real formula for the given inputs, `GET /explain/{unknown_id}` → 404.

See `services/explainable-ai/tests/` (87 tests) for the permanent regression suite.

## 11. Remaining work

Backend and tests are complete. Not yet done, tracked as explicit next steps rather than silently assumed:

1. **`soc-dashboard-api` proxy router** (`app/routers/explain.py`) — a thin HTTP proxy to `explainable-ai`'s `/explain/{detection_id}`, the same "frontend only talks to one API origin" pattern every other engine's dashboard integration follows, noted in `explainable_ai/main.py`'s own module docstring.
2. **Docker Compose wiring** — a `Dockerfile` for `explainable-ai`, a compose service entry, and read-only volume mounts for `models/` and `feature-store`'s SQLite file.
3. **Frontend explanation UI** — React components for the feature-contribution chart, decision path, historical comparison, MITRE/risk/remediation sections, and the two summaries, wired into the alert detail view and live-verified in a real browser session.
