# AI Engine

Phase 5: the component that adds statistical and generative intelligence on
top of everything Phases 2-4 already built. Where the detection engine
(Phase 4) answers "does this match a known pattern" with deterministic
rules, this engine answers three harder questions rules structurally
can't: "does this look statistically unusual, even with no rule for it,"
"how likely is this specific detection to be worth an analyst's time," and
"can a machine write the triage note a human would otherwise write by
hand." Six capabilities, five model families, each chosen for what it's
actually good at — not one model stretched to cover everything.

## The six capabilities, and which model does each

| Capability | Model | Why this model, specifically |
|---|---|---|
| Anomaly Detection | **Isolation Forest** | The only capability here that must be unsupervised — it exists to catch what no rule or label can name in advance. Isolates outliers by random partitioning, which stays well-behaved across the very mixed count/ratio/byte-scale feature space behavioral windows produce, with no manual per-feature scaling. |
| Log Classification | **Random Forest** | Real captured data on this project's own machine was >97% low-relevance system noise (see `services/log-normalization-engine`'s own integration numbers). This is the volume-reduction layer — noise vs. notable — before anything else looks at an event. Bagging resists overfitting on a *weakly*-labeled training set better than a single tree or a more expressive model would. |
| Threat Classification | **XGBoost** | An ML second opinion alongside Phase 4's rules — trained on the rule engine's *own* output as weak labels, so it generalizes past the exact patterns those rules hardcode. Gradient boosting concentrates capacity on the rare attack classes a bagged forest would average away, and produces calibrated-enough probabilities to rank confidence, not just a label. |
| Incident Summarization | **LLM (Claude)** | Generative and explanatory — turning structured evidence into prose an analyst can act on in seconds. None of the classical models here produce sentences; this is the one component built for exactly that. |
| Root Cause Analysis | **LLM (Claude) + Sentence Transformers** | Same generative need as summarization, but root-cause narratives are exactly where an ungrounded LLM is most likely to sound plausible and be wrong. Sentence Transformers retrieve semantically similar past incidents as grounding context before the LLM reasons — a lightweight RAG pattern, not a bare API call. |
| False Positive Reduction | **XGBoost** (second instance) | Same problem shape as Threat Classification — skewed tabular classification — but a different question (given a *detection* already exists, was it right?) over a different feature space (the detection's own fields, not the underlying event's). Two small models, each answering one question, rather than one model overloaded with two feature schemas. |

Full per-model reasoning — including the two real bugs this project's own
verification run caught (see below) — lives in each module's docstring:
`anomaly.py`, `log_classifier.py`, `threat_classifier.py`,
`false_positive_reducer.py`, `llm_client.py`, `root_cause_analyzer.py`.

## Two input streams, six outputs

```
Phase 3 normalized events ──► Log Classification ──► notable? ──► Threat Classification
                          └─► Anomaly Detection (tumbling per-host windows)

Phase 4 detections ──► False Positive Reduction ──► likely real + high severity?
                                                              └─► Incident Summarization
                                                              └─► Root Cause Analysis
```

`AIEngine.process_event()` and `AIEngine.process_detection()` in
`pipeline.py` are two separate entry points, not one generic method,
because they're structurally different questions over different data:
Anomaly Detection, Log Classification, and Threat Classification need to
see *everything*, including what Phase 4 never flagged — a classifier can't
learn "noise" from a stream Phase 4 already filtered down to detections.
False Positive Reduction, Incident Summarization, and Root Cause Analysis
exist specifically to add judgment on top of what Phase 4 already decided.

**LLM calls are gated, not run on every detection** — only detections with
`severity` in `{high, critical}` **and** a false-positive probability below
`0.6` (the two signals this engine itself produces) trigger a summary and
an RCA. Running an API call on every low-severity detection would make
pipeline latency and cost dominated by a third party for no analyst value.

## Weak supervision: how three supervised models get labels with no analyst corpus yet

This project has no human-labeled training data. `training.py` bootstraps
three of the four classical models from signal that already exists in the
pipeline, and is explicit in every place it's used about which labels are
real signal and which are a documented placeholder:

- **Log Classification** — "notable" derived from Phase 3's own
  `risk_score`/MITRE mapping.
- **Threat Classification** — labels come from **actually running Phase
  4's `RuleEngine`** against each training event and using whichever rule
  fired (or `"benign"`) as the label. This is the one place in the whole
  AI-SOC project where offline training code imports another service's
  code directly — a deliberate, narrow exception to the service-
  independence principle every *live* service in this pipeline follows.
  Training runs once, out of band; re-implementing Phase 4's rule logic
  here instead of importing the real thing would just create a second copy
  that silently drifts out of sync with what's actually protecting the
  pipeline. One real limitation this produces, worth stating plainly:
  weak labels only come from Phase 4's *stateless rules*, not its
  behavior-engine detections (port scanning, credential attacks, data
  exfiltration, DNS tunneling, lateral movement) — those need multi-event
  context a single training event can't supply. Verified on a real run:
  of six weakly-labeled categories that appeared, all were rule-sourced
  (`persistence`, `suspicious_download`, `reverse_shell`, `malware_behavior`,
  `privilege_escalation`); none were behavior-only categories.
- **False Positive Reduction** — cannot be weakly supervised by Phase 4's
  own rules without being circular (the rules can't grade their own
  homework). `generate_seed_fp_feedback()` produces a small, **explicitly
  synthetic** dataset from a documented heuristic, standing in for the real
  analyst-feedback loop (`alerts.status`, already scoped in the Phase 0
  architecture) that doesn't exist yet — never presented as ground truth.
- **Anomaly Detection** needs no labels at all — that's the point of
  choosing an unsupervised model for this one capability.

## Verified against real data, not just unit tests — and it caught real bugs

**56 unit tests** (`pytest -q`, ~20s, including one that loads the real
~90MB Sentence Transformer model) cover feature extraction, every
classical model's fit/predict/save/load cycle, the LLM modules' fallback
*and* mocked-success paths, and the full pipeline's gating logic.

Writing and running those tests against real data — not synthetic-only
fixtures — caught four genuine bugs before this reached anyone:

1. **XGBoost + `sample_weight` silently stopped learning.** Inverse-
   frequency weights summing to exactly 1.0 per class collided with
   XGBoost's default `min_child_weight=1` (a threshold on the *sum* of
   leaf weights, not a sample count) — nearly every split got pruned, and
   the model degenerated to predicting the same probability for every
   class. Fixed by switching to sklearn's "balanced" weight formula, which
   keeps per-class weight sums of order `n_samples` instead of `1.0`.
2. **A malformed `cmdline` field could crash feature extraction.** `" "
   .join(...)` on a non-list value raised `TypeError`, contradicting this
   module's own "never raises" promise. Fixed by checking `isinstance(...,
   list)` before iterating.
3. **The LLM client's "disable after failure" flag was set but never
   checked** — a 24/7 run with no API key configured would re-attempt
   (and re-fail) the same doomed request on every single detection instead
   of disabling itself once. Fixed by checking the flag at the top of
   `complete_structured()`, not just inside client construction.
4. **`ThreatClassifier` crashed on real training data.** Hardcoding
   `objective="multi:softprob"` broke XGBoost's automatic `num_class`
   inference whenever fewer than three classes appeared in a training run
   — a routine outcome for weakly-labeled data, not an edge case. Fixed by
   letting XGBoost auto-select the objective from the data.

**Then the full pipeline was run for real**, on the actual five-phase
chain: Phase 2 captured real telemetry plus a synthetic multi-category
scenario (port scan, credential attack chained into a successful login,
persistence write, reverse shell, malware masquerading, privilege
escalation) run through the *real* Phase 2 raw-event schema; Phase 3
normalized all of it; Phase 4 produced 14 real detections; this engine
trained on that output and processed it end to end:

```
810 log classifications | 7 threat classifications | 14 false-positive scores
7 incident summaries | 7 root cause analyses
```

With no Anthropic API key configured in the verification environment, the
LLM-powered capabilities correctly and automatically fell back to their
template path — and that fallback correctly reconstructed the real causal
chain for the planted persistence artifact directly from evidence (`File
created: .../LaunchAgents` → `File created: .../com.fake.persistence.plist`),
with no LLM involved. The mocked-success path (`tests/test_llm.py`)
separately verifies the real-API code path — prompt construction, schema
validation, response parsing — without needing live credentials to prove
the wiring is correct.

## Running it

```bash
cd services/ai-engine
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
# macOS only: xgboost needs the OpenMP runtime
brew install libomp

# Train all four classical models
.venv/bin/python main.py train \
  --events ../../logs/normalized/normalized_events.jsonl \
  --detections ../../logs/detections/detections.jsonl \
  --models-dir models

# One-shot: process whatever's already in logs/normalized/ and logs/detections/
.venv/bin/python main.py run --mode once \
  --events-dir ../../logs/normalized --detections-dir ../../logs/detections \
  --output-dir ../../logs/ai_findings

# 24/7: tail both live output files, Ctrl-C to stop
.venv/bin/python main.py run --mode follow \
  --events-dir ../../logs/normalized --detections-dir ../../logs/detections \
  --output-dir ../../logs/ai_findings
```

Set `ANTHROPIC_API_KEY` (or run `ant auth login`) to enable real LLM
summaries and root cause analyses — without it, `IncidentSummarizer` and
`RootCauseAnalyzer` degrade to their evidence-grounded template fallback
automatically, logging a warning once rather than failing the run.

```bash
.venv/bin/python -m pytest tests/ -v
```

## What's next

This engine writes findings; nothing yet reads them back to close the
loop. Per the Phase 0 architecture, the natural next step is wiring this
engine's `false_positive_score` findings into the **Incident Manager**'s
alert triage, and its `incident_summary`/`root_cause_analysis` findings
into whatever surfaces cases to an analyst (the dashboard the original
architecture scoped) — plus, longer term, replacing
`generate_seed_fp_feedback()`'s synthetic labels with real analyst
feedback the moment any exists, closing the loop this phase deliberately
left open.
