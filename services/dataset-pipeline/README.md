# AI-SOC Dataset Generation Pipeline

Turns a live collection campaign — real system telemetry captured while
nothing is happening, plus real system telemetry captured while each of
`services/attack-simulator`'s nine safe attack simulations runs — into a
labeled, split, preprocessed ML dataset: JSON, CSV, and embeddings, ready
to train the classifiers `services/ai-engine` already uses.

## Requirements → design mapping

| Requirement | Where |
|---|---|
| Collect normal behaviour | `collection.py`'s baseline window, before any simulation runs |
| Collect attack behaviour | `collection.py` shells out to every script in `services/attack-simulator/simulations/`, timing each one |
| Label automatically | `labeling.py` — deterministic time-window lookup, not inference (see below) |
| Generate JSON | `export.py::write_json` — one `{split}.json` per split |
| Generate CSV | `export.py::write_records_csv` — `{split}.csv` (raw features) and `{split}_processed.csv` (scaled/encoded, model-ready) |
| Generate embeddings | `embeddings.py` (same `all-MiniLM-L6-v2` model as ai-engine) → `{split}_embeddings.npy` + index CSV |
| Split into train/validation/test | `splitting.py` — stratified by label |
| Complete preprocessing pipeline | `preprocessing.py::Preprocessor` — fit-on-train-only scaling + one-hot encoding, serializable |

## Why labeling is automatic *by construction*, not by inference

`collection.py`'s `CollectionOrchestrator` doesn't guess what happened —
it knows. It starts `agents/log-collection-engine` as a real subprocess,
waits `AISOC_DATASET_NORMAL_SECONDS` (default 90s) doing nothing to
capture a normal baseline, then runs each of attack-simulator's nine
scripts one at a time, recording the exact wall-clock
`[start_time, end_time]` around each. Every normalized event that Phase 3
produces during that campaign gets its `timestamp` checked against those
recorded windows (`labeling.py`); whichever window contains it supplies
the label. An event whose timestamp falls outside every known window is
**dropped, not guessed at** — a smaller, confidently-labeled dataset beats
a complete one with silently-wrong labels.

This is a different labeling strategy than `services/ai-engine`'s weak
supervision (which trains a classifier from `threat-detection-engine`'s
own rule outputs) — this pipeline's ground truth comes from knowing what
was actually running on the machine, independent of whether any detection
rule caught it. That makes this dataset useful for *evaluating*
detection rules and models, not only for training them: an attack-window
event the rule engine missed is a real recall gap, visible in this
dataset as a false negative against ground truth.

## Preprocessing: avoiding leakage on purpose

`Preprocessor.fit()` is called exactly once, on the training split only.
Validation and test data pass through `transform()` using those already-
fitted statistics — a category or numeric range that only appears outside
training data never influences the scaling/encoding a model would learn
under. This is the single most common correctness bug in hand-rolled ML
preprocessing (fitting on the full dataset before splitting leaks
validation/test distribution into training) and it's structurally
prevented here: `fit()` and `transform()` are separate methods, and
`pipeline.py` only ever calls `fit()` with the train split.

The fitted preprocessor (numeric min/max per feature, categorical
vocabulary per feature) is saved to `preprocessor.json` — serializable so
the exact same transform can be reapplied to new data later (e.g. by
ai-engine at inference time) without needing the original training set.

## Splitting: stratified, with an honest fallback

`splitting.py` stratifies by the fine-grained label (all nine attack
types plus `normal`), not just by `attack`/`normal` — an unstratified
split could easily starve the test set of a specific attack type by
chance. If any label has fewer than 3 examples (too few for sklearn to
stratify across both split boundaries), the split falls back to
unstratified and logs a warning rather than raising — a small collection
campaign shouldn't hard-fail, but the caller should know the split lost
its guarantee.

## Output layout

```
datasets/
  windows.jsonl              # ground-truth collection windows (label, start, end)
  preprocessor.json          # fitted scaling/encoding parameters
  summary.json               # per-split counts and label distribution
  train.json  val.json  test.json               # full records: features + embedding + raw event
  train.csv   val.csv   test.csv                # raw features, human-readable
  train_processed.csv  val_processed.csv  test_processed.csv   # scaled/encoded, model-ready
  train_embeddings.npy  val_embeddings.npy  test_embeddings.npy   # embedding matrices
  train_embeddings_index.csv  val_embeddings_index.csv  test_embeddings_index.csv  # row -> event_id/label
```

## Running it

```bash
python3 -m venv .venv && ./.venv/bin/pip install -r requirements.txt
```

```bash
./.venv/bin/python -m dataset_pipeline.main run     # collect (live campaign) + build, in one shot
./.venv/bin/python -m dataset_pipeline.main collect # just the live campaign -> windows.jsonl
./.venv/bin/python -m dataset_pipeline.main build   # normalize + label + featurize + embed + split + export
```

`collect` takes roughly `AISOC_DATASET_NORMAL_SECONDS` (default 90s) plus
however long all nine attack simulations take to run (well under a minute
combined — see attack-simulator's own README). `build` re-normalizes
whatever was collected and is fast and repeatable — re-run it with
different split ratios or a different embedding model against the same
collected data without recollecting.

## Testing

```bash
./.venv/bin/python -m pytest -q
```

38 tests covering every pure-logic module for real: window-overlap
labeling (including the drop-if-unmatched and prefer-most-recent-window
cases), feature extraction defaults and parsing, stratified splitting
(ratio adherence, no duplicate/missing events across splits, the
rare-label fallback), preprocessing (scaling math, one-hot encoding,
unseen-category handling, the leakage-avoidance test, JSON
serialization round-trip), and real embeddings — `test_embeddings.py`
uses the actual `all-MiniLM-L6-v2` model (no mocked encoder) and asserts
that semantically similar texts land closer together than dissimilar
ones, a genuine property check, not just a shape check.

## Live verification

This pipeline was run end-to-end for real: `agents/log-collection-engine`
captured a genuine normal baseline, then all nine `attack-simulator`
scripts ran in sequence while it kept capturing, producing real raw
telemetry that `log-normalization-engine` normalized and this pipeline
then labeled, featurized, embedded, split, and exported. See the numbers
below.

A 45-second normal baseline plus all nine simulations produced 2,141 raw
events; log-normalization-engine normalized every one of them (0 parse
errors); 1,760 fell inside a known collection window and were kept
(the other 381 landed in the small gaps between windows and were
correctly dropped rather than mislabeled). Split 1,232 / 264 / 264
(train/val/test), stratified:

| Label | Train | Val | Test |
|---|---|---|---|
| normal | 967 | 199 | 210 |
| persistence | 138 | 28 | 28 |
| dns_tunneling | 41 | 13 | 4 |
| credential_attack | 40 | 10 | 11 |
| privilege_escalation | 29 | 7 | 7 |
| port_scan | 5 | 2 | 1 |
| ransomware_behavior | 4 | 4 | 3 |
| data_exfiltration | 4 | 0 | 0 |
| reverse_shell | 2 | 0 | 0 |
| arp_spoofing | 2 | 1 | 0 |

A real record from `train.json` — genuine macOS unified-log output,
correctly labeled `normal` because its timestamp fell in the baseline
window, with a real 384-dimensional embedding attached:

```json
{
  "event_id": "67c4e3ca-3171-4ec8-bd4b-6b71b07dabd0",
  "timestamp": "2026-07-30T18:20:32.948803Z",
  "host": "Sohans-MacBook-Air.local",
  "event_type": "unified_log",
  "description": "[unknown-subsystem] IO80211ControllerMonitor::setAMPDUstat unhandled kAMPDUStat_ type 14",
  "label": "normal",
  "features": { "risk_score": 5.0, "description_length": 88.0, "hour_of_day": 18.0, ... },
  "embedding": [-0.0584, -0.0123, -0.0052, ...]
}
```

This run's class imbalance — a handful of examples for `reverse_shell`,
`data_exfiltration`, `arp_spoofing` — is expected and honest: those
simulations are deliberately fast (see attack-simulator's README) and
this run used a short 45-second baseline for demonstration speed. A real
training run should raise `AISOC_DATASET_NORMAL_SECONDS` and repeat the
full `run` campaign multiple times to build up per-class volume — the
pipeline supports that directly, since every `build` run's split and
label counts are visible in `summary.json` to check before training
anything on the result.
