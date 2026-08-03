# Detection Engineering Platform

**Author posture:** Senior Detection Engineer design review.
**Status:** Implemented and live-verified — real Sigma-grammar parsing (including the full condition mini-language), a real recursive-descent condition parser instead of `eval()`, real sliding-window stateful executors for all five multi-event rule types, a real SQLite-backed versioning/audit store, and 201 passing tests including nine realistic sample rules (one per rule-type family, two for Sigma and two for temporal) each verified against a hand-authored fixture through the platform's own `rule_tester`.

## 1. What this is

`threat-detection-engine` (this project's Phase 4) hardcodes ten threat categories directly in Python — real, tested, but a rule change means a code change and a redeploy. This platform is the general-purpose layer underneath that idea: rules are *data* (YAML), not code, with a real Sigma-compatible parser for importing the huge existing library of community Sigma rules, a native schema for the multi-event correlation patterns Sigma's core spec doesn't cover well, and the full lifecycle an actual detection engineering team needs around a rule — validate it, test it against fixtures, simulate it against real history, version it, enable/disable it, and see what its risk actually adds up to in combination with everything else that fired.

```mermaid
flowchart LR
    subgraph Author["Authoring"]
        SIGMA["*.yml — Sigma format"]
        CUSTOM["*.yml — custom schema\n(threshold/correlation/sequence/temporal/behavioral)"]
    end

    SIGMA --> PARSE["sigma_parser.py"]
    CUSTOM --> PARSE2["custom_parser.py"]
    PARSE --> AST["Condition AST\n(models.py)"]
    PARSE2 --> AST
    AST --> VALIDATE["validator.py"]
    VALIDATE --> STORE[("store.py\nSQLite: versions + audit log")]

    STORE --> EXEC["execution_engine.py"]
    EXEC --> STATELESS["engine/stateless.py"]
    EXEC --> THRESH["engine/threshold.py"]
    EXEC --> CORR["engine/correlation.py"]
    EXEC --> SEQ["engine/sequence.py"]
    EXEC --> TEMP["engine/temporal.py"]
    EXEC --> BEHAV["engine/behavioral.py"]

    STATELESS --> DET["Detection"]
    THRESH --> DET
    CORR --> DET
    SEQ --> DET
    TEMP --> DET
    BEHAV --> DET
    DET --> RISK["risk_aggregator.py"]

    VALIDATE -.-> TESTER["rule_tester.py\n(synthetic fixtures)"]
    VALIDATE -.-> SIM["simulator.py\n(real historical events)"]
```

## 2. Seven rule types, two families

Real detection-engineering platforms (Sigma's own correlation spec, Elastic's query/threshold/EQL-sequence rule types, Splunk's correlation searches) all converge on the same split: "does one event match a pattern" and "does a sequence of events over time match a pattern" are different computational problems. This platform makes that split explicit as seven types in two families:

**Stateless, single-event** — one event in, match or no match, no memory:
- **`sigma`** — the real [Sigma](https://github.com/SigmaHQ/sigma-specification) YAML format: named selections, field modifiers (`contains`/`startswith`/`endswith`/`re`/`all`/`gt`/`gte`/`lt`/`lte`/`exists`), bare `*wildcard*` shorthand, and the full condition mini-language (`and`/`or`/`not`, parentheses, `N of selection*`, `all of them`). `base64`/`base64offset`/`windash`/`cidr` modifiers and Sigma's newer `correlation:` extension are explicitly rejected with a clear error rather than silently mis-parsed — this platform's own five stateful types cover that ground with a schema native to this project's event shape instead.
- **`custom`** — this project's own simpler direct-condition schema for the same stateless matching, when a rule doesn't need Sigma's full selection/condition-string grammar.

**Stateful, multi-event** — a sliding window of events grouped by an entity key (host/user/whatever `group_by` names), each type asking a structurally different question of that window:

| Type | Question | Example |
|---|---|---|
| `threshold` | *How many* matching events occurred? | 5+ failed logins in 90s |
| `correlation` | Did distinct patterns A **and** B each occur, unordered? | A download **and** a tmp-dir execution, any order, within 5 min |
| `sequence` | Did patterns A, B, C occur **in that order**? | download → execute → persist, in that order, within 10 min |
| `temporal` | *When* did it happen, or *how does the rate compare to history*? | privesc at 2am; a 3σ spike in process-start rate vs. a 2-hour baseline |
| `behavioral` | Does a boolean expression over several **aggregated metrics** hold? | `persistence_writes >= 1 and network_connections >= 5` |

`behavioral` is the data-driven generalization of what `threat-detection-engine/behaviors/*.py` hardcodes in Python per category — the same idea, authored in YAML instead of a new Python class per detection.

## 3. Condition parsing — real grammar, no `eval()`

Both the Sigma condition string (`selection and not filter`, `1 of selection_*`, `all of them`) and BEHAVIORAL's boolean expression (`a >= 1 and b >= 5`) are untrusted, rule-author-supplied text — a rule file could come from a public Sigma repository or from a compromised internal source. `sigma_parser.py`'s condition mini-language gets a hand-written recursive-descent tokenizer/parser (`_parse_or`/`_parse_and`/`_parse_not`/`_parse_atom`); BEHAVIORAL's expression gets `expr_eval.py`, which walks Python's real `ast` module but only accepts `Compare`/`BoolOp`/`UnaryOp(Not)`/`Name`/numeric-or-boolean `Constant` nodes — no function calls, attribute access, subscripts, or anything else a bare `eval()` would let through. Both are verified with dedicated rejection tests (`__import__(...)`, attribute access, chained comparisons, `lambda`, unknown selection references) in `tests/test_expr_eval.py` and `tests/test_sigma_parser.py`.

## 4. Reaching into this project's event schema

Every rule condition ultimately resolves a field name against one normalized event (`log-normalization-engine`'s `UnifiedEvent` shape). `field_resolver.py` handles two gaps between that fixed, flat schema and what rules actually want to reference:

1. **Structured recovery from `raw_log`** — the same reimplementation (per this project's per-service isolation convention) as `threat-detection-engine/detection/structured.py`'s original: `raw_log` is JSON for every source except `wireshark`, which gets its own delimited-field parser matching the collector's exact output.
2. **Sigma field aliasing** — real Sigma rules are authored against Sysmon/Windows field names (`Image`, `CommandLine`, `User`, `DestinationPort`...) that have no literal equivalent in this project's macOS-sourced schema. A small curated alias table (`Image` → `process.exe`, `CommandLine` → `process.cmdline`, etc.) maps the common ones so an imported Sigma rule has a fighting chance of matching something — an honest, partial mapping; unmapped fields simply resolve to `None` and never match, the same as any other unknown field, not a crash.

## 5. Rule store: versioning, enable/disable, audit trail

`store.py` is SQLite-backed with two tables: `rules` (one row per rule, pointing at its `latest_version` and live `status`) and `rule_versions` (one immutable row per edit — never mutated in place, including rollback, which creates a *new* version whose content matches an old one rather than deleting history). Enable/disable is deliberately **not** a new content version — nothing about what the rule matches changed, only whether it's live — so it's a status flip on `rules.status` recorded in a separate `audit_log` table instead, keeping a rule's real change history free of enable/disable noise while still auditing every action (`created`/`updated`/`enabled`/`disabled`/`rolled_back`, who did it, when).

## 6. Execution: one instance per rule, not one shared engine state

`ExecutionEngine` dispatches stateless rules straight through `condition_eval.py` and builds one dedicated executor instance per stateful rule — each owning its own `_windows` dict keyed by that rule's `group_by` tuple, mirroring `threat-detection-engine/behavior_engine.py`'s own instance-per-detector design so a THRESHOLD rule's window for host `h1` can never collide with a different THRESHOLD rule's window for the same host. Every stateful executor uses a cooldown (suppress re-firing for the same key until the window rolls over) to avoid one real event burst producing a detection per event instead of one detection for the burst.

`SEQUENCE` tracks multiple concurrent in-progress attempts per key (a host can plausibly start two independent candidate chains close together) and clears all of them for that key once any one completes. `TEMPORAL`'s `baseline_deviation` mode buckets history by **age relative to `now`** (bucket 0 = the most recent `window_seconds`, bucket 1 = the `window_seconds` before that, and so on) rather than anchoring to a separately-drifting start timestamp — an earlier version anchored historical buckets differently from the current window and produced spurious deviations on perfectly regular traffic; the fix and the regression test that caught it are in `engine/temporal.py` and `tests/test_engine_temporal.py`. The same module also handles the zero-variance case honestly: a perfectly uniform baseline has zero standard deviation, and naively defaulting `z_score` to `0.0` in that case would silently hide *any* real spike, since dividing by zero is undefined either way — `z_score` is `inf` instead when the current count exceeds a zero-variance baseline, so the threshold check still behaves correctly.

## 7. Risk aggregation

`risk_aggregator.py` scores one `Detection` on its own merits (`score_detection`) — base points by level, a capped MITRE-confidence bonus, and a bonus for stateful rule types (multi-event correlation is structurally stronger evidence than a single field match) — then combines multiple detections for the *same entity* within a correlation window (`aggregate_risk`). The combined score is the **strongest individual detection's score**, not a sum — five low-severity rules firing together shouldn't outscore one genuinely critical detection — plus a capped bonus for how many *distinct* rules corroborated that entity, real additional signal that stays bounded rather than letting quantity alone inflate past what the strongest individual finding already established.

## 8. Rule testing vs. rule simulation — two different questions

- **`rule_tester.py`** ("Rule testing") — a rule engineer writes a small YAML fixture (sample events + expected `match`/`no_match`) colocated with the rule, and this runs it through the *real* parser/evaluator/executor a production run would use. Answers: "does the rule do what I intended on the cases I thought of." Stateful cases run through one fresh executor instance per case, so state never leaks between cases in the same fixture file.
- **`simulator.py`** ("Rule simulation") — dry-runs a rule (including a not-yet-enabled candidate) against real historical `normalized_events.jsonl` data, reporting match count, distinct entities affected, sample detections, and an estimated matches-per-day rate — without persisting anything. Answers: "what does the rule actually do against real traffic, including cases I didn't think of" — the false-positive-burden check before ever flipping a rule to enabled.

Both share one building block, `execution_engine.run_rule_over_events()`, which runs a single rule regardless of its *stored* enabled/disabled status — testing and simulating a disabled candidate rule is the entire point of both tools.

## 9. Sample rules

`sample_rules/` has nine real, curated rules — one per rule-type family (two each for `sigma` and `temporal`, covering both of `temporal`'s modes) — each with a fixture in `sample_rules/tests/` and MITRE ATT&CK mappings consistent with what `threat-detection-engine`/`explainable-ai` already use elsewhere in this project:

| File | Type | What it catches |
|---|---|---|
| `sigma_reverse_shell.yml` | sigma | `nc -e` reverse shell |
| `sigma_suspicious_download.yml` | sigma | `curl`/`wget` piping a remote `.sh` over plain HTTP |
| `custom_masquerading.yml` | custom | A system-binary name run from a hidden directory |
| `threshold_credential_stuffing.yml` | threshold | 5+ failed logins, same host+user, 90s |
| `correlation_download_then_exec.yml` | correlation | A download **and** a tmp-dir execution, same host, 5 min |
| `sequence_dropper_chain.yml` | sequence | download → execute → persist, in order, 10 min |
| `temporal_offhours_privesc.yml` | temporal (time_window) | Privilege escalation at 22:00–06:00 |
| `temporal_execution_spike.yml` | temporal (baseline_deviation) | 3σ spike in process-start rate vs. a 2-hour baseline |
| `behavioral_persistence_and_beacon.yml` | behavioral | A persistence write **and** 5+ outbound connections, 15 min |

`tests/test_sample_rules.py` parametrizes over every file in `sample_rules/` and asserts it validates cleanly and passes every case in its fixture — a change to any parser or executor that breaks one of these realistic rules fails CI immediately.

## 10. CLI

```bash
python -m detection_engineering_platform.main validate sample_rules/sigma_reverse_shell.yml
python -m detection_engineering_platform.main create sample_rules/sigma_reverse_shell.yml --author alice
python -m detection_engineering_platform.main list --status enabled
python -m detection_engineering_platform.main test --rule-id SIGMA-REVSHELL-001 sample_rules/tests/sigma_reverse_shell.test.yml
python -m detection_engineering_platform.main simulate --rule-id SIGMA-REVSHELL-001 /path/to/normalized_events.jsonl
python -m detection_engineering_platform.main run /path/to/normalized_events.jsonl   # every enabled rule + aggregated risk
python -m detection_engineering_platform.main versions SIGMA-REVSHELL-001
python -m detection_engineering_platform.main diff SIGMA-REVSHELL-001 1 2
python -m detection_engineering_platform.main rollback SIGMA-REVSHELL-001 1
python -m detection_engineering_platform.main disable SIGMA-REVSHELL-001
python -m detection_engineering_platform.main audit
```

The store's SQLite path is `AISOC_DETECTION_PLATFORM_DB`, defaulting to `data/rules.db` next to this README.

## 11. Verification

- Sigma parsing: real condition-string grammar verified against `and`/`or`/`not`, parentheses, `N of selection*`, `all of them`, list-of-maps selections (compiled to synthetic OR'd sub-selections), and MITRE technique/tactic extraction from `attack.*` tags.
- Custom schema: all five stateful specs plus the stateless `custom` type verified to parse correctly and reject malformed input (negative windows, too-few patterns/steps, invalid metric identifiers, unknown modes).
- Every stateful executor verified with real sliding-window scenarios: threshold cooldown and per-key isolation; correlation order-independence and cross-entity isolation; sequence strict ordering (including two deliberately-wrong orderings that must never fire); temporal off-hours wraparound past midnight and a real baseline-deviation spike against both a varying and a perfectly uniform baseline; behavioral multi-metric boolean combination and window pruning.
- Risk aggregation verified against hand-computed expected scores, including the 100-point clamp and the "strongest detection, not sum" behavior.
- All nine sample rules verified end-to-end through the real validator + rule tester, 38 individual fixture cases, all passing.
- Full CLI verified end-to-end: create → list → show → enable/disable → update → diff → rollback → audit → test → simulate → run, against a real temporary SQLite store.

See `tests/` (201 tests) for the permanent regression suite.

## 12. Honest scope

- No FastAPI service or frontend in this pass — the request scoped deliverables to the rule engine, parser, validator, execution engine, and unit tests; the CLI is included because every other service in this project has one and it's how the platform is actually operated, not because it was explicitly requested.
- `BEHAVIORAL` metrics are always event counts within the window — no sum/average/min/max aggregate types, since nothing this platform's own sample rules or `threat-detection-engine`'s hardcoded categories need is naturally anything other than "how many things happened."
- Sigma support is a real, documented subset (see §2) — `base64`/`windash`/`cidr` modifiers and the newer Sigma `correlation:` extension are rejected with a clear error, not silently mis-parsed or ignored.
- `simulator.py`/`main.py`'s `run` command load an entire JSONL file into memory — the same scale judgment call `soc-dashboard-api`'s `DataStore` and `explainable-ai`'s `detection_lookup.py` already make for this project's data volume, not re-justified per module.
