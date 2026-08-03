# Threat Detection Engine

Phase 4: the component that turns Phase 3's normalized event stream into
actual findings. Where Phase 3 answers "what happened, in one consistent
shape," this engine answers "does what happened matter, and how much" —
across ten threat categories, using two complementary detection
strategies, a MITRE ATT&CK mapping, a transparent risk score, and a
severity classification with analyst-set floors.

## Two engines, because one event is not always enough evidence

**Rule Engine** (`rule_engine.py`) — stateless, single-event, Sigma-style
pattern matching. A LaunchAgents write, a `curl | bash` pipe, an `nc -e`
invocation: each is worth flagging the instant it happens, with no need to
wait and see what else occurs. Covers: **persistence**, **suspicious
downloads**, **reverse shells**, **malware behaviour** (masquerading /
hidden-directory execution), **privilege escalation**, and the
single-query shape check for **DNS tunneling**.

**Behaviour Engine** (`behavior_engine.py`) — stateful, sliding-window
correlation across multiple events grouped by host/user/process. Some
attacks are structurally invisible to a single-event rule: one failed
login is nothing; five in ninety seconds is credential stuffing. One
connection to a new port is nothing; sixteen distinct ports from one
process in sixty seconds is a scan. Covers: **port scanning**,
**credential attacks**, **data exfiltration**, the volumetric half of
**DNS tunneling**, **lateral movement** (proxied as "success right after
several failures" — see the honest scope note in
`behaviors/lateral_movement.py`), and a **malware behaviour**
dropper-then-beacon correlation.

Three categories (malware behaviour, DNS tunneling, and — implicitly,
through persistence writes feeding the dropper-beacon detector —
privilege-adjacent persistence) are covered by *both* engines
deliberately: a cheap rule catches the obvious single-shot case fast, a
behavior detector catches the subtler multi-step version the rule alone
would miss. Real SOC tooling layers detection the same way for the same
reason.

| Category | Rule engine | Behaviour engine |
|---|---|---|
| Port scanning | — | `BEHAVIOR-PORTSCAN-001` |
| Persistence | `PERSIST-001/002` | (feeds `BEHAVIOR-MALWARE-001`) |
| Credential attacks | — | `BEHAVIOR-CREDATTACK-001` |
| Data exfiltration | — | `BEHAVIOR-EXFIL-001` |
| Suspicious downloads | `DOWNLOAD-001` | — |
| Malware behaviour | `MALWARE-001/002` | `BEHAVIOR-MALWARE-001` |
| Reverse shells | `REVSHELL-001..004` | — |
| DNS tunneling | `DNSTUNNEL-001` (shape) | `BEHAVIOR-DNSTUNNEL-001` (volume) |
| Privilege escalation | `PRIVESC-001` | — |
| Lateral movement | — | `BEHAVIOR-LATERAL-001` |

## The scalable parts

Both engines are template-method base classes, the same pattern used
throughout this pipeline (Phase 3's `BaseNormalizer` is the direct
ancestor of this idea): `Rule` and `BehaviorDetector` each expose a small,
fixed set of hooks, and everything else — MITRE lookup, risk scoring,
severity classification, JSON assembly — is written once in
`RuleEngine`/`BehaviorEngine` and shared by every detector. Adding an
eleventh detection is:

- **Stateless pattern** → one `matcher`/`describe` function pair in a
  `rules/*.py` module, one line in `rules/__init__.py`.
- **Multi-event pattern** → one `BehaviorDetector` subclass implementing
  `extract_key`/`extract_value`/`check` in `behaviors/*.py`, one line in
  `behaviors/__init__.py`.

Neither ever touches `risk.py`, `severity.py`, or `mitre.py`.

## Recovering structured fields without changing Phase 3's schema

Phase 3's `UnifiedEvent` schema is fixed by its own spec — no per-source
structured fields at the top level. `structured.py` recovers them from
`raw_log` instead: for every source except `wireshark`, `raw_log` already
*is* JSON (either the original `log stream`/Zeek line, or
`json.dumps(data)` for the programmatically-built sources), so
`json.loads(raw_log)` reconstructs the original fields. `wireshark` gets
its own small parser matching the collection engine's `tshark -T fields`
output exactly. See `structured.py`'s docstring for the full reasoning —
this was verified by tracing through what each Phase 2/3 layer actually
writes, not assumed.

## MITRE ATT&CK mapping and risk scoring

`mitre.py` is a fixed table: one (or two) techniques per category, because
unlike Phase 3's per-event heuristic mapper, a detector here only ever
means one thing when it fires — a port-scan detection is always T1046,
full stop.

`risk.py` computes a score from three explainable inputs: the detector's
declared base severity, a capped MITRE-confidence bonus, and — the part
specific to this engine — a **behavior-engine bonus** (multi-signal
correlation is structurally stronger evidence than one pattern match) and
an **evidence-count bonus** (more corroborating events raise confidence,
sub-linearly, up to a cap). `severity.py` then converts that score back
into a `Severity` via thresholds, with a **floor table** that stops a
technically-low-scoring reverse shell or credential attack from ever
reading as "low" — encoding the judgment call that some techniques are
never routine, regardless of how the arithmetic landed.

## Verified two ways, not just unit-tested

**47 unit tests** (`pytest -q`, well under a second, no root/network/
external binaries) cover every rule and behavior detector individually —
including negative cases (benign `curl`, routine `sudo`, normal DNS) so
the suite would catch a rule becoming too broad, not just too narrow — plus
cross-cutting tests proving one broken rule/detector never blocks the
others.

**Then it was run for real**, twice:

1. A synthetic 33-event scenario covering all ten categories, run through
   the actual `python main.py --mode once` CLI (not pytest calling
   internals directly) — produced exactly 12 detections, one or more per
   category, every one with a valid MITRE mapping, a 0–100 risk score, and
   non-empty evidence.
2. The full **live three-phase pipeline** — Phase 2 captured 533 real
   events (with a planted `LaunchAgents` persistence file to exercise a
   real detection path), Phase 3 normalized all 533 with zero errors, and
   this engine correctly flagged the planted artifact (`PERSIST-001`,
   severity `high`, risk `70`) with zero errors of its own. That's Phases
   2 → 3 → 4 actually working together on real telemetry, not three
   isolated test suites passing independently.

## Running it

```bash
cd services/threat-detection-engine
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt   # pytest only — zero runtime deps

# One-shot: process whatever's already in logs/normalized/, then exit
.venv/bin/python main.py --mode once --input-dir ../../logs/normalized --output-dir ../../logs/detections

# 24/7: tail the normalization engine's live output file, Ctrl-C to stop
.venv/bin/python main.py --mode follow --input-dir ../../logs/normalized --output-dir ../../logs/detections
```

```bash
.venv/bin/python -m pytest tests/ -v
```

## What's next

This engine writes findings; it doesn't yet do anything with them beyond
that. Per the Phase 0 architecture, the natural next phase is the
**Incident Manager** — clustering related detections into a single case an
analyst works (the `incident_alerts` join table already scoped in the
original schema), followed by the **LLM Analysis Service**, which would
take a clustered incident plus its evidence and generate the kind of
triage summary a human analyst would otherwise write by hand.
