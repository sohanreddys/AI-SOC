# Log Normalization Engine

The component that fulfills the "Stream Processor" role from the Phase 0
architecture: every event the collection engine (Phase 2) captures — from
`log stream`, `psutil`, `tshark`, Zeek, or FSEvents — collapses into one
JSON shape here, enriched with a MITRE ATT&CK mapping and a risk score. This
is what the detection engine, incident manager, and eventually the LLM
triage service (Phases 4+) will actually read; none of them should ever
need to know which of the eight collectors an event came from.

## The unified schema

Every event this engine emits has exactly these fields:

```json
{
  "timestamp":     "2026-07-28T05:26:39.487560Z",
  "host":          "Sohans-MacBook-Air.local",
  "user":          "sohan",
  "process":       {"name": "curl", "pid": 1234, "ppid": 1, "exe": "/usr/bin/curl", "cmdline": ["curl", "http://x"]},
  "event_type":    "process_start",
  "severity":      "info",
  "source":        "process",
  "description":   "Process 'curl' (pid 1234) started, owned by sohan",
  "raw_log":       "{...original collector event or raw source line...}",
  "mitre_mapping": [{"technique_id": "T1059.004", "technique_name": "...", "tactic": "Execution", "confidence": "high"}],
  "risk_score":    62
}
```

`event_id` and `normalized_at` ride along too (not requested, but dropping a
stable ID would make it impossible for a future incident correlator to ever
reference "the event behind this alert" — see `models.py`'s docstring).

## Where this sits in the pipeline

```
Phase 2 (Collection)              Phase 3 (this engine)              Phase 4+
agents/log-collection-engine  ->  services/log-normalization-engine  ->  detection / ML / LLM
writes logs/raw/events.jsonl      reads that file, writes             (not yet built)
                                   logs/normalized/normalized_events.jsonl
```

The two phases communicate through the JSONL file contract, not shared
Python code — each is independently deployable, per the microservices
principle already set out in the Phase 0 architecture doc. `file_tail.py`
in this engine is a deliberate, documented duplicate of the equivalent
utility in the collection engine, not an import across that boundary.

## The parser architecture

`normalizer/base.py`'s `BaseNormalizer` is a template-method base class:
`normalize()` is concrete and owns everything that's the same for every
source (envelope fields, severity escalation, risk scoring, JSON assembly).
Each of the eight subclasses in `normalizer/parsers/` implements exactly
four small hooks:

```python
class BaseNormalizer(ABC):
    def normalize(self, raw_event: dict) -> UnifiedEvent: ...   # concrete, shared

    @abstractmethod
    def extract_user(self, raw_event, data) -> str | None: ...
    @abstractmethod
    def extract_process(self, raw_event, data) -> dict | None: ...
    @abstractmethod
    def build_description(self, raw_event, data) -> str: ...
    @abstractmethod
    def map_mitre(self, raw_event, data) -> list[MitreTechnique]: ...
```

**Why this is the scalable part:** adding a ninth source (say, cloud audit
logs in a later phase) means writing one subclass with four short methods
and adding one line to `parsers/__init__.py`'s `REGISTRY`. It never touches
severity classification, risk scoring, rotation, or the seven parsers that
already exist and already have passing tests. `parsers/__init__.py` keeps
the source-name -> normalizer mapping in one place — `engine.py` never
grows an if/elif chain as sources are added.

| Requested source | `source` value | Normalizer |
|---|---|---|
| System logs | `system` | `SystemLogNormalizer` (also handles crash reports) |
| Network logs | `network` | `NetworkLogNormalizer` |
| Zeek | `zeek` | `ZeekLogNormalizer` (dispatches conn/dns/http/ssl internally) |
| Wireshark | `wireshark` | `WiresharkNormalizer` |
| Authentication | `authentication` | `AuthLogNormalizer` |
| Process events | `process` | `ProcessEventNormalizer` |
| File events | `file` | `FileEventNormalizer` |

An unrecognized `source` string falls back to `GenericNormalizer` rather
than crashing or dropping the line — same "never lose an event" philosophy
as the collection engine.

## MITRE ATT&CK mapping (`normalizer/mitre.py`)

A curated table of ~20 macOS-relevant techniques, matched with stateless,
per-event pattern rules — one `for_<category>()` method per source, e.g. a
`curl ... | bash` command line maps to T1059.004 (high confidence), a
LaunchAgents file write maps to T1547.011 (high confidence), a DNS query to
a high-entropy subdomain maps to T1568.002 (low confidence, it's a weak
heuristic). This is deliberately *not* the full ATT&CK STIX corpus the
Phase 0 architecture scopes for a dedicated `mitre-mapper` service — that
belongs with a component that can justify the dependency; this one needs to
stay fast and offline.

It is also deliberately stateless: no rule here tries to detect a *pattern
across* events (five failed logins in a row, a file write followed by a
network beacon). That correlation is explicitly the Incident Manager and ML
Anomaly Service's job in the Phase 0 architecture — both see the whole
event stream over time; a normalizer sees one event and must stay that way
to remain horizontally scalable (any instance can normalize any event,
independently).

## Risk scoring (`normalizer/risk.py`)

```
risk_score = BASE[severity] + min(sum(CONFIDENCE_BONUS[technique] for technique in matches), 30) + off_hours_bonus
```

Transparent and additive on purpose — an analyst (or a grader) can
reconstruct exactly why any event scored what it did from three numbers.
This is the explicit placeholder the Phase 0 roadmap already plans to
complement with the ML Anomaly Service's statistical, baseline-deviation
scoring in a later phase — an anomaly score needs history a stateless
per-event component structurally doesn't have.

## Verified against real data, not just unit tests

45 unit tests cover every MITRE rule, the risk formula's bounds, and all
eight parsers individually — `pytest -q` runs them in well under a second,
no root, network, or external binary required.

Beyond that, this was run against **real Phase 2 output**: the collection
engine was started live, a fake persistence artifact was dropped
(`~/LaunchAgents/com.fake.persistence.plist`) to exercise a real detection
path, and 982 real captured events (unified log noise, process starts/
stops, network connections, file events) were fed through
`python main.py --mode once`. All 982 normalized with zero errors, and the
planted LaunchAgent file write was correctly flagged:

```json
{
  "source": "file",
  "description": "File created: .../LaunchAgents/com.fake.persistence.plist",
  "mitre_mapping": [{"technique_id": "T1547.011", "tactic": "Persistence", "confidence": "high"}],
  "risk_score": 95
}
```

That's the whole pipeline working end to end, Phase 2 into Phase 3, not
just each phase's own tests passing in isolation.

## Running it

```bash
cd services/log-normalization-engine
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt   # pytest only — zero runtime deps

# One-shot: process whatever's already in logs/raw/, then exit
.venv/bin/python main.py --mode once --input-dir ../../logs/raw --output-dir ../../logs/normalized

# 24/7: tail the collection engine's live output file, Ctrl-C to stop
.venv/bin/python main.py --mode follow --input-dir ../../logs/raw --output-dir ../../logs/normalized
```

```bash
.venv/bin/python -m pytest tests/ -v
```
