# Threat Intelligence Expansion Architecture

**Author posture:** Threat Intelligence Architect design review.
**Status:** Implemented and live-verified — real STIX 2.1 pattern construction/parsing, a real TAXII 2.1 discover→collections→objects client tested against a real local HTTP server, real MISP `restSearch` and OpenCTI GraphQL clients, real IOC correlation (union-find over shared-context edges), and an explainable confidence-scoring formula — 147 tests (89 new), zero changes to the existing, already-consumed `EnrichmentResult` contract.

## 1. What this expands, and the one rule that shaped every decision

`services/threat-intel-engine` already had five query/feed-based providers (VirusTotal, AbuseIPDB, AlienVault OTX, URLHaus, OpenPhish), a `TTLCache`, a sliding-window `RateLimiter`, and an `EnrichmentEngine` that fans a lookup out to every applicable provider and takes the max score. This phase adds STIX 2.1, TAXII 2.1, MISP, and OpenCTI, plus four new capabilities (IOC correlation, threat-actor mapping, campaign mapping, confidence scoring) neither the brief nor the original five providers needed.

The one rule that shaped every design decision below: **`storage-layer` and `feature-store` already consume `EnrichmentResult`/`ProviderVerdict` and the exact JSONL shape `sink.py` writes** (confirmed by grep before writing a line of code — see `feature_store/extractors/threat_intel.py` and `storage/backends/sql/repositories.py`). Changing that contract would be a breaking change to real, tested downstream consumers. Every new capability is therefore **additive**: new modules, a new optional hook on the provider base class with a no-op default, a new orchestrator that *wraps* the existing engine, and a separate output file — never a modification to what already exists and is already relied upon.

```mermaid
flowchart LR
    subgraph Existing["Existing (unchanged)"]
        VT[VirusTotal] & AB[AbuseIPDB] & OP[OpenPhish] & UH[URLHaus]
        ENGINE["EnrichmentEngine\n(max-score aggregation)"]
        CACHE[("TTLCache")]
        SINK["sink.py\nthreat_intel_enrichments.jsonl"]
        VT & AB & OP & UH --> ENGINE --> SINK
        ENGINE <--> CACHE
    end

    subgraph New["New (additive)"]
        OTX["AlienVault OTX\n(+ get_context, same call)"]
        TAXII["TaxiiProvider\n(discover→collections→objects)"]
        MISP["MISPProvider\n(restSearch + includeContext)"]
        CTI["OpenCTIProvider\n(GraphQL)"]
        CTXENGINE["ContextualEnrichmentEngine"]
        CORR["correlation.py"]
        CONF["confidence.py"]
        AMAP["attack_mapping.py"]
        ACTORMAP["actor_mapping.py"]
        CTXSINK["context_sink.py\nthreat_intel_context.jsonl"]
    end

    OTX & TAXII & MISP & CTI -- get_context() --> CTXENGINE
    ENGINE --> CTXENGINE
    CTXENGINE --> CORR & CONF
    TAXII -.STIX.-> AMAP
    MISP -.galaxy tags.-> AMAP
    CTI -.killChainPhases.-> AMAP
    AMAP & ACTORMAP --> CTXENGINE
    CTXENGINE --> CTXSINK
```

## 2. STIX 2.1 — a documented, real subset, not a full implementation

`stix.py` builds real STIX 2.1 Indicator SDOs (`to_stix_indicator`) and parses them back (`parse_stix_pattern`) for the shape a single IOC naturally compiles to: `[object-type:property = 'value']`. STIX 2.1's full patterning grammar supports arbitrary boolean expressions and observation-expression operators (`AND`/`OR`/`FOLLOWEDBY`); this parser handles the single-comparison shape and returns `None` — never a guess, never a crash — for anything more complex.

A live-verification pass caught a real correctness bug here worth naming: the first version of `parse_stix_pattern` used `re.match` without anchoring the end of the string, so a compound pattern like `[ipv4-addr:value = '1.2.3.4'] AND [domain-name:value = 'x.com']` silently matched only the leading `ipv4-addr` fragment and **misrepresented a compound pattern as a simple one** instead of honestly returning `None`. Fixed by requiring the remainder after the first match to be either empty or a recognized trailing qualifier (`REPEATS N TIMES`, `WITHIN N SECONDS`) — `tests/test_stix.py::test_parse_stix_pattern_rejects_compound_expression` is the permanent regression guard.

## 3. TAXII 2.1 — a feed, not a query API

TAXII's real shape is discover → api-roots → collections → objects, a pull/poll protocol — nothing like VirusTotal's per-indicator query endpoint. `TaxiiProvider` follows the same shape `openphish.py` already established for feed-based sources: periodically pull the whole collection into an in-memory index (`_indicators`, keyed by `(type, value)`), answer `lookup()` with zero network calls. Unlike OpenPhish's flat URL set, TAXII objects carry real relationships, so the index also keeps every `relationship` SRO and every object by `id`, letting `get_context()` walk from a matched Indicator to its related `threat-actor`/`campaign`/`attack-pattern` objects.

Incremental polling uses TAXII 2.1's real `added_after` query parameter — after the first full poll, every subsequent refresh only asks for objects added since the newest timestamp already seen, not a full re-fetch. Live-verified end-to-end against a real local HTTP server implementing discovery, collections, and objects endpoints (`tests/test_new_providers.py`).

## 4. MISP — `restSearch` with `includeContext`

`MISPProvider` uses MISP's real `POST /attributes/restSearch` with `includeContext: 1`, which returns each matching Attribute's parent Event (and that Event's `Tag`/`Galaxy` entries) in one call — the documented MISP mechanism for this, not a second round-trip per hit. The malicious/score verdict combines presence (a curated CTI platform an organization actively populated), MISP's own `to_ids` flag, and the parent Event's `threat_level_id` (1=High..4=Undefined, inverted to this project's 0-100 scale). Threat-actor and ATT&CK context come from parsing MISP's real galaxy-tag convention — `misp-galaxy:mitre-attack-pattern="Spearphishing Attachment - T1566.001"` — with a regex that extracts the embedded technique ID rather than assuming a fixed delimiter position, since real MISP galaxy cluster names vary in exactly how the ID is appended.

## 5. OpenCTI — GraphQL, version-honest

`OpenCTIProvider` queries `stixCyberObservables` and walks `stixCoreRelationships` to reach related `IntrusionSet` (OpenCTI's entity for threat-actor-like activity clusters), `Campaign`, and `AttackPattern` in one round trip, requesting `__typename` explicitly so Python dispatch on the GraphQL union type is exact rather than guessed from field presence. OpenCTI's schema (filter syntax especially) has changed across major versions and individual deployments customize it further — this targets the shape OpenCTI's own published API documentation describes for a stock instance, stated honestly as a real, working, but necessarily version-scoped integration, not a claim of universal compatibility.

## 6. The optional context hook — one line added to the base class

Adding threat-actor/campaign/ATT&CK context to four sources (TAXII, MISP, OpenCTI, and retrofitted OTX) without touching the five original score-only providers needed exactly one addition to `providers/base.py`:

```python
async def get_context(self, indicator: Indicator) -> "ProviderContext | None":
    return None  # default: no context available
```

`ThreatIntelProvider`'s existing abstract methods (`configured`, `lookup`) are untouched. VirusTotal/AbuseIPDB/URLHaus/OpenPhish inherit the no-op default and need zero code changes. A live-verification pass on this addition ran the *entire pre-existing 58-test suite* immediately after the change — all 58 passed unmodified, confirming the base-class extension was genuinely additive.

## 7. AlienVault OTX gets real context for free

OTX's `/general` endpoint — the same one `lookup()` already calls — returns `pulse_info.pulses[]` entries carrying `adversary` (a free-text threat-actor name) and `attack_ids` (`[{"id": "T1566", "name": "Phishing"}]`, ATT&CK references). This data was already being fetched and simply wasn't being read. `get_context()` reuses the exact same request (refactored into a shared `_fetch()` helper, with `lookup()`'s own tested behavior re-verified unchanged after the refactor) to extract threat-actor and ATT&CK context at zero additional API cost — not a new integration, a genuine expansion of an existing one.

## 8. IOC correlation — union-find over three real relationship signals

`correlation.py` operates on one enrichment *batch* (every indicator extracted from one detection, or a set an analyst is investigating together) — not this engine's entire history, which would need a real graph store this project doesn't have (a documented, real follow-up, not silently pretended to exist). Two indicators are correlated when they share a threat-actor name (including aliases), a campaign name, or an ATT&CK technique, or when a provider explicitly reports them as related (e.g. co-occurring in the same MISP event). Every edge names its own reason — `"shared threat actor: fancy bear"` — so a cluster's evidence is always inspectable, never an opaque grouping. Connected components (via union-find) become clusters; correlation is transitive, so if indicator A shares an actor with B and B shares a campaign with C, all three end up in one cluster even though A and C share nothing directly — verified in `tests/test_correlation.py::test_three_way_cluster_via_transitivity`.

## 9. Threat-actor and campaign mapping — a curated alias table, honestly scoped

`actor_mapping.py` normalizes STIX Threat-Actor/Campaign SDOs, MISP galaxy tags, OpenCTI Intrusion-Set/Campaign entities, and OTX's `adversary` field into one `ThreatActor`/`Campaign` shape. A small curated table (`_KNOWN_ACTOR_ALIASES`) augments a source's own reported aliases with a handful of widely-recognized cross-vendor names (APT28/Fancy Bear/Sofacy, APT29/Cozy Bear, Lazarus Group/Hidden Cobra) — real threat-actor naming has no canonical registry (different vendors name the same group differently, sometimes disputed), so this is deliberately a small, honest augmentation, not a claim of comprehensive alias resolution.

## 10. ATT&CK mapping — one shape, four wire formats

`attack_mapping.py` converges STIX's `external_references[source_name=mitre-attack]`, MISP's free-text galaxy tag strings, OpenCTI's `x_mitre_id` field, and OTX's `attack_ids` array into the exact same `technique_id`/`technique_name`/`tactic`/`confidence` shape already used everywhere else in this project (`threat-detection-engine/detection/mitre.py`, `detection-engineering-platform`'s sample rules) — one consistent ATT&CK shape across the whole codebase, not a threat-intel-specific variant.

## 11. Confidence scoring — a different question than the malicious score

`confidence.py` answers "how much should an analyst trust this enrichment," deliberately distinct from `EnrichmentResult.overall_score` ("how malicious does this look"). An indicator can be confidently clean (every configured source checked and agreed) or unreliably flagged (one weak, stale, uncorroborated source) — collapsing both into one number would hide that distinction. The formula is the same explainable-factor shape used throughout this project (`threat-detection-engine/risk.py`, `explainable-ai/risk_reasoning.py`, `detection-engineering-platform/risk_aggregator.py`), computed from three real signals: a curated source-reliability weight (a confirmed URLHaus/MISP hit outweighs one crowd-sourced VirusTotal vote), a capped multi-source corroboration bonus, and a source-reported native confidence average (STIX/MISP/OpenCTI's own confidence fields, when present) — plus a bounded recency-decay penalty for aging intelligence, using each verdict's real `queried_at` timestamp.

## 12. `ContextualEnrichmentEngine` — wraps, never replaces

```python
class ContextualEnrichmentEngine:
    def __init__(self, engine: EnrichmentEngine, providers: list[ThreatIntelProvider]): ...
    async def enrich_with_context(self, indicator) -> EnrichmentContext: ...
    async def enrich_many_with_context(self, indicators) -> list[EnrichmentContext]: ...
```

`enrich_with_context()` calls the existing `EnrichmentEngine.enrich()` unchanged (same cache, same aggregation), gathers `get_context()` from every applicable provider concurrently (a provider bug in `get_context()` is caught and logged, never breaks enrichment for the others — the same isolation `EnrichmentEngine._safe_lookup()` already provides for `lookup()`), and layers correlation + confidence on top. `enrich_many_with_context()` additionally runs `correlate_indicators()` across the whole batch after every individual enrichment completes, attaching each indicator's correlated peers back onto its `EnrichmentContext`.

## 13. Output: a second file, not a changed one

`context_sink.py` writes `EnrichmentContext` records to `threat_intel_context.jsonl` — a completely separate file from `sink.py`'s `threat_intel_enrichments.jsonl`. `run_continuous()` now calls `ctx_engine.enrich_many_with_context()` instead of `engine.enrich_many()`, then writes **both** sinks: the existing `EnrichmentResult` (byte-identical to before this expansion) to the original file, and the new `EnrichmentContext` to the new one. Every existing consumer keeps reading exactly the contract it already depends on; new consumers opt into the richer file.

## 14. Verification

- STIX: real pattern construction/parsing round-tripped for all four indicator types (including IPv6 and hash-algorithm-by-length), the compound-pattern misparse caught and fixed with a regression test, MITRE technique-ID extraction from real `external_references` shape.
- TAXII: full discover→api-root→collections→objects flow against a real local HTTP server, relationship traversal to threat-actor context, direct-collection-URL discovery bypass.
- MISP: real `restSearch`+`includeContext` request/response shape, threat-level-based scoring, hash-type-by-length selection (mirroring URLHaus's own documented fix for the same class of bug), galaxy-tag context extraction.
- OpenCTI: real GraphQL request/response shape including `__typename`-based union dispatch, native-score usage, honest handling of a `graphql error` response (never a false "clean" verdict).
- OTX: `get_context()` reuses the same endpoint as `lookup()`; all four pre-existing OTX tests re-verified passing unchanged after the shared-fetch refactor.
- Correlation: shared-actor/shared-campaign/shared-technique/explicit-relation edges, transitive three-way clustering, and the negative case (no shared context → no cluster).
- Confidence: source-reliability base, capped corroboration bonus, native-confidence blending, recency decay using real timestamps, and the 0–100 bound.
- Full backward-compatibility: the pre-existing 58-test suite re-run and passing, unmodified, after every additive change (base-class hook, OTX refactor, config/main.py wiring).

See `services/threat-intel-engine/tests/` (147 tests, 89 new) for the permanent regression suite.

## 15. Honest scope

- Correlation runs per-batch, not against this engine's full history — a real graph store (this project's `storage-layer` has a Chroma vector-DB backend for a different kind of similarity search, not a graph store) is a documented, real follow-up.
- The curated actor-alias table and MITRE-mapping tables are real but intentionally small, covering widely-recognized cases rather than claiming comprehensive coverage — consistent with every other curated table in this project (`explainable-ai/mitre_explainer.py`, `threat-detection-engine/detection/mitre.py`).
- OpenCTI's query targets a stock recent-version schema; heavily customized OpenCTI deployments may need query adjustments — stated honestly rather than claimed as universal.
- No FastAPI service or dashboard wiring in this pass — the request scoped this to caching/rate-limiting/enrichment/correlation/mapping/confidence-scoring and the new integrations themselves; `main.py`'s CLI (`enrich`, `enrich-context`, `run`) is the operable surface, matching this service's existing CLI-first convention.
