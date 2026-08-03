# AI-SOC Threat Intelligence Integration

Enriches indicators (IP, domain, URL, hash) extracted from Phase 4
detections against five external threat-intel sources, aggregates their
verdicts into one score, and writes the result to
`threat_intel_enrichments.jsonl`. Async Python (asyncio + httpx), same
JSONL-file-contract convention as every other service in this project.

## Requirements → design mapping

| Requirement | Where |
|---|---|
| AbuseIPDB | `providers/abuseipdb.py` — IP reputation only |
| VirusTotal | `providers/virustotal.py` — all four indicator types |
| AlienVault OTX | `providers/alienvault_otx.py` — all four, pulse-count based |
| OpenPhish | `providers/openphish.py` — URL only, pull-based feed |
| URLHaus | `providers/urlhaus.py` — URL + hash, query-based API |
| Enrich IP/Domain/URL/Hash | `models.IndicatorType`, capability-filtered dispatch in `engine.py` |
| Modular architecture | `providers/base.py` — one class per source, engine never special-cases a provider by name |

## Architecture

```
detections.jsonl ─► FileTailer ─► extract_indicators()
                                        │
                                        ▼
                              EnrichmentEngine.enrich_many()
                                        │
                          ┌─────────────┼─────────────────────────┐
                     TTLCache hit?                          capability filter:
                          │ yes                              only providers whose
                          ▼                                  supported_types include
                    return cached                            this indicator's type
                    EnrichmentResult                                │
                          │ no                                      ▼
                          │                          ┌───────────────────────────────┐
                          │                          │ asyncio.gather(*lookups)       │
                          │                          │  AbuseIPDB   (IP)               │
                          │                          │  VirusTotal  (IP/Domain/URL/Hash)│
                          │                          │  OTX         (IP/Domain/URL/Hash)│
                          │                          │  OpenPhish   (URL, feed lookup)  │
                          │                          │  URLHaus     (URL/Hash, query)   │
                          │                          └───────────────┬───────────────┘
                          │                                          ▼
                          │                            each: RateLimiter.acquire() → HTTP
                          │                                          │
                          └──────────────────────────►  aggregate: overall_score = max(scores)
                                                                      │
                                                                      ▼
                                                     cache.set()  +  EnrichmentSink.write()
                                                                      │
                                                                      ▼
                                                   threat_intel_enrichments.jsonl
```

## Why capability-based dispatch, not a single interface everyone implements identically

Each provider declares `supported_types: frozenset[IndicatorType]`.
`EnrichmentEngine.enrich()` only asks providers that declare support for
the indicator's type — an IP lookup never calls OpenPhish or URLHaus (URL/
hash only), a hash lookup never calls AbuseIPDB (IP only). This is what
"modular" means concretely here: adding a sixth source is one new file
implementing `ThreatIntelProvider` and one line in `main.py`'s
`build_providers()` — nothing in `engine.py`, `cache.py`, or the CLI
changes, regardless of which indicator types the new source covers.

## Why aggregation uses max(), not average

Threat-intel convention is "most-severe-signal-wins": a single confirmed
hit from URLHaus (a feed of nothing but confirmed malware URLs) is
meaningful evidence even when three other providers have no data on the
indicator at all. Averaging would let "no data" from most providers dilute
one strong, correct signal into a false negative — the same reasoning
alert-engine's dedup/grouping split documents for its own aggregation
choices.

## Provider-specific score normalization

Each source expresses "how bad is this" differently, so each provider
normalizes to this project's common 0-100 scale in its own documented way:

- **AbuseIPDB** — `abuseConfidenceScore` used as-is (already 0-100); the
  provider's own published "worth investigating" cutoff (25) sets
  `malicious`.
- **VirusTotal** — `100 * malicious_engines / total_engines_reporting`
  from `last_analysis_stats` (a vendor vote, not a single score).
- **AlienVault OTX** — `min(100, pulse_count * 10)`; OTX's signal is
  community pulses referencing an indicator, not a percentage.
- **OpenPhish / URLHaus** — binary: 100 if present, 0 if absent. Both
  feeds contain nothing but confirmed-bad entries, so presence alone is
  the entire signal — there's no graded confidence to report.

## Two provider shapes: query-based vs. pull-based

AbuseIPDB, VirusTotal, OTX, and URLHaus all expose a real per-indicator
lookup endpoint — `lookup()` makes one rate-limited HTTP call per
indicator. **OpenPhish does not**: its free tier is a plain-text bulk feed
refreshed roughly hourly, with no per-URL query endpoint. `OpenPhishProvider`
is pull-based instead — it periodically fetches the whole feed into an
in-memory `frozenset` (replaced wholesale on each refresh, so memory stays
bounded to one feed's worth of URLs regardless of process uptime) and
answers `lookup()` from that set with zero network calls per lookup. A
failed refresh keeps serving the last-known feed rather than going dark.

**Verified live**: `openphish.com/feed.txt` currently 302-redirects to a
GitHub-hosted mirror. The provider's HTTP client uses
`follow_redirects=True` for exactly this reason — without it,
`response.text` would silently become the redirect's HTML body instead of
the feed (3xx isn't an error status, so `raise_for_status()` wouldn't
catch it), corrupting the in-memory feed with no visible failure. This was
caught during live verification, not assumed away.

**Also verified live**: abuse.ch's URLHaus API now requires a free
Auth-Key on every request — an unauthenticated lookup returns a real
`401 {"error": "Unauthorized"}`. `URLHausProvider.configured` reflects
this (`bool(api_key)`), not the "always available" shape a truly keyless
source gets — this project's assumption when the provider was first
written (keyless, like OpenPhish) turned out to be stale, and the code
reflects the API's actual current behavior rather than the outdated
assumption.

## Caching and rate limiting

`TTLCache` (bounded by both TTL and `max_size`, LRU-evicted past
capacity) sits in front of every provider call — the same indicator
routinely reappears across many detections in a short window, and caching
turns N detections referencing the same IP into one provider round-trip
instead of N. `RateLimiter` (async sliding-window token bucket, one per
provider) queues lookups rather than rejecting them when a provider's
published rate limit would otherwise be exceeded — the right behavior for
a background enrichment pipeline with no interactive caller waiting on a
response.

## Indicator extraction

`extraction.py` checks structured fields first (`remote_ip`, `domain`,
`url`, `file_hash`, ...) and falls back to regex scanning of free-text
fields (`description`, `title`, `evidence[].summary`) for anything not
already captured structurally — the same layered approach
`soc-dashboard-api`'s network graph uses. Deliberately never scans the
`host` field: that's the monitored asset's own hostname (Phase 4's
Detection schema), not a remote indicator worth enriching. Public-IP
filtering (`ipaddress.ip_address(...).is_private`) excludes RFC1918/
loopback/link-local/reserved addresses — including RFC 5737 documentation
ranges, verified during test-writing when example IPs from that range
were silently and correctly excluded.

## Configuration

`AISOC_ABUSEIPDB_API_KEY`, `AISOC_VIRUSTOTAL_API_KEY`, `AISOC_OTX_API_KEY`,
`AISOC_URLHAUS_AUTH_KEY` — none required to run. With nothing configured,
OpenPhish (truly keyless) still enriches URLs against the real live feed;
every other provider honestly reports `"not configured"` per verdict
rather than fabricating a score.

## Running it

```bash
python3 -m venv .venv && ./.venv/bin/pip install -r requirements.txt
./.venv/bin/python -m threat_intel.main enrich --type url --value http://example.com/
AISOC_LOGS_DIR=/path/to/AISOC/logs ./.venv/bin/python -m threat_intel.main run
```

## Testing

```bash
./.venv/bin/python -m pytest -q
```

53 tests, stable across repeated runs:

- `test_models.py`, `test_cache.py`, `test_rate_limiter.py` — pure logic
  including real `asyncio` timing (TTL expiry, sliding-window blocking).
- `test_extraction.py` — structured-field and regex-fallback extraction,
  private/reserved IP exclusion, the `host`-field exclusion, and the
  URL-substring-not-double-counted-as-a-domain fix.
- `test_providers.py` — all five providers against a real local
  `http.server` shaped like each API's actual response (AbuseIPDB's
  `abuseConfidenceScore`, VirusTotal's `last_analysis_stats`, OTX's
  `pulse_info`, URLHaus's `query_status`) plus OpenPhish's real plain-text
  feed format, refresh-window caching, and stale-feed-on-failure behavior
  — never a mocked httpx client.
- `test_engine.py` — capability filtering, max-based aggregation, a
  crashing provider not affecting its siblings, cache hit/bypass behavior.
- `test_sink.py` — real JSONL file writes.

Beyond the automated suite, the engine was run as a real standalone
process and verified against real external services: a one-off `enrich`
lookup against a URL pulled live from OpenPhish's actual current feed
(fetched through the real 302 redirect to GitHub) correctly scored 100/
malicious, a known-clean URL and a public DNS IP correctly scored 0, and
IP lookups correctly never touched OpenPhish/URLHaus (capability
filtering in effect against live providers, not just the test doubles). In
`run` mode, a real detection written to `detections.jsonl` had its URL and
IP indicators extracted, enriched against the live OpenPhish feed, and
written to `threat_intel_enrichments.jsonl` — with the malicious URL
correctly flagged and logged as a warning. `SIGTERM` produced a clean
shutdown with no orphaned process.
