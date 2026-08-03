# Two ways to use this engine: `enrich` for a one-off lookup (an analyst
# checking a single IP from a terminal), `run` for continuous enrichment of
# every indicator found in Phase 4's detections as they arrive — same
# split as alert-engine's CLI (`ack`/`suppress` one-offs vs. `run`).

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import signal

from .cache import TTLCache
from .config import ThreatIntelConfig, load_config
from .context import EnrichmentContext
from .context_engine import ContextualEnrichmentEngine
from .context_sink import ContextSink
from .engine import EnrichmentEngine
from .extraction import extract_indicators
from .file_tail import FileTailer
from .models import EnrichmentResult, Indicator, IndicatorType
from .providers.abuseipdb import AbuseIPDBProvider
from .providers.alienvault_otx import AlienVaultOTXProvider
from .providers.base import ThreatIntelProvider
from .providers.misp import MISPProvider
from .providers.opencti import OpenCTIProvider
from .providers.openphish import OpenPhishProvider
from .providers.taxii import TaxiiProvider
from .providers.urlhaus import URLHausProvider
from .providers.virustotal import VirusTotalProvider
from .sink import EnrichmentSink

logger = logging.getLogger(__name__)


def build_providers(config: ThreatIntelConfig) -> list[ThreatIntelProvider]:
    return [
        AbuseIPDBProvider(config.abuseipdb),
        VirusTotalProvider(config.virustotal),
        AlienVaultOTXProvider(config.otx),
        OpenPhishProvider(config.openphish, refresh_seconds=config.openphish_refresh_seconds),
        URLHausProvider(config.urlhaus),
        MISPProvider(config.misp),
        OpenCTIProvider(config.opencti),
        TaxiiProvider(config.taxii),
    ]


def _result_to_dict(result: EnrichmentResult) -> dict:
    return {
        "indicator": {"type": result.indicator.type.value, "value": result.indicator.value},
        "overall_malicious": result.overall_malicious,
        "overall_score": result.overall_score,
        "inconclusive": result.inconclusive,
        "enriched_at": result.enriched_at,
        "verdicts": [
            {
                "provider": v.provider,
                "malicious": v.malicious,
                "score": v.score,
                "detail": v.detail,
                "error": v.error,
            }
            for v in result.verdicts
        ],
    }


def _context_to_dict(context: EnrichmentContext) -> dict:
    return {
        **_result_to_dict(context.base_result),
        "confidence": {
            "total": context.confidence.total,
            "factors": [{"name": f.name, "points": f.points, "description": f.description} for f in context.confidence.factors],
        },
        "threat_actors": [{"name": a.name, "aliases": list(a.aliases), "source": a.source} for a in context.threat_actors],
        "campaigns": [{"name": c.name, "aliases": list(c.aliases), "source": c.source} for c in context.campaigns],
        "attack_patterns": [
            {"technique_id": ap.technique_id, "technique_name": ap.technique_name, "tactic": ap.tactic, "source": ap.source}
            for ap in context.attack_patterns
        ],
        "correlated_indicators": [{"type": i.type.value, "value": i.value} for i in context.correlated_indicators],
    }


async def run_one_off(indicator_type: str, value: str) -> None:
    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    config = load_config()
    providers = build_providers(config)
    engine = EnrichmentEngine(providers, score_threshold=config.score_threshold)
    indicator = Indicator(IndicatorType(indicator_type), value)
    result = await engine.enrich(indicator, use_cache=False)
    print(json.dumps(_result_to_dict(result), indent=2))


async def run_one_off_context(indicator_type: str, value: str) -> None:
    # The richer one-off lookup: base score/malicious verdict (identical
    # to `enrich`) plus threat-actor/campaign/ATT&CK context and a
    # confidence score from every context-capable source. A single
    # indicator has no batch to correlate against, so
    # `correlated_indicators` is always empty here -- see `run` for
    # batch correlation.
    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    config = load_config()
    providers = build_providers(config)
    engine = EnrichmentEngine(providers, score_threshold=config.score_threshold)
    ctx_engine = ContextualEnrichmentEngine(engine, providers)
    indicator = Indicator(IndicatorType(indicator_type), value)
    context = await ctx_engine.enrich_with_context(indicator, use_cache=False)
    print(json.dumps(_context_to_dict(context), indent=2))


async def run_continuous() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    config = load_config()
    providers = build_providers(config)
    configured = [p.name for p in providers if p.configured] or ["(none — public feeds only: openphish, urlhaus)"]
    logger.info("threat intel engine starting — configured providers: %s", configured)

    cache: TTLCache[EnrichmentResult] = TTLCache(config.cache_ttl_seconds, config.cache_max_size)
    engine = EnrichmentEngine(providers, cache, config.score_threshold)
    ctx_engine = ContextualEnrichmentEngine(engine, providers)
    sink = EnrichmentSink(config.enrichments_log_path)
    context_sink = ContextSink(config.context_log_path)

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass

    # Pre-touch so the tailer's first open() always sees a truly empty
    # file at offset 0 — see alert-engine/alert_engine/engine.py's run()
    # for why this matters (a file created with its first line already
    # written races an existence-polling tailer that seeks to EOF).
    config.detections_path.parent.mkdir(parents=True, exist_ok=True)
    config.detections_path.touch(exist_ok=True)

    queue: "asyncio.Queue[str]" = asyncio.Queue()
    tailer = FileTailer(config.detections_path, poll_interval=0.5)

    def stop_check() -> bool:
        return stop.is_set()

    def produce() -> None:
        for line in tailer.lines(stop_check):
            loop.call_soon_threadsafe(queue.put_nowait, line)

    producer = asyncio.ensure_future(asyncio.to_thread(produce))
    try:
        while not stop.is_set():
            try:
                line = await asyncio.wait_for(queue.get(), timeout=0.5)
            except asyncio.TimeoutError:
                continue
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                logger.warning("skipping malformed JSON line")
                continue

            indicators = extract_indicators(raw)
            if not indicators:
                continue
            logger.info("extracted %d indicator(s) from detection %s", len(indicators), raw.get("detection_id", "?"))

            contexts = await ctx_engine.enrich_many_with_context(indicators)
            for context in contexts:
                result = context.base_result
                # Unchanged contract, unchanged consumers (storage-layer,
                # feature-store) -- see context_sink.py's own docstring
                # on why this stays a completely separate file/write.
                await sink.write(result)
                await context_sink.write(context)
                if result.overall_malicious:
                    logger.warning(
                        "MALICIOUS indicator: %s=%s score=%.0f providers=%s confidence=%.0f actors=%s",
                        result.indicator.type.value,
                        result.indicator.value,
                        result.overall_score,
                        result.contributing_providers,
                        context.confidence.total,
                        [a.name for a in context.threat_actors] or "none",
                    )
                elif result.inconclusive:
                    # Distinct from the silence a genuinely clean verdict
                    # gets -- a misconfiguration (every provider
                    # unconfigured) looks identical to "all clear" unless
                    # this is logged separately. See
                    # docs/ENTERPRISE_SECURITY_REVIEW.md §7.
                    logger.warning(
                        "INCONCLUSIVE enrichment: %s=%s — no provider returned a usable score "
                        "(check API key configuration)",
                        result.indicator.type.value,
                        result.indicator.value,
                    )
    finally:
        producer.cancel()
        await asyncio.gather(producer, return_exceptions=True)
    logger.info("threat intel engine stopped")


def main() -> None:
    parser = argparse.ArgumentParser(prog="threat-intel-engine")
    subparsers = parser.add_subparsers(dest="cmd", required=True)

    enrich_parser = subparsers.add_parser("enrich", help="one-off lookup of a single indicator")
    enrich_parser.add_argument("--type", required=True, choices=[t.value for t in IndicatorType])
    enrich_parser.add_argument("--value", required=True)

    context_parser = subparsers.add_parser(
        "enrich-context", help="one-off lookup with threat-actor/campaign/ATT&CK context and a confidence score"
    )
    context_parser.add_argument("--type", required=True, choices=[t.value for t in IndicatorType])
    context_parser.add_argument("--value", required=True)

    subparsers.add_parser("run", help="continuously enrich indicators extracted from detections.jsonl")

    args = parser.parse_args()
    if args.cmd == "enrich":
        asyncio.run(run_one_off(args.type, args.value))
    elif args.cmd == "enrich-context":
        asyncio.run(run_one_off_context(args.type, args.value))
    elif args.cmd == "run":
        asyncio.run(run_continuous())


if __name__ == "__main__":
    main()
