# Append-only JSONL writer for `EnrichmentContext` -- a separate file
# from `sink.py`'s `threat_intel_enrichments.jsonl` (not a new record
# shape mixed into that file), so every existing consumer of that file
# (`storage-layer`, `feature-store`) keeps reading exactly the contract
# it already depends on, unaffected by this expansion. New consumers that
# want threat-actor/campaign/ATT&CK/correlation/confidence data read this
# file instead.

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from .context import EnrichmentContext


class ContextSink:
    def __init__(self, path: Path) -> None:
        self._path = path

    async def write(self, context: EnrichmentContext) -> None:
        record = {
            "indicator_type": context.indicator.type.value,
            "indicator_value": context.indicator.value,
            "overall_malicious": context.base_result.overall_malicious,
            "overall_score": context.base_result.overall_score,
            "confidence": {
                "total": context.confidence.total,
                "factors": [{"name": f.name, "points": f.points, "description": f.description} for f in context.confidence.factors],
            },
            "threat_actors": [
                {"name": a.name, "aliases": list(a.aliases), "source": a.source, "confidence": a.confidence} for a in context.threat_actors
            ],
            "campaigns": [
                {"name": c.name, "aliases": list(c.aliases), "source": c.source, "confidence": c.confidence} for c in context.campaigns
            ],
            "attack_patterns": [
                {"technique_id": ap.technique_id, "technique_name": ap.technique_name, "tactic": ap.tactic, "source": ap.source}
                for ap in context.attack_patterns
            ],
            "correlated_indicators": [
                {"type": i.type.value, "value": i.value} for i in context.correlated_indicators
            ],
            "contributing_context_sources": [pc.provider for pc in context.provider_contexts],
            "generated_at": context.generated_at,
        }
        await asyncio.to_thread(self._append, json.dumps(record))

    def _append(self, line: str) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with open(self._path, "a") as fh:
            fh.write(line)
            fh.write("\n")
