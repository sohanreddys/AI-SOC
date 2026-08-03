# Append-only JSONL writer, one line per enrichment result — the durable
# record of "what this engine found," consumable by the dashboard or any
# other service the same way every other phase's output file is.

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from .models import EnrichmentResult


class EnrichmentSink:
    def __init__(self, path: Path) -> None:
        self._path = path

    async def write(self, result: EnrichmentResult) -> None:
        record = {
            "indicator_type": result.indicator.type.value,
            "indicator_value": result.indicator.value,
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
                    "queried_at": v.queried_at,
                }
                for v in result.verdicts
            ],
        }
        await asyncio.to_thread(self._append, json.dumps(record))

    def _append(self, line: str) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with open(self._path, "a") as fh:
            fh.write(line)
            fh.write("\n")
