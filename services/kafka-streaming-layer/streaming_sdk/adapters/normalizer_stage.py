"""The `Consumers -> Normalizer` arrow: consumes `aisoc.raw.events`,
calls `log-normalization-engine`'s real, unmodified dispatch logic, and
publishes the result to `aisoc.normalized.events`.

Design decision — import `log-normalization-engine`'s actual
`REGISTRY`/`GenericNormalizer`, don't reimplement its dispatch here: the
whole point of "Normalizer" being one stage in the target architecture
is that it's the same normalization logic that already exists, tested,
in `services/log-normalization-engine` -- just driven by a Kafka message
instead of a file-watch line. Re-deriving that dispatch table here would
mean two copies of the same routing logic drifting apart the moment
either changes. This is a deliberate, narrow exception to the project's
per-service isolation convention (own venv, no cross-service imports --
see `endpoint-telemetry-framework/FOLDER_STRUCTURE.md`): that convention
exists to keep services *independently deployable*, which still holds
here (`log-normalization-engine` has zero third-party runtime
dependencies -- see its requirements.txt -- so importing its pure-Python
modules doesn't drag anything into this venv that wasn't already
implied by wiring these two services together). `sys.path` is extended
at runtime, not merged permanently, so `log-normalization-engine`'s
package layout stays exactly as that service defines it.

Design decision — malformed input degrades to the exact same
`_error_event`-shaped output `NormalizationEngine._process_line`
produces on the file-watch path, not a DLQ routing: an unrecognized
`source` or a normalizer exception isn't a transport failure Kafka's
retry/DLQ machinery should be involved in at all -- it's the *documented,
correct* behavior of the normalization stage itself (see this project's
own normalizer engine docstring: "errors never stop the loop and never
drop the input line"). Only routing that already-correct output to the
next topic is this adapter's job; retry/DLQ stays reserved for genuine
transport-level failures (the produce to `aisoc.normalized.events`
itself failing), which `ResilientConsumer` already handles.
"""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

from ..consumer import ResilientConsumer, ProcessResult
from ..dedup import EventDedupGate
from ..producer import IdempotentProducer
from ..topics import NORMALIZED_EVENTS, RAW_EVENTS, dlq_topic_for, retry_topic_for

logger = logging.getLogger("streaming_sdk.adapters.normalizer_stage")

# Two different layouts need to resolve to the same importable
# `normalizer` package: local dev (this file lives under
# services/kafka-streaming-layer/streaming_sdk/adapters/, and the
# sibling service is a directory over at services/log-normalization-engine)
# and the Docker image (Dockerfile copies just the `normalizer/`
# subdirectory to /app/log-normalization-engine/ and sets PYTHONPATH to
# include it directly -- a shallower, container-specific layout a fixed
# `parents[N]` offset can't describe for both cases at once). Try the
# plain import first (works immediately if PYTHONPATH already covers it,
# as in Docker); only fall back to computing and inserting the local-dev
# relative path, and only if that computed directory actually exists --
# never insert a guessed path that isn't really there.
try:
    import normalizer as _normalizer_probe  # noqa: F401
except ImportError:
    _local_dev_path = Path(__file__).resolve().parents[3] / "log-normalization-engine"
    if _local_dev_path.is_dir() and str(_local_dev_path) not in sys.path:
        sys.path.insert(0, str(_local_dev_path))


def _build_dispatch():
    from normalizer.base import GenericNormalizer
    from normalizer.models import UnifiedEvent, utc_now_iso
    from normalizer.parsers import REGISTRY

    normalizers = {source: cls() for source, cls in REGISTRY.items()}
    generic = GenericNormalizer()
    return normalizers, generic, UnifiedEvent, utc_now_iso


def make_process_fn():
    """Returns a process_fn closure over one loaded dispatch table --
    called once per consumer process at startup, not per message, so
    the REGISTRY -> normalizer-instance mapping (each normalizer is
    stateless and safe to reuse) isn't rebuilt on every event.
    """
    normalizers, generic, UnifiedEvent, utc_now_iso = _build_dispatch()

    def process_fn(event) -> ProcessResult:
        raw_event = event.value
        source = raw_event.get("source")
        normalizer = normalizers.get(source, generic)

        try:
            unified = normalizer.normalize(raw_event)
        except Exception:
            logger.exception("normalizer for source=%s raised on event_type=%s", source, raw_event.get("event_type"))
            unified = UnifiedEvent(
                timestamp=raw_event.get("timestamp_utc") or utc_now_iso(),
                host=raw_event.get("host_id") or "unknown",
                user=None,
                process=None,
                event_type="normalization_error",
                severity="medium",
                source="normalizer",
                description="Failed to normalize input line (normalization_exception)",
                raw_log=json.dumps(raw_event),
                mitre_mapping=[],
                risk_score=45,
            )

        return ProcessResult.ok(json.loads(unified.to_json()))

    return process_fn


def build_consumer(group_id: str = "normalizer-stage") -> ResilientConsumer:
    producer = IdempotentProducer()
    return ResilientConsumer(
        topic=RAW_EVENTS.name,
        retry_topic=retry_topic_for(RAW_EVENTS).name,
        dlq_topic=dlq_topic_for(RAW_EVENTS).name,
        group_id=group_id,
        process_fn=make_process_fn(),
        producer=producer,
        next_topic=NORMALIZED_EVENTS.name,
        dedup=EventDedupGate(),
    )


if __name__ == "__main__":
    import threading

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    consumer = build_consumer()
    stop = threading.Event()
    try:
        consumer.run(stop.is_set)
    except KeyboardInterrupt:
        stop.set()
