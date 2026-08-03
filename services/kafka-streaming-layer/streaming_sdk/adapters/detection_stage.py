"""The `Normalizer -> Detection Engine` arrow: consumes
`aisoc.normalized.events`, runs `threat-detection-engine`'s real
`RuleEngine` + `BehaviorEngine` (the same construction
`threat-detection-engine/main.py` itself uses: `RuleEngine(ALL_RULES)`,
`BehaviorEngine(ALL_BEHAVIORS)`), and publishes each resulting
`Detection` to `aisoc.detections.events`.

Design decision — one `BehaviorEngine` instance per consumer process,
never per message: `threat-detection-engine`'s behavior detectors are
explicitly *stateful* (session tracking, brute-force counting -- see
that engine's own docstring), so their accumulated state has to survive
across events for the same host. This is exactly why `topics.py` keys
every topic by `host_id` and gives `aisoc.normalized.events` only 6
partitions: as long as one consumer-group member owns a given host's
partition for its assignment lifetime, that one `BehaviorEngine`
instance sees every one of that host's events in order and its
in-memory counters stay correct. A rebalance that reassigns a partition
to a different consumer process *does* reset that process's counters
for the hosts newly assigned to it -- a real, disclosed limitation of
moving from a single-process file-watch engine (which never
rebalanced) to a horizontally-scaled consumer group, not silently
pretended away. Making behavior state survive rebalances would need an
external state store (Kafka Streams' own state-store-plus-changelog
pattern, or Redis) -- named, real follow-up work, not implemented here.

Design decision — every normalized event goes through both engines,
same as the file-watch driver: see `threat-detection-engine/detection/
engine.py`'s own docstring for why "ask both, always" beats guessing
which engine owns a given event upfront. This adapter doesn't change
that decision, only its transport.
"""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

from ..consumer import ResilientConsumer, ProcessResult
from ..dedup import EventDedupGate
from ..producer import IdempotentProducer
from ..topics import AI_FINDINGS, NORMALIZED_EVENTS, dlq_topic_for, retry_topic_for

logger = logging.getLogger("streaming_sdk.adapters.detection_stage")

# See normalizer_stage.py's docstring/comment on why this tries a plain
# import before falling back to a computed local-dev path -- the Docker
# image's directory layout (Dockerfile copies just `detection/` to
# /app/threat-detection-engine/ and sets PYTHONPATH) is shallower than
# local dev's and can't share one fixed `parents[N]` offset with it.
try:
    import detection as _detection_probe  # noqa: F401
except ImportError:
    _local_dev_path = Path(__file__).resolve().parents[3] / "threat-detection-engine"
    if _local_dev_path.is_dir() and str(_local_dev_path) not in sys.path:
        sys.path.insert(0, str(_local_dev_path))


def _build_engines():
    from detection.behavior_engine import BehaviorEngine
    from detection.behaviors import ALL_BEHAVIORS
    from detection.rule_engine import RuleEngine
    from detection.rules import ALL_RULES

    return RuleEngine(ALL_RULES), BehaviorEngine(ALL_BEHAVIORS)


def make_process_fn():
    rule_engine, behavior_engine = _build_engines()

    def process_fn(event) -> ProcessResult:
        normalized = event.value
        detections = []
        try:
            detections.extend(rule_engine.evaluate(normalized))
        except Exception:
            logger.exception("rule engine raised on event_type=%s", normalized.get("event_type"))
        try:
            detections.extend(behavior_engine.evaluate(normalized))
        except Exception:
            logger.exception("behavior engine raised on event_type=%s", normalized.get("event_type"))

        if not detections:
            return ProcessResult.skip()

        # A normalized event can legitimately produce >1 Detection (a
        # rule hit and a behavior hit both firing) but ResilientConsumer's
        # process_fn contract is one output value per input message --
        # publishing a small envelope list here (rather than the
        # ResilientConsumer contract itself needing to support 1:N,
        # which would complicate every other stage that's genuinely
        # 1:1) keeps that contract simple everywhere else.
        return ProcessResult.ok({"detections": [json.loads(d.to_json()) for d in detections]})

    return process_fn


def build_consumer(group_id: str = "detection-stage") -> ResilientConsumer:
    producer = IdempotentProducer()
    return ResilientConsumer(
        topic=NORMALIZED_EVENTS.name,
        retry_topic=retry_topic_for(NORMALIZED_EVENTS).name,
        dlq_topic=dlq_topic_for(NORMALIZED_EVENTS).name,
        group_id=group_id,
        process_fn=make_process_fn(),
        producer=producer,
        next_topic=AI_FINDINGS.name,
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
