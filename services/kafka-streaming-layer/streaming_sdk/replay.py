"""Event replay -- reprocessing history without touching the live
pipeline's consumer-group offsets.

Design decision — a brand-new consumer group per replay, never the live
stage's `group.id`: seeking a shared group's offsets backward to replay
history would also rewind every *other* instance in that consumer
group, corrupting the live pipeline's progress. `replay_topic()` always
constructs an ephemeral, caller-named group so replay is fully isolated
from production consumption -- the same reason a database restore runs
against a scratch instance, not by rewinding the primary's WAL in place.

Design decision — replay by wall-clock timestamp, using
`offsets_for_times()`, as the primary interface (offset-based replay is
also exposed for the rare case an operator already knows the exact
offset): "replay everything since 2 hours ago" is the question an
operator actually has after a bug fix or a missed detection, not
"replay from offset 48213" -- Kafka's own timestamp index makes the
former possible without the caller ever handling raw offsets, matching
this project's own general convention of converting user-facing
requests into infrastructure calls at every other layer.
"""

from __future__ import annotations

import logging
from typing import Callable, Iterator

from confluent_kafka import Consumer, TopicPartition

from .config import KafkaSettings, load_settings
from .models import StreamEvent, from_kafka_message

logger = logging.getLogger("streaming_sdk.replay")


def replay_topic(
    topic: str,
    replay_group_id: str,
    from_timestamp_ms: int | None = None,
    to_timestamp_ms: int | None = None,
    settings: KafkaSettings | None = None,
    idle_timeout_seconds: float = 5.0,
) -> Iterator[StreamEvent]:
    """Yields every event on `topic` from `from_timestamp_ms` onward (or
    from the earliest retained offset if omitted) up to
    `to_timestamp_ms` (or until no new message arrives for
    `idle_timeout_seconds`, meaning replay has caught up to the live
    tail). Does not commit any offsets -- replay is read-only by design,
    so running it twice replays the same history twice, which is the
    expected, safe behavior for re-deriving output after a bug fix.
    """
    settings = settings or load_settings()
    config = settings.to_common_config()
    config.update(
        {
            "group.id": replay_group_id,
            "enable.auto.commit": False,
            "client.id": f"{settings.client_id_prefix}-replay-{replay_group_id}",
        }
    )
    consumer = Consumer(config)

    try:
        partitions = _assign_from_timestamp(consumer, topic, from_timestamp_ms)
        consumer.assign(partitions)

        while True:
            msg = consumer.poll(idle_timeout_seconds)
            if msg is None:
                logger.info("replay of %s caught up to live tail, stopping", topic)
                return
            if msg.error():
                logger.error("replay consumer error: %s", msg.error())
                continue
            if to_timestamp_ms is not None:
                _, msg_ts = msg.timestamp()
                if msg_ts > to_timestamp_ms:
                    logger.info("replay of %s reached to_timestamp_ms=%d, stopping", topic, to_timestamp_ms)
                    return
            yield from_kafka_message(msg)
    finally:
        consumer.close()


def _assign_from_timestamp(consumer: Consumer, topic: str, from_timestamp_ms: int | None) -> list[TopicPartition]:
    metadata = consumer.list_topics(topic, timeout=15)
    partition_ids = list(metadata.topics[topic].partitions.keys())

    if from_timestamp_ms is None:
        return [TopicPartition(topic, p, offset=-2) for p in partition_ids]  # -2 = OFFSET_BEGINNING

    search = [TopicPartition(topic, p, from_timestamp_ms) for p in partition_ids]
    resolved = consumer.offsets_for_times(search, timeout=15)
    return [
        TopicPartition(topic, tp.partition, tp.offset if tp.offset >= 0 else -1)  # -1 = OFFSET_END (nothing that late)
        for tp in resolved
    ]


def replay_into(
    topic: str,
    replay_group_id: str,
    handler: Callable[[StreamEvent], None],
    from_timestamp_ms: int | None = None,
    to_timestamp_ms: int | None = None,
    settings: KafkaSettings | None = None,
) -> int:
    """Convenience wrapper for the common case (drive replayed events
    through a handler, e.g. re-publish to a stage's input topic to force
    reprocessing) -- returns the count replayed."""
    count = 0
    for event in replay_topic(topic, replay_group_id, from_timestamp_ms, to_timestamp_ms, settings):
        handler(event)
        count += 1
    return count
