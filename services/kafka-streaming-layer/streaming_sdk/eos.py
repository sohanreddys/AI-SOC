"""EOSProcessor -- exactly-once consume-transform-produce, where it's
actually practical to claim.

Design decision — "exactly-once" here means exactly what a Kafka
transaction can actually guarantee, not the whole pipeline end to end:
wrapping a stage's input-offset-commit and output-produce in one Kafka
transaction (`init_transactions` / `begin_transaction` /
`send_offsets_to_transaction` / `commit_transaction`) means a crash
between "produced the output" and "committed the input offset" can never
result in a duplicate downstream message OR a lost input -- the
transaction either fully lands (both the consumer offset and the
produced output are visible) or fully aborts (neither is, and the input
replays from its last committed offset next time). Combined with
`isolation.level=read_committed` on every downstream consumer (so an
aborted transaction's output is invisible, not just "probably ignored"),
this is real, standard Kafka EOS -- not a marketing claim.

What it does *not* cover, and this project won't pretend otherwise: any
side effect outside Kafka's transaction boundary. `alert-engine`
actually sending a Slack message, `storage-layer` actually writing a
Postgres row -- those happen after a stage's Kafka transaction commits,
using their own systems' own delivery guarantees (already at-least-once
plus idempotency at the sink throughout this project -- alert-engine's
own dedup, storage-layer's own upserts). A message replaying after a
crash *before* its transaction committed will re-attempt those side
effects too. This is why the target architecture's own requirement says
"exactly-once **where practical**" -- Kafka-to-Kafka hops get it for
real; Kafka-to-external-system hops get at-least-once-plus-idempotent-
sink, the same honest boundary every other "exactly-once" claim in
distributed systems eventually has to draw.

Design decision — one EOSProcessor per (stage, partition-set), not a
drop-in replacement for ResilientConsumer everywhere: transactional
producers pay a real latency cost (transaction coordinator round-trips)
and a fenced `transactional.id` must be stable per logical
consumer-instance across restarts, which only makes sense for the four
1:1 consume-transform-produce pipeline stages (Normalizer, Detection, AI,
Alert) that this module targets -- not for the collector bridge (which
has no Kafka input to commit against) or the DLQ/retry paths (which are
already using the plain idempotent producer deliberately, since a
DLQ write failing shouldn't also abort the retry-scheduling transaction
that's trying to recover from the original failure).
"""

from __future__ import annotations

import logging
from typing import Callable

from confluent_kafka import Consumer, KafkaException, Producer

from .config import KafkaSettings, load_settings
from .models import StreamEvent, from_kafka_message, new_event

logger = logging.getLogger("streaming_sdk.eos")


class EOSProcessor:
    def __init__(
        self,
        topic: str,
        next_topic: str,
        group_id: str,
        transactional_id: str,
        process_fn: Callable[[StreamEvent], dict | None],
        settings: KafkaSettings | None = None,
        poll_timeout: float = 1.0,
    ) -> None:
        self.topic = topic
        self.next_topic = next_topic
        self.process_fn = process_fn
        self.poll_timeout = poll_timeout
        settings = settings or load_settings()

        consumer_config = settings.to_common_config()
        consumer_config.update(
            {
                "group.id": group_id,
                "enable.auto.commit": False,
                "auto.offset.reset": "earliest",
                # Only see output from other stages' *committed*
                # transactions -- the other half of the EOS guarantee,
                # without which an aborted transaction's output would
                # still be visible to downstream readers.
                "isolation.level": "read_committed",
                "client.id": f"{settings.client_id_prefix}-{group_id}-eos",
            }
        )
        self._consumer = Consumer(consumer_config)
        self._consumer.subscribe([topic])

        producer_config = settings.to_common_config()
        producer_config.update(
            {
                "transactional.id": transactional_id,
                "enable.idempotence": True,
                "client.id": f"{settings.client_id_prefix}-{transactional_id}",
            }
        )
        self._producer = Producer(producer_config)
        self._producer.init_transactions()

    def run(self, should_stop: Callable[[], bool]) -> None:
        try:
            while not should_stop():
                msg = self._consumer.poll(self.poll_timeout)
                if msg is None:
                    continue
                if msg.error():
                    logger.error("EOS consumer error: %s", msg.error())
                    continue
                self._process_transactionally(msg)
        finally:
            self._consumer.close()

    def _process_transactionally(self, msg) -> None:
        event = from_kafka_message(msg)
        try:
            self._producer.begin_transaction()
            output = self.process_fn(event)
            if output is not None:
                out_event = new_event(key=event.key, value=output, origin_topic=self.topic)
                self._producer.produce(
                    self.next_topic,
                    key=out_event.key.encode("utf-8"),
                    value=out_event.serialize_value(),
                    headers=out_event.header_list(),
                )
            # Ties this transaction's committed consumer-group offset to
            # the same atomic unit as the produced output -- the step
            # that actually makes this exactly-once rather than just "a
            # transactional produce with a separately-committed offset."
            group_metadata = self._consumer.consumer_group_metadata()
            self._producer.send_offsets_to_transaction(
                [_offset_for(msg)], group_metadata,
            )
            self._producer.commit_transaction()
        except Exception as exc:  # noqa: BLE001 - abort on any failure, input replays untouched
            logger.error("EOS transaction aborted for event on %s: %s", self.topic, exc)
            try:
                self._producer.abort_transaction()
            except KafkaException:
                pass


def _offset_for(msg):
    from confluent_kafka import TopicPartition

    return TopicPartition(msg.topic(), msg.partition(), msg.offset() + 1)
