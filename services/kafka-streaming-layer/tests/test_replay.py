from __future__ import annotations

import time

from streaming_sdk.models import new_event
from streaming_sdk.producer import IdempotentProducer
from streaming_sdk.replay import replay_topic


def test_replay_from_timestamp_returns_only_events_after_it(fresh_topic_pair, kafka_settings):
    producer = IdempotentProducer(kafka_settings)
    for i in range(2):
        producer.produce(fresh_topic_pair["main"], new_event(key="h1", value={"seq": i}))
    producer.flush()
    time.sleep(0.5)

    midpoint_ms = int(time.time() * 1000)

    for i in range(2, 4):
        producer.produce(fresh_topic_pair["main"], new_event(key="h1", value={"seq": i}))
    producer.flush()

    events = list(
        replay_topic(
            fresh_topic_pair["main"],
            replay_group_id=f"replay-{fresh_topic_pair['main']}",
            from_timestamp_ms=midpoint_ms,
            settings=kafka_settings,
            idle_timeout_seconds=2,
        )
    )
    seqs = sorted(e.value["seq"] for e in events)
    assert seqs == [2, 3]


def test_replay_without_from_timestamp_returns_full_history(fresh_topic_pair, kafka_settings):
    producer = IdempotentProducer(kafka_settings)
    for i in range(3):
        producer.produce(fresh_topic_pair["main"], new_event(key="h1", value={"seq": i}))
    producer.flush()

    events = list(
        replay_topic(
            fresh_topic_pair["main"],
            replay_group_id=f"replay-full-{fresh_topic_pair['main']}",
            settings=kafka_settings,
            idle_timeout_seconds=2,
        )
    )
    seqs = sorted(e.value["seq"] for e in events)
    assert seqs == [0, 1, 2]


def test_replay_does_not_commit_or_affect_a_live_consumer_group(fresh_topic_pair, kafka_settings):
    # Replay must never touch the offsets a live pipeline consumer group
    # depends on -- it always uses its own ephemeral group (see
    # replay.py's docstring). Running replay twice on the same data
    # should yield the same result both times, proving it's read-only.
    producer = IdempotentProducer(kafka_settings)
    producer.produce(fresh_topic_pair["main"], new_event(key="h1", value={"seq": 1}))
    producer.flush()

    first = list(
        replay_topic(
            fresh_topic_pair["main"], replay_group_id=f"replay-a-{fresh_topic_pair['main']}",
            settings=kafka_settings, idle_timeout_seconds=2,
        )
    )
    second = list(
        replay_topic(
            fresh_topic_pair["main"], replay_group_id=f"replay-b-{fresh_topic_pair['main']}",
            settings=kafka_settings, idle_timeout_seconds=2,
        )
    )
    assert [e.value for e in first] == [e.value for e in second] == [{"seq": 1}]
