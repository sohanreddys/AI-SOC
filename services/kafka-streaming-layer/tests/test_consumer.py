from __future__ import annotations

import threading
import time

from streaming_sdk.consumer import ProcessResult, ResilientConsumer, Retryable, RetryPolicy
from streaming_sdk.dedup import EventDedupGate
from streaming_sdk.models import new_event
from streaming_sdk.producer import IdempotentProducer


def test_successful_message_commits_and_forwards_to_next_topic(fresh_topic_pair, kafka_settings):
    producer = IdempotentProducer(kafka_settings)
    seen = []

    def process_fn(event):
        seen.append(event.value)
        return ProcessResult.ok({"derived": event.value["n"]})

    consumer = ResilientConsumer(
        topic=fresh_topic_pair["main"],
        retry_topic=fresh_topic_pair["retry"],
        dlq_topic=fresh_topic_pair["dlq"],
        group_id=f"grp-{fresh_topic_pair['main']}",
        process_fn=process_fn,
        producer=producer,
        next_topic=fresh_topic_pair["next"],
        settings=kafka_settings,
    )

    thread_stop = threading.Event()
    thread = threading.Thread(target=consumer.run, args=(thread_stop.is_set,), daemon=True)
    thread.start()
    time.sleep(2.5)  # consumer-group rebalance warm-up

    producer.produce(fresh_topic_pair["main"], new_event(key="h1", value={"n": 1}))
    producer.flush()

    deadline = time.time() + 10
    while not seen and time.time() < deadline:
        time.sleep(0.2)
    thread_stop.set()
    thread.join(timeout=5)

    assert seen == [{"n": 1}]

    from confluent_kafka import Consumer

    out = Consumer(
        {"bootstrap.servers": kafka_settings.bootstrap_servers, "group.id": "verify-next", "auto.offset.reset": "earliest"}
    )
    out.subscribe([fresh_topic_pair["next"]])
    msg = out.poll(10)
    out.close()
    assert msg is not None and msg.value() == b'{"derived": 1}'


def test_retryable_failure_redelivers_and_eventually_succeeds(fresh_topic_pair, kafka_settings):
    producer = IdempotentProducer(kafka_settings)
    attempts = {"count": 0}
    succeeded = threading.Event()

    def process_fn(event):
        attempts["count"] += 1
        if attempts["count"] < 2:
            raise Retryable("transient")
        succeeded.set()
        return ProcessResult.ok()

    consumer = ResilientConsumer(
        topic=fresh_topic_pair["main"],
        retry_topic=fresh_topic_pair["retry"],
        dlq_topic=fresh_topic_pair["dlq"],
        group_id=f"grp-retry-{fresh_topic_pair['main']}",
        process_fn=process_fn,
        producer=producer,
        retry_policy=RetryPolicy(max_retries=3, base_backoff_ms=200, max_backoff_ms=500),
        settings=kafka_settings,
    )

    thread_stop = threading.Event()
    thread = threading.Thread(target=consumer.run, args=(thread_stop.is_set,), daemon=True)
    thread.start()
    time.sleep(2.5)

    producer.produce(fresh_topic_pair["main"], new_event(key="h1", value={"n": "flaky"}))
    producer.flush()

    assert succeeded.wait(timeout=10)
    thread_stop.set()
    thread.join(timeout=5)
    assert attempts["count"] == 2


def test_exhausted_retries_route_to_dlq(fresh_topic_pair, kafka_settings):
    producer = IdempotentProducer(kafka_settings)

    def process_fn(event):
        raise Retryable("always fails")

    consumer = ResilientConsumer(
        topic=fresh_topic_pair["main"],
        retry_topic=fresh_topic_pair["retry"],
        dlq_topic=fresh_topic_pair["dlq"],
        group_id=f"grp-dlq-{fresh_topic_pair['main']}",
        process_fn=process_fn,
        producer=producer,
        retry_policy=RetryPolicy(max_retries=1, base_backoff_ms=100, max_backoff_ms=200),
        settings=kafka_settings,
    )

    thread_stop = threading.Event()
    thread = threading.Thread(target=consumer.run, args=(thread_stop.is_set,), daemon=True)
    thread.start()
    time.sleep(2.5)

    producer.produce(fresh_topic_pair["main"], new_event(key="h1", value={"n": "poison"}))
    producer.flush()

    from confluent_kafka import Consumer

    dlq_consumer = Consumer(
        {"bootstrap.servers": kafka_settings.bootstrap_servers, "group.id": "verify-dlq2", "auto.offset.reset": "earliest"}
    )
    dlq_consumer.subscribe([fresh_topic_pair["dlq"]])
    msg = dlq_consumer.poll(15)
    dlq_consumer.close()
    thread_stop.set()
    thread.join(timeout=5)

    assert msg is not None and not msg.error()
    assert msg.value() == b'{"n": "poison"}'


def test_non_retryable_exception_goes_straight_to_dlq(fresh_topic_pair, kafka_settings):
    producer = IdempotentProducer(kafka_settings)

    def process_fn(event):
        raise ValueError("not retryable")

    consumer = ResilientConsumer(
        topic=fresh_topic_pair["main"],
        retry_topic=fresh_topic_pair["retry"],
        dlq_topic=fresh_topic_pair["dlq"],
        group_id=f"grp-nonretry-{fresh_topic_pair['main']}",
        process_fn=process_fn,
        producer=producer,
        settings=kafka_settings,
    )

    thread_stop = threading.Event()
    thread = threading.Thread(target=consumer.run, args=(thread_stop.is_set,), daemon=True)
    thread.start()
    time.sleep(2.5)

    producer.produce(fresh_topic_pair["main"], new_event(key="h1", value={"n": "boom"}))
    producer.flush()

    from confluent_kafka import Consumer

    dlq_consumer = Consumer(
        {"bootstrap.servers": kafka_settings.bootstrap_servers, "group.id": "verify-dlq3", "auto.offset.reset": "earliest"}
    )
    dlq_consumer.subscribe([fresh_topic_pair["dlq"]])
    msg = dlq_consumer.poll(15)
    dlq_consumer.close()
    thread_stop.set()
    thread.join(timeout=5)

    assert msg is not None and not msg.error()
    headers = dict(msg.headers())
    assert headers["x-error-class"].decode() == "ValueError"


def test_backpressure_probe_pauses_and_resumes_consumption(fresh_topic_pair, kafka_settings):
    producer = IdempotentProducer(kafka_settings)
    processed = []
    saturated = {"value": True}

    def process_fn(event):
        processed.append(event.value["n"])
        return ProcessResult.ok()

    consumer = ResilientConsumer(
        topic=fresh_topic_pair["main"],
        retry_topic=fresh_topic_pair["retry"],
        dlq_topic=fresh_topic_pair["dlq"],
        group_id=f"grp-bp-{fresh_topic_pair['main']}",
        process_fn=process_fn,
        producer=producer,
        pressure_probe=lambda: saturated["value"],
        poll_timeout=0.2,
        settings=kafka_settings,
    )

    thread_stop = threading.Event()
    thread = threading.Thread(target=consumer.run, args=(thread_stop.is_set,), daemon=True)
    thread.start()
    time.sleep(2.5)

    producer.produce(fresh_topic_pair["main"], new_event(key="h1", value={"n": 1}))
    producer.flush()
    time.sleep(1.5)
    assert processed == []  # still paused, nothing should have been consumed

    saturated["value"] = False
    time.sleep(2)
    thread_stop.set()
    thread.join(timeout=5)

    assert processed == [1]


def test_dedup_guard_drops_redelivered_duplicate(fresh_topic_pair, kafka_settings):
    producer = IdempotentProducer(kafka_settings)
    processed = []
    dedup = EventDedupGate()

    def process_fn(event):
        processed.append(event.value["n"])
        return ProcessResult.ok()

    consumer = ResilientConsumer(
        topic=fresh_topic_pair["main"],
        retry_topic=fresh_topic_pair["retry"],
        dlq_topic=fresh_topic_pair["dlq"],
        group_id=f"grp-dedup-{fresh_topic_pair['main']}",
        process_fn=process_fn,
        producer=producer,
        dedup=dedup,
        settings=kafka_settings,
    )

    thread_stop = threading.Event()
    thread = threading.Thread(target=consumer.run, args=(thread_stop.is_set,), daemon=True)
    thread.start()
    time.sleep(2.5)

    ev = new_event(key="h1", value={"n": "dup"})
    producer.produce(fresh_topic_pair["main"], ev)
    producer.produce(fresh_topic_pair["main"], ev)  # same event_id, simulating redelivery
    producer.flush()

    time.sleep(2)
    thread_stop.set()
    thread.join(timeout=5)

    assert processed == ["dup"]  # only processed once despite appearing twice
    assert dedup.duplicate_count == 1
