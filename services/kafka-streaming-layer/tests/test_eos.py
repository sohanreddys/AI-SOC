from __future__ import annotations

import threading
import time

from confluent_kafka import Consumer

from streaming_sdk.eos import EOSProcessor
from streaming_sdk.models import new_event
from streaming_sdk.producer import IdempotentProducer


def test_committed_output_is_visible_and_matches_input(fresh_topic_pair, kafka_settings):
    producer = IdempotentProducer(kafka_settings)
    producer.produce(fresh_topic_pair["main"], new_event(key="h1", value={"n": 3}))
    producer.flush()

    def process_fn(event):
        return {"doubled": event.value["n"] * 2}

    proc = EOSProcessor(
        topic=fresh_topic_pair["main"],
        next_topic=fresh_topic_pair["next"],
        group_id=f"eos-{fresh_topic_pair['main']}",
        transactional_id=f"eos-tx-{fresh_topic_pair['main']}",
        process_fn=process_fn,
        settings=kafka_settings,
    )
    stop = threading.Event()
    thread = threading.Thread(target=proc.run, args=(stop.is_set,), daemon=True)
    thread.start()
    time.sleep(4)
    stop.set()
    thread.join(timeout=5)

    out = Consumer(
        {
            "bootstrap.servers": kafka_settings.bootstrap_servers,
            "group.id": f"verify-{fresh_topic_pair['next']}",
            "auto.offset.reset": "earliest",
            "isolation.level": "read_committed",
        }
    )
    out.subscribe([fresh_topic_pair["next"]])
    msg = out.poll(10)
    out.close()
    assert msg is not None and not msg.error()
    assert msg.value() == b'{"doubled": 6}'


def test_aborted_transaction_produces_no_visible_output(fresh_topic_pair, kafka_settings):
    producer = IdempotentProducer(kafka_settings)
    producer.produce(fresh_topic_pair["main"], new_event(key="h1", value={"n": "BOOM"}))
    producer.flush()

    def process_fn(event):
        if event.value["n"] == "BOOM":
            raise RuntimeError("simulated failure")
        return {"doubled": event.value["n"] * 2}

    proc = EOSProcessor(
        topic=fresh_topic_pair["main"],
        next_topic=fresh_topic_pair["next"],
        group_id=f"eos-abort-{fresh_topic_pair['main']}",
        transactional_id=f"eos-tx-abort-{fresh_topic_pair['main']}",
        process_fn=process_fn,
        settings=kafka_settings,
    )
    stop = threading.Event()
    thread = threading.Thread(target=proc.run, args=(stop.is_set,), daemon=True)
    thread.start()
    time.sleep(4)
    stop.set()
    thread.join(timeout=5)

    out = Consumer(
        {
            "bootstrap.servers": kafka_settings.bootstrap_servers,
            "group.id": f"verify-abort-{fresh_topic_pair['next']}",
            "auto.offset.reset": "earliest",
            "isolation.level": "read_committed",
        }
    )
    out.subscribe([fresh_topic_pair["next"]])
    msg = out.poll(5)
    out.close()
    assert msg is None  # aborted transaction's output must never become visible
