from __future__ import annotations

from confluent_kafka import Consumer

from streaming_sdk.models import new_event
from streaming_sdk.producer import IdempotentProducer


def _drain_one(topic: str, group_id: str, bootstrap: str, timeout: float = 10.0):
    c = Consumer(
        {
            "bootstrap.servers": bootstrap,
            "group.id": group_id,
            "auto.offset.reset": "earliest",
        }
    )
    c.subscribe([topic])
    msg = c.poll(timeout)
    c.close()
    return msg


def test_produce_and_consume_round_trip_preserves_key_value_headers(fresh_topic_pair, kafka_settings):
    producer = IdempotentProducer(kafka_settings)
    ev = new_event(key="host-42", value={"hello": "world"})
    producer.produce(fresh_topic_pair["main"], ev, flush=True)
    producer.raise_if_delivery_errors()

    msg = _drain_one(fresh_topic_pair["main"], "test-produce-consume", kafka_settings.bootstrap_servers)
    assert msg is not None and not msg.error()
    assert msg.key() == b"host-42"
    assert msg.value() == b'{"hello": "world"}'
    headers = dict(msg.headers())
    assert headers["x-event-id"].decode() == ev.event_id


def test_send_to_dlq_tags_origin_topic_and_error_metadata(fresh_topic_pair, kafka_settings):
    producer = IdempotentProducer(kafka_settings)
    ev = new_event(key="host-1", value={"n": "poison"})
    producer.send_to_dlq(fresh_topic_pair["dlq"], ev, ValueError("boom"), origin_topic=fresh_topic_pair["main"])

    msg = _drain_one(fresh_topic_pair["dlq"], "test-dlq-consume", kafka_settings.bootstrap_servers)
    assert msg is not None and not msg.error()
    headers = dict(msg.headers())
    assert headers["x-origin-topic"].decode() == fresh_topic_pair["main"]
    assert headers["x-error-class"].decode() == "ValueError"
    assert headers["x-error-message"].decode() == "boom"
