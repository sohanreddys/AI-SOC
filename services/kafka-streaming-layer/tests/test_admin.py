from __future__ import annotations

from streaming_sdk.admin import ensure_topics
from streaming_sdk.topics import TopicSpec


def test_ensure_topics_creates_then_reports_already_exists(kafka_settings):
    spec = TopicSpec(name="test.admin.idempotency", partitions=1, replication_factor=1, retention_ms=60_000)
    try:
        first = ensure_topics([spec], settings=kafka_settings)
        assert first[spec.name] == "created"

        second = ensure_topics([spec], settings=kafka_settings)
        assert second[spec.name] == "already_exists"
    finally:
        from confluent_kafka.admin import AdminClient

        AdminClient({"bootstrap.servers": kafka_settings.bootstrap_servers}).delete_topics([spec.name])


def test_ensure_topics_applies_replication_factor_override(kafka_settings):
    # Single-broker local cluster can't satisfy RF=3 -- the override
    # (see config.py's docstring) is what makes topics.py's real
    # production specs creatable here at all.
    spec = TopicSpec(name="test.admin.rf-override", partitions=1, replication_factor=3, retention_ms=60_000)
    try:
        result = ensure_topics([spec], settings=kafka_settings)
        assert result[spec.name] == "created"
    finally:
        from confluent_kafka.admin import AdminClient

        AdminClient({"bootstrap.servers": kafka_settings.bootstrap_servers}).delete_topics([spec.name])
