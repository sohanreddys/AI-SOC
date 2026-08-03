from __future__ import annotations

import uuid

import pytest
from confluent_kafka.admin import AdminClient, NewTopic

from streaming_sdk.config import KafkaSettings

BOOTSTRAP = "localhost:9092"


@pytest.fixture(scope="session")
def kafka_settings() -> KafkaSettings:
    return KafkaSettings(bootstrap_servers=BOOTSTRAP, replication_factor_override=1)


@pytest.fixture
def unique_suffix() -> str:
    return uuid.uuid4().hex[:8]


@pytest.fixture
def fresh_topic_pair(unique_suffix):
    """Creates a fresh (main, retry, dlq) topic triple for one test, torn
    down afterward -- real topics on the real local broker, isolated
    from both other tests and the persistent `aisoc.*` topic registry so
    tests never depend on ordering or leftover state from prior runs."""
    admin = AdminClient({"bootstrap.servers": BOOTSTRAP})
    main = f"test.{unique_suffix}.in"
    next_topic = f"test.{unique_suffix}.out"
    retry = f"{main}.retry"
    dlq = f"{main}.dlq"
    names = [main, next_topic, retry, dlq]

    futures = admin.create_topics([NewTopic(n, num_partitions=1, replication_factor=1) for n in names])
    for name, future in futures.items():
        future.result(timeout=15)

    yield {"main": main, "next": next_topic, "retry": retry, "dlq": dlq}

    del_futures = admin.delete_topics(names)
    for future in del_futures.values():
        try:
            future.result(timeout=15)
        except Exception:
            pass
