"""Idempotent topic bootstrap -- safe to run on every service startup,
not just once by hand: `ensure_topics()` only creates what's missing,
matching the same "converge to the desired state, don't error on
already-satisfied state" pattern `PluginManager.start()` and every other
idempotent bootstrap step in this project already follows.
"""

from __future__ import annotations

import logging

from confluent_kafka.admin import AdminClient, NewTopic
from confluent_kafka import KafkaException

from .config import KafkaSettings, load_settings
from .topics import TopicSpec, all_topics

logger = logging.getLogger("streaming_sdk.admin")


def build_admin_client(settings: KafkaSettings) -> AdminClient:
    return AdminClient(settings.to_common_config())


def ensure_topics(
    specs: list[TopicSpec] | None = None,
    settings: KafkaSettings | None = None,
    timeout_seconds: float = 30.0,
) -> dict[str, str]:
    """Creates every topic in `specs` (defaults to the full
    `all_topics()` registry) that doesn't already exist. Returns
    {topic_name: "created" | "already_exists" | "error: <reason>"} so a
    caller (main.py's startup, or the CLI's `create-topics` command) can
    log or assert on the outcome without this function raising on the
    common "already ran once" case.
    """
    settings = settings or load_settings()
    specs = specs if specs is not None else all_topics()
    admin = build_admin_client(settings)

    existing = set(admin.list_topics(timeout=timeout_seconds).topics.keys())
    to_create = [spec for spec in specs if spec.name not in existing]
    result: dict[str, str] = {spec.name: "already_exists" for spec in specs if spec.name in existing}

    if not to_create:
        return result

    replication_factor_for = lambda spec: (
        settings.replication_factor_override
        if settings.replication_factor_override is not None
        else spec.replication_factor
    )

    new_topics = [
        NewTopic(
            spec.name,
            num_partitions=spec.partitions,
            replication_factor=replication_factor_for(spec),
            config=spec.to_kafka_config(),
        )
        for spec in to_create
    ]

    futures = admin.create_topics(new_topics, request_timeout=timeout_seconds)
    for name, future in futures.items():
        try:
            future.result(timeout=timeout_seconds)
            result[name] = "created"
            logger.info("created topic %s", name)
        except KafkaException as exc:
            # TOPIC_ALREADY_EXISTS can legitimately race here (two
            # services both calling ensure_topics() at startup) -- not a
            # real error, the desired state is already reached.
            if "already exists" in str(exc).lower():
                result[name] = "already_exists"
            else:
                result[name] = f"error: {exc}"
                logger.error("failed to create topic %s: %s", name, exc)
    return result


def describe_topics(settings: KafkaSettings | None = None, timeout_seconds: float = 15.0) -> dict[str, dict]:
    """Read-only inventory of what's actually on the cluster right now
    for every topic this SDK knows about -- partition count and which
    ones are missing, used by the CLI's `describe` command and by tests
    asserting bootstrap actually converged."""
    settings = settings or load_settings()
    admin = build_admin_client(settings)
    metadata = admin.list_topics(timeout=timeout_seconds)

    out: dict[str, dict] = {}
    for spec in all_topics():
        topic_meta = metadata.topics.get(spec.name)
        if topic_meta is None:
            out[spec.name] = {"exists": False}
        else:
            out[spec.name] = {"exists": True, "partitions": len(topic_meta.partitions)}
    return out
