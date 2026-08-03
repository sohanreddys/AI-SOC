from __future__ import annotations

from streaming_sdk.topics import (
    AI_FINDINGS,
    ALERTS,
    DETECTIONS,
    NEXT_STAGE,
    NORMALIZED_EVENTS,
    RAW_EVENTS,
    all_topics,
    dlq_topic_for,
    retry_topic_for,
)


def test_retry_topic_naming_and_partition_count_matches_stage():
    retry = retry_topic_for(RAW_EVENTS)
    assert retry.name == "aisoc.raw.events.retry"
    assert retry.partitions == RAW_EVENTS.partitions


def test_dlq_topic_naming_and_always_single_partition():
    dlq = dlq_topic_for(NORMALIZED_EVENTS)
    assert dlq.name == "aisoc.normalized.events.dlq"
    assert dlq.partitions == 1


def test_every_stage_topic_has_a_retry_and_dlq_pair_including_terminal_alerts():
    names = {t.name for t in all_topics()}
    for stage in (RAW_EVENTS, NORMALIZED_EVENTS, DETECTIONS, AI_FINDINGS, ALERTS):
        assert f"{stage.name}.retry" in names, f"{stage.name} missing a retry topic"
        assert f"{stage.name}.dlq" in names, f"{stage.name} missing a DLQ topic"


def test_all_topics_count():
    # 5 stages * 3 (main + retry + dlq) = 15
    assert len(all_topics()) == 15


def test_next_stage_chain_matches_target_architecture():
    assert NEXT_STAGE[RAW_EVENTS.name] == NORMALIZED_EVENTS.name
    assert NEXT_STAGE[NORMALIZED_EVENTS.name] == DETECTIONS.name
    assert NEXT_STAGE[DETECTIONS.name] == AI_FINDINGS.name
    assert NEXT_STAGE[AI_FINDINGS.name] == ALERTS.name
    assert NEXT_STAGE[ALERTS.name] is None
