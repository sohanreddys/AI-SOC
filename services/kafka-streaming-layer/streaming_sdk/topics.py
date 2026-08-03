"""Topic design for the AI-SOC event streaming pipeline.

Design decision — one topic per pipeline stage, not one topic per event
source: `Collectors -> Kafka -> Consumers -> Normalizer -> Detection
Engine -> AI Engine -> Alert Engine` (the target architecture) is a
*stage* pipeline, and each arrow in that diagram is exactly one Kafka
topic a consumer group reads and (except the last stage) one topic the
same process re-publishes to after transforming the event. Splitting by
event source instead (one topic per `macos_unified_log`,
`process_monitor`, etc.) would make the Normalizer subscribe to a dozen
topics for zero benefit -- it already dispatches on the `source` field
inside each event exactly the way `log-normalization-engine`'s
`REGISTRY` does today; Kafka doesn't need to re-derive that routing at
the topic level.

Design decision — partition key is always `host_id`, never event_id or
random: `threat-detection-engine`'s behavior modules are *stateful*
(session tracking, brute-force counting, sequence detection -- see
`docs/ARCHITECTURE.md` section 5) and depend on seeing one host's events
in the order they happened. Kafka only guarantees ordering *within* a
partition, so every event carrying the same host through every stage
must land on the same partition at every stage, or a downstream
behavioral detector could see host X's events out of order whenever two
partitions' consumer lag differs. Keying by `host_id` end-to-end is what
makes that guarantee hold across all 5 stages, not just one.

Design decision — retry/DLQ topics exist per *consumer stage*, not per
producer: a message on `aisoc.raw.events` that the Normalizer can't
parse needs `aisoc.raw.events.retry`/`.dlq` (that's the stage that
failed), not a retry topic hung off whatever produced the raw event.
Every stage topic gets a pair, including the terminal `aisoc.alerts.events`
-- an earlier draft of this module excluded it on the theory that
Alert Engine's own per-channel delivery retry (email/Slack/Discord/
webhook/SMS/desktop, already built in `services/alert-engine`) made a
Kafka-level retry/DLQ redundant there. That conflated two different
failures: `alert_stage.py`'s own consumer callback raising (a bug, a
malformed message, this Kafka stage's own transient error) is a
different event than one specific *notification channel* failing to
send -- the former still needs somewhere to go so a crash-looping or
malformed terminal-stage message doesn't vanish silently, exactly like
every other stage.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class CleanupPolicy(str, Enum):
    DELETE = "delete"
    COMPACT = "compact"


@dataclass(frozen=True)
class TopicSpec:
    name: str
    partitions: int
    replication_factor: int
    retention_ms: int
    cleanup_policy: CleanupPolicy = CleanupPolicy.DELETE
    #: Extra topic-level configs (min.insync.replicas, etc.) merged into
    #: the AdminClient NewTopic config on creation.
    extra_config: dict[str, str] = field(default_factory=dict)

    def to_kafka_config(self) -> dict[str, str]:
        cfg = {
            "retention.ms": str(self.retention_ms),
            "cleanup.policy": self.cleanup_policy.value,
        }
        cfg.update(self.extra_config)
        return cfg


_DAY_MS = 24 * 60 * 60 * 1000

# ---------------------------------------------------------------------------
# Stage topics -- one per arrow in:
#   Collectors -> Kafka -> Consumers -> Normalizer -> Detection Engine ->
#   AI Engine -> Alert Engine
# ---------------------------------------------------------------------------

# 7-day retention -- long enough for real event replay (re-run the
# Normalizer against a full week of raw telemetry after a bug fix, or
# feed a new consumer group historical data to backfill) without keeping
# raw volume forever. Widest partition count of any topic: every
# collector on every monitored host publishes here, so this is the
# highest fan-in point in the pipeline and the one most likely to need
# more consumer instances than any downstream stage.
RAW_EVENTS = TopicSpec(
    name="aisoc.raw.events",
    partitions=12,
    replication_factor=3,
    retention_ms=7 * _DAY_MS,
)

# Narrower after normalization -- one canonical schema instead of 8+
# source-specific shapes -- so fewer partitions are needed to keep any
# one partition's throughput reasonable. 3-day retention: derivable by
# replaying raw.events through the Normalizer again, so it doesn't need
# raw's 7-day window.
NORMALIZED_EVENTS = TopicSpec(
    name="aisoc.normalized.events",
    partitions=6,
    replication_factor=3,
    retention_ms=3 * _DAY_MS,
)

# Lower volume still -- only events the rule/behavior engines actually
# flagged, not every normalized event.
DETECTIONS = TopicSpec(
    name="aisoc.detections.events",
    partitions=6,
    replication_factor=3,
    retention_ms=3 * _DAY_MS,
)

AI_FINDINGS = TopicSpec(
    name="aisoc.ai.findings",
    partitions=3,
    replication_factor=3,
    retention_ms=3 * _DAY_MS,
)

# Terminal stage -- what Alert Engine consumes to fan out to
# email/Slack/Discord/webhook/SMS/desktop. 14-day retention matches
# alert-engine's own existing suppression/escalation lookback window
# (see docs/ENTERPRISE_SECURITY_REVIEW.md) so a consumer rebuilding that
# state from scratch has enough history to do it correctly.
ALERTS = TopicSpec(
    name="aisoc.alerts.events",
    partitions=3,
    replication_factor=3,
    retention_ms=14 * _DAY_MS,
)

STAGE_TOPICS: list[TopicSpec] = [RAW_EVENTS, NORMALIZED_EVENTS, DETECTIONS, AI_FINDINGS, ALERTS]

# Every stage topic has a consumer that can fail on a given message
# (a bug, a malformed payload, a transient error) and therefore needs a
# retry/DLQ pair -- including the terminal ALERTS stage, see this
# module's docstring.
_RETRIABLE_STAGES: list[TopicSpec] = [RAW_EVENTS, NORMALIZED_EVENTS, DETECTIONS, AI_FINDINGS, ALERTS]


def retry_topic_for(stage: TopicSpec) -> TopicSpec:
    """One retry topic per stage, not one per retry attempt -- the retry
    count travels in the message's Kafka headers (see consumer.py), so a
    single topic re-processed by the same consumer group handles every
    attempt. Short retention: a message either succeeds and moves on or
    exhausts its retries into the DLQ within minutes, not days -- nothing
    should legitimately sit in a retry topic for a day.
    """
    return TopicSpec(
        name=f"{stage.name}.retry",
        partitions=stage.partitions,
        replication_factor=stage.replication_factor,
        retention_ms=_DAY_MS,
    )


def dlq_topic_for(stage: TopicSpec) -> TopicSpec:
    """One DLQ per stage. Single partition is enough -- DLQ throughput
    should be near zero in a healthy system, and a human/ops process
    reading it linearly doesn't benefit from parallelism the way a hot
    path does. 30-day retention: a DLQ message needs to survive long
    enough for someone to actually investigate it.
    """
    return TopicSpec(
        name=f"{stage.name}.dlq",
        partitions=1,
        replication_factor=stage.replication_factor,
        retention_ms=30 * _DAY_MS,
    )


def all_topics() -> list[TopicSpec]:
    topics = list(STAGE_TOPICS)
    for stage in _RETRIABLE_STAGES:
        topics.append(retry_topic_for(stage))
        topics.append(dlq_topic_for(stage))
    return topics


# name -> next stage's topic name, i.e. what a stage's consumer publishes
# to after successfully transforming an event. Terminal stages (ALERTS)
# map to None. This is the one place the pipeline's stage order is
# encoded -- adapters/pipeline_stage.py reads it rather than hardcoding
# "detection publishes to ai_findings" in four different files.
NEXT_STAGE: dict[str, str | None] = {
    RAW_EVENTS.name: NORMALIZED_EVENTS.name,
    NORMALIZED_EVENTS.name: DETECTIONS.name,
    DETECTIONS.name: AI_FINDINGS.name,
    AI_FINDINGS.name: ALERTS.name,
    ALERTS.name: None,
}
