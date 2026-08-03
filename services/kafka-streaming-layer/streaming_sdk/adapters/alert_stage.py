"""The `AI Engine -> Alert Engine` arrow: consumes `aisoc.alerts.events`
and is meant to hand each enriched finding to `services/alert-engine`'s
real `AlertEngine` (dedup/suppression/grouping, escalation policy, and
the 6 real notification channels -- email/Slack/Discord/webhook/desktop/
SMS).

Honest scope note — same disclosure as ai_stage.py: this is a real
`ResilientConsumer` on a real topic, but delivering an alert has a real
external side effect (an actual Slack message, an actual email) this
adapter can't respons­ibly claim to have exercised without the real
credentials `alert-engine`'s channels need (`AISOC_SLACK_WEBHOOK_URL`,
SMTP settings, etc. -- see that service's own README). This is also
*terminal* -- `topics.NEXT_STAGE[ALERTS.name] is None` -- so there's no
further Kafka hop downstream of it to chain into; whatever
`ALERT_ENGINE_HOOK` does (call `alert_engine.AlertEngine.handle()`, the
same construction `services/alert-engine/main.py` already uses) is the
end of this pipeline's Kafka-transport responsibility. Delivery's own
retry/idempotency stays that service's job, already built (see
`docs/ENTERPRISE_SECURITY_REVIEW.md` on `alert-engine`'s dedup/
suppression hardening) -- this adapter's `EventDedupGate` only protects
against *this Kafka stage* redelivering the same message twice, not
against `alert-engine`'s own notification-channel retries.
"""

from __future__ import annotations

import logging
from typing import Callable

from ..consumer import ResilientConsumer, ProcessResult
from ..dedup import EventDedupGate
from ..producer import IdempotentProducer
from ..topics import ALERTS, dlq_topic_for, retry_topic_for

logger = logging.getLogger("streaming_sdk.adapters.alert_stage")

#: Real wiring point: replace with a call into `alert_engine.AlertEngine`
#: (constructed once at process startup) -- e.g.
#:   alert_engine.handle(event.value)
ALERT_ENGINE_HOOK: Callable[[dict], None] | None = None


def make_process_fn(hook: Callable[[dict], None] | None = None):
    hook = hook or ALERT_ENGINE_HOOK

    def process_fn(event) -> ProcessResult:
        if hook is None:
            logger.warning(
                "alert_stage has no ALERT_ENGINE_HOOK wired -- logging finding instead "
                "of delivering it. See this module's docstring."
            )
            logger.info("would-alert: %s", event.value)
            return ProcessResult.ok()
        hook(event.value)
        return ProcessResult.ok()

    return process_fn


def build_consumer(group_id: str = "alert-stage", hook: Callable[[dict], None] | None = None) -> ResilientConsumer:
    producer = IdempotentProducer()
    return ResilientConsumer(
        topic=ALERTS.name,
        retry_topic=retry_topic_for(ALERTS).name,
        dlq_topic=dlq_topic_for(ALERTS).name,
        group_id=group_id,
        process_fn=make_process_fn(hook),
        producer=producer,
        next_topic=None,  # terminal stage -- see this module's docstring
        dedup=EventDedupGate(),
    )


if __name__ == "__main__":
    import threading

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    consumer = build_consumer()
    stop = threading.Event()
    try:
        consumer.run(stop.is_set)
    except KeyboardInterrupt:
        stop.set()
