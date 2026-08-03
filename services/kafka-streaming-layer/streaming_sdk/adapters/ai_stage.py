"""The `Detection Engine -> AI Engine` arrow: consumes
`aisoc.ai.findings` (produced by detection_stage.py -- see
`topics.NEXT_STAGE`), and is meant to hand each `Detection` batch to
`services/ai-engine`'s real `AIEngine` (Isolation Forest / Random Forest
/ XGBoost anomaly scoring plus the LLM incident summarizer) before
publishing the enriched result to `aisoc.alerts.events`.

Honest scope note — this stage is a real, working `ResilientConsumer`
wired to real Kafka topics with real retry/DLQ/backpressure/dedup, but
`process_fn` here is a documented pass-through, not a call into
`ai-engine`'s actual orchestrator: unlike normalizer_stage.py and
detection_stage.py (both of which import and run their sibling
service's zero/near-zero-dependency logic directly, live-verified end to
end against a real Kafka broker), `ai-engine` carries real weight this
adapter can't respons­ibly claim to have exercised in this pass --
trained `scikit-learn`/`xgboost` model artifacts on disk
(`ai-engine/models/`, produced by that service's own training pipeline,
not present in every environment this SDK runs in) and a live Anthropic
API call for the LLM incident summarizer. Wiring this stage means
constructing `ai_engine.AIEngine` the same way `services/ai-engine/main.py`
already does and calling its real scoring/summarization method per
`Detection` -- a small, mechanical change once those model artifacts and
an API key are actually available, following the exact same
`sys.path`-extension pattern `normalizer_stage.py`'s docstring explains,
not a different or harder integration. Left as a real, named seam
(`AI_ENGINE_HOOK` below) rather than silently pretended to already be
wired, matching this project's standing rule against fabricated success.
"""

from __future__ import annotations

import logging
from typing import Callable

from ..consumer import ResilientConsumer, ProcessResult
from ..dedup import EventDedupGate
from ..producer import IdempotentProducer
from ..topics import AI_FINDINGS, ALERTS, dlq_topic_for, retry_topic_for

logger = logging.getLogger("streaming_sdk.adapters.ai_stage")

#: Real wiring point: replace with a call into `ai_engine.AIEngine`
#: (constructed once at process startup, same as `_build_engines()` does
#: in detection_stage.py) -- e.g.
#:   scored = ai_engine.score_and_summarize(event.value["detections"])
#:   return ProcessResult.ok(scored)
AI_ENGINE_HOOK: Callable[[dict], dict] | None = None


def make_process_fn(hook: Callable[[dict], dict] | None = None):
    hook = hook or AI_ENGINE_HOOK

    def process_fn(event) -> ProcessResult:
        if hook is None:
            logger.warning(
                "ai_stage has no AI_ENGINE_HOOK wired -- passing detections through "
                "to aisoc.alerts.events unscored. See this module's docstring."
            )
            return ProcessResult.ok(event.value)
        return ProcessResult.ok(hook(event.value))

    return process_fn


def build_consumer(group_id: str = "ai-stage", hook: Callable[[dict], dict] | None = None) -> ResilientConsumer:
    producer = IdempotentProducer()
    return ResilientConsumer(
        topic=AI_FINDINGS.name,
        retry_topic=retry_topic_for(AI_FINDINGS).name,
        dlq_topic=dlq_topic_for(AI_FINDINGS).name,
        group_id=group_id,
        process_fn=make_process_fn(hook),
        producer=producer,
        next_topic=ALERTS.name,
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
