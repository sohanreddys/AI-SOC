from __future__ import annotations

from streaming_sdk.adapters.ai_stage import make_process_fn
from streaming_sdk.models import new_event


def test_no_hook_passes_findings_through_unscored():
    process_fn = make_process_fn(hook=None)
    ev = new_event(key="h1", value={"detections": [{"rule_id": "PERSIST-001"}]})

    result = process_fn(ev)

    assert result.kind == "ok"
    assert result.output_value == ev.value


def test_wired_hook_is_actually_called_with_the_event_value():
    calls = []

    def fake_ai_engine(value):
        calls.append(value)
        return {"scored": True, **value}

    process_fn = make_process_fn(hook=fake_ai_engine)
    ev = new_event(key="h1", value={"detections": []})

    result = process_fn(ev)

    assert calls == [{"detections": []}]
    assert result.output_value == {"scored": True, "detections": []}
