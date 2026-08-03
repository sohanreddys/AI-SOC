from __future__ import annotations

from streaming_sdk.adapters.alert_stage import make_process_fn
from streaming_sdk.models import new_event


def test_no_hook_logs_and_returns_ok_without_output_value():
    process_fn = make_process_fn(hook=None)
    ev = new_event(key="h1", value={"rule_id": "PERSIST-001"})

    result = process_fn(ev)

    assert result.kind == "ok"
    assert result.output_value is None  # terminal stage -- nothing to forward


def test_wired_hook_is_actually_called_with_the_event_value():
    calls = []

    def fake_alert_engine(value):
        calls.append(value)

    process_fn = make_process_fn(hook=fake_alert_engine)
    ev = new_event(key="h1", value={"rule_id": "PERSIST-001"})

    result = process_fn(ev)

    assert calls == [{"rule_id": "PERSIST-001"}]
    assert result.kind == "ok"
