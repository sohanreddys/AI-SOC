from ueba_engine.features import Contribution
from ueba_engine.models import EntityType
from ueba_engine.window import WindowAggregator


def test_single_window_accumulates_counters_and_sets():
    aggregator = WindowAggregator(EntityType.USER, window_seconds=300.0)
    for i in range(5):
        closed = aggregator.observe(
            Contribution(EntityType.USER, "alice", {"total_event_count": 1.0, "process_exec_count": 1.0}, {"distinct_processes_run": "bash", "distinct_hosts_accessed": "wksta-1"}),
            now=100.0 + i, event_id=f"e{i}",
        )
        assert closed is None  # window never closes mid-accumulation here

    flushed = aggregator.flush_all()
    assert len(flushed) == 1
    fv = flushed[0]
    assert fv.entity_id == "alice"
    assert fv.features["total_event_count"] == 5.0
    assert fv.features["process_exec_count"] == 5.0
    assert fv.features["distinct_processes_run"] == 1.0
    assert fv.features["distinct_hosts_accessed"] == 1.0


def test_window_closes_after_window_seconds_elapses():
    aggregator = WindowAggregator(EntityType.USER, window_seconds=10.0)
    aggregator.observe(Contribution(EntityType.USER, "alice", {"total_event_count": 1.0}, {}), now=0.0, event_id="e1")
    closed = aggregator.observe(Contribution(EntityType.USER, "alice", {"total_event_count": 1.0}, {}), now=15.0, event_id="e2")
    assert closed is not None
    assert closed.features["total_event_count"] == 1.0  # only the first event was in the closed window

    remaining = aggregator.flush_all()
    assert len(remaining) == 1
    assert remaining[0].features["total_event_count"] == 1.0  # the second event started a fresh window


def test_every_schema_feature_present_even_when_never_contributed():
    aggregator = WindowAggregator(EntityType.USER, window_seconds=300.0)
    aggregator.observe(Contribution(EntityType.USER, "alice", {"total_event_count": 1.0}, {}), now=0.0, event_id="e1")
    fv = aggregator.flush_all()[0]
    for name in ("login_count", "login_failure_count", "privesc_attempt_count", "distinct_hosts_accessed"):
        assert fv.features[name] == 0.0


def test_ratio_feature_computed_at_close():
    aggregator = WindowAggregator(EntityType.USER, window_seconds=300.0)
    aggregator.observe(Contribution(EntityType.USER, "alice", {"total_event_count": 4.0, "off_hours_event_count": 1.0}, {}), now=0.0, event_id="e1")
    fv = aggregator.flush_all()[0]
    assert fv.features["off_hours_ratio"] == 0.25


def test_ratio_feature_zero_denominator_is_zero_not_error():
    aggregator = WindowAggregator(EntityType.USER, window_seconds=300.0)
    aggregator.observe(Contribution(EntityType.USER, "alice", {}, {}), now=0.0, event_id="e1")
    fv = aggregator.flush_all()[0]
    assert fv.features["off_hours_ratio"] == 0.0


def test_separate_entities_get_separate_windows():
    aggregator = WindowAggregator(EntityType.USER, window_seconds=300.0)
    aggregator.observe(Contribution(EntityType.USER, "alice", {"total_event_count": 1.0}, {}), now=0.0, event_id="e1")
    aggregator.observe(Contribution(EntityType.USER, "bob", {"total_event_count": 3.0}, {}), now=0.0, event_id="e2")
    flushed = {fv.entity_id: fv for fv in aggregator.flush_all()}
    assert flushed["alice"].features["total_event_count"] == 1.0
    assert flushed["bob"].features["total_event_count"] == 3.0


def test_flush_all_clears_state():
    aggregator = WindowAggregator(EntityType.USER, window_seconds=300.0)
    aggregator.observe(Contribution(EntityType.USER, "alice", {"total_event_count": 1.0}, {}), now=0.0, event_id="e1")
    assert len(aggregator.flush_all()) == 1
    assert aggregator.flush_all() == []
