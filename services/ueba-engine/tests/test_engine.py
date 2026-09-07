import random

from ueba_engine.engine import UEBAEngine
from ueba_engine.isolation_forest import MIN_TRAINING_WINDOWS
from ueba_engine.models import EntityType
from ueba_engine.store import UEBAStore


def _event(t, host="wksta-1", user="alice", event_type="process_start", source="process", **extra):
    from datetime import datetime, timedelta, timezone
    base = datetime(2026, 8, 2, 14, 0, 0, tzinfo=timezone.utc)
    payload = {
        "event_id": f"e-{random.randint(0, 10**9)}",
        "timestamp": (base + timedelta(seconds=t)).isoformat().replace("+00:00", "Z"),
        "source": source, "event_type": event_type, "host": host, "user": user,
    }
    payload.update(extra)
    return payload


def _process_event(t, **kwargs):
    return _event(t, process={"name": "bash", "exe": "/bin/bash", "cmdline": ["bash"], "ppid": 1}, **kwargs)


def _engine(tmp_path, window_seconds=10.0):
    store = UEBAStore(tmp_path / "ueba.db")
    engine = UEBAEngine(store, models_dir=tmp_path / "models", window_seconds=window_seconds)
    return store, engine


def test_ingest_event_returns_no_score_until_window_closes(tmp_path):
    store, engine = _engine(tmp_path)
    scores = engine.ingest_event(_process_event(0.0))
    assert scores == []
    store.close()


def test_ingest_event_scores_on_window_close(tmp_path):
    store, engine = _engine(tmp_path, window_seconds=10.0)
    engine.ingest_event(_process_event(0.0))
    scores = engine.ingest_event(_process_event(15.0))  # past the window boundary -- closes the first window
    assert len(scores) >= 1
    user_scores = [s for s in scores if s.entity_type == EntityType.USER]
    assert len(user_scores) == 1
    assert user_scores[0].entity_id == "alice"
    store.close()


def test_flush_closes_remaining_open_windows(tmp_path):
    store, engine = _engine(tmp_path)
    engine.ingest_event(_process_event(0.0))
    scores = engine.flush()
    assert any(s.entity_type == EntityType.USER and s.entity_id == "alice" for s in scores)
    store.close()


def test_scores_and_baselines_are_persisted_to_store(tmp_path):
    store, engine = _engine(tmp_path)
    engine.ingest_event(_process_event(0.0))
    engine.flush()
    recent = store.recent_scores(EntityType.USER, "alice")
    assert len(recent) == 1
    baselines = store.load_baselines(EntityType.USER, "alice")
    assert "process_exec_count" in baselines
    assert baselines["process_exec_count"].n_observations == 1
    store.close()


def test_baseline_updates_across_successive_windows(tmp_path):
    store, engine = _engine(tmp_path, window_seconds=10.0)
    for window in range(3):
        engine.ingest_event(_process_event(window * 10.0))
        engine.ingest_event(_process_event(window * 10.0 + 1.0))
    engine.flush()
    baselines = store.load_baselines(EntityType.USER, "alice")
    # 3 closed windows (the loop's ingests plus the final flush) each contributed one observation
    assert baselines["process_exec_count"].n_observations == 3


def test_z_scores_computed_against_prior_baseline_not_including_current_window(tmp_path):
    store, engine = _engine(tmp_path, window_seconds=10.0)
    # five stable windows to cross MIN_OBSERVATIONS_FOR_TRUST, then one spike window
    for window in range(5):
        for _ in range(2):
            engine.ingest_event(_process_event(window * 10.0))
        engine.ingest_event(_process_event(window * 10.0 + 5.0))  # forces the window to close via the next window's events
    # spike window: many more process_start events than the stable baseline of ~2
    for _ in range(30):
        engine.ingest_event(_process_event(50.0))
    scores = engine.ingest_event(_process_event(65.0))  # closes the spike window
    user_score = next(s for s in scores if s.entity_type == EntityType.USER)
    assert user_score.z_scores.get("process_exec_count", 0) > 3.0
    store.close()


def test_isolation_forest_scores_none_when_model_not_loaded(tmp_path):
    store, engine = _engine(tmp_path)
    engine.ingest_event(_process_event(0.0))
    scores = engine.flush()
    user_score = next(s for s in scores if s.entity_type == EntityType.USER)
    assert user_score.isolation_forest_score is None
    store.close()


def test_load_models_picks_up_trained_isolation_forest(tmp_path):
    store, engine = _engine(tmp_path)
    windows = [{"login_count": 2.0, "login_failure_count": 0.0, "process_exec_count": 20.0, "privesc_attempt_count": 0.0,
                "distinct_hosts_accessed": 1.0, "distinct_processes_run": 6.0, "off_hours_event_count": 0.0,
                "total_event_count": 25.0, "off_hours_ratio": 0.0} for _ in range(MIN_TRAINING_WINDOWS + 5)]
    engine.train_isolation_forest(EntityType.USER, windows)
    assert (tmp_path / "models" / "user.joblib").exists()

    store2, engine2 = _engine(tmp_path)
    engine2.load_models()
    engine2.ingest_event(_process_event(0.0))
    scores = engine2.flush()
    user_score = next(s for s in scores if s.entity_type == EntityType.USER)
    assert user_score.isolation_forest_score is not None
    store.close()
    store2.close()


def test_collect_training_windows_does_not_touch_live_state(tmp_path):
    store, engine = _engine(tmp_path, window_seconds=10.0)
    events = [_process_event(t) for t in range(0, 40, 5)]
    windows = engine.collect_training_windows(events)
    assert len(windows[EntityType.USER]) > 0
    # the live aggregators/store must be untouched by a training pass
    assert store.load_baselines(EntityType.USER, "alice") == {}
    assert engine.flush() == []  # no windows were opened on the engine's own live aggregators
    store.close()


def test_ingest_event_records_relationships_between_co_occurring_entities(tmp_path):
    store, engine = _engine(tmp_path)
    engine.ingest_event(_process_event(0.0, host="wksta-1", user="alice"))
    graph = store.entity_graph()
    # this one process_start event names HOST(wksta-1), DEVICE(wksta-1), USER(alice),
    # PROCESS(bash), and APPLICATION(bash) together -- every distinct pair among
    # them is a real, immediate co-occurrence edge, not something a window close waits for.
    pairs = {frozenset((f'{r["entity_type_a"]}:{r["entity_id_a"]}', f'{r["entity_type_b"]}:{r["entity_id_b"]}')) for r in graph}
    assert frozenset(("host:wksta-1", "user:alice")) in pairs
    store.close()


def test_relationships_are_recorded_even_when_no_window_closes(tmp_path):
    store, engine = _engine(tmp_path, window_seconds=10_000.0)
    scores = engine.ingest_event(_process_event(0.0))
    assert scores == []  # window nowhere near closing
    assert len(store.entity_graph()) > 0  # but the relationship was still recorded immediately
    store.close()


def test_credential_abuse_finding_surfaces_through_full_pipeline(tmp_path):
    store, engine = _engine(tmp_path, window_seconds=10.0)
    # build five trusted, quiet baseline windows for alice's login_failure_count
    for window in range(6):
        engine.ingest_event(_event(window * 10.0, event_type="login", source="authentication"))
        engine.ingest_event(_event(window * 10.0 + 9.0, event_type="login", source="authentication"))
    # attack window: many failed logins
    for i in range(20):
        engine.ingest_event(_event(60.0 + i * 0.1, event_type="login_failed", source="authentication"))
    scores = engine.ingest_event(_event(75.0, event_type="login", source="authentication"))
    user_score = next(s for s in scores if s.entity_type == EntityType.USER)
    assert any(f.category.value == "credential_abuse" for f in user_score.findings)
    assert user_score.total_score > 0
    store.close()
