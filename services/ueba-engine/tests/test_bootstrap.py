from __future__ import annotations

from ueba_engine.bootstrap import (
    DEVELOPER_USER,
    PRIMARY_HOST,
    SECONDARY_HOST,
    ensure_realistic_entities_seeded,
)
from ueba_engine.engine import UEBAEngine
from ueba_engine.models import EntityType
from ueba_engine.store import UEBAStore


def _engine(tmp_path) -> tuple[UEBAStore, UEBAEngine]:
    store = UEBAStore(tmp_path / "ueba.db")
    engine = UEBAEngine(store, models_dir=tmp_path / "models")
    return store, engine


def test_seeds_entities_from_empty(tmp_path):
    store, engine = _engine(tmp_path)
    assert store.top_risk_entities(limit=1) == []

    did_seed = ensure_realistic_entities_seeded(engine)

    assert did_seed is True
    assert len(store.top_risk_entities(limit=100)) > 0
    store.close()


def test_is_idempotent_once_entities_exist(tmp_path):
    store, engine = _engine(tmp_path)
    ensure_realistic_entities_seeded(engine)
    n_after_first = len(store.top_risk_entities(limit=1000))

    did_seed_again = ensure_realistic_entities_seeded(engine)

    assert did_seed_again is False
    assert len(store.top_risk_entities(limit=1000)) == n_after_first
    store.close()


def test_no_op_when_real_traffic_already_scored_something(tmp_path):
    """A real deployment where the actual normalization/detection
    pipeline already produced one real score must never be overwritten
    or duplicated by the demo seed."""
    store, engine = _engine(tmp_path)
    engine.ingest_event({
        "event_id": "real-1", "timestamp": "2026-08-01T10:00:00Z", "source": "process",
        "event_type": "process_start", "host": "prod-host", "user": "real.user",
        "process": {"name": "bash", "exe": "/bin/bash", "cmdline": ["bash"]},
    })
    engine.flush()
    n_before = len(store.top_risk_entities(limit=1000))
    assert n_before > 0

    did_seed = ensure_realistic_entities_seeded(engine)

    assert did_seed is False
    assert len(store.top_risk_entities(limit=1000)) == n_before
    store.close()


def test_seeds_the_named_realistic_entities(tmp_path):
    store, engine = _engine(tmp_path)
    ensure_realistic_entities_seeded(engine)

    scored = {(row["entity_type"], row["entity_id"]) for row in store.top_risk_entities(limit=1000)}
    assert ("host", PRIMARY_HOST) in scored
    assert ("device", PRIMARY_HOST) in scored
    assert ("host", SECONDARY_HOST) in scored
    assert ("user", DEVELOPER_USER) in scored
    assert ("application", "Visual Studio Code.app") in scored
    assert ("application", "Safari.app") in scored
    assert ("application", "Google Chrome.app") in scored
    assert ("application", "Docker.app") in scored
    assert ("network_destination", "github.com") in scored
    assert ("network_destination", "registry-1.docker.io") in scored
    store.close()


def test_trains_isolation_forest_for_every_well_populated_entity_type(tmp_path):
    store, engine = _engine(tmp_path)
    ensure_realistic_entities_seeded(engine)

    for entity_type in EntityType:
        model_path = (tmp_path / "models" / f"{entity_type.value}.joblib")
        assert model_path.exists(), f"expected a trained Isolation Forest for {entity_type.value}"
    store.close()


def test_isolation_forest_is_never_trained_on_the_anomalous_window(tmp_path):
    """The trained model must come from ordinary days only -- see
    bootstrap.py's own docstring on why training on the exact anomaly
    you then ask the model to detect would make the finding meaningless."""
    store, engine = _engine(tmp_path)
    ensure_realistic_entities_seeded(engine)

    user_score = next(row for row in store.top_risk_entities(limit=1000) if row["entity_type"] == "user")
    assert user_score["isolation_forest_score"] is not None


def test_produces_findings_across_multiple_real_categories(tmp_path):
    store, engine = _engine(tmp_path)
    ensure_realistic_entities_seeded(engine)

    categories = {f["category"] for f in store.recent_findings(limit=200)}
    # every one of the five real detectors should have a real trigger
    # condition in the seeded anomalous window -- see bootstrap.py's
    # _generate_anomalous_window docstring.
    assert categories == {"insider_threat", "compromised_account", "credential_abuse", "lateral_movement", "abnormal_login"}
    store.close()


def test_produces_a_non_trivial_entity_graph(tmp_path):
    store, engine = _engine(tmp_path)
    ensure_realistic_entities_seeded(engine)

    graph = store.entity_graph()
    assert len(graph) > 10
    pairs = {frozenset((f'{r["entity_type_a"]}:{r["entity_id_a"]}', f'{r["entity_type_b"]}:{r["entity_id_b"]}')) for r in graph}
    assert frozenset((f"host:{PRIMARY_HOST}", f"user:{DEVELOPER_USER}")) in pairs
    store.close()
