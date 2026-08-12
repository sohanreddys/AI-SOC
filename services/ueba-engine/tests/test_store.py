from ueba_engine.models import DetectionCategory, EntityScore, EntityType, FeatureBaseline, Finding, RiskFactor
from ueba_engine.store import UEBAStore


def _store(tmp_path):
    return UEBAStore(tmp_path / "test.db")


def test_baseline_round_trip(tmp_path):
    store = _store(tmp_path)
    store.save_baseline(EntityType.USER, "alice", "login_count", FeatureBaseline(mean=10.5, variance=2.3, n_observations=42, last_updated=1000.0))
    loaded = store.load_baselines(EntityType.USER, "alice")
    assert loaded["login_count"].mean == 10.5
    assert loaded["login_count"].n_observations == 42
    store.close()


def test_baseline_missing_entity_returns_empty_dict(tmp_path):
    store = _store(tmp_path)
    assert store.load_baselines(EntityType.USER, "nobody") == {}
    store.close()


def test_baseline_upsert_overwrites(tmp_path):
    store = _store(tmp_path)
    store.save_baseline(EntityType.USER, "alice", "login_count", FeatureBaseline(mean=10.0, variance=1.0, n_observations=5))
    store.save_baseline(EntityType.USER, "alice", "login_count", FeatureBaseline(mean=11.0, variance=1.5, n_observations=6))
    loaded = store.load_baselines(EntityType.USER, "alice")
    assert len(loaded) == 1
    assert loaded["login_count"].mean == 11.0
    assert loaded["login_count"].n_observations == 6
    store.close()


def test_baselines_scoped_per_entity(tmp_path):
    store = _store(tmp_path)
    store.save_baseline(EntityType.USER, "alice", "login_count", FeatureBaseline(mean=1.0, n_observations=1))
    store.save_baseline(EntityType.USER, "bob", "login_count", FeatureBaseline(mean=2.0, n_observations=1))
    store.save_baseline(EntityType.DEVICE, "alice", "login_count", FeatureBaseline(mean=3.0, n_observations=1))
    assert store.load_baselines(EntityType.USER, "alice")["login_count"].mean == 1.0
    assert store.load_baselines(EntityType.USER, "bob")["login_count"].mean == 2.0
    assert store.load_baselines(EntityType.DEVICE, "alice")["login_count"].mean == 3.0
    store.close()


def test_save_relationship_creates_one_edge(tmp_path):
    store = _store(tmp_path)
    store.save_relationship(EntityType.USER, "alice", EntityType.HOST, "wksta-1", seen_at=100.0)
    graph = store.entity_graph()
    assert len(graph) == 1
    assert graph[0]["co_occurrence_count"] == 1
    store.close()


def test_save_relationship_is_order_independent(tmp_path):
    store = _store(tmp_path)
    store.save_relationship(EntityType.USER, "alice", EntityType.HOST, "wksta-1", seen_at=100.0)
    store.save_relationship(EntityType.HOST, "wksta-1", EntityType.USER, "alice", seen_at=200.0)
    graph = store.entity_graph()
    # both calls describe the same real-world pair -- must collapse to one row, weight 2
    assert len(graph) == 1
    assert graph[0]["co_occurrence_count"] == 2
    assert graph[0]["last_seen"] == 200.0
    store.close()


def test_entity_graph_filters_by_since(tmp_path):
    store = _store(tmp_path)
    store.save_relationship(EntityType.USER, "alice", EntityType.HOST, "old-host", seen_at=100.0)
    store.save_relationship(EntityType.USER, "alice", EntityType.HOST, "new-host", seen_at=900.0)
    recent = store.entity_graph(since=500.0)
    assert len(recent) == 1
    assert recent[0]["entity_id_b"] == "new-host" or recent[0]["entity_id_a"] == "new-host"
    store.close()


def test_entity_graph_respects_limit(tmp_path):
    store = _store(tmp_path)
    for i in range(5):
        store.save_relationship(EntityType.USER, "alice", EntityType.HOST, f"host-{i}", seen_at=float(i))
    assert len(store.entity_graph(limit=2)) == 2
    store.close()


def _sample_score(entity_id="bob", total_score=72.5, scored_at=2000.0, with_finding=True) -> EntityScore:
    findings = ()
    if with_finding:
        findings = (Finding(category=DetectionCategory.CREDENTIAL_ABUSE, entity_type=EntityType.USER, entity_id=entity_id,
                             title="t", description="d", severity_points=40.0, evidence={"x": 1}, detected_at=scored_at),)
    return EntityScore(
        entity_type=EntityType.USER, entity_id=entity_id, total_score=total_score,
        factors=(RiskFactor("finding:credential_abuse", 40.0, "t"),), findings=findings,
        isolation_forest_score=60.0, z_scores={"login_failure_count": 4.0}, scored_at=scored_at,
    )


def test_save_score_round_trip(tmp_path):
    store = _store(tmp_path)
    store.save_score(_sample_score())
    recent = store.recent_scores(EntityType.USER, "bob")
    assert len(recent) == 1
    assert recent[0]["total_score"] == 72.5
    assert recent[0]["z_scores"]["login_failure_count"] == 4.0
    assert recent[0]["factors"][0]["name"] == "finding:credential_abuse"
    store.close()


def test_save_score_persists_its_findings(tmp_path):
    store = _store(tmp_path)
    store.save_score(_sample_score())
    findings = store.recent_findings(entity_id="bob")
    assert len(findings) == 1
    assert findings[0]["category"] == "credential_abuse"
    assert findings[0]["evidence"]["x"] == 1
    store.close()


def test_score_with_no_findings_writes_no_finding_rows(tmp_path):
    store = _store(tmp_path)
    store.save_score(_sample_score(entity_id="quiet-carol", with_finding=False))
    assert store.recent_findings(entity_id="quiet-carol") == []
    assert len(store.recent_scores(entity_id="quiet-carol")) == 1
    store.close()


def test_recent_findings_filters_by_category(tmp_path):
    store = _store(tmp_path)
    store.save_score(_sample_score(entity_id="bob"))
    assert len(store.recent_findings(category=DetectionCategory.CREDENTIAL_ABUSE)) == 1
    assert len(store.recent_findings(category=DetectionCategory.LATERAL_MOVEMENT)) == 0
    store.close()


def test_top_risk_entities_uses_latest_score_not_max(tmp_path):
    store = _store(tmp_path)
    store.save_score(_sample_score(entity_id="bob", total_score=72.5, scored_at=2000.0))
    store.save_score(_sample_score(entity_id="bob", total_score=5.0, scored_at=2002.0, with_finding=False))
    store.save_score(_sample_score(entity_id="carol", total_score=10.0, scored_at=2001.0, with_finding=False))
    top = store.top_risk_entities(EntityType.USER)
    by_id = {row["entity_id"]: row for row in top}
    assert by_id["bob"]["total_score"] == 5.0  # latest, not the earlier higher 72.5
    assert by_id["carol"]["total_score"] == 10.0
    store.close()


def test_top_risk_entities_sorted_descending(tmp_path):
    store = _store(tmp_path)
    store.save_score(_sample_score(entity_id="low", total_score=5.0, scored_at=1.0, with_finding=False))
    store.save_score(_sample_score(entity_id="high", total_score=90.0, scored_at=2.0, with_finding=False))
    top = store.top_risk_entities(EntityType.USER)
    assert [row["entity_id"] for row in top] == ["high", "low"]
    store.close()


def test_persistence_across_reconnect(tmp_path):
    path = tmp_path / "persist.db"
    store = UEBAStore(path)
    store.save_baseline(EntityType.USER, "alice", "login_count", FeatureBaseline(mean=11.0, n_observations=43))
    store.close()

    reopened = UEBAStore(path)
    loaded = reopened.load_baselines(EntityType.USER, "alice")
    assert loaded["login_count"].mean == 11.0
    reopened.close()


def test_creates_parent_directory(tmp_path):
    path = tmp_path / "nested" / "dir" / "ueba.db"
    store = UEBAStore(path)
    assert path.exists()
    store.close()
