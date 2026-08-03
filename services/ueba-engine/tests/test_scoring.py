from ueba_engine.models import EntityType
from ueba_engine.scoring import run_detectors, score_entity


def test_quiet_entity_scores_zero():
    features = {"login_count": 2, "login_failure_count": 0, "process_exec_count": 10, "privesc_attempt_count": 0,
                "distinct_hosts_accessed": 1, "distinct_processes_run": 5, "off_hours_event_count": 0,
                "total_event_count": 12, "off_hours_ratio": 0.0}
    z_scores = {k: 0.1 for k in features}
    score = score_entity(EntityType.USER, "alice", features, z_scores, isolation_forest_score=20.0)
    assert score.total_score == 0.0
    assert score.findings == ()
    assert score.factors == ()
    assert score.isolation_forest_score == 20.0


def test_multi_finding_entity_scores_high_and_caps_at_100():
    features = {"login_count": 5, "login_failure_count": 20, "process_exec_count": 30, "privesc_attempt_count": 3,
                "distinct_hosts_accessed": 12, "distinct_processes_run": 8, "off_hours_event_count": 6,
                "total_event_count": 40, "off_hours_ratio": 0.5}
    z_scores = {"login_count": 1.0, "login_failure_count": 5.0, "process_exec_count": 2.2, "privesc_attempt_count": 3.5,
                "distinct_hosts_accessed": 4.5, "distinct_processes_run": 1.5, "off_hours_event_count": 2.0,
                "total_event_count": 1.8, "off_hours_ratio": 3.6}
    score = score_entity(EntityType.USER, "bob", features, z_scores, isolation_forest_score=80.0)
    categories = {f.category.value for f in score.findings}
    assert {"insider_threat", "compromised_account", "credential_abuse", "lateral_movement", "abnormal_login"} <= categories
    assert 0.0 <= score.total_score <= 100.0
    assert score.total_score > 50.0
    assert len(score.factors) == len(score.findings) + 1  # one factor per finding, plus the ambient factor


def test_ambient_component_scores_without_any_finding():
    features = {"login_count": 0.0, "login_failure_count": 0.0, "process_exec_count": 20.0, "privesc_attempt_count": 0.0,
                "distinct_hosts_accessed": 1.0, "distinct_processes_run": 6.0, "off_hours_event_count": 0.0,
                "total_event_count": 20.0, "off_hours_ratio": 0.0}
    z_scores = {"process_exec_count": 2.3, "distinct_processes_run": 2.1, "login_count": 0.0, "login_failure_count": 0.0,
                "distinct_hosts_accessed": 0.0, "privesc_attempt_count": 0.0, "off_hours_event_count": 0.0,
                "total_event_count": 0.0, "off_hours_ratio": 0.0}
    score = score_entity(EntityType.USER, "carol", features, z_scores, isolation_forest_score=None)
    assert score.findings == ()
    assert score.total_score > 0.0
    assert score.factors[0].name == "ambient_statistical_deviation"


def test_entity_type_with_no_registered_detectors_never_errors():
    score = score_entity(EntityType.HOST, "srv-1", {"process_exec_count": 100}, {"process_exec_count": 0.5}, isolation_forest_score=90.0)
    assert score.total_score == 0.0
    assert score.findings == ()


def test_trusted_z_scores_excludes_none_entries():
    features = {"login_count": 1.0}
    z_scores = {"login_count": None, "process_exec_count": 2.0}
    score = score_entity(EntityType.HOST, "srv-1", features, z_scores, isolation_forest_score=None)
    assert score.z_scores == {"process_exec_count": 2.0}


def test_run_detectors_device_only_runs_abnormal_login():
    findings = run_detectors(
        EntityType.DEVICE, "host-9",
        {"login_count": 1, "distinct_users_on_device": 5}, {"login_count": 0.5, "distinct_users_on_device": 4.0},
        isolation_forest_score=90.0,
    )
    assert len(findings) == 1
    assert findings[0].category.value == "abnormal_login"
