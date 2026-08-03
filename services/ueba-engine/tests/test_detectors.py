from ueba_engine.detectors import (
    DETECTORS_BY_ENTITY_TYPE,
    detect_abnormal_login,
    detect_compromised_account,
    detect_credential_abuse,
    detect_insider_threat,
    detect_lateral_movement,
)
from ueba_engine.models import DetectionCategory, EntityType


def test_insider_threat_fires_on_off_hours_plus_activity_spike():
    finding = detect_insider_threat("alice", {"off_hours_ratio": 0.9, "process_exec_count": 40}, {"off_hours_ratio": 3.5, "process_exec_count": 2.5})
    assert finding is not None
    assert finding.category == DetectionCategory.INSIDER_THREAT
    assert finding.entity_type == EntityType.USER
    assert finding.entity_id == "alice"
    assert 0 < finding.severity_points <= 40.0


def test_insider_threat_silent_below_threshold():
    assert detect_insider_threat("alice", {}, {"off_hours_ratio": 1.0, "process_exec_count": 1.0}) is None


def test_insider_threat_silent_on_off_hours_alone_without_activity():
    assert detect_insider_threat("alice", {}, {"off_hours_ratio": 4.0, "process_exec_count": 0.1}) is None


def test_compromised_account_requires_both_if_score_and_feature_z():
    assert detect_compromised_account("bob", {}, {"process_exec_count": 2.5}, isolation_forest_score=85.0) is not None
    assert detect_compromised_account("bob", {}, {"process_exec_count": 1.0}, isolation_forest_score=85.0) is None
    assert detect_compromised_account("bob", {}, {"process_exec_count": 5.0}, isolation_forest_score=50.0) is None
    assert detect_compromised_account("bob", {}, {"process_exec_count": 5.0}, isolation_forest_score=None) is None


def test_credential_abuse_fires_on_failure_rate_z_spike():
    finding = detect_credential_abuse("carol", {"login_failure_count": 12}, {"login_failure_count": 4.2})
    assert finding is not None
    assert finding.category == DetectionCategory.CREDENTIAL_ABUSE


def test_credential_abuse_silent_below_threshold():
    assert detect_credential_abuse("carol", {"login_failure_count": 1}, {"login_failure_count": 1.0}) is None


def test_credential_abuse_silent_when_baseline_untrusted():
    # z_score() returns None for a too-young baseline -- detector must not crash or treat None as huge
    assert detect_credential_abuse("carol", {"login_failure_count": 5}, {"login_failure_count": None}) is None


def test_lateral_movement_fires_on_distinct_hosts_spike():
    finding = detect_lateral_movement("dave", {"distinct_hosts_accessed": 9}, {"distinct_hosts_accessed": 4.1})
    assert finding is not None
    assert finding.category == DetectionCategory.LATERAL_MOVEMENT


def test_lateral_movement_silent_below_threshold():
    assert detect_lateral_movement("dave", {"distinct_hosts_accessed": 2}, {"distinct_hosts_accessed": 1.0}) is None


def test_abnormal_login_volume_spike():
    finding = detect_abnormal_login(EntityType.USER, "erin", {"login_count": 15}, {"login_count": 3.3})
    assert finding is not None
    assert finding.category == DetectionCategory.ABNORMAL_LOGIN


def test_abnormal_login_off_hours_requires_a_login_this_window():
    # off-hours z alone, no login this window -- must not fire
    assert detect_abnormal_login(EntityType.USER, "frank", {"login_count": 0}, {"login_count": 0.1, "off_hours_ratio": 3.0}) is None
    finding = detect_abnormal_login(EntityType.USER, "frank", {"login_count": 1}, {"login_count": 0.5, "off_hours_ratio": 2.5})
    assert finding is not None


def test_abnormal_login_device_distinct_users_spike():
    finding = detect_abnormal_login(
        EntityType.DEVICE, "host-42",
        {"login_count": 1, "distinct_users_on_device": 4}, {"login_count": 0.5, "off_hours_ratio": 0.5, "distinct_users_on_device": 3.8},
    )
    assert finding is not None
    assert finding.entity_type == EntityType.DEVICE


def test_abnormal_login_distinct_users_spike_ignored_for_user_entity():
    # the distinct_users_on_device path only applies to DEVICE, not USER, even with the same z-scores
    finding = detect_abnormal_login(
        EntityType.USER, "alice",
        {"login_count": 0, "distinct_users_on_device": 4}, {"login_count": 0.1, "off_hours_ratio": 0.1, "distinct_users_on_device": 3.8},
    )
    assert finding is None


def test_abnormal_login_nothing_elevated_is_silent():
    assert detect_abnormal_login(EntityType.USER, "gina", {"login_count": 1}, {"login_count": 0.5, "off_hours_ratio": 0.5}) is None


def test_detector_registry_scopes_by_entity_type():
    assert set(DETECTORS_BY_ENTITY_TYPE[EntityType.USER]) == {
        "insider_threat", "compromised_account", "credential_abuse", "lateral_movement", "abnormal_login",
    }
    assert DETECTORS_BY_ENTITY_TYPE[EntityType.DEVICE] == ("abnormal_login",)
    assert EntityType.HOST not in DETECTORS_BY_ENTITY_TYPE
