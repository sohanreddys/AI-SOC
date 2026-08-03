import random

import pytest

from ueba_engine.isolation_forest import MIN_TRAINING_WINDOWS, EntityAnomalyModel
from ueba_engine.models import EntityType


def _normal_user_windows(n: int, seed: int = 0) -> list[dict[str, float]]:
    rng = random.Random(seed)
    windows = []
    for _ in range(n):
        windows.append({
            "login_count": rng.gauss(2, 0.5), "login_failure_count": max(0.0, rng.gauss(0, 0.2)),
            "process_exec_count": rng.gauss(20, 3), "privesc_attempt_count": 0.0,
            "distinct_hosts_accessed": rng.gauss(1, 0.2), "distinct_processes_run": rng.gauss(6, 1),
            "off_hours_event_count": 0.0, "total_event_count": rng.gauss(25, 3), "off_hours_ratio": 0.0,
        })
    return windows


def test_fit_rejects_too_few_windows():
    model = EntityAnomalyModel(EntityType.USER)
    with pytest.raises(ValueError):
        model.fit(_normal_user_windows(MIN_TRAINING_WINDOWS - 1))
    assert model.is_fitted is False


def test_score_before_fit_raises():
    model = EntityAnomalyModel(EntityType.USER)
    with pytest.raises(RuntimeError):
        model.score({"login_count": 2.0})


def test_fit_and_score_normal_vs_anomalous():
    model = EntityAnomalyModel(EntityType.USER)
    model.fit(_normal_user_windows(200))
    assert model.is_fitted is True

    normal_score, normal_flag = model.score({
        "login_count": 2.0, "login_failure_count": 0.0, "process_exec_count": 20.0, "privesc_attempt_count": 0.0,
        "distinct_hosts_accessed": 1.0, "distinct_processes_run": 6.0, "off_hours_event_count": 0.0,
        "total_event_count": 25.0, "off_hours_ratio": 0.0,
    })
    anomalous_score, anomalous_flag = model.score({
        "login_count": 40.0, "login_failure_count": 25.0, "process_exec_count": 300.0, "privesc_attempt_count": 10.0,
        "distinct_hosts_accessed": 30.0, "distinct_processes_run": 50.0, "off_hours_event_count": 20.0,
        "total_event_count": 400.0, "off_hours_ratio": 0.9,
    })
    assert normal_flag is False
    assert anomalous_flag is True
    assert anomalous_score > normal_score
    assert 0.0 <= normal_score <= 100.0
    assert 0.0 <= anomalous_score <= 100.0


def test_save_load_round_trip_produces_identical_scores(tmp_path):
    model = EntityAnomalyModel(EntityType.USER)
    model.fit(_normal_user_windows(150))
    features = {
        "login_count": 5.0, "login_failure_count": 1.0, "process_exec_count": 22.0, "privesc_attempt_count": 0.0,
        "distinct_hosts_accessed": 2.0, "distinct_processes_run": 7.0, "off_hours_event_count": 0.0,
        "total_event_count": 27.0, "off_hours_ratio": 0.0,
    }
    original_score, original_flag = model.score(features)

    path = tmp_path / "user.joblib"
    model.save(path)
    reloaded = EntityAnomalyModel.load(path)
    reloaded_score, reloaded_flag = reloaded.score(features)

    assert reloaded.is_fitted is True
    assert reloaded.entity_type == EntityType.USER
    assert reloaded_score == original_score
    assert reloaded_flag == original_flag


def test_save_creates_parent_directories(tmp_path):
    model = EntityAnomalyModel(EntityType.HOST)
    model.fit(_normal_user_windows(20))
    path = tmp_path / "nested" / "dir" / "host.joblib"
    model.save(path)
    assert path.exists()
