import numpy as np
import pytest

from ai_engine.anomaly import AnomalyDetector
from ai_engine.features import WINDOW_FEATURE_SCHEMA


def _normal_windows(n=60, seed=1):
    rng = np.random.default_rng(seed)
    return [{name: float(abs(rng.normal(5, 1))) for name in WINDOW_FEATURE_SCHEMA} for _ in range(n)]


def test_fit_requires_minimum_windows():
    detector = AnomalyDetector()
    with pytest.raises(ValueError):
        detector.fit(_normal_windows(n=3))


def test_score_before_fit_raises():
    detector = AnomalyDetector()
    with pytest.raises(RuntimeError):
        detector.score({name: 1.0 for name in WINDOW_FEATURE_SCHEMA})


def test_extreme_window_scores_higher_than_normal():
    windows = _normal_windows()
    detector = AnomalyDetector()
    detector.fit(windows)

    normal_score, normal_flag = detector.score(windows[0])
    extreme = {name: 1000.0 for name in WINDOW_FEATURE_SCHEMA}
    extreme_score, extreme_flag = detector.score(extreme)

    assert extreme_score > normal_score
    assert extreme_flag is True


def test_score_is_bounded_0_to_100():
    detector = AnomalyDetector()
    detector.fit(_normal_windows())
    score, _ = detector.score({name: 1e9 for name in WINDOW_FEATURE_SCHEMA})
    assert 0.0 <= score <= 100.0


def test_save_and_load_round_trip(tmp_path):
    detector = AnomalyDetector()
    detector.fit(_normal_windows())
    path = tmp_path / "anomaly.joblib"
    detector.save(path)

    loaded = AnomalyDetector.load(path)
    windows = _normal_windows(n=1, seed=2)
    original_score, _ = detector.score(windows[0])
    loaded_score, _ = loaded.score(windows[0])
    assert original_score == pytest.approx(loaded_score)
