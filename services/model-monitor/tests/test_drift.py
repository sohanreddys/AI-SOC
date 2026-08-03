from __future__ import annotations

import numpy as np
import pytest

from model_monitor.drift import (
    compute_psi,
    detect_concept_drift,
    detect_data_drift,
    detect_prediction_drift,
)


@pytest.fixture(autouse=True)
def _seed():
    np.random.seed(42)


def test_psi_is_near_zero_for_identical_distributions():
    ref = list(np.random.normal(50, 10, 1000))
    same = list(np.random.normal(50, 10, 1000))
    assert compute_psi(ref, same) < 0.1


def test_psi_is_large_for_a_shifted_distribution():
    ref = list(np.random.normal(50, 10, 1000))
    shifted = list(np.random.normal(80, 10, 1000))
    assert compute_psi(ref, shifted) > 0.25


def test_psi_handles_empty_input_without_crashing():
    assert compute_psi([], [1.0, 2.0]) == 0.0
    assert compute_psi([1.0, 2.0], []) == 0.0


def test_psi_handles_zero_variance_reference():
    assert compute_psi([5.0] * 100, [1.0, 2.0, 3.0]) == 0.0


def test_data_drift_uses_max_not_mean_across_features():
    ref = list(np.random.normal(50, 10, 500))
    stable_current = list(np.random.normal(50, 10, 500))
    shifted_current = list(np.random.normal(90, 10, 500))

    report = detect_data_drift("m", 1, {"stable": ref, "shifted": ref}, {"stable": stable_current, "shifted": shifted_current})
    # The shifted feature's PSI alone should equal the overall score (max, not averaged down by the stable one).
    assert report.score == report.detail["per_feature_psi"]["shifted"]
    assert report.is_drifting is True


def test_data_drift_only_compares_shared_features():
    report = detect_data_drift("m", 1, {"a": [1.0, 2.0]}, {"b": [1.0, 2.0]})
    assert report.detail["per_feature_psi"] == {}
    assert report.score == 0.0
    assert report.is_drifting is False


def test_prediction_drift_not_drifting_for_same_distribution():
    ref = list(np.random.beta(8, 2, 500))
    same = list(np.random.beta(8, 2, 500))
    report = detect_prediction_drift("m", 1, ref, same)
    assert report.is_drifting is False


def test_prediction_drift_detects_shifted_distribution():
    ref = list(np.random.beta(8, 2, 500))
    shifted = list(np.random.beta(2, 8, 500))
    report = detect_prediction_drift("m", 1, ref, shifted)
    assert report.is_drifting is True
    assert report.detail["p_value"] < 0.05


def test_prediction_drift_handles_empty_input():
    report = detect_prediction_drift("m", 1, [], [0.5])
    assert report.is_drifting is False


def test_concept_drift_not_drifting_when_f1_stable():
    report = detect_concept_drift("m", 1, baseline_f1=0.90, recent_f1_scores=[0.89, 0.91, 0.88])
    assert report.is_drifting is False


def test_concept_drift_detects_relative_degradation():
    report = detect_concept_drift("m", 1, baseline_f1=0.90, recent_f1_scores=[0.70, 0.65, 0.68])
    assert report.is_drifting is True
    assert report.detail["baseline_f1"] == 0.90


def test_concept_drift_uses_relative_not_absolute_drop():
    # Same absolute drop (0.10), very different severity relative to baseline.
    small_baseline_report = detect_concept_drift("m", 1, baseline_f1=0.20, recent_f1_scores=[0.10])
    large_baseline_report = detect_concept_drift("m", 1, baseline_f1=0.95, recent_f1_scores=[0.85])
    assert small_baseline_report.score > large_baseline_report.score


def test_concept_drift_handles_missing_baseline():
    report = detect_concept_drift("m", 1, baseline_f1=0.0, recent_f1_scores=[0.5])
    assert report.is_drifting is False
