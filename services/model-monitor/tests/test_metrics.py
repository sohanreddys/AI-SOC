from __future__ import annotations

import pytest

from model_monitor.metrics import compute_classification_metrics


def test_metrics_match_hand_computed_confusion_matrix():
    y_true = ["mal", "mal", "mal", "benign", "benign", "benign", "benign"]
    y_pred = ["mal", "mal", "benign", "mal", "benign", "benign", "benign"]
    scores = [0.9, 0.8, 0.4, 0.6, 0.2, 0.1, 0.3]

    m = compute_classification_metrics(y_true, y_pred, positive_label="mal", y_scores=scores)

    assert m["precision"] == pytest.approx(2 / 3)
    assert m["recall"] == pytest.approx(2 / 3)
    assert m["f1"] == pytest.approx(2 / 3)
    assert m["false_positive_rate"] == pytest.approx(0.25)
    assert m["false_negative_rate"] == pytest.approx(1 / 3)
    assert m["n_samples"] == 7
    assert m["roc_auc"] is not None


def test_perfect_predictions_give_perfect_scores():
    y_true = ["mal", "mal", "benign", "benign"]
    y_pred = ["mal", "mal", "benign", "benign"]
    scores = [0.95, 0.9, 0.1, 0.05]

    m = compute_classification_metrics(y_true, y_pred, positive_label="mal", y_scores=scores)
    assert m["precision"] == 1.0
    assert m["recall"] == 1.0
    assert m["f1"] == 1.0
    assert m["false_positive_rate"] == 0.0
    assert m["false_negative_rate"] == 0.0
    assert m["roc_auc"] == 1.0


def test_roc_auc_is_none_when_only_one_class_present():
    m = compute_classification_metrics(
        ["benign"] * 5, ["benign"] * 4 + ["mal"], positive_label="mal", y_scores=[0.1] * 5
    )
    assert m["roc_auc"] is None


def test_roc_auc_is_none_without_scores():
    m = compute_classification_metrics(["mal", "benign"], ["mal", "benign"], positive_label="mal")
    assert m["roc_auc"] is None


def test_no_positive_predictions_gives_zero_precision_not_a_crash():
    m = compute_classification_metrics(["mal", "mal"], ["benign", "benign"], positive_label="mal")
    assert m["precision"] == 0.0
    assert m["recall"] == 0.0
    assert m["f1"] == 0.0


def test_mismatched_lengths_raise():
    with pytest.raises(ValueError):
        compute_classification_metrics(["mal"], ["mal", "benign"], positive_label="mal")


def test_mismatched_scores_length_raises():
    with pytest.raises(ValueError):
        compute_classification_metrics(["mal", "benign"], ["mal", "benign"], positive_label="mal", y_scores=[0.5])


def test_multiclass_collapses_to_one_vs_rest_for_positive_label():
    # Three real classes, evaluating just the "brute_force" class of interest.
    y_true = ["brute_force", "malware", "benign", "brute_force"]
    y_pred = ["brute_force", "benign", "benign", "malware"]
    m = compute_classification_metrics(y_true, y_pred, positive_label="brute_force")
    # TP=1 (idx0), FN=1 (idx3, predicted malware not brute_force), FP=0, TN=2
    assert m["precision"] == 1.0
    assert m["recall"] == 0.5
