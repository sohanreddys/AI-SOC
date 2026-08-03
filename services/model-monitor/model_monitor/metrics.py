"""Real classification-metric computation via scikit-learn — precision,
recall, F1, ROC-AUC, false positive rate, false negative rate.

Design decision — every metric is computed against one `positive_label`
at a time, collapsing multiclass predictions to binary ("did this event
belong to the class of interest, yes or no"): `false_positive_rate`/
`false_negative_rate` are only well-defined for a binary decision, and a
SOC operator's actual question is almost always "how well does this
model catch *malicious*" or "how well does this model catch
*brute_force*" -- one class at a time -- not an aggregate multiclass
score that blends every category's errors together. This is a real,
intentional simplification, not an oversight: computing this per class
of interest and calling `compute_classification_metrics()` once per
class an operator cares about is how a multiclass model's full picture
gets built up, the same way scikit-learn's own one-vs-rest strategy
works internally.

Design decision — ROC-AUC returns `None`, never `0.0` or `1.0`, when
it's mathematically undefined (fewer than 2 classes represented in the
evaluation window -- e.g. a quiet window with zero true positives):
`roc_auc_score` itself raises `ValueError` in that case, and silently
substituting a number would be indistinguishable from a genuinely
computed extreme score. `MetricSnapshot.roc_auc: float | None` carries
that honesty through to storage and the dashboard.
"""

from __future__ import annotations

from typing import TypedDict

import numpy as np
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support, roc_auc_score


class ClassificationMetrics(TypedDict):
    n_samples: int
    precision: float
    recall: float
    f1: float
    roc_auc: float | None
    false_positive_rate: float
    false_negative_rate: float


def compute_classification_metrics(
    y_true: list[str],
    y_pred: list[str],
    positive_label: str,
    y_scores: list[float] | None = None,
) -> ClassificationMetrics:
    if len(y_true) != len(y_pred):
        raise ValueError(f"y_true ({len(y_true)}) and y_pred ({len(y_pred)}) must be the same length")
    if y_scores is not None and len(y_scores) != len(y_true):
        raise ValueError(f"y_scores ({len(y_scores)}) must match y_true ({len(y_true)})")

    y_true_bin = np.array([1 if label == positive_label else 0 for label in y_true])
    y_pred_bin = np.array([1 if label == positive_label else 0 for label in y_pred])

    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true_bin, y_pred_bin, labels=[1], average="binary", zero_division=0,
    )

    tn, fp, fn, tp = confusion_matrix(y_true_bin, y_pred_bin, labels=[0, 1]).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

    roc_auc: float | None = None
    if y_scores is not None and len(set(y_true_bin.tolist())) == 2:
        roc_auc = float(roc_auc_score(y_true_bin, y_scores))

    return ClassificationMetrics(
        n_samples=len(y_true),
        precision=float(precision),
        recall=float(recall),
        f1=float(f1),
        roc_auc=roc_auc,
        false_positive_rate=float(fpr),
        false_negative_rate=float(fnr),
    )
