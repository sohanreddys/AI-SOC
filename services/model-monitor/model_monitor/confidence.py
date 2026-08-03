"""Confidence distribution — the shape of a model's own certainty about
its predictions, independent of whether those predictions were correct.

Design decision — this exists as a distinct signal from the accuracy
metrics in `metrics.py`, not a derived one: a model can be highly
accurate while consistently *overconfident* (scores clustered near 1.0
even on its mistakes) or *underconfident* (correct but hedging near
0.5) — neither shows up in precision/recall/F1 at all, both matter for
deciding whether a model's confidence score is safe to use as an
alert-severity input downstream. A histogram bucketed the same way
regardless of correctness is what actually surfaces that shape;
correctness-conditioned confidence (calibration curves) is real,
disclosed follow-up work, not implemented here.
"""

from __future__ import annotations

from typing import TypedDict

import numpy as np


class ConfidenceDistribution(TypedDict):
    n_samples: int
    bin_edges: list[float]
    bin_counts: list[int]
    mean: float
    median: float
    std: float
    p10: float
    p90: float


def compute_confidence_distribution(confidences: list[float], n_bins: int = 10) -> ConfidenceDistribution:
    if not confidences:
        return ConfidenceDistribution(
            n_samples=0, bin_edges=[float(e) for e in np.linspace(0.0, 1.0, n_bins + 1)], bin_counts=[0] * n_bins,
            mean=0.0, median=0.0, std=0.0, p10=0.0, p90=0.0,
        )

    arr = np.asarray(confidences, dtype=float)
    counts, edges = np.histogram(arr, bins=n_bins, range=(0.0, 1.0))

    return ConfidenceDistribution(
        n_samples=len(arr),
        bin_edges=[float(e) for e in edges],
        bin_counts=[int(c) for c in counts],
        mean=float(np.mean(arr)),
        median=float(np.median(arr)),
        std=float(np.std(arr)),
        p10=float(np.percentile(arr, 10)),
        p90=float(np.percentile(arr, 90)),
    )
