"""Online per-feature behavioral baseline: an exponentially-weighted
mean/variance, updated one window observation at a time, with no need to
retain full history — the real requirement a continuously-running UEBA
engine has that a one-shot batch computation doesn't (this process may
run for months; keeping every window's raw feature vector forever is
neither necessary nor bounded).

Design decision — exponentially-weighted (EWMA/EWM-variance), not a
plain running mean over all history: a user's or host's "normal"
genuinely drifts over legitimate time (a new job role, a reconfigured
server, a new on-call rotation) — an unweighted lifetime average would
make a real behavior change six months ago just as influential on today's
z-score as last week's observations, and would also make the baseline
increasingly resistant to ever updating as `n` grows. The exponential
weighting formula used here (`new_mean = mean + alpha * diff; new_var =
(1 - alpha) * (var + diff * (alpha * diff))`) is the standard
incremental EWM-variance recurrence (West 1979 / Tony Finch's "Incremental
calculation of weighted mean and variance") — real, published, numerically
stable, not invented for this project.

Design decision — `alpha=0.1` by default (roughly a 10-window effective
memory): a deliberate middle ground between adapting fast enough to track
legitimate behavior drift and not so fast that an attacker's first few
malicious windows get absorbed into "the new normal" before a detector
ever sees a meaningful z-score. Configurable per deployment, not
hardcoded as a constant nothing can override.
"""

from __future__ import annotations

import math
import time

from .models import FeatureBaseline

DEFAULT_ALPHA = 0.1
MIN_OBSERVATIONS_FOR_TRUST = 5
_MIN_STD = 1e-6  # guards z-score division for near-constant features, same pattern used throughout this project


def update_baseline(baseline: FeatureBaseline, value: float, *, alpha: float = DEFAULT_ALPHA) -> FeatureBaseline:
    """Returns a new `FeatureBaseline` reflecting one more observation --
    does not mutate the input, so a caller always has the prior state
    available (e.g. to compute a z-score against the baseline *before*
    this observation updates it, which is what `score_feature` below
    does)."""
    if baseline.n_observations == 0:
        return FeatureBaseline(mean=value, variance=0.0, n_observations=1, last_updated=time.time())

    diff = value - baseline.mean
    increment = alpha * diff
    new_mean = baseline.mean + increment
    new_variance = (1 - alpha) * (baseline.variance + diff * increment)
    return FeatureBaseline(
        mean=new_mean, variance=max(0.0, new_variance),
        n_observations=baseline.n_observations + 1, last_updated=time.time(),
    )


def z_score(value: float, baseline: FeatureBaseline) -> float | None:
    """`None` (not 0.0) when the baseline is too young to be trustworthy
    -- see `FeatureBaseline`'s own docstring on why a two-observation
    baseline producing a huge, meaningless z-score is worse than honestly
    reporting "not enough history yet." """
    if baseline.n_observations < MIN_OBSERVATIONS_FOR_TRUST:
        return None
    std = math.sqrt(baseline.variance)
    if std < _MIN_STD:
        # A baseline with (near) zero variance is a real deterministic
        # signal, not "no information": any departure from it is maximally
        # significant, the same reasoning `detection-engineering-platform/
        # engine/temporal.py`'s own zero-variance handling documents.
        return 0.0 if abs(value - baseline.mean) < _MIN_STD else math.copysign(10.0, value - baseline.mean)
    return (value - baseline.mean) / std
