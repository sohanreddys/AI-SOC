import math

from ueba_engine.baseline import MIN_OBSERVATIONS_FOR_TRUST, update_baseline, z_score
from ueba_engine.models import FeatureBaseline


def test_first_observation_sets_mean_zero_variance():
    baseline = update_baseline(FeatureBaseline(), 10.0)
    assert baseline.mean == 10.0
    assert baseline.variance == 0.0
    assert baseline.n_observations == 1


def test_update_does_not_mutate_input():
    original = FeatureBaseline(mean=5.0, variance=1.0, n_observations=10)
    update_baseline(original, 100.0)
    assert original.mean == 5.0
    assert original.n_observations == 10


def test_ewma_converges_toward_stable_signal():
    baseline = FeatureBaseline()
    for _ in range(200):
        baseline = update_baseline(baseline, 10.0, alpha=0.1)
    assert abs(baseline.mean - 10.0) < 0.01
    assert baseline.variance < 0.01


def test_z_score_none_below_trust_threshold():
    baseline = FeatureBaseline(mean=10.0, variance=4.0, n_observations=MIN_OBSERVATIONS_FOR_TRUST - 1)
    assert z_score(50.0, baseline) is None


def test_z_score_computed_once_trusted():
    baseline = FeatureBaseline(mean=10.0, variance=4.0, n_observations=MIN_OBSERVATIONS_FOR_TRUST)
    assert z_score(14.0, baseline) == 2.0
    assert z_score(6.0, baseline) == -2.0


def test_z_score_zero_variance_same_value_is_zero():
    baseline = FeatureBaseline(mean=5.0, variance=0.0, n_observations=MIN_OBSERVATIONS_FOR_TRUST)
    assert z_score(5.0, baseline) == 0.0


def test_z_score_zero_variance_departure_is_maximally_significant():
    baseline = FeatureBaseline(mean=5.0, variance=0.0, n_observations=MIN_OBSERVATIONS_FOR_TRUST)
    assert z_score(6.0, baseline) == 10.0
    assert z_score(4.0, baseline) == -10.0


def test_z_score_higher_alpha_adapts_faster():
    slow = fast = FeatureBaseline()
    for _ in range(10):
        slow = update_baseline(slow, 10.0, alpha=0.05)
        fast = update_baseline(fast, 10.0, alpha=0.05)
    # after a shared warmup, feed a shift and confirm the higher-alpha baseline moves further
    slow_shifted, fast_shifted = slow, fast
    for _ in range(5):
        slow_shifted = update_baseline(slow_shifted, 20.0, alpha=0.05)
        fast_shifted = update_baseline(fast_shifted, 20.0, alpha=0.5)
    assert fast_shifted.mean > slow_shifted.mean


def test_repeated_updates_increment_observation_count():
    baseline = FeatureBaseline()
    for i in range(1, 6):
        baseline = update_baseline(baseline, float(i))
        assert baseline.n_observations == i
