from __future__ import annotations

from model_monitor.confidence import compute_confidence_distribution


def test_empty_input_returns_zeroed_distribution():
    d = compute_confidence_distribution([])
    assert d["n_samples"] == 0
    assert sum(d["bin_counts"]) == 0
    assert all(isinstance(e, float) for e in d["bin_edges"])


def test_bin_counts_sum_to_n_samples():
    d = compute_confidence_distribution([0.1, 0.2, 0.9, 0.95, 0.5, 0.5, 0.5])
    assert sum(d["bin_counts"]) == 7
    assert d["n_samples"] == 7


def test_high_confidence_cluster_lands_in_top_bin():
    d = compute_confidence_distribution([0.91, 0.92, 0.95, 0.99], n_bins=10)
    assert d["bin_counts"][-1] == 4
    assert sum(d["bin_counts"][:-1]) == 0


def test_summary_statistics_are_correct():
    d = compute_confidence_distribution([0.2, 0.4, 0.6, 0.8])
    assert d["mean"] == 0.5
    assert d["median"] == 0.5


def test_bin_edges_span_zero_to_one():
    d = compute_confidence_distribution([0.5], n_bins=5)
    assert d["bin_edges"][0] == 0.0
    assert d["bin_edges"][-1] == 1.0
    assert len(d["bin_edges"]) == 6
