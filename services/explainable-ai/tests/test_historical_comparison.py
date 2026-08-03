from __future__ import annotations

import time

from explainable_ai.historical_comparison import (
    EntityType,
    compare_to_baseline,
    summarize_behavioral_deviation,
)
from explainable_ai.models import HistoricalComparison


def _store(feature_store_db):
    from feature_store.config import OfflineStoreSettings
    from feature_store.offline_store import OfflineFeatureStore

    return OfflineFeatureStore(OfflineStoreSettings(sqlite_path=feature_store_db))


def test_compare_to_baseline_detects_spike(feature_store_db):
    store = _store(feature_store_db)
    comparison = compare_to_baseline(
        store, EntityType.HOST, "h1", "file.persistence_path_write_count", 1, "1h",
        current_value=45.0, as_of=time.time(),
    )
    assert comparison.n_historical_samples > 0
    assert comparison.z_score > 3.0
    assert "typical" in comparison.deviation_label
    store.close()


def test_compare_to_baseline_within_normal_range(feature_store_db):
    store = _store(feature_store_db)
    comparison = compare_to_baseline(
        store, EntityType.HOST, "h1", "file.persistence_path_write_count", 1, "1h",
        current_value=0.5, as_of=time.time(),
    )
    assert comparison.deviation_label == "within normal range for this entity"
    store.close()


def test_compare_to_baseline_unknown_entity_reports_insufficient_history(feature_store_db):
    store = _store(feature_store_db)
    comparison = compare_to_baseline(
        store, EntityType.HOST, "never-seen-host", "file.persistence_path_write_count", 1, "1h",
        current_value=10.0, as_of=time.time(),
    )
    assert comparison.n_historical_samples < 2
    assert comparison.deviation_label == "insufficient history to establish a baseline"
    store.close()


def test_summarize_behavioral_deviation_no_deviation():
    comparisons = [
        HistoricalComparison("a", 1.0, 1.0, 0.1, 0.5, "within normal range for this entity", 10),
    ]
    summary = summarize_behavioral_deviation(comparisons)
    assert summary == "No significant behavioral deviation detected across the compared features."


def test_summarize_behavioral_deviation_reports_top_deviations_sorted():
    comparisons = [
        HistoricalComparison("low_z", 5.0, 4.0, 1.0, 1.5, "somewhat above this entity's typical value", 10),
        HistoricalComparison("high_z", 50.0, 5.0, 2.0, 22.5, "significantly above this entity's typical value (10.0x typical)", 10),
    ]
    summary = summarize_behavioral_deviation(comparisons)
    assert summary.startswith("Behavioral deviation detected: high_z is")
    assert "low_z" not in summary  # |z|=1.5 < 2.0 threshold, excluded
