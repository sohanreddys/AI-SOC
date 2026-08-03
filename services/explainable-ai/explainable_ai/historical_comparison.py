"""Historical comparison and behavioral deviation -- "is this normal for
this host" -- computed against `feature-store`'s real windowed
behavioral history, not re-derived from scratch.

Design decision — a real cross-service import of `feature-store`'s
`offline_store`/`models` modules, the same documented exception to the
per-service isolation convention `kafka-streaming-layer/streaming_sdk/
adapters/normalizer_stage.py` already established (see that module's own
docstring for the full reasoning): re-deriving point-in-time historical
lookups here would mean a second copy of `OfflineFeatureStore`'s SQL
drifting out of sync with the real one, for a service whose entire job
is "explain what feature-store's own numbers already mean." Both
services have zero/near-zero heavy dependencies in the module actually
imported (`offline_store.py` is stdlib `sqlite3`), so this doesn't drag
anything new into this venv.

Design decision — the baseline excludes the most recent window, not
"everything up to now": comparing a host's current `process.exec_count`
against a baseline that *includes* the current spike would dilute the
very deviation being measured (a huge recent burst pulls the mean toward
itself). `lookback_seconds` bounds the baseline window; `exclude_recent_seconds`
carves the alert's own moment out of it.
"""

from __future__ import annotations

import statistics
import sys
import time
from pathlib import Path

from .models import HistoricalComparison

_SIBLING_SERVICE = Path(__file__).resolve().parents[2] / "feature-store"
try:
    from feature_store.models import EntityType  # noqa: F401
    from feature_store.offline_store import OfflineFeatureStore  # noqa: F401
except ImportError:
    if _SIBLING_SERVICE.is_dir() and str(_SIBLING_SERVICE) not in sys.path:
        sys.path.insert(0, str(_SIBLING_SERVICE))
    from feature_store.models import EntityType  # noqa: F401,E402
    from feature_store.offline_store import OfflineFeatureStore  # noqa: F401,E402


def compare_to_baseline(
    offline_store: "OfflineFeatureStore",
    entity_type: "EntityType",
    entity_id: str,
    feature_name: str,
    feature_version: int,
    window_name: str,
    current_value: float,
    lookback_seconds: float = 7 * 24 * 60 * 60,
    exclude_recent_seconds: float = 60 * 60,
    as_of: float | None = None,
) -> HistoricalComparison:
    as_of = as_of if as_of is not None else time.time()
    history = offline_store.get_range(
        entity_type, entity_id, feature_name, feature_version, window_name,
        start=as_of - lookback_seconds, end=as_of - exclude_recent_seconds,
    )
    values = [h.value for h in history]

    if len(values) < 2:
        return HistoricalComparison(
            feature_name=feature_name, current_value=current_value, baseline_mean=0.0, baseline_std=0.0,
            z_score=0.0, deviation_label="insufficient history to establish a baseline",
            n_historical_samples=len(values),
        )

    baseline_mean = statistics.mean(values)
    baseline_std = statistics.pstdev(values)
    z_score = (current_value - baseline_mean) / baseline_std if baseline_std > 0 else 0.0

    return HistoricalComparison(
        feature_name=feature_name, current_value=current_value, baseline_mean=baseline_mean,
        baseline_std=baseline_std, z_score=z_score,
        deviation_label=_deviation_label(current_value, baseline_mean, z_score),
        n_historical_samples=len(values),
    )


def _deviation_label(current_value: float, baseline_mean: float, z_score: float) -> str:
    if abs(z_score) < 1.0:
        return "within normal range for this entity"
    ratio_phrase = ""
    if baseline_mean > 0:
        ratio = current_value / baseline_mean
        ratio_phrase = f" ({ratio:.1f}x typical)"
    direction = "above" if z_score > 0 else "below"
    magnitude = "significantly" if abs(z_score) >= 3.0 else "notably" if abs(z_score) >= 2.0 else "somewhat"
    return f"{magnitude} {direction} this entity's typical value{ratio_phrase}"


def summarize_behavioral_deviation(comparisons: list[HistoricalComparison]) -> str:
    """One sentence combining every feature comparison that showed a
    real deviation (|z| >= 2) -- what an analyst actually reads first,
    with the per-feature numbers available below it for anyone who
    wants to verify the claim themselves."""
    deviating = [c for c in comparisons if abs(c.z_score) >= 2.0]
    if not deviating:
        return "No significant behavioral deviation detected across the compared features."

    deviating.sort(key=lambda c: abs(c.z_score), reverse=True)
    parts = [f"{c.feature_name} is {c.deviation_label}" for c in deviating[:3]]
    return "Behavioral deviation detected: " + "; ".join(parts) + "."
