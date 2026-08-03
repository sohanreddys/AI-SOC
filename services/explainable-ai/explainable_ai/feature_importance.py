"""Global vs. local feature importance -- two different questions this
service answers with two different numbers, never conflated into one:

- **Global**: "which features does this model generally rely on across
  every prediction it's ever made" -- `estimator.feature_importances_`,
  the Gini/gain-based importance computed once at training time, fixed
  for a given model version regardless of which alert is being explained.
- **Local**: "which features drove *this specific* prediction" -- the
  SHAP contributions from `shap_explainer.py`, different for every alert
  even against the same model, since a different feature vector can be
  explained by a completely different set of features.

Design decision — this module doesn't recompute either one, it combines
what's already computed: `rank_combined()` takes the model's global
importances and one alert's local SHAP contributions and returns one
ranked view showing both side by side, so a caller (the API response,
the frontend chart) doesn't have to reconcile two different orderings
itself.
"""

from __future__ import annotations

from dataclasses import dataclass

from .features import FEATURE_SCHEMA
from .model_loader import LoadedModel
from .models import FeatureContribution


@dataclass(slots=True)
class CombinedImportance:
    feature_name: str
    global_importance: float  # 0-1, sums to 1 across all features
    local_contribution: float  # this alert's signed SHAP value


def global_importance(loaded_model: LoadedModel) -> dict[str, float]:
    importances = loaded_model.estimator.feature_importances_
    return dict(zip(FEATURE_SCHEMA, (float(v) for v in importances)))


def rank_combined(
    loaded_model: LoadedModel, local_contributions: list[FeatureContribution]
) -> list[CombinedImportance]:
    global_scores = global_importance(loaded_model)
    local_by_name = {c.feature_name: c.contribution for c in local_contributions}

    combined = [
        CombinedImportance(
            feature_name=name,
            global_importance=global_scores.get(name, 0.0),
            local_contribution=local_by_name.get(name, 0.0),
        )
        for name in FEATURE_SCHEMA
    ]
    # Ranked by this alert's own local contribution -- "what mattered
    # for THIS alert" is the more useful default sort than "what the
    # model generally cares about," which is available as a secondary
    # field on every row for comparison.
    combined.sort(key=lambda c: abs(c.local_contribution), reverse=True)
    return combined
