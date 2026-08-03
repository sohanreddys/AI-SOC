"""Real decision-path extraction: the actual sequence of split
conditions one tree evaluated to reach its prediction for a specific
feature vector, walked directly from the fitted tree structure -- not
re-derived from SHAP values (SHAP explains *feature contribution*,
which is a different question than *which literal if/else branches
fired*, even though both are "explaining a tree model").

Design decision — one representative tree, not all of them, for
`RandomForestClassifier`: a Random Forest's real prediction is a vote
across (here) 50-200 trees, so no single tree's path is "the" reason
for the ensemble's output. Walking tree 0 and reporting what fraction
of the whole forest's trees agree with the final predicted class
(`tree_agreement_pct` in the returned summary) is the honest way to
show one concrete, readable path while disclosing that it's
illustrative of the ensemble's general reasoning, not a full accounting
of the vote -- the same "real interface, disclosed simplification"
posture this project uses whenever an exact answer is impractical to
show in full (compare `endpoint-telemetry-framework`'s persistence
correlation only tagging the still-in-flight event, not retroactively
tagging the earlier one).

Design decision — XGBoost's tree walked via `Booster.trees_to_dataframe()`,
not `sklearn`'s tree API: a boosted tree's split direction convention
differs from sklearn's (XGBoost's "Yes" branch is `feature < split`,
not `<=`), and `trees_to_dataframe()` is the real, documented XGBoost
API for reading a tree's structure back out — walked here rather than
parsing the lower-level text dump `get_dump()` returns.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from .features import FEATURE_SCHEMA
from .model_loader import LoadedModel
from .models import DecisionPathStep

_TREE_LEAF = -2  # sklearn's sentinel for "this node is a leaf, not a split"


@dataclass(slots=True)
class DecisionPathResult:
    steps: list[DecisionPathStep]
    tree_index: int
    tree_agreement_pct: float | None  # None for XGBoost (no simple per-tree "vote" concept in boosting)


def extract_decision_path(
    loaded_model: LoadedModel, feature_vector: np.ndarray, predicted_class_index: int, tree_index: int = 0
) -> DecisionPathResult:
    if loaded_model.model_type == "random_forest":
        return _walk_random_forest(loaded_model, feature_vector, predicted_class_index, tree_index)
    if loaded_model.model_type == "xgboost":
        return _walk_xgboost(loaded_model, feature_vector, tree_index)
    raise ValueError(f"unsupported model_type: {loaded_model.model_type}")


def _walk_random_forest(
    loaded_model: LoadedModel, feature_vector: np.ndarray, predicted_class_index: int, tree_index: int
) -> DecisionPathResult:
    forest = loaded_model.estimator
    estimators = forest.estimators_
    tree_index = min(tree_index, len(estimators) - 1)
    tree = estimators[tree_index].tree_

    steps: list[DecisionPathStep] = []
    node_id = 0
    while tree.feature[node_id] != _TREE_LEAF:
        feature_idx = int(tree.feature[node_id])
        threshold = float(tree.threshold[node_id])
        actual_value = float(feature_vector[feature_idx])
        n_samples = int(tree.n_node_samples[node_id])
        if actual_value <= threshold:
            direction, node_id = "<=", int(tree.children_left[node_id])
        else:
            direction, node_id = ">", int(tree.children_right[node_id])
        steps.append(
            DecisionPathStep(
                feature_name=FEATURE_SCHEMA[feature_idx], threshold=threshold,
                actual_value=actual_value, direction=direction, node_samples=n_samples,
            )
        )

    # Ensemble-wide agreement: what fraction of all trees' individual
    # predictions match the forest's overall predicted class -- the
    # honest disclosure this module's docstring describes.
    X = feature_vector.reshape(1, -1)
    per_tree_predictions = [int(est.predict(X)[0] == forest.classes_[predicted_class_index]) for est in estimators]
    agreement_pct = 100.0 * sum(per_tree_predictions) / len(per_tree_predictions)

    return DecisionPathResult(steps=steps, tree_index=tree_index, tree_agreement_pct=agreement_pct)


def _walk_xgboost(loaded_model: LoadedModel, feature_vector: np.ndarray, tree_index: int) -> DecisionPathResult:
    booster = loaded_model.estimator.get_booster()
    tree_df = booster.trees_to_dataframe()
    n_trees = tree_df["Tree"].nunique()
    tree_index = min(tree_index, n_trees - 1)
    tree_df = tree_df[tree_df["Tree"] == tree_index].set_index("ID")

    steps: list[DecisionPathStep] = []
    node_id = f"{tree_index}-0"
    while True:
        row = tree_df.loc[node_id]
        if row["Feature"] == "Leaf":
            break
        feature_idx = int(str(row["Feature"])[1:])  # "f7" -> 7, XGBoost's positional column naming
        threshold = float(row["Split"])
        actual_value = float(feature_vector[feature_idx])
        n_samples = int(row["Cover"])  # Cover approximates weighted sample count at this node
        if actual_value < threshold:
            direction, node_id = "<", str(row["Yes"])
        else:
            direction, node_id = ">=", str(row["No"])
        steps.append(
            DecisionPathStep(
                feature_name=FEATURE_SCHEMA[feature_idx], threshold=threshold,
                actual_value=actual_value, direction=direction, node_samples=n_samples,
            )
        )

    return DecisionPathResult(steps=steps, tree_index=tree_index, tree_agreement_pct=None)
