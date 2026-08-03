from __future__ import annotations

import time

import joblib
import numpy as np
import pytest
import xgboost as xgb
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder

from explainable_ai.features import FEATURE_SCHEMA, extract_event_features, to_vector


def _synthetic_event(is_persistence: bool, host: str = "h1") -> dict:
    return {
        "source": "file", "event_type": "file_created", "timestamp": "2026-08-01T03:00:00+00:00",
        "host": host, "user": "sohan", "severity": "high" if is_persistence else "low", "process": None,
        "description": "x" * (50 if is_persistence else 5), "risk_score": 70 if is_persistence else 10,
        "mitre_mapping": (
            [{"technique_id": "T1547.011", "technique_name": "x", "tactic": "Persistence", "confidence": "high"}]
            if is_persistence else []
        ),
        "raw_log": (
            '{"path": "/Users/x/Library/LaunchAgents/evil.plist"}' if is_persistence else '{"path":"/tmp/a"}'
        ),
    }


@pytest.fixture(scope="session")
def trained_models_dir(tmp_path_factory):
    """Real RandomForest + XGBoost models, trained on real
    `extract_event_features()` output from synthetic events -- not
    mocks, not stub objects with a hardcoded `.predict()` -- so SHAP/
    decision-path extraction runs against the exact same object shapes
    `ai-engine` itself produces and saves.
    """
    models_dir = tmp_path_factory.mktemp("models")

    np.random.seed(0)
    n = 200
    events = [_synthetic_event(is_persistence=(i % 4 == 0)) for i in range(n)]
    X = np.array([to_vector(extract_event_features(e)) for e in events])
    y_binary = np.array(["persistence" if i % 4 == 0 else "benign" for i in range(n)])

    rf = RandomForestClassifier(n_estimators=60, max_depth=8, random_state=42, class_weight="balanced")
    rf.fit(X, y_binary)
    joblib.dump({"model": rf, "fitted": True}, models_dir / "log_classifier.joblib")

    y_multi = np.array(
        ["persistence" if i % 4 == 0 else ("port_scanning" if i % 4 == 1 else "benign") for i in range(n)]
    )
    le = LabelEncoder()
    y_enc = le.fit_transform(y_multi)
    xgbc = xgb.XGBClassifier(n_estimators=40, max_depth=5, random_state=42)
    xgbc.fit(X, y_enc)
    joblib.dump({"model": xgbc, "label_encoder": le, "fitted": True}, models_dir / "threat_classifier.joblib")

    return models_dir


@pytest.fixture
def sample_feature_vector():
    np.random.seed(1)
    event = _synthetic_event(is_persistence=True)
    return to_vector(extract_event_features(event))


@pytest.fixture
def feature_store_db(tmp_path):
    from feature_store.config import OfflineStoreSettings
    from feature_store.models import EntityType, FeatureValue
    from feature_store.offline_store import OfflineFeatureStore

    db_path = tmp_path / "features.db"
    store = OfflineFeatureStore(OfflineStoreSettings(sqlite_path=db_path))

    now = time.time()
    for i in range(40):
        ts = now - (7 * 86400) + i * (6 * 86400 / 40)
        store.write(
            FeatureValue(
                EntityType.HOST, "h1", "file.persistence_path_write_count", 1, "1h",
                value=float(i % 2), event_count=1, as_of=ts,
            )
        )
    store.close()
    return db_path
