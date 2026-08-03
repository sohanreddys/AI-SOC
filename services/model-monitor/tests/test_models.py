from __future__ import annotations

from model_monitor.models import DeploymentStage, ModelVersion


def test_model_version_key_is_name_and_version():
    v = ModelVersion(model_name="m", version=3, artifact_path="/a", stage=DeploymentStage.STAGING)
    assert v.key == ("m", 3)


def test_model_version_defaults():
    v = ModelVersion(model_name="m", version=1, artifact_path="/a", stage=DeploymentStage.STAGING)
    assert v.training_metrics == {}
    assert v.canary_traffic_pct == 0.0
    assert v.promoted_at is None
