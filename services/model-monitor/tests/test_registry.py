from __future__ import annotations

import pytest

from model_monitor.models import DeploymentStage


def test_register_version_starts_in_staging(registry):
    v = registry.register_version("m", "/a.joblib", {"f1": 0.8})
    assert v.version == 1
    assert v.stage == DeploymentStage.STAGING


def test_versions_auto_increment_per_model(registry):
    v1 = registry.register_version("m", "/a", {})
    v2 = registry.register_version("m", "/b", {})
    v1_other_model = registry.register_version("other", "/c", {})
    assert v1.version == 1
    assert v2.version == 2
    assert v1_other_model.version == 1


def test_promote_updates_stage(registry):
    registry.register_version("m", "/a", {})
    updated = registry.promote("m", 1, DeploymentStage.SHADOW)
    assert updated.stage == DeploymentStage.SHADOW
    assert updated.promoted_at is not None


def test_promote_unknown_version_raises(registry):
    with pytest.raises(KeyError):
        registry.promote("m", 99, DeploymentStage.PRODUCTION)


def test_promoting_to_production_archives_previous_production(registry):
    registry.register_version("m", "/a", {})
    registry.register_version("m", "/b", {})
    registry.promote("m", 1, DeploymentStage.PRODUCTION)
    registry.promote("m", 2, DeploymentStage.PRODUCTION)

    v1 = registry.get_version("m", 1)
    v2 = registry.get_version("m", 2)
    assert v1.stage == DeploymentStage.ARCHIVED
    assert v2.stage == DeploymentStage.PRODUCTION


def test_shadow_and_canary_do_not_get_exclusivity(registry):
    registry.register_version("m", "/a", {})
    registry.register_version("m", "/b", {})
    registry.promote("m", 1, DeploymentStage.SHADOW)
    registry.promote("m", 2, DeploymentStage.SHADOW)
    shadows = registry.get_stage_versions("m", DeploymentStage.SHADOW)
    assert {v.version for v in shadows} == {1, 2}


def test_get_production_version_returns_none_when_unset(registry):
    registry.register_version("m", "/a", {})
    assert registry.get_production_version("m") is None


def test_list_versions_sorted_descending(registry):
    registry.register_version("m", "/a", {})
    registry.register_version("m", "/b", {})
    registry.register_version("m", "/c", {})
    versions = [v.version for v in registry.list_versions("m")]
    assert versions == [3, 2, 1]


def test_list_model_names(registry):
    registry.register_version("m1", "/a", {})
    registry.register_version("m2", "/b", {})
    assert registry.list_model_names() == ["m1", "m2"]
