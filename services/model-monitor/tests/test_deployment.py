from __future__ import annotations

import random

import pytest

from model_monitor.deployment import CanaryRouter, ShadowRouter
from model_monitor.models import DeploymentStage


@pytest.fixture
def registry_with_versions(registry):
    registry.register_version("m", "/a", {})
    registry.register_version("m", "/b", {})
    registry.promote("m", 1, DeploymentStage.PRODUCTION)
    return registry


def test_shadow_router_serves_only_the_production_result(registry_with_versions):
    router = ShadowRouter(registry_with_versions, "m", {1: lambda f: ("benign", 0.9), 2: lambda f: ("malicious", 0.5)})
    registry_with_versions.promote("m", 2, DeploymentStage.SHADOW)

    result = router.route({"x": 1.0})
    assert result.served.stage == DeploymentStage.PRODUCTION
    assert result.served.predicted_label == "benign"
    assert len(result.shadow_predictions) == 1
    assert result.shadow_predictions[0].predicted_label == "malicious"
    assert result.shadow_predictions[0].stage == DeploymentStage.SHADOW


def test_shadow_router_isolates_a_broken_shadow_from_the_served_result(registry_with_versions):
    def broken(f):
        raise RuntimeError("boom")

    registry_with_versions.promote("m", 2, DeploymentStage.SHADOW)
    router = ShadowRouter(registry_with_versions, "m", {1: lambda f: ("benign", 0.9), 2: broken})

    result = router.route({"x": 1.0})
    assert result.served.predicted_label == "benign"  # unaffected by the shadow crash
    assert result.shadow_predictions == []


def test_shadow_router_raises_when_no_production_version(registry):
    registry.register_version("m", "/a", {})
    router = ShadowRouter(registry, "m", {1: lambda f: ("benign", 0.9)})
    with pytest.raises(RuntimeError):
        router.route({"x": 1.0})


def test_canary_router_falls_back_to_production_with_no_canaries(registry_with_versions):
    router = CanaryRouter(registry_with_versions, "m", {1: lambda f: ("benign", 0.9)})
    result = router.route({"x": 1.0})
    assert result.stage == DeploymentStage.PRODUCTION


def test_canary_router_traffic_split_matches_configured_percentage(registry_with_versions):
    registry_with_versions.promote("m", 2, DeploymentStage.CANARY, canary_traffic_pct=0.2)
    router = CanaryRouter(
        registry_with_versions, "m",
        {1: lambda f: ("prod", 0.5), 2: lambda f: ("canary", 0.5)},
        rng=random.Random(42),
    )
    stages = [router.route({"x": 1.0}).stage for _ in range(5000)]
    canary_fraction = stages.count(DeploymentStage.CANARY) / len(stages)
    assert 0.15 < canary_fraction < 0.25  # ~20% expected, generous tolerance for randomness


def test_canary_router_never_exceeds_100_percent_with_multiple_canaries(registry):
    registry.register_version("m", "/a", {})
    registry.register_version("m", "/b", {})
    registry.register_version("m", "/c", {})
    registry.promote("m", 1, DeploymentStage.PRODUCTION)
    registry.promote("m", 2, DeploymentStage.CANARY, canary_traffic_pct=0.3)
    registry.promote("m", 3, DeploymentStage.CANARY, canary_traffic_pct=0.3)

    router = CanaryRouter(
        registry, "m", {1: lambda f: ("prod", 0.5), 2: lambda f: ("c2", 0.5), 3: lambda f: ("c3", 0.5)},
        rng=random.Random(7),
    )
    results = [router.route({"x": 1.0}).predicted_label for _ in range(2000)]
    prod_fraction = results.count("prod") / len(results)
    assert 0.3 < prod_fraction < 0.5  # ~40% production expected (1 - 0.3 - 0.3)
