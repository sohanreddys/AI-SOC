from __future__ import annotations

import pytest

from feature_store import registry as registry_module
from feature_store.models import AggregationType, EntityType, FeatureDefinition, WindowSpec
from feature_store.registry import (
    UnknownFeatureError,
    _reset_for_tests,
    all_versions,
    get_definition,
    list_definitions,
    register,
)


@pytest.fixture(autouse=True)
def _isolated_registry():
    """These tests clear the whole registry to test it in isolation.
    `extractors.load_all()` can't re-populate it afterward -- Python only
    runs a module's top-level `register()` calls the *first* time it's
    imported, and every extractor module was already imported once
    earlier in this test session (see conftest.py's session-scoped
    fixture) -- so this snapshots the real, extractor-provided state and
    restores that exact snapshot, rather than trying to re-trigger
    import-time side effects that won't fire twice.
    """
    saved_registry = dict(registry_module._REGISTRY)
    saved_latest = dict(registry_module._LATEST_VERSION)
    yield
    registry_module._REGISTRY.clear()
    registry_module._REGISTRY.update(saved_registry)
    registry_module._LATEST_VERSION.clear()
    registry_module._LATEST_VERSION.update(saved_latest)


def _make_def(name: str, version: int) -> FeatureDefinition:
    return FeatureDefinition(
        name=name, version=version, entity_type=EntityType.HOST, group="test_group",
        aggregation=AggregationType.COUNT, windows=[WindowSpec("1h", 3600)],
        description="test", event_matcher=lambda e: True, entity_extractor=lambda e: "h1",
    )


def test_registering_same_name_and_version_twice_raises():
    _reset_for_tests()
    register(_make_def("test.dup", 1))
    with pytest.raises(ValueError):
        register(_make_def("test.dup", 1))


def test_get_definition_without_version_returns_latest():
    _reset_for_tests()
    register(_make_def("test.versioned", 1))
    register(_make_def("test.versioned", 2))
    assert get_definition("test.versioned").version == 2


def test_get_definition_with_explicit_version_returns_that_one():
    _reset_for_tests()
    register(_make_def("test.versioned", 1))
    register(_make_def("test.versioned", 2))
    assert get_definition("test.versioned", version=1).version == 1


def test_unknown_feature_name_raises():
    _reset_for_tests()
    with pytest.raises(UnknownFeatureError):
        get_definition("does.not.exist")


def test_unknown_version_raises():
    _reset_for_tests()
    register(_make_def("test.v1only", 1))
    with pytest.raises(UnknownFeatureError):
        get_definition("test.v1only", version=99)


def test_list_definitions_returns_latest_version_only():
    _reset_for_tests()
    register(_make_def("test.a", 1))
    register(_make_def("test.a", 2))
    register(_make_def("test.b", 1))
    defs = list_definitions()
    versions = {d.name: d.version for d in defs}
    assert versions == {"test.a": 2, "test.b": 1}


def test_all_versions_returns_every_registered_version_sorted():
    _reset_for_tests()
    register(_make_def("test.multi", 2))
    register(_make_def("test.multi", 1))
    versions = [d.version for d in all_versions("test.multi")]
    assert versions == [1, 2]
