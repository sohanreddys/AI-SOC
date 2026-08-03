from __future__ import annotations

from etf.plugin_base import CollectorPlugin
from etf.plugins.registry import ALL_PLUGINS, resolve_plugins


def test_all_plugins_are_collector_plugin_subclasses():
    assert len(ALL_PLUGINS) == 12
    assert all(issubclass(cls, CollectorPlugin) for cls in ALL_PLUGINS)


def test_all_plugins_have_unique_names_and_sources():
    names = [cls.manifest.name for cls in ALL_PLUGINS]
    sources = [cls.manifest.source for cls in ALL_PLUGINS]
    assert len(names) == len(set(names))
    assert len(sources) == len(set(sources))


def test_resolve_plugins_for_darwin_returns_all_twelve():
    resolved = resolve_plugins("darwin")
    assert len(resolved) == 12


def test_resolve_plugins_for_linux_returns_only_platform_agnostic_plugins():
    resolved = resolve_plugins("linux")
    assert [cls.manifest.name for cls in resolved] == ["wazuh_bridge"]


def test_resolve_plugins_defaults_to_current_platform():
    # Doesn't assert a specific list -- just that it doesn't blow up and
    # returns a subset of the full registry, matching current_platform().
    resolved = resolve_plugins()
    assert set(cls.manifest.name for cls in resolved) <= set(cls.manifest.name for cls in ALL_PLUGINS)
