from __future__ import annotations

from etf.config import load_config
from etf.esf_client import PolyfillESFBackend
from etf.main import build_plugins
from etf.plugins.app_launch import AppLaunchPlugin
from etf.plugins.process_exec import ProcessExecPlugin


def _config(tmp_path, plugins_yaml: str):
    path = tmp_path / "plugins.yaml"
    path.write_text(plugins_yaml)
    return load_config(path)


def test_build_plugins_skips_disabled_plugins(tmp_path):
    config = _config(
        tmp_path,
        """
plugins:
  process_exec:
    enabled: false
  app_launch:
    enabled: false
""",
    )
    plugins = build_plugins(config, esf_client=PolyfillESFBackend())
    assert plugins == []


def test_build_plugins_instantiates_enabled_plugins_with_correct_types(tmp_path):
    config = _config(
        tmp_path,
        """
plugins:
  process_exec:
    enabled: true
    options:
      poll_interval_seconds: 3.0
  app_launch:
    enabled: true
  file_activity:
    enabled: false
""",
    )
    plugins = build_plugins(config, esf_client=PolyfillESFBackend())
    by_name = {p.manifest.name: p for p in plugins}
    assert set(by_name) == {"process_exec", "app_launch"}
    assert isinstance(by_name["process_exec"], ProcessExecPlugin)
    assert isinstance(by_name["app_launch"], AppLaunchPlugin)


def test_build_plugins_shares_one_esf_client_across_esf_backed_plugins(tmp_path):
    config = _config(
        tmp_path,
        """
plugins:
  process_exec:
    enabled: true
  network_conn:
    enabled: true
""",
    )
    shared = PolyfillESFBackend()
    plugins = build_plugins(config, esf_client=shared)
    assert all(p._esf_client is shared for p in plugins)
