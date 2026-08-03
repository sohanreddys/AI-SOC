from __future__ import annotations

from etf.config import load_config


def test_load_config_from_nonexistent_path_returns_sane_defaults(tmp_path):
    config = load_config(tmp_path / "does_not_exist.yaml")
    assert config.host_id  # auto-resolved to a real hostname
    assert config.sink.base_filename == "etf_events"
    assert config.dedup.enabled is True


def test_load_config_reads_real_yaml(tmp_path):
    path = tmp_path / "plugins.yaml"
    path.write_text(
        """
host_id: my-test-host
log_level: DEBUG
sink:
  output_dir: /tmp/etf-logs
  max_bytes: 1000
dedup:
  window_seconds: 10
plugins:
  process_exec:
    enabled: true
    options:
      poll_interval_seconds: 2
  launch_daemon:
    enabled: false
"""
    )
    config = load_config(path)
    assert config.host_id == "my-test-host"
    assert config.log_level == "DEBUG"
    assert config.sink.output_dir == "/tmp/etf-logs"
    assert config.sink.max_bytes == 1000
    assert config.dedup.window_seconds == 10
    assert config.plugin_enabled("process_exec") is True
    assert config.plugin_enabled("launch_daemon") is False
    assert config.plugin_enabled("nonexistent_plugin") is False
    assert config.plugin_options("process_exec") == {"poll_interval_seconds": 2}


def test_host_id_auto_resolves_to_a_real_hostname(tmp_path):
    path = tmp_path / "plugins.yaml"
    path.write_text("host_id: auto\n")
    config = load_config(path)
    import socket

    assert config.host_id == socket.gethostname()


def test_env_var_overrides_file_host_id(tmp_path, monkeypatch):
    path = tmp_path / "plugins.yaml"
    path.write_text("host_id: from-file\n")
    monkeypatch.setenv("AISOC_HOST_ID", "from-env")
    config = load_config(path)
    assert config.host_id == "from-env"


def test_load_config_from_nonexistent_path_defaults_esf_and_correlation(tmp_path):
    config = load_config(tmp_path / "does_not_exist.yaml")
    assert config.esf.prefer_real is True
    assert config.correlation.persistence_detector.enabled is True
    assert config.correlation.persistence_detector.window_seconds == 30.0


def test_load_config_reads_esf_and_correlation_sections(tmp_path):
    path = tmp_path / "plugins.yaml"
    path.write_text(
        """
esf:
  prefer_real: false
correlation:
  persistence_detector:
    enabled: false
    window_seconds: 45
    max_tracked: 999
"""
    )
    config = load_config(path)
    assert config.esf.prefer_real is False
    assert config.correlation.persistence_detector.enabled is False
    assert config.correlation.persistence_detector.window_seconds == 45
    assert config.correlation.persistence_detector.max_tracked == 999
