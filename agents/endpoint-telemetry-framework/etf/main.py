"""CLI entrypoint — deliverable 5's final wiring: load config, resolve
the plugin registry for this host's platform, build PluginManager with
dedup -> correlation -> sink wired in, run until SIGINT/SIGTERM.

Design decision — one shared ESFClient, not one per ESF-backed plugin:
`process_exec` and `network_conn` both declare `requires_esf=True`.
PolyfillESFBackend.subscribe() keeps all of its diffing state in local
variables (see esf_client.py's docstring), so it's safe for two plugin
threads to call `subscribe()` on the same instance concurrently -- doing
that here avoids running two independent backend-selection log lines and
(for a future RealESFBackend) two separate subprocess/stream connections
for what is conceptually one kernel-level event source.
"""

from __future__ import annotations

import argparse
import logging
import signal
import sys
import threading
from pathlib import Path

from .config import ETFConfig, load_config
from .correlation.persistence_detector import PersistenceDetector
from .dedup import DedupGate
from .esf_client import ESFClient
from .plugin_base import current_platform
from .plugin_manager import PluginManager
from .plugins.registry import resolve_plugins
from .sink import TelemetrySink

logger = logging.getLogger("etf.main")


def build_plugins(config: ETFConfig, esf_client: ESFClient) -> list:
    plugins = []
    for plugin_cls in resolve_plugins(current_platform()):
        name = plugin_cls.manifest.name
        if not config.plugin_enabled(name):
            logger.info("plugin %s disabled in config, skipping", name)
            continue
        options = config.plugin_options(name)
        if plugin_cls.manifest.requires_esf:
            plugin = plugin_cls(config=options, emit=lambda e: None, host_id=config.host_id, esf_client=esf_client)
        else:
            plugin = plugin_cls(config=options, emit=lambda e: None, host_id=config.host_id)
        plugins.append(plugin)
    return plugins


def run(config_path: str | None = None) -> int:
    config = load_config(config_path)
    logging.basicConfig(
        level=getattr(logging, config.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    logger.info("starting ETF on host_id=%s platform=%s", config.host_id, current_platform())

    sink_dir = Path(__file__).resolve().parent.parent / config.sink.output_dir
    sink = TelemetrySink(
        directory=sink_dir,
        base_filename=config.sink.base_filename,
        max_queue_size=config.sink.max_queue_size,
        console_mirror=config.sink.console_mirror,
        max_bytes=config.sink.max_bytes,
        rotate_interval_seconds=config.sink.rotate_interval_seconds,
        backup_count=config.sink.backup_count,
    )
    dedup = DedupGate(window_seconds=config.dedup.window_seconds, max_tracked=config.dedup.max_tracked)

    esf_client = ESFClient.select_backend(prefer_real=config.esf.prefer_real)
    plugins = build_plugins(config, esf_client)
    if not plugins:
        logger.warning("no plugins enabled for platform=%s -- check config/plugins.yaml", current_platform())

    manager = PluginManager(plugins=plugins, dedup=dedup, sink=sink)

    persistence_cfg = config.correlation.persistence_detector
    if persistence_cfg.enabled:
        detector = PersistenceDetector(
            emit_chain=manager.handle_event,
            host_id=config.host_id,
            window_seconds=persistence_cfg.window_seconds,
            max_tracked=persistence_cfg.max_tracked,
        )
        manager.add_correlation_hook(detector.observe)

    manager.start()

    shutdown = threading.Event()

    def _handle_signal(signum, _frame) -> None:
        logger.info("received signal %d, shutting down", signum)
        shutdown.set()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    try:
        while not shutdown.is_set():
            shutdown.wait(timeout=5.0)
    finally:
        manager.stop()
        sink.close()
    logger.info("ETF stopped cleanly")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="AI-SOC Endpoint Telemetry Framework")
    parser.add_argument("--config", default=None, help="path to plugins.yaml (defaults to config/plugins.yaml)")
    args = parser.parse_args()
    sys.exit(run(args.config))


if __name__ == "__main__":
    main()
