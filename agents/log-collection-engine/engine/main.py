"""Entry point: `python -m engine.main --config config/collectors.yaml`.

Design decision — collectors are constructed here, from the registry, and
nowhere else: this is the one place that turns "collectors.yaml says
process_monitor is enabled" into an actual `ProcessMonitorCollector`
instance wired to the shared sink. Keeping that wiring in one function
(`build_collectors`) rather than scattered means the whole engine's topology
is visible by reading one file top to bottom.

Design decision — SIGTERM/SIGINT trigger the same graceful shutdown path:
under launchd (see config/com.aisoc.logcollector.plist) or a plain `kill`,
the process receives SIGTERM, not SIGINT. Handling both identically means
`launchctl stop` and Ctrl-C during development behave the same way —
`supervisor.stop()` gives every collector a chance to close subprocess
handles and flush the sink before exit, rather than losing whatever was
still in the in-memory queue.
"""

from __future__ import annotations

import argparse
import logging
import signal
import sys
import time
from pathlib import Path

from .base_collector import BaseCollector
from .collectors import REGISTRY
from .config import EngineConfig, load_config
from .models import EventType, NormalizedEvent, Severity
from .sink import CompositeSink, ConsoleSink, EventSink, QueuedJSONLSink
from .supervisor import CollectorSupervisor
from .timestamp_utils import utc_now_iso

logger = logging.getLogger("engine.main")


def build_sink(config: EngineConfig) -> EventSink:
    sinks: list[EventSink] = [
        QueuedJSONLSink(
            directory=config.sink.output_dir,
            base_filename=config.sink.base_filename,
            max_queue_size=config.sink.max_queue_size,
            max_bytes=config.sink.max_bytes,
            rotate_interval_seconds=config.sink.rotate_interval_seconds,
            backup_count=config.sink.backup_count,
        )
    ]
    if config.sink.console_mirror:
        sinks.append(ConsoleSink())
    return sinks[0] if len(sinks) == 1 else CompositeSink(sinks)


def build_collectors(config: EngineConfig, sink: EventSink) -> list[BaseCollector]:
    emit = sink.write
    collectors: list[BaseCollector] = []
    for collector_name, cls in REGISTRY.items():
        if not config.collector_enabled(collector_name):
            logger.info("collector %s disabled in config, skipping", collector_name)
            continue
        options = config.collector_options(collector_name)
        collectors.append(cls(options, emit, config.host_id))
    return collectors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AI-SOC macOS log collection engine")
    parser.add_argument(
        "--config",
        default=str(Path(__file__).resolve().parent.parent / "config" / "collectors.yaml"),
    )
    args = parser.parse_args(argv)

    config = load_config(args.config)
    logging.basicConfig(
        level=getattr(logging, config.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
    )

    sink = build_sink(config)
    collectors = build_collectors(config, sink)
    if not collectors:
        logger.error("no collectors enabled in %s — nothing to do", args.config)
        return 1

    def emit_error(event_type: EventType, data: dict, severity: Severity = Severity.MEDIUM) -> None:
        sink.write(
            NormalizedEvent(
                source="engine",
                event_type=event_type,
                timestamp_utc=utc_now_iso(),
                host_id=config.host_id,
                severity=severity,
                data=data,
            )
        )

    supervisor = CollectorSupervisor(collectors, emit_error)

    def handle_signal(signum, _frame) -> None:
        logger.info("received signal %s, shutting down", signal.Signals(signum).name)
        supervisor.stop()
        sink.close()
        sys.exit(0)

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    logger.info(
        "starting engine: host_id=%s collectors=%s",
        config.host_id,
        [c.name for c in collectors],
    )
    supervisor.start()

    health_interval = 60
    try:
        while True:
            time.sleep(health_interval)
            logger.info("health: %s", supervisor.health_report())
    except SystemExit:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
