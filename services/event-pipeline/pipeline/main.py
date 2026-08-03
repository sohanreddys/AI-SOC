# Wires 5 producers (one per Phase 2-6 output file) and 4 consumers
# (websocket broadcast, durable archive, rolling metrics, high-severity
# alerting) onto one EventBus, then hands everything to the Supervisor.
# Each producer/consumer's own docstring explains its individual role;
# this module's only job is composition.

from __future__ import annotations

import asyncio
import logging

from .bus import EventBus
from .config import PipelineConfig, load_config
from .consumers.alert_notifier import AlertNotifier
from .consumers.archive_sink import ArchiveSink
from .consumers.base import BaseConsumer
from .consumers.metrics_aggregator import MetricsAggregator
from .consumers.websocket_broadcaster import WebSocketBroadcaster
from .producers.file_watch_producer import FileWatchProducer
from .supervisor import Supervisor

logger = logging.getLogger(__name__)


def build_supervisor(config: PipelineConfig) -> tuple[Supervisor, EventBus]:
    bus = EventBus()
    supervisor = Supervisor(config.restart_backoff_seconds, config.restart_backoff_max_seconds)

    for spec in config.sources:
        producer = FileWatchProducer(spec)
        supervisor.add(f"producer:{producer.name}", lambda p=producer: p.run(bus))

    consumers: list[BaseConsumer] = [
        WebSocketBroadcaster(config.ws_host, config.ws_port),
        ArchiveSink(config.archive_path, config.archive_flush_batch, config.archive_flush_interval_seconds),
        MetricsAggregator(config.metrics_interval_seconds),
        AlertNotifier(config.alert_severity_threshold),
    ]
    for consumer in consumers:
        queue = bus.subscribe(consumer.name, maxsize=consumer.queue_maxsize, drop_policy=consumer.drop_policy)
        supervisor.add(f"consumer:{consumer.name}", lambda c=consumer, q=queue: c.run(q))

    return supervisor, bus


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    config = load_config()
    logger.info("event pipeline starting — sources=%s", [s.name for s in config.sources])
    supervisor, _bus = build_supervisor(config)
    await supervisor.run()


if __name__ == "__main__":
    asyncio.run(main())
