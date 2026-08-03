"""Kafka client settings from environment -- same "env var overrides,
sane local-dev default" convention every other service in this project
follows (see e.g. `endpoint-telemetry-framework/etf/config.py`'s
`AISOC_HOST_ID`).
"""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class KafkaSettings:
    bootstrap_servers: str = "localhost:9092"
    #: Overrides every TopicSpec's replication_factor at creation time.
    #: Production clusters should run topics.py's real values (3) for
    #: durability; a single-broker local/CI Kafka can't satisfy RF=3 at
    #: all (Kafka will refuse to create the topic), so this defaults to
    #: 1 there and is meant to be set to match the real cluster size in
    #: any multi-broker deployment.
    replication_factor_override: int | None = 1
    security_protocol: str = "PLAINTEXT"
    sasl_mechanism: str | None = None
    sasl_username: str | None = None
    sasl_password: str | None = None
    #: Consumer/producer client id prefix -- shows up in broker-side
    #: connection logs and Kafka's own metrics, same purpose
    #: `host_id`/`AISOC_HOST_ID` serves for per-host telemetry elsewhere.
    client_id_prefix: str = "aisoc"

    def to_common_config(self) -> dict[str, str]:
        """Shared librdkafka config keys every producer/consumer needs.
        Stage-specific keys (group.id, enable.idempotence, transactional
        settings) are layered on top by producer.py/consumer.py -- this
        is deliberately just the connection/auth surface, not the whole
        client config, so those two modules stay the single source of
        truth for their own reliability semantics.
        """
        cfg: dict[str, str] = {
            "bootstrap.servers": self.bootstrap_servers,
            "security.protocol": self.security_protocol,
        }
        if self.sasl_mechanism:
            cfg["sasl.mechanism"] = self.sasl_mechanism
            cfg["sasl.username"] = self.sasl_username or ""
            cfg["sasl.password"] = self.sasl_password or ""
        return cfg


def load_settings() -> KafkaSettings:
    replication_raw = os.environ.get("AISOC_KAFKA_REPLICATION_FACTOR")
    return KafkaSettings(
        bootstrap_servers=os.environ.get("AISOC_KAFKA_BOOTSTRAP_SERVERS", KafkaSettings.bootstrap_servers),
        replication_factor_override=int(replication_raw) if replication_raw else KafkaSettings.replication_factor_override,
        security_protocol=os.environ.get("AISOC_KAFKA_SECURITY_PROTOCOL", KafkaSettings.security_protocol),
        sasl_mechanism=os.environ.get("AISOC_KAFKA_SASL_MECHANISM"),
        sasl_username=os.environ.get("AISOC_KAFKA_SASL_USERNAME"),
        sasl_password=os.environ.get("AISOC_KAFKA_SASL_PASSWORD"),
        client_id_prefix=os.environ.get("AISOC_KAFKA_CLIENT_ID_PREFIX", KafkaSettings.client_id_prefix),
    )
