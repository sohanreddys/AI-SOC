# One env-var-driven config object per backend technology, plus a
# per-domain "which backend" selector — the same "everything from
# environment variables, sensible zero-config defaults" convention as
# every other phase. SQLite is the default for every SQL-shaped domain
# (raw logs, parsed logs, alerts, summaries, threat intel) because it
# needs no running service — a fresh checkout of this project works with
# zero setup. Embeddings always go to the vector store; there's no SQL
# fallback for that domain (see README's "why embeddings aren't
# duplicated into SQL" section).

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _repo_root() -> Path:
    # Safe against shallower layouts than a full repo checkout -- falls
    # back to cwd instead of raising IndexError if .parents[3] doesn't
    # exist (found by the same bug crashing several sibling services when
    # containerized; fixed here too for the same latent-bug reason).
    parents = Path(__file__).resolve().parents
    return parents[3] if len(parents) > 3 else Path.cwd()


@dataclass(frozen=True, slots=True)
class SQLiteConfig:
    path: Path


@dataclass(frozen=True, slots=True)
class PostgresConfig:
    dsn: str


@dataclass(frozen=True, slots=True)
class MongoConfig:
    uri: str
    database: str = "aisoc"


@dataclass(frozen=True, slots=True)
class ElasticsearchConfig:
    hosts: tuple[str, ...] = ("http://localhost:9200",)


@dataclass(frozen=True, slots=True)
class VectorConfig:
    persist_directory: Path = Path("./chroma_data")


@dataclass(frozen=True, slots=True)
class StorageConfig:
    sqlite: SQLiteConfig
    postgres: PostgresConfig
    mongo: MongoConfig
    elasticsearch: ElasticsearchConfig
    vector: VectorConfig
    # Per-domain backend selection. "sqlite" is the zero-config default for
    # every SQL-shaped domain; embeddings has no key here because it only
    # ever lives in the vector store.
    raw_logs_backend: str = "sqlite"  # sqlite | postgres | elasticsearch
    parsed_logs_backend: str = "sqlite"  # sqlite | postgres | elasticsearch
    alerts_backend: str = "sqlite"  # sqlite | postgres | mongodb
    summaries_backend: str = "sqlite"  # sqlite | postgres | mongodb
    threat_intel_backend: str = "sqlite"  # sqlite | postgres | mongodb


def load_config() -> StorageConfig:
    # `or`, not `.get(KEY, default)` -- the default argument is evaluated
    # eagerly even when the key is present.
    data_dir = Path(os.environ.get("AISOC_STORAGE_DIR") or _repo_root() / "storage_data").expanduser()
    return StorageConfig(
        sqlite=SQLiteConfig(path=Path(os.environ.get("AISOC_SQLITE_PATH", data_dir / "aisoc.db"))),
        postgres=PostgresConfig(
            dsn=os.environ.get("AISOC_POSTGRES_DSN", "postgresql://localhost:5432/aisoc")
        ),
        mongo=MongoConfig(
            uri=os.environ.get("AISOC_MONGO_URI", "mongodb://localhost:27017"),
            database=os.environ.get("AISOC_MONGO_DB", "aisoc"),
        ),
        elasticsearch=ElasticsearchConfig(
            hosts=tuple(os.environ.get("AISOC_ELASTICSEARCH_HOSTS", "http://localhost:9200").split(","))
        ),
        vector=VectorConfig(
            persist_directory=Path(os.environ.get("AISOC_VECTOR_DIR", data_dir / "chroma"))
        ),
        raw_logs_backend=os.environ.get("AISOC_RAW_LOGS_BACKEND", "sqlite"),
        parsed_logs_backend=os.environ.get("AISOC_PARSED_LOGS_BACKEND", "sqlite"),
        alerts_backend=os.environ.get("AISOC_ALERTS_BACKEND", "sqlite"),
        summaries_backend=os.environ.get("AISOC_SUMMARIES_BACKEND", "sqlite"),
        threat_intel_backend=os.environ.get("AISOC_THREAT_INTEL_BACKEND", "sqlite"),
    )
