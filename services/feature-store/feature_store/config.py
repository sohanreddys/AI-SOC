"""Env-driven settings -- same "everything from environment variables,
zero-config SQLite default" convention as `storage-layer/storage/
config.py` and every other service in this project.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _repo_root() -> Path:
    parents = Path(__file__).resolve().parents
    return parents[3] if len(parents) > 3 else Path.cwd()


@dataclass(frozen=True, slots=True)
class RedisSettings:
    host: str = "localhost"
    port: int = 6379
    db: int = 0
    #: None means "no expiry" -- callers (pipeline.py) pass an explicit
    #: TTL per write instead; this is only the fallback when they don't.
    default_ttl_seconds: int | None = None


@dataclass(frozen=True, slots=True)
class OfflineStoreSettings:
    #: Empty string -> SQLite (zero-config default). A real Postgres DSN
    #: (postgresql://...) switches backends -- see offline_store.py's
    #: factory.
    postgres_dsn: str = ""
    sqlite_path: Path = Path()  # resolved in load_settings() against repo root


@dataclass(frozen=True, slots=True)
class FeatureStoreSettings:
    redis: RedisSettings
    offline: OfflineStoreSettings


def load_settings() -> FeatureStoreSettings:
    default_sqlite_path = _repo_root() / "logs" / "feature_store" / "features.db"
    return FeatureStoreSettings(
        redis=RedisSettings(
            host=os.environ.get("AISOC_REDIS_HOST", "localhost"),
            port=int(os.environ.get("AISOC_REDIS_PORT", "6379")),
            db=int(os.environ.get("AISOC_FEATURE_STORE_REDIS_DB", "0")),
        ),
        offline=OfflineStoreSettings(
            postgres_dsn=os.environ.get("AISOC_FEATURE_STORE_POSTGRES_DSN", ""),
            sqlite_path=Path(os.environ.get("AISOC_FEATURE_STORE_SQLITE_PATH", str(default_sqlite_path))),
        ),
    )
