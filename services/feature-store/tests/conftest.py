from __future__ import annotations

import tempfile
import uuid
from pathlib import Path

import pytest

from feature_store import extractors
from feature_store.config import OfflineStoreSettings, RedisSettings
from feature_store.offline_store import OfflineFeatureStore
from feature_store.online_store import OnlineFeatureStore

REDIS_HOST = "localhost"
REDIS_PORT = 6379


@pytest.fixture(scope="session", autouse=True)
def _load_extractors():
    """Every extractor module registers its FeatureDefinitions at
    import time -- load once per test session, matching this project's
    established "registry populated by import side effect" convention
    (see registry.py's own docstring)."""
    extractors.load_all()


@pytest.fixture
def redis_settings() -> RedisSettings:
    # A fresh logical DB per test run avoids cross-test key collisions
    # without needing FLUSHDB (which would be a shared, order-sensitive
    # side effect across parallel test runs against the same broker).
    return RedisSettings(host=REDIS_HOST, port=REDIS_PORT, db=15)


@pytest.fixture
def online_store(redis_settings) -> OnlineFeatureStore:
    store = OnlineFeatureStore(redis_settings)
    yield store
    store._client.flushdb()


@pytest.fixture
def offline_settings(tmp_path) -> OfflineStoreSettings:
    return OfflineStoreSettings(sqlite_path=tmp_path / f"features-{uuid.uuid4().hex[:8]}.db")


@pytest.fixture
def offline_store(offline_settings) -> OfflineFeatureStore:
    store = OfflineFeatureStore(offline_settings)
    yield store
    store.close()
