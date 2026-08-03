from __future__ import annotations

import uuid

import pytest

from model_monitor.registry import ModelRegistry
from model_monitor.store import MetricsStore


@pytest.fixture
def registry(tmp_path) -> ModelRegistry:
    reg = ModelRegistry(tmp_path / f"registry-{uuid.uuid4().hex[:8]}.db")
    yield reg
    reg.close()


@pytest.fixture
def store(tmp_path) -> MetricsStore:
    s = MetricsStore(tmp_path / f"store-{uuid.uuid4().hex[:8]}.db")
    yield s
    s.close()
