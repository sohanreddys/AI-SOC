from __future__ import annotations

import pytest

from feature_store.models import EntityType, FeatureValue, WindowSpec


def test_window_spec_rejects_non_positive_seconds():
    with pytest.raises(ValueError):
        WindowSpec("bad", 0)
    with pytest.raises(ValueError):
        WindowSpec("bad", -5)


def test_feature_value_redis_key_format():
    fv = FeatureValue(
        entity_type=EntityType.HOST, entity_id="h1", feature_name="process.exec_count",
        feature_version=2, window_name="1h", value=3.0, event_count=3,
    )
    assert fv.redis_key() == "fs:host:h1:process.exec_count:v2:1h"
