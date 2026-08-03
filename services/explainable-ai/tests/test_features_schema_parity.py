"""Guards the one correctness constraint `explainable_ai/features.py`'s
own docstring calls out: this service's FEATURE_SCHEMA and
extract_event_features() output must match ai-engine's real copy
byte-for-byte, or SHAP/decision-path attributions would silently point
at the wrong feature name.

Test-only exception to the per-service isolation convention: imports
ai-engine's real features.py directly off disk via importlib, since this
is exactly the drift a normal test run should catch, not something to
reimplement a third time.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

from explainable_ai.features import FEATURE_SCHEMA, extract_event_features

_AI_ENGINE_FEATURES = (
    Path(__file__).resolve().parents[2] / "ai-engine" / "ai_engine" / "features.py"
)


def _load_ai_engine_features():
    spec = importlib.util.spec_from_file_location("_ai_engine_features_reference", _AI_ENGINE_FEATURES)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


pytestmark = pytest.mark.skipif(
    not _AI_ENGINE_FEATURES.exists(), reason="ai-engine service not present in this checkout"
)


def test_feature_schema_matches_ai_engine_exactly():
    reference = _load_ai_engine_features()
    assert FEATURE_SCHEMA == reference.FEATURE_SCHEMA


@pytest.mark.parametrize(
    "event",
    [
        {},
        {
            "source": "file", "severity": "high", "user": "root",
            "timestamp": "2026-08-01T03:00:00+00:00", "risk_score": 70, "description": "x" * 40,
            "mitre_mapping": [{"confidence": "high"}, {"confidence": "medium"}],
            "raw_log": '{"path": "/Users/x/Library/LaunchAgents/evil.plist"}',
            "process": {"exe": "/Users/x/Library/LaunchAgents/evil", "name": "evil", "cmdline": ["evil", "-x"]},
        },
        {
            "source": "network", "severity": "medium", "timestamp": "2026-08-01T14:30:00+00:00",
            "raw_log": '{"remote_address": "1.2.3.4:4444"}',
        },
        {
            "source": "process", "severity": "low", "process": {"name": "bash", "exe": "/tmp/.hidden/bash", "cmdline": ["bash", "-c", "id"]},
        },
    ],
)
def test_extract_event_features_matches_ai_engine_output(event):
    reference = _load_ai_engine_features()
    ours = extract_event_features(event)
    theirs = reference.extract_event_features(event)
    assert ours == theirs
