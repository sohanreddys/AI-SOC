from __future__ import annotations

import json

from threat_intel.config import ProviderConfig, RateLimitConfig
from threat_intel.providers.alienvault_otx import AlienVaultOTXProvider

from .conftest import ip
from .http_capture import CapturingHTTPServer

_FAST_RATE = RateLimitConfig(max_calls=1000, period_seconds=1.0)


def _json_responder(status: int, payload: dict):
    body = json.dumps(payload).encode()
    return lambda method, path, query, request_body: (status, body, "application/json")


async def test_get_context_extracts_adversary_and_attack_ids():
    payload = {
        "pulse_info": {
            "count": 2,
            "pulses": [
                {"adversary": "APT28", "attack_ids": [{"id": "T1566", "name": "Phishing"}]},
                {"adversary": "", "attack_ids": []},
            ],
        }
    }
    server = CapturingHTTPServer(_json_responder(200, payload))
    server.start()
    try:
        provider = AlienVaultOTXProvider(ProviderConfig(api_key="k", rate_limit=_FAST_RATE, base_url=server.url))
        ctx = await provider.get_context(ip("1.1.1.1"))
        assert ctx is not None
        assert ctx.threat_actors[0].name == "APT28"
        assert ctx.attack_patterns[0].technique_id == "T1566"
    finally:
        server.stop()


async def test_get_context_no_pulses_returns_none():
    server = CapturingHTTPServer(_json_responder(200, {"pulse_info": {"count": 0, "pulses": []}}))
    server.start()
    try:
        provider = AlienVaultOTXProvider(ProviderConfig(api_key="k", rate_limit=_FAST_RATE, base_url=server.url))
        assert await provider.get_context(ip()) is None
    finally:
        server.stop()


async def test_get_context_unconfigured_returns_none():
    provider = AlienVaultOTXProvider(ProviderConfig(api_key=None, rate_limit=_FAST_RATE))
    assert await provider.get_context(ip()) is None


async def test_lookup_still_works_correctly_after_fetch_refactor():
    # Regression guard: get_context() was added by extracting a shared
    # _fetch() helper out of lookup() -- confirms lookup()'s own
    # behavior (already covered in test_providers.py) wasn't disturbed.
    server = CapturingHTTPServer(_json_responder(200, {"pulse_info": {"count": 3, "pulses": []}}))
    server.start()
    try:
        provider = AlienVaultOTXProvider(ProviderConfig(api_key="k", rate_limit=_FAST_RATE, base_url=server.url))
        verdict = await provider.lookup(ip())
        assert verdict.malicious is True
        assert verdict.score == 30.0
    finally:
        server.stop()
