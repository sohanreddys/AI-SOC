from __future__ import annotations

import json

from threat_intel.config import ProviderConfig, RateLimitConfig
from threat_intel.providers.abuseipdb import AbuseIPDBProvider
from threat_intel.providers.alienvault_otx import AlienVaultOTXProvider
from threat_intel.providers.openphish import OpenPhishProvider
from threat_intel.providers.urlhaus import URLHausProvider
from threat_intel.providers.virustotal import VirusTotalProvider

from .conftest import domain, file_hash, ip, url
from .http_capture import CapturingHTTPServer

_FAST_RATE = RateLimitConfig(max_calls=1000, period_seconds=1.0)


def _json_responder(status: int, payload: dict):
    body = json.dumps(payload).encode()
    return lambda method, path, query, request_body: (status, body, "application/json")


# -- AbuseIPDB (GET with query params) --


async def test_abuseipdb_reports_unconfigured_without_api_key():
    provider = AbuseIPDBProvider(ProviderConfig(api_key=None, rate_limit=_FAST_RATE))
    verdict = await provider.lookup(ip())
    assert verdict.error == "not configured"
    assert verdict.malicious is None


async def test_abuseipdb_parses_real_response_as_malicious():
    server = CapturingHTTPServer(_json_responder(200, {
        "data": {"abuseConfidenceScore": 80, "totalReports": 42, "countryCode": "CN"}
    }))
    server.start()
    try:
        provider = AbuseIPDBProvider(ProviderConfig(api_key="fake-key", rate_limit=_FAST_RATE, base_url=f"{server.url}/api/v2"))
        verdict = await provider.lookup(ip("5.6.7.8"))
        assert verdict.malicious is True
        assert verdict.score == 80.0
        assert "42" in verdict.detail
        assert server.requests[0]["query"]["ipAddress"] == "5.6.7.8"
        assert server.requests[0]["headers"]["Key"] == "fake-key"
    finally:
        server.stop()


async def test_abuseipdb_below_threshold_is_not_malicious():
    server = CapturingHTTPServer(_json_responder(200, {"data": {"abuseConfidenceScore": 5, "totalReports": 1}}))
    server.start()
    try:
        provider = AbuseIPDBProvider(ProviderConfig(api_key="k", rate_limit=_FAST_RATE, base_url=f"{server.url}/api/v2"))
        verdict = await provider.lookup(ip())
        assert verdict.malicious is False
    finally:
        server.stop()


async def test_abuseipdb_rejects_unsupported_indicator_type():
    provider = AbuseIPDBProvider(ProviderConfig(api_key="k", rate_limit=_FAST_RATE))
    verdict = await provider.lookup(domain())
    assert verdict.error == "unsupported indicator type"


# -- VirusTotal (GET with path-based indicator) --


async def test_virustotal_computes_score_from_vendor_stats():
    server = CapturingHTTPServer(_json_responder(200, {
        "data": {"attributes": {"last_analysis_stats": {"malicious": 10, "harmless": 70, "undetected": 20}}}
    }))
    server.start()
    try:
        provider = VirusTotalProvider(ProviderConfig(api_key="k", rate_limit=_FAST_RATE, base_url=server.url))
        verdict = await provider.lookup(ip("9.9.9.9"))
        assert verdict.malicious is True
        assert verdict.score == 10.0  # 10/100 engines
        assert server.requests[0]["path"] == "/ip_addresses/9.9.9.9"
        assert server.requests[0]["headers"]["x-apikey"] == "k"
    finally:
        server.stop()


async def test_virustotal_404_means_no_record_not_an_error():
    server = CapturingHTTPServer(lambda m, p, q, b: (404, b"{}", "application/json"))
    server.start()
    try:
        provider = VirusTotalProvider(ProviderConfig(api_key="k", rate_limit=_FAST_RATE, base_url=server.url))
        verdict = await provider.lookup(ip())
        assert verdict.malicious is False
        assert verdict.error is None
    finally:
        server.stop()


async def test_virustotal_domain_and_hash_paths():
    server = CapturingHTTPServer(_json_responder(200, {"data": {"attributes": {"last_analysis_stats": {}}}}))
    server.start()
    try:
        provider = VirusTotalProvider(ProviderConfig(api_key="k", rate_limit=_FAST_RATE, base_url=server.url))
        await provider.lookup(domain("bad.example.com"))
        await provider.lookup(file_hash("a" * 64))
        assert server.requests[0]["path"] == "/domains/bad.example.com"
        assert server.requests[1]["path"] == "/files/" + "a" * 64
    finally:
        server.stop()


async def test_virustotal_url_uses_base64_url_id():
    server = CapturingHTTPServer(_json_responder(200, {"data": {"attributes": {"last_analysis_stats": {}}}}))
    server.start()
    try:
        provider = VirusTotalProvider(ProviderConfig(api_key="k", rate_limit=_FAST_RATE, base_url=server.url))
        await provider.lookup(url("http://evil.example.com/x"))
        assert server.requests[0]["path"].startswith("/urls/")
        assert "evil.example.com" not in server.requests[0]["path"]  # base64-encoded, not plaintext
    finally:
        server.stop()


async def test_virustotal_reports_unconfigured_without_key():
    provider = VirusTotalProvider(ProviderConfig(api_key=None, rate_limit=_FAST_RATE))
    verdict = await provider.lookup(ip())
    assert verdict.error == "not configured"


# -- AlienVault OTX --


async def test_otx_scores_by_pulse_count():
    server = CapturingHTTPServer(_json_responder(200, {"pulse_info": {"count": 4}}))
    server.start()
    try:
        provider = AlienVaultOTXProvider(ProviderConfig(api_key="k", rate_limit=_FAST_RATE, base_url=server.url))
        verdict = await provider.lookup(ip("1.1.1.1"))
        assert verdict.malicious is True
        assert verdict.score == 40.0  # 4 pulses * 10
        assert server.requests[0]["path"] == "/indicators/IPv4/1.1.1.1/general"
        assert server.requests[0]["headers"]["X-OTX-API-KEY"] == "k"
    finally:
        server.stop()


async def test_otx_zero_pulses_is_not_malicious():
    server = CapturingHTTPServer(_json_responder(200, {"pulse_info": {"count": 0}}))
    server.start()
    try:
        provider = AlienVaultOTXProvider(ProviderConfig(api_key="k", rate_limit=_FAST_RATE, base_url=server.url))
        verdict = await provider.lookup(ip())
        assert verdict.malicious is False
        assert verdict.score == 0.0
    finally:
        server.stop()


async def test_otx_score_caps_at_100():
    server = CapturingHTTPServer(_json_responder(200, {"pulse_info": {"count": 50}}))
    server.start()
    try:
        provider = AlienVaultOTXProvider(ProviderConfig(api_key="k", rate_limit=_FAST_RATE, base_url=server.url))
        verdict = await provider.lookup(ip())
        assert verdict.score == 100.0
    finally:
        server.stop()


async def test_otx_url_indicator_is_percent_encoded_in_path():
    server = CapturingHTTPServer(_json_responder(200, {"pulse_info": {"count": 0}}))
    server.start()
    try:
        provider = AlienVaultOTXProvider(ProviderConfig(api_key="k", rate_limit=_FAST_RATE, base_url=server.url))
        await provider.lookup(url("http://evil.example.com/a?b=c"))
        assert server.requests[0]["path"].startswith("/indicators/url/")
        assert "%2F" in server.requests[0]["path"] or "%3F" in server.requests[0]["path"]
    finally:
        server.stop()


# -- URLHaus (POST form; abuse.ch requires a free Auth-Key, verified live) --


async def test_urlhaus_reports_unconfigured_without_auth_key():
    provider = URLHausProvider(ProviderConfig(api_key=None, rate_limit=_FAST_RATE))
    assert provider.configured is False
    verdict = await provider.lookup(url())
    assert verdict.error == "not configured"


async def test_urlhaus_confirmed_hit_scores_100():
    server = CapturingHTTPServer(_json_responder(200, {
        "query_status": "ok", "threat": "malware_download", "url_status": "online"
    }))
    server.start()
    try:
        provider = URLHausProvider(ProviderConfig(api_key="fake-key", rate_limit=_FAST_RATE, base_url=server.url))
        verdict = await provider.lookup(url("http://bad.example.com/x"))
        assert verdict.malicious is True
        assert verdict.score == 100.0
        assert "malware_download" in verdict.detail
        assert server.requests[0]["method"] == "POST"
        assert server.requests[0]["path"] == "/url/"
        assert server.requests[0]["headers"]["Auth-Key"] == "fake-key"
    finally:
        server.stop()


async def test_urlhaus_no_results_is_not_malicious():
    server = CapturingHTTPServer(_json_responder(200, {"query_status": "no_results"}))
    server.start()
    try:
        provider = URLHausProvider(ProviderConfig(api_key="fake-key", rate_limit=_FAST_RATE, base_url=server.url))
        verdict = await provider.lookup(url())
        assert verdict.malicious is False
        assert verdict.score == 0.0
    finally:
        server.stop()


async def test_urlhaus_hash_lookup_picks_correct_field_by_length():
    server = CapturingHTTPServer(_json_responder(200, {"query_status": "no_results"}))
    server.start()
    try:
        provider = URLHausProvider(ProviderConfig(api_key="fake-key", rate_limit=_FAST_RATE, base_url=server.url))
        await provider.lookup(file_hash("a" * 64))  # sha256 length
        await provider.lookup(file_hash("b" * 32))  # md5 length
        assert b"sha256_hash" in server.requests[0]["body"]
        assert b"md5_hash" in server.requests[1]["body"]
        assert server.requests[0]["path"] == "/payload/"
    finally:
        server.stop()


async def test_urlhaus_sha1_hash_is_honestly_unsupported_not_silently_misrouted():
    # Regression guard for docs/ENTERPRISE_SECURITY_REVIEW.md §7: URLHaus's
    # /payload/ endpoint only accepts md5_hash or sha256_hash -- a 40-char
    # SHA1 value used to fall through to "md5_hash" (anything not exactly
    # 64 chars), which URLHaus can never match against a real MD5 record.
    # Every SHA1 lookup silently got a false "not found" instead of an
    # honest "this provider doesn't support SHA1."
    server = CapturingHTTPServer(_json_responder(200, {"query_status": "no_results"}))
    server.start()
    try:
        provider = URLHausProvider(ProviderConfig(api_key="fake-key", rate_limit=_FAST_RATE, base_url=server.url))
        verdict = await provider.lookup(file_hash("c" * 40))  # sha1 length

        assert len(server.requests) == 0, "an unsupported hash length must never reach the network"
        assert verdict.error == "unsupported hash length"
        assert verdict.score is None
        assert verdict.malicious is None
    finally:
        server.stop()


# -- OpenPhish (pull-based feed) --


async def test_openphish_refreshes_feed_and_matches_membership():
    feed_text = "http://phish1.example.com/\nhttp://phish2.example.com/\n"

    def responder(method, path, query, body):
        return 200, feed_text.encode(), "text/plain"

    server = CapturingHTTPServer(responder)
    server.start()
    try:
        provider = OpenPhishProvider(ProviderConfig(base_url=f"{server.url}/feed.txt"), refresh_seconds=3600)
        hit = await provider.lookup(url("http://phish1.example.com/"))
        miss = await provider.lookup(url("http://not-in-feed.example.com/"))
        assert hit.malicious is True
        assert hit.score == 100.0
        assert miss.malicious is False
        assert provider.feed_size == 2
    finally:
        server.stop()


async def test_openphish_does_not_refetch_within_refresh_window():
    call_count = 0

    def responder(method, path, query, body):
        nonlocal call_count
        call_count += 1
        return 200, b"http://x.example.com/\n", "text/plain"

    server = CapturingHTTPServer(responder)
    server.start()
    try:
        provider = OpenPhishProvider(ProviderConfig(base_url=f"{server.url}/feed.txt"), refresh_seconds=3600)
        await provider.lookup(url("http://a.example.com/"))
        await provider.lookup(url("http://b.example.com/"))
        await provider.lookup(url("http://c.example.com/"))
        assert call_count == 1  # only the first lookup triggered a real fetch
    finally:
        server.stop()


async def test_openphish_keeps_serving_stale_feed_on_refresh_failure():
    def responder(method, path, query, body):
        return 500, b"error", "text/plain"

    server = CapturingHTTPServer(responder)
    server.start()
    try:
        provider = OpenPhishProvider(ProviderConfig(base_url=f"{server.url}/feed.txt"), refresh_seconds=0.05)
        # Seed the feed manually, then let a refresh attempt fail.
        provider._feed = frozenset({"http://known-bad.example.com/"})
        import time as _time
        provider._last_refresh = _time.monotonic() - 1  # force staleness
        result = await provider.lookup(url("http://known-bad.example.com/"))
        assert result.malicious is True  # stale feed still answered correctly despite failed refresh
    finally:
        server.stop()
