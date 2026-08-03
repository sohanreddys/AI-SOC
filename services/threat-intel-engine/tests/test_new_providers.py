from __future__ import annotations

import json

from threat_intel.config import ProviderConfig, RateLimitConfig
from threat_intel.providers.misp import MISPProvider
from threat_intel.providers.opencti import OpenCTIProvider
from threat_intel.providers.taxii import TaxiiConfig, TaxiiProvider

from .conftest import domain, file_hash, ip
from .http_capture import CapturingHTTPServer

_FAST_RATE = RateLimitConfig(max_calls=1000, period_seconds=1.0)


def _json_responder(status: int, payload: dict):
    body = json.dumps(payload).encode()
    return lambda method, path, query, request_body: (status, body, "application/json")


# -- MISP --


async def test_misp_reports_unconfigured_without_api_key():
    provider = MISPProvider(ProviderConfig(api_key=None, rate_limit=_FAST_RATE))
    verdict = await provider.lookup(ip())
    assert verdict.error == "not configured"


async def test_misp_hit_scores_by_threat_level():
    payload = {
        "response": {
            "Attribute": [
                {
                    "type": "ip-dst", "value": "1.2.3.4", "to_ids": True,
                    "Event": {
                        "threat_level_id": "1",
                        "Tag": [
                            {"name": 'misp-galaxy:mitre-attack-pattern="Spearphishing Attachment - T1566.001"'},
                            {"name": 'misp-galaxy:threat-actor="APT28"'},
                        ],
                    },
                }
            ]
        }
    }
    server = CapturingHTTPServer(_json_responder(200, payload))
    server.start()
    try:
        provider = MISPProvider(ProviderConfig(api_key="test-key", rate_limit=_FAST_RATE, base_url=server.url))
        verdict = await provider.lookup(ip("1.2.3.4"))
        assert verdict.malicious is True
        assert verdict.score == 90.0
        assert "IDS-flagged" in verdict.detail
        assert server.requests[0]["method"] == "POST"
        assert server.requests[0]["headers"]["Authorization"] == "test-key"
        body = json.loads(server.requests[0]["body"])
        assert body["value"] == "1.2.3.4"
        assert body["includeContext"] == 1
    finally:
        server.stop()


async def test_misp_no_results_is_not_malicious():
    server = CapturingHTTPServer(_json_responder(200, {"response": {"Attribute": []}}))
    server.start()
    try:
        provider = MISPProvider(ProviderConfig(api_key="k", rate_limit=_FAST_RATE, base_url=server.url))
        verdict = await provider.lookup(ip())
        assert verdict.malicious is False
        assert verdict.score == 0.0
    finally:
        server.stop()


async def test_misp_get_context_extracts_actor_and_attack_pattern():
    payload = {
        "response": {
            "Attribute": [
                {
                    "type": "ip-dst", "value": "1.2.3.4", "to_ids": True,
                    "Event": {
                        "threat_level_id": "1",
                        "Tag": [
                            {"name": 'misp-galaxy:mitre-attack-pattern="Spearphishing Attachment - T1566.001"'},
                            {"name": 'misp-galaxy:threat-actor="APT28"'},
                        ],
                    },
                }
            ]
        }
    }
    server = CapturingHTTPServer(_json_responder(200, payload))
    server.start()
    try:
        provider = MISPProvider(ProviderConfig(api_key="k", rate_limit=_FAST_RATE, base_url=server.url))
        ctx = await provider.get_context(ip("1.2.3.4"))
        assert ctx is not None
        assert ctx.threat_actors[0].name == "APT28"
        assert ctx.attack_patterns[0].technique_id == "T1566.001"
    finally:
        server.stop()


async def test_misp_get_context_returns_none_when_no_hits():
    server = CapturingHTTPServer(_json_responder(200, {"response": {"Attribute": []}}))
    server.start()
    try:
        provider = MISPProvider(ProviderConfig(api_key="k", rate_limit=_FAST_RATE, base_url=server.url))
        assert await provider.get_context(ip()) is None
    finally:
        server.stop()


async def test_misp_hash_type_selection_by_length():
    server = CapturingHTTPServer(_json_responder(200, {"response": {"Attribute": []}}))
    server.start()
    try:
        provider = MISPProvider(ProviderConfig(api_key="k", rate_limit=_FAST_RATE, base_url=server.url))
        await provider.lookup(file_hash("a" * 32))
        await provider.lookup(file_hash("b" * 40))
        await provider.lookup(file_hash("c" * 64))
        types = [json.loads(r["body"])["type"] for r in server.requests]
        assert types == [["md5"], ["sha1"], ["sha256"]]
    finally:
        server.stop()


async def test_misp_unsupported_hash_length_never_reaches_network():
    server = CapturingHTTPServer(_json_responder(200, {"response": {"Attribute": []}}))
    server.start()
    try:
        provider = MISPProvider(ProviderConfig(api_key="k", rate_limit=_FAST_RATE, base_url=server.url))
        verdict = await provider.lookup(file_hash("d" * 20))
        assert len(server.requests) == 0
        assert verdict.error == "unsupported hash length"
    finally:
        server.stop()


# -- OpenCTI --


async def test_opencti_reports_unconfigured_without_token():
    provider = OpenCTIProvider(ProviderConfig(api_key=None, rate_limit=_FAST_RATE))
    verdict = await provider.lookup(ip())
    assert verdict.error == "not configured"


async def test_opencti_uses_native_score():
    payload = {"data": {"stixCyberObservables": {"edges": [{"node": {"id": "o1", "x_opencti_score": 75, "stixCoreRelationships": {"edges": []}}}]}}}
    server = CapturingHTTPServer(_json_responder(200, payload))
    server.start()
    try:
        provider = OpenCTIProvider(ProviderConfig(api_key="tok", rate_limit=_FAST_RATE, base_url=server.url))
        verdict = await provider.lookup(ip("1.2.3.4"))
        assert verdict.malicious is True
        assert verdict.score == 75.0
        assert server.requests[0]["headers"]["Authorization"] == "Bearer tok"
        body = json.loads(server.requests[0]["body"])
        assert body["variables"]["search"] == "1.2.3.4"
    finally:
        server.stop()


async def test_opencti_no_observables_is_not_malicious():
    payload = {"data": {"stixCyberObservables": {"edges": []}}}
    server = CapturingHTTPServer(_json_responder(200, payload))
    server.start()
    try:
        provider = OpenCTIProvider(ProviderConfig(api_key="tok", rate_limit=_FAST_RATE, base_url=server.url))
        verdict = await provider.lookup(ip())
        assert verdict.malicious is False
    finally:
        server.stop()


async def test_opencti_graphql_errors_are_reported_honestly():
    payload = {"errors": [{"message": "bad query"}]}
    server = CapturingHTTPServer(_json_responder(200, payload))
    server.start()
    try:
        provider = OpenCTIProvider(ProviderConfig(api_key="tok", rate_limit=_FAST_RATE, base_url=server.url))
        verdict = await provider.lookup(ip())
        assert verdict.error == "graphql error"
        assert verdict.malicious is None  # not a false "clean" verdict
    finally:
        server.stop()


async def test_opencti_get_context_extracts_intrusion_set_and_attack_pattern():
    payload = {
        "data": {
            "stixCyberObservables": {
                "edges": [
                    {
                        "node": {
                            "id": "o1", "x_opencti_score": 80,
                            "stixCoreRelationships": {
                                "edges": [
                                    {"node": {"to": {"__typename": "IntrusionSet", "name": "APT28", "aliases": [], "confidence": 70}}},
                                    {"node": {"to": {"__typename": "AttackPattern", "name": "Phishing", "x_mitre_id": "T1566", "killChainPhases": {"edges": []}}}},
                                ]
                            },
                        }
                    }
                ]
            }
        }
    }
    server = CapturingHTTPServer(_json_responder(200, payload))
    server.start()
    try:
        provider = OpenCTIProvider(ProviderConfig(api_key="tok", rate_limit=_FAST_RATE, base_url=server.url))
        ctx = await provider.get_context(ip())
        assert ctx.threat_actors[0].name == "APT28"
        assert ctx.attack_patterns[0].technique_id == "T1566"
        assert ctx.native_confidence == 70.0
    finally:
        server.stop()


# -- TAXII --


def _taxii_handler(indicator_obj, actor_obj, rel_obj, port_holder):
    def responder(method, path, query, request_body):
        if path == "/taxii2/":
            body = json.dumps({"title": "t", "api_roots": [f"http://127.0.0.1:{port_holder['port']}/api1/"]}).encode()
            return 200, body, "application/taxii+json;version=2.1"
        if path == "/api1/collections/":
            body = json.dumps({"collections": [{"id": "col1", "title": "c", "can_read": True}]}).encode()
            return 200, body, "application/taxii+json;version=2.1"
        if path == "/api1/collections/col1/objects/":
            body = json.dumps({"objects": [indicator_obj, actor_obj, rel_obj]}).encode()
            return 200, body, "application/taxii+json;version=2.1"
        return 404, b"{}", "application/json"

    return responder


async def test_taxii_discovers_and_indexes_indicators():
    indicator_obj = {
        "type": "indicator", "id": "indicator--a", "pattern": "[ipv4-addr:value = '1.2.3.4']",
        "confidence": 85, "created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-01T00:00:00.000Z",
    }
    actor_obj = {"type": "threat-actor", "id": "threat-actor--b", "name": "APT28"}
    rel_obj = {"type": "relationship", "id": "relationship--c", "source_ref": "indicator--a", "target_ref": "threat-actor--b"}

    port_holder = {"port": None}
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import threading

    responder = _taxii_handler(indicator_obj, actor_obj, rel_obj, port_holder)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            status, body, content_type = responder("GET", self.path.split("?")[0], {}, b"")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port_holder["port"] = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        config = TaxiiConfig(discovery_url=f"http://127.0.0.1:{port_holder['port']}/taxii2/", refresh_seconds=3600)
        provider = TaxiiProvider(config)

        hit = await provider.lookup(ip("1.2.3.4"))
        assert hit.malicious is True
        assert hit.score == 100.0

        miss = await provider.lookup(ip("9.9.9.9"))
        assert miss.malicious is False

        ctx = await provider.get_context(ip("1.2.3.4"))
        assert ctx.threat_actors[0].name == "APT28"
        assert ctx.native_confidence == 85

        assert provider.indexed_indicator_count == 1
    finally:
        server.shutdown()


async def test_taxii_not_configured_without_urls():
    provider = TaxiiProvider(TaxiiConfig())
    verdict = await provider.lookup(ip())
    assert verdict.error == "not configured"


async def test_taxii_direct_collection_url_skips_discovery():
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import threading

    calls = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append(self.path)
            body = json.dumps({"objects": []}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/taxii+json;version=2.1")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        config = TaxiiConfig(collection_url=f"http://127.0.0.1:{port}/api1/collections/col1/", refresh_seconds=3600)
        provider = TaxiiProvider(config)
        await provider.lookup(ip())
        assert calls == ["/api1/collections/col1/objects/"]  # no discovery/collections calls made
    finally:
        server.shutdown()
