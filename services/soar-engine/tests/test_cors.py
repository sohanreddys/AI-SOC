"""CORS hardening (File 6): soar_engine.service used to run
`CORSMiddleware(allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])`
-- any origin, anywhere, could read this API's responses in a browser.
It now reuses soc-dashboard-api's own AISOC_CORS_ORIGINS convention
(soar_engine.config.allowed_origins()) with an explicit, minimal
methods/headers list.

CORSMiddleware.allow_origins is baked in at `app.add_middleware(...)`
call time (module import), not re-read per request -- exactly like
soc-dashboard-api's own main.py does it. So each test that needs a
specific AISOC_CORS_ORIGINS value sets the env var *then* reloads
soar_engine.service before building a TestClient, rather than relying
on a already-imported module picking up a change.

These assert on actual response *headers*
(Access-Control-Allow-Origin / -Methods / -Headers), never just an HTTP
status code -- a 200 with no CORS header is exactly what "this origin
was not granted permission" looks like from the server's side (the
browser is what actually enforces the block), so status-code-only
assertions would pass even with wildcard CORS.
"""

from __future__ import annotations

import importlib

import pytest


@pytest.fixture
def cors_client(isolated_env, monkeypatch):
    """Returns a factory: cors_client(origins_env) -> TestClient, built
    against a freshly-reloaded soar_engine.service module so
    allow_origins reflects the origins_env value just set."""

    def _make(origins_env: str | None):
        if origins_env is not None:
            monkeypatch.setenv("AISOC_CORS_ORIGINS", origins_env)
        else:
            monkeypatch.delenv("AISOC_CORS_ORIGINS", raising=False)

        import soar_engine.service as service_module

        importlib.reload(service_module)
        from fastapi.testclient import TestClient

        return TestClient(service_module.app)

    return _make


class TestTrustedOriginsAllowed:
    def test_configured_trusted_origin_is_reflected(self, cors_client):
        with cors_client("https://example.internal") as client:
            response = client.get("/health", headers={"origin": "https://example.internal"})

        assert response.status_code == 200
        assert response.headers.get("access-control-allow-origin") == "https://example.internal"

    def test_multiple_configured_origins_each_work(self, cors_client):
        with cors_client("https://a.example,https://b.example") as client:
            resp_a = client.get("/health", headers={"origin": "https://a.example"})
            resp_b = client.get("/health", headers={"origin": "https://b.example"})

        assert resp_a.headers.get("access-control-allow-origin") == "https://a.example"
        assert resp_b.headers.get("access-control-allow-origin") == "https://b.example"

    def test_default_configuration_matches_dashboard_apis_own_default(self, cors_client):
        # Unset AISOC_CORS_ORIGINS entirely -- soar-engine's default must
        # be the exact same Vite-dev-server origins soc-dashboard-api
        # defaults to, since both read the same variable/parsing.
        with cors_client(None) as client:
            response = client.get("/health", headers={"origin": "http://localhost:5173"})

        assert response.headers.get("access-control-allow-origin") == "http://localhost:5173"


class TestUntrustedOriginsRejected:
    def test_untrusted_origin_gets_no_cors_header(self, cors_client):
        with cors_client("https://example.internal") as client:
            response = client.get("/health", headers={"origin": "https://attacker.example"})

        # The request itself still succeeds server-side (CORS is a
        # browser-enforced policy) -- what must be absent is the
        # permission header a browser would use to allow the page to
        # read the response.
        assert response.status_code == 200
        assert "access-control-allow-origin" not in response.headers

    def test_attacker_origin_never_gets_its_own_value_or_wildcard_back(self, cors_client):
        with cors_client("https://example.internal") as client:
            response = client.get("/health", headers={"origin": "https://attacker.example"})

        acao = response.headers.get("access-control-allow-origin")
        assert acao != "https://attacker.example"
        assert acao != "*"

    def test_authorization_header_is_never_reflected_in_the_response(self, cors_client):
        with cors_client("https://example.internal") as client:
            response = client.get(
                "/health",
                headers={"origin": "https://attacker.example", "authorization": "Bearer super-secret-canary-value"},
            )

        assert "super-secret-canary-value" not in response.text
        for value in response.headers.values():
            assert "super-secret-canary-value" not in value


class TestWildcardNotAccepted:
    def test_service_source_no_longer_hardcodes_wildcard_cors(self):
        import inspect

        from soar_engine import service

        source = inspect.getsource(service)
        assert 'allow_origins=["*"]' not in source
        assert 'allow_methods=["*"]' not in source
        assert 'allow_headers=["*"]' not in source

    def test_default_config_never_yields_a_wildcard_origin(self):
        from soar_engine.config import allowed_origins

        assert "*" not in allowed_origins()

    def test_credentials_are_not_enabled(self, cors_client):
        with cors_client("https://example.internal") as client:
            response = client.get("/health", headers={"origin": "https://example.internal"})

        assert "access-control-allow-credentials" not in response.headers


class TestPreflight:
    def test_preflight_from_trusted_origin_allows_post_with_authorization(self, cors_client):
        with cors_client("https://example.internal") as client:
            response = client.options(
                "/runs",
                headers={
                    "origin": "https://example.internal",
                    "access-control-request-method": "POST",
                    "access-control-request-headers": "authorization,content-type",
                },
            )

        assert response.status_code == 200
        assert response.headers.get("access-control-allow-origin") == "https://example.internal"
        assert "POST" in response.headers.get("access-control-allow-methods", "")
        allow_headers = response.headers.get("access-control-allow-headers", "").lower()
        assert "authorization" in allow_headers
        assert "content-type" in allow_headers

    def test_preflight_from_untrusted_origin_is_not_granted(self, cors_client):
        with cors_client("https://example.internal") as client:
            response = client.options(
                "/runs",
                headers={
                    "origin": "https://attacker.example",
                    "access-control-request-method": "POST",
                    "access-control-request-headers": "authorization",
                },
            )

        assert response.headers.get("access-control-allow-origin") != "https://attacker.example"
        assert "access-control-allow-origin" not in response.headers

    def test_preflight_requesting_a_disallowed_method_fails(self, cors_client):
        with cors_client("https://example.internal") as client:
            response = client.options(
                "/runs",
                headers={
                    "origin": "https://example.internal",
                    "access-control-request-method": "DELETE",
                    "access-control-request-headers": "authorization",
                },
            )

        # DELETE is not one of this API's methods (GET/POST/OPTIONS only)
        assert response.status_code == 400

    def test_preflight_requesting_an_unlisted_header_fails(self, cors_client):
        with cors_client("https://example.internal") as client:
            response = client.options(
                "/runs",
                headers={
                    "origin": "https://example.internal",
                    "access-control-request-method": "POST",
                    "access-control-request-headers": "x-totally-unlisted-header",
                },
            )

        assert response.status_code == 400


class TestUnaffectedByCORS:
    """CORS is orthogonal to auth/RBAC -- a permissive Origin doesn't
    grant permission, and a missing/disallowed Origin doesn't break a
    same-origin or non-browser caller (curl, the dashboard-api proxy)
    that never sends an Origin header at all."""

    def test_request_with_no_origin_header_is_unaffected_by_cors(self, cors_client):
        with cors_client("https://example.internal") as client:
            response = client.get("/health")

        assert response.status_code == 200
        assert "access-control-allow-origin" not in response.headers

    def test_auth_still_enforced_regardless_of_origin(self, cors_client, monkeypatch):
        monkeypatch.setenv("AISOC_SOAR_ENGINE_TOKEN", "secret123")
        with cors_client("https://example.internal") as client:
            response = client.get("/playbooks", headers={"origin": "https://example.internal"})

        assert response.status_code == 401
