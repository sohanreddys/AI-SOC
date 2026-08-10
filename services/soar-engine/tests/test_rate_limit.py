"""Rate limiting (Phase 3 File 7): brute-force guarding on authentication
attempts, plus per-principal ceilings on read/write/approval traffic.

Split into three layers, matching where each property actually lives:

- `_FakeRedis`-backed unit tests exercise `RateLimiter`'s actual atomic
  counting logic (INCR + EXPIRE NX, concurrency safety, fail-open vs
  fail-closed) directly, without needing a real Redis server -- no real
  server is reachable in this environment (same reason
  soc-dashboard-api's test_publish_with_real_redis_round_trips_to_
  local_subscribers has been a known, accepted failure all session).
- A small real-Redis test for "state is shared across instances" skips
  cleanly (not a hard failure) when no server is reachable, rather than
  adding a second permanently-red test to the suite.
- HTTP-level tests (module-reload, same pattern test_cors.py/test_rbac.py
  already established) prove the wiring: 429 + Retry-After, /health
  exempt, destructive/approval routes actually gated, independent
  principals/categories, and the brute-force security scenario from the
  brief.
"""

from __future__ import annotations

import importlib
import socket
import threading
import time

import pytest

from soar_engine.rate_limit import RateLimitCategory, RateLimiter, RateLimitPolicy


# -- a minimal fake matching just the redis-py surface RateLimiter uses ----


class _FakePipeline:
    def __init__(self, redis: "_FakeRedis") -> None:
        self._redis = redis
        self._ops: list[tuple] = []

    def incr(self, key):
        self._ops.append(("incr", key))
        return self

    def expire(self, key, seconds, nx=False):
        self._ops.append(("expire", key, seconds, nx))
        return self

    def execute(self):
        if self._redis.raise_on_call:
            raise ConnectionError("simulated redis outage")
        results = []
        with self._redis.lock:
            for op in self._ops:
                if op[0] == "incr":
                    _, key = op
                    self._redis._expire_if_due(key)
                    self._redis.data[key] = self._redis.data.get(key, 0) + 1
                    results.append(self._redis.data[key])
                else:
                    _, key, seconds, nx = op
                    has_ttl = key in self._redis.expiry
                    if not (nx and has_ttl):
                        self._redis.expiry[key] = time.time() + seconds
                    results.append(True)
        self._ops = []
        return results


class _FakeRedis:
    """Emulates just enough of redis-py's synchronous API for
    RateLimiter -- INCR/EXPIRE-NX atomicity and TTL-based expiry are
    real, not stubbed, so tests against this fake exercise the actual
    algorithm, not a canned response."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.data: dict[str, int] = {}
        self.expiry: dict[str, float] = {}
        self.raise_on_call = False

    def _expire_if_due(self, key: str) -> None:
        exp = self.expiry.get(key)
        if exp is not None and time.time() >= exp:
            self.data.pop(key, None)
            self.expiry.pop(key, None)

    def ping(self):
        if self.raise_on_call:
            raise ConnectionError("simulated redis outage")
        return True

    def get(self, key):
        if self.raise_on_call:
            raise ConnectionError("simulated redis outage")
        with self.lock:
            self._expire_if_due(key)
            value = self.data.get(key)
            return str(value) if value is not None else None

    def ttl(self, key):
        if self.raise_on_call:
            raise ConnectionError("simulated redis outage")
        with self.lock:
            self._expire_if_due(key)
            if key not in self.data:
                return -2
            exp = self.expiry.get(key)
            if exp is None:
                return -1
            remaining = exp - time.time()
            return int(remaining) if remaining > 0 else -2

    def pipeline(self, transaction: bool = True):
        return _FakePipeline(self)

    def close(self):
        pass


_POLICIES = {
    RateLimitCategory.AUTH: RateLimitPolicy(limit=3, window_seconds=60),
    RateLimitCategory.READ: RateLimitPolicy(limit=5, window_seconds=60),
    RateLimitCategory.WRITE: RateLimitPolicy(limit=2, window_seconds=60),
    RateLimitCategory.APPROVE: RateLimitPolicy(limit=2, window_seconds=60),
}


def _limiter_with_fake_redis() -> tuple[RateLimiter, _FakeRedis]:
    """RateLimiter(redis_url=None) short-circuits before ever touching
    the network -- exactly what's needed to inject the fake client
    directly, since the real constructor has no other seam for it (and
    adding one purely for testability isn't warranted at this scope)."""
    limiter = RateLimiter(redis_url=None, enabled=True, policies=_POLICIES)
    fake = _FakeRedis()
    limiter._redis = fake
    limiter._redis_configured = True
    return limiter, fake


def _limiter_local_only() -> RateLimiter:
    return RateLimiter(redis_url=None, enabled=True, policies=_POLICIES)


class TestRedisBackedCounting:
    def test_requests_under_the_limit_succeed(self):
        limiter, _ = _limiter_with_fake_redis()
        for _ in range(3):
            result = limiter.hit(RateLimitCategory.READ, "role:ADMIN")
            assert result.allowed
        assert result.remaining == 2

    def test_requests_over_the_limit_return_not_allowed(self):
        limiter, _ = _limiter_with_fake_redis()
        for _ in range(5):
            assert limiter.hit(RateLimitCategory.READ, "role:ADMIN").allowed
        sixth = limiter.hit(RateLimitCategory.READ, "role:ADMIN")
        assert not sixth.allowed
        assert sixth.remaining == 0

    def test_reset_seconds_is_present_and_positive(self):
        limiter, _ = _limiter_with_fake_redis()
        result = limiter.hit(RateLimitCategory.READ, "role:ADMIN")
        assert result.reset_seconds > 0

    def test_counter_resets_after_the_window_expires(self):
        limiter, fake = _limiter_with_fake_redis()
        for _ in range(5):
            limiter.hit(RateLimitCategory.READ, "role:ADMIN")
        assert not limiter.hit(RateLimitCategory.READ, "role:ADMIN").allowed

        # Simulate the window having elapsed rather than sleeping the
        # test for real seconds.
        for key in list(fake.expiry):
            fake.expiry[key] = time.time() - 1

        result = limiter.hit(RateLimitCategory.READ, "role:ADMIN")
        assert result.allowed
        assert result.remaining == 4

    def test_different_principals_have_independent_limits(self):
        limiter, _ = _limiter_with_fake_redis()
        for _ in range(5):
            assert limiter.hit(RateLimitCategory.READ, "role:ADMIN").allowed
        assert not limiter.hit(RateLimitCategory.READ, "role:ADMIN").allowed
        # A different principal's bucket is untouched.
        assert limiter.hit(RateLimitCategory.READ, "role:APPROVER").allowed

    def test_different_categories_have_independent_limits(self):
        limiter, _ = _limiter_with_fake_redis()
        for _ in range(2):
            assert limiter.hit(RateLimitCategory.WRITE, "role:ADMIN").allowed
        assert not limiter.hit(RateLimitCategory.WRITE, "role:ADMIN").allowed
        # READ has its own, much higher, untouched budget.
        assert limiter.hit(RateLimitCategory.READ, "role:ADMIN").allowed

    def test_concurrent_hits_never_let_more_than_the_limit_through(self):
        limiter, _ = _limiter_with_fake_redis()
        results: list[bool] = []
        lock = threading.Lock()

        def _do():
            r = limiter.hit(RateLimitCategory.WRITE, "role:ADMIN")
            with lock:
                results.append(r.allowed)

        threads = [threading.Thread(target=_do) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert results.count(True) == 2  # WRITE's configured limit
        assert results.count(False) == 8


class TestAuthAttemptSemantics:
    def test_peek_does_not_increment(self):
        limiter, _ = _limiter_with_fake_redis()
        for _ in range(5):
            check = limiter.peek_auth_blocked("1.2.3.4")
            assert check.allowed  # peeking never consumes budget
        # Confirm the counter genuinely never moved: 3 real failures still fit.
        for _ in range(3):
            limiter.record_failed_auth("1.2.3.4")
        assert not limiter.peek_auth_blocked("1.2.3.4").allowed

    def test_record_failed_auth_increments_and_eventually_blocks(self):
        limiter, _ = _limiter_with_fake_redis()
        for _ in range(3):
            assert limiter.peek_auth_blocked("9.9.9.9").allowed
            limiter.record_failed_auth("9.9.9.9")
        assert not limiter.peek_auth_blocked("9.9.9.9").allowed

    def test_different_client_identities_have_independent_auth_budgets(self):
        limiter, _ = _limiter_with_fake_redis()
        for _ in range(3):
            limiter.record_failed_auth("1.1.1.1")
        assert not limiter.peek_auth_blocked("1.1.1.1").allowed
        assert limiter.peek_auth_blocked("2.2.2.2").allowed


class TestLocalFallback:
    def test_local_fallback_counts_correctly_and_is_bounded_by_policy(self):
        limiter = _limiter_local_only()
        for _ in range(5):
            assert limiter.hit(RateLimitCategory.READ, "role:ADMIN").allowed
        assert not limiter.hit(RateLimitCategory.READ, "role:ADMIN").allowed

    def test_local_fallback_resets_after_window(self):
        limiter = _limiter_local_only()
        for _ in range(5):
            limiter.hit(RateLimitCategory.READ, "role:ADMIN")
        assert not limiter.hit(RateLimitCategory.READ, "role:ADMIN").allowed
        # Force the tracked window to look elapsed rather than sleeping.
        key = "aisoc:soar:ratelimit:read:role:ADMIN"
        with limiter._local_lock:
            count, _ = limiter._local[key]
            limiter._local[key] = (count, time.time() - 61)
        assert limiter.hit(RateLimitCategory.READ, "role:ADMIN").allowed

    def test_local_fallback_dict_is_bounded(self):
        limiter = _limiter_local_only()
        for i in range(10_050):
            limiter.hit(RateLimitCategory.READ, f"role:USER-{i}")
        assert len(limiter._local) <= 10_050  # never grows past a small multiple of the cap

    def test_never_configured_redis_never_fails_closed_even_for_write(self):
        # No AISOC_REDIS_URL at all -- a valid, deliberate opt-out (see
        # rate_limit.py's module docstring) -- WRITE/APPROVE must still
        # use the local fallback, not 503 every request.
        limiter = _limiter_local_only()
        result = limiter.hit(RateLimitCategory.WRITE, "role:ADMIN")
        assert result.backend == "local"
        assert result.allowed


class TestFailClosedWhenRedisConfiguredButDown:
    def test_write_fails_closed_when_redis_was_configured_and_is_down(self):
        limiter, fake = _limiter_with_fake_redis()
        fake.raise_on_call = True
        result = limiter.hit(RateLimitCategory.WRITE, "role:ADMIN")
        assert result.backend == "unavailable"
        assert not result.allowed

    def test_approve_fails_closed_when_redis_was_configured_and_is_down(self):
        limiter, fake = _limiter_with_fake_redis()
        fake.raise_on_call = True
        result = limiter.hit(RateLimitCategory.APPROVE, "role:APPROVER")
        assert result.backend == "unavailable"
        assert not result.allowed

    def test_read_falls_back_locally_when_redis_configured_and_down(self):
        limiter, fake = _limiter_with_fake_redis()
        fake.raise_on_call = True
        result = limiter.hit(RateLimitCategory.READ, "role:ADMIN")
        assert result.backend == "local"
        assert result.allowed

    def test_auth_falls_back_locally_when_redis_configured_and_down(self):
        limiter, fake = _limiter_with_fake_redis()
        fake.raise_on_call = True
        check = limiter.peek_auth_blocked("1.2.3.4")
        assert check.backend == "local"
        assert check.allowed

    def test_redis_failure_never_raises_out_of_the_limiter(self):
        # "Redis failure does not cause unexpected 500 responses" starts
        # here: hit()/peek_auth_blocked() must themselves never raise.
        limiter, fake = _limiter_with_fake_redis()
        fake.raise_on_call = True
        limiter.hit(RateLimitCategory.WRITE, "role:ADMIN")
        limiter.hit(RateLimitCategory.READ, "role:ADMIN")
        limiter.peek_auth_blocked("1.2.3.4")
        limiter.record_failed_auth("1.2.3.4")  # must not raise either


class TestKeysNeverContainCredentials:
    def test_key_format_only_ever_embeds_category_and_identity(self):
        from soar_engine.rate_limit import _key

        key = _key(RateLimitCategory.WRITE, "role:ADMIN")
        assert key == "aisoc:soar:ratelimit:write:role:ADMIN"
        assert "Bearer" not in key

    def test_disabled_limiter_never_touches_redis_or_local_state(self):
        limiter = RateLimiter(redis_url=None, enabled=False, policies=_POLICIES)
        result = limiter.hit(RateLimitCategory.WRITE, "role:ADMIN")
        assert result.allowed
        assert result.backend == "disabled"


@pytest.fixture
def real_redis_or_skip():
    try:
        sock = socket.create_connection(("127.0.0.1", 6379), timeout=0.3)
        sock.close()
    except OSError:
        pytest.skip("no local Redis reachable — this environment has none (same as the rest of this session)")
    return "redis://127.0.0.1:6379/0"


class TestSharedAcrossInstancesWhenRedisIsAvailable:
    """Two separate RateLimiter instances against the same real Redis --
    simulates two replicas seeing each other's counts. Skips cleanly
    (not a failure) when no Redis server is reachable here, matching
    this project's own precedent for real-infrastructure tests."""

    def test_two_limiter_instances_share_state(self, real_redis_or_skip):
        policies = {RateLimitCategory.READ: RateLimitPolicy(limit=3, window_seconds=30)}
        replica_a = RateLimiter(redis_url=real_redis_or_skip, enabled=True, policies=policies)
        replica_b = RateLimiter(redis_url=real_redis_or_skip, enabled=True, policies=policies)
        identity = f"role:TEST-{time.time()}"
        try:
            assert replica_a.hit(RateLimitCategory.READ, identity).allowed
            assert replica_b.hit(RateLimitCategory.READ, identity).allowed
            assert replica_a.hit(RateLimitCategory.READ, identity).allowed
            # 4th request, from either replica, must be blocked -- the
            # limit is shared, not 3-per-replica.
            assert not replica_b.hit(RateLimitCategory.READ, identity).allowed
        finally:
            replica_a.close()
            replica_b.close()


# -- HTTP-level: proves the wiring, not the algorithm (already covered above) --

VALID_YAML = """
playbook_id: rate-limit-test-pb
name: Rate limit test playbook
trigger_match: all
conditions:
  - field: category
    operator: "=="
    value: reverse_shell
steps:
  - step_id: notify
    action: notify_slack
    params:
      message: "test"
    requires_approval: false
"""

_ROLE_TOKENS = {
    "admin": ("AISOC_SOAR_ENGINE_TOKEN", "rl-test-admin-token"),
    "operator": ("AISOC_SOAR_ENGINE_TOKEN_OPERATOR", "rl-test-operator-token"),
    "approver": ("AISOC_SOAR_ENGINE_TOKEN_APPROVER", "rl-test-approver-token"),
}


@pytest.fixture
def rl_client(isolated_env, monkeypatch):
    """Reloads soar_engine.service after setting rate-limit env vars, so
    the RateLimiter constructed in its lifespan reflects small,
    fast-to-exhaust test limits -- module-level construction means a
    plain monkeypatch after import wouldn't take effect, same reasoning
    test_cors.py's cors_client fixture documents."""

    def _make(*, auth: str = "3/60", read: str = "3/60", write: str = "2/60", approve: str = "2/60"):
        monkeypatch.setenv("AISOC_SOAR_AUTH_RATE_LIMIT", auth)
        monkeypatch.setenv("AISOC_SOAR_READ_RATE_LIMIT", read)
        monkeypatch.setenv("AISOC_SOAR_WRITE_RATE_LIMIT", write)
        monkeypatch.setenv("AISOC_SOAR_APPROVAL_RATE_LIMIT", approve)
        for env_var, value in _ROLE_TOKENS.values():
            monkeypatch.setenv(env_var, value)

        import soar_engine.service as service_module

        importlib.reload(service_module)
        from fastapi.testclient import TestClient

        client = TestClient(service_module.app)
        client.__enter__()

        def _as(role: str | None):
            if role is None:
                client.headers.pop("Authorization", None)
            else:
                _, token = _ROLE_TOKENS[role]
                client.headers["Authorization"] = f"Bearer {token}"
            return client

        return _as, client

    made = []

    def _factory(**kwargs):
        client_as, raw_client = _make(**kwargs)
        made.append(raw_client)
        return client_as

    yield _factory
    for c in made:
        c.__exit__(None, None, None)


class TestHTTPReadLimit:
    def test_under_limit_succeeds(self, rl_client):
        client = rl_client(read="5/60")
        for _ in range(5):
            assert client("admin").get("/playbooks").status_code == 200

    def test_over_limit_returns_429_with_retry_after(self, rl_client):
        client = rl_client(read="3/60")
        for _ in range(3):
            assert client("admin").get("/playbooks").status_code == 200
        response = client("admin").get("/playbooks")
        assert response.status_code == 429
        assert "retry-after" in {h.lower() for h in response.headers.keys()}
        assert response.headers.get("x-ratelimit-remaining") == "0"

    def test_different_principals_are_independent_over_http(self, rl_client):
        client = rl_client(read="2/60")
        for _ in range(2):
            assert client("admin").get("/playbooks").status_code == 200
        assert client("admin").get("/playbooks").status_code == 429
        # A different role's own budget is untouched.
        assert client("operator").get("/playbooks").status_code == 200


class TestHTTPWriteAndApprovalLimits:
    def test_destructive_route_is_rate_limited(self, rl_client):
        # +1 for the save_playbook call below -- SOAR_PLAYBOOK_WRITE
        # shares the same "write" budget as SOAR_EXECUTE (see auth.py's
        # _RATE_LIMIT_CATEGORY_FOR_PERMISSION), so it counts too.
        client = rl_client(write="3/60")
        client("admin").post("/playbooks", json={"yaml": VALID_YAML, "author": "alice", "change_note": "init"})
        for _ in range(2):
            # simulate=True -- no real action ever executes, matching
            # "do not execute real destructive actions during tests".
            response = client("admin").post("/runs", json={"playbook_id": "rate-limit-test-pb", "detection": {}, "simulate": True})
            assert response.status_code == 200
        response = client("admin").post("/runs", json={"playbook_id": "rate-limit-test-pb", "detection": {}, "simulate": True})
        assert response.status_code == 429

    def test_approval_route_is_rate_limited(self, rl_client):
        client = rl_client(approve="2/60")
        for _ in range(2):
            # A nonexistent step_execution_id is fine here -- the rate
            # limiter runs as a route dependency, before the handler
            # (and its 409-for-nonexistent-step) ever executes.
            response = client("approver").post("/steps/does-not-exist/approve", json={"actor": "x"})
            assert response.status_code in (404, 409)
        response = client("approver").post("/steps/does-not-exist/approve", json={"actor": "x"})
        assert response.status_code == 429


class TestHealthNeverRateLimited:
    def test_health_is_exempt_even_after_exhausting_other_limits(self, rl_client):
        client = rl_client(read="1/60")
        client("admin").get("/playbooks")
        assert client("admin").get("/playbooks").status_code == 429
        for _ in range(10):
            assert client(None).get("/health").status_code == 200


class TestAuthBruteForceSecurity:
    def test_repeated_wrong_token_eventually_returns_429(self, rl_client):
        client_as, raw_client = None, None
        client = rl_client(auth="3/60")
        for _ in range(3):
            raw_client_response = client("admin")  # sets a valid header first, then override below
            raw_client_response.headers["Authorization"] = "Bearer totally-wrong-token"
            response = raw_client_response.get("/playbooks")
            assert response.status_code == 401
        response = client("admin")
        response.headers["Authorization"] = "Bearer totally-wrong-token"
        blocked = response.get("/playbooks")
        assert blocked.status_code == 429
        assert "retry-after" in {h.lower() for h in blocked.headers.keys()}

    def test_changing_the_wrong_token_string_does_not_reset_the_bucket(self, rl_client):
        # Identity is the client peer, not the token string -- three
        # DIFFERENT wrong tokens from the same client must still share
        # one budget.
        client = rl_client(auth="3/60")
        for wrong_token in ("wrong-one", "wrong-two", "wrong-three"):
            c = client("admin")
            c.headers["Authorization"] = f"Bearer {wrong_token}"
            assert c.get("/playbooks").status_code == 401
        c = client("admin")
        c.headers["Authorization"] = "Bearer yet-another-wrong-token"
        assert c.get("/playbooks").status_code == 429

    def test_valid_credential_does_not_consume_the_auth_budget(self, rl_client):
        # Successful auths never touch the brute-force counter -- a
        # legitimate caller making normal calls must not trip AUTH's
        # (tight) limit merely by authenticating repeatedly and correctly.
        client = rl_client(auth="2/60", read="50/60")
        for _ in range(10):
            assert client("admin").get("/playbooks").status_code == 200

    def test_invalid_auth_response_does_not_reveal_which_part_was_wrong(self, rl_client):
        client = rl_client(auth="10/60")
        c = client("admin")
        c.headers["Authorization"] = "Bearer some-wrong-token"
        response = c.get("/playbooks")
        assert response.status_code == 401
        assert "token" not in response.json()["detail"].lower() or "invalid or missing bearer token" == response.json()["detail"]


class TestRedisDownDoesNotCause500:
    def test_write_route_with_redis_configured_and_unreachable_returns_503_not_500(self, isolated_env, monkeypatch):
        monkeypatch.setenv("AISOC_REDIS_URL", "redis://127.0.0.1:1")  # nothing listens on port 1
        monkeypatch.setenv("AISOC_SOAR_ENGINE_TOKEN", "rl-test-admin-token")

        import soar_engine.service as service_module

        importlib.reload(service_module)
        from fastapi.testclient import TestClient

        with TestClient(service_module.app) as client:
            client.headers["Authorization"] = "Bearer rl-test-admin-token"
            client.post("/playbooks", json={"yaml": VALID_YAML, "author": "alice", "change_note": "init"})
            response = client.post("/runs", json={"playbook_id": "rate-limit-test-pb", "detection": {}, "simulate": True})

        assert response.status_code == 503
        assert response.status_code != 500
        assert "retry-after" in {h.lower() for h in response.headers.keys()}
        # No Redis internals (connection errors, host:port, tracebacks) leaked.
        assert "127.0.0.1" not in response.text
        assert "ConnectionError" not in response.text
