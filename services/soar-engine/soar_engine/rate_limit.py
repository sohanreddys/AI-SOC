"""Rate limiting for soar-engine's API (Phase 3, File 7): brute-force
protection on authentication attempts, plus per-authenticated-principal
ceilings on read/write/approval traffic.

Reuses this project's existing Redis infrastructure -- the same `redis`
service `docker-compose.yml` already runs for `soc-dashboard-api`'s
`LiveNotifier` -- via `AISOC_REDIS_URL` (see `config.redis_url()`), not
a new `AISOC_SOAR_REDIS_URL` pointed at the same container.

Design decision -- synchronous `redis-py`, not `redis.asyncio`:
soar-engine is a synchronous FastAPI service throughout (`SOARStore` is
plain `sqlite3`, `PlaybookEngine`/`TriggerWorker` are plain Python/
threading) -- `LiveNotifier`'s `redis.asyncio` client only exists
because that service's routes are async. This matches `feature-store`'s
`online_store.py`, the only other place in this project talking to
Redis from synchronous code: `import redis; redis.Redis(...)`.

Design decision -- atomic INCR + EXPIRE NX, not a Lua script: Redis
`INCR` is itself a single atomic command, and `EXPIRE key seconds NX`
(Redis 7+, matches `docker-compose.yml`'s `redis:7-alpine`) only sets a
TTL if the key doesn't already have one. Whichever of two nearly-
simultaneous callers' `EXPIRE` happens to land first "wins" -- that's
fine, because correctness here depends only on `INCR`'s atomicity (the
count itself is always exact), never on which caller's `EXPIRE` set the
window boundary a few milliseconds sooner. Both commands go out in one
network round trip via a pipeline (`redis-py` defaults
`Pipeline(transaction=True)`, i.e. MULTI/EXEC) -- never the two-round-
trip "GET, decide, SET" pattern that would let concurrent requests race
past an already-exceeded limit.

Design decision -- fail-closed for WRITE/APPROVE, but ONLY when Redis
was actually configured and is now unreachable, never when
AISOC_REDIS_URL was simply left unset: "never configured" is a
deliberate, valid operating mode -- the same "optional infrastructure,
degrades gracefully when absent" convention every other credential/
dependency in this project follows (an unset AISOC_API_TOKEN doesn't
refuse to serve requests; neither should this) -- so it uses the local
fallback for every category, WRITE/APPROVE included. "Configured but
currently down" is different: an operator deliberately opted into
shared, distributed rate limiting, and it just broke. SOAR_PLAYBOOK_
WRITE/SOAR_EXECUTE/SOAR_APPROVE gate real destructive operations
(trigger a run, approve a pending kill_process/block_ip/disable_account
step) -- in a multi-replica deployment that WAS relying on Redis, a
silent revert to a process-local fallback for those categories would
multiply the real ceiling by the replica count while still *looking*
enforced, which is worse than an honest, visible 503 until Redis
recovers. AUTH-attempt brute-force guarding and READ/AUDIT (GET-only,
no side effects) always degrade to a bounded, thread-safe, explicitly-
non-distributed local counter instead, regardless of which of the two
"Redis unavailable" cases applies: an attacker's realistic bound
against `secrets.compare_digest`-checked 256-bit tokens is dominated by
token entropy either way, and blocking all reads during a transient
Redis blip would hurt an incident responder more than a temporarily-
weaker, per-replica-only guard would
help an attacker.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass
from enum import Enum
from typing import Any

logger = logging.getLogger("soar_engine.rate_limit")

_KEY_PREFIX = "aisoc:soar:ratelimit"
_LOCAL_MAX_KEYS = 10_000  # bound on the local fallback's dict -- see _hit_local's docstring
_REDIS_SOCKET_TIMEOUT_SECONDS = 0.5  # fail fast rather than blocking a request for seconds when Redis is down


class RateLimitCategory(str, Enum):
    AUTH = "auth"
    READ = "read"
    WRITE = "write"
    APPROVE = "approve"


# Categories whose Redis-unavailable behavior is fail-CLOSED (503) rather
# than a local fallback -- see module docstring for why WRITE/APPROVE
# specifically (they gate real destructive actions) and not AUTH/READ.
_FAIL_CLOSED_CATEGORIES = frozenset({RateLimitCategory.WRITE, RateLimitCategory.APPROVE})


@dataclass(frozen=True)
class RateLimitPolicy:
    limit: int
    window_seconds: int


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    reset_seconds: int
    # "redis" (shared/distributed), "local" (process-local fallback),
    # "disabled" (AISOC_SOAR_RATE_LIMIT_ENABLED=false), or "unavailable"
    # (Redis required for this category and it's down -- fail-closed).
    backend: str
    # True only for the exact request whose count first exceeded the
    # limit (i.e. this count == limit + 1) -- every later request in the
    # same window that's still blocked reports False here. Phase 3 File 9
    # uses this to audit a rate-limit event exactly once per "this
    # identity just became blocked," not once per rejected request --
    # auditing every rejection would let an attacker who never even
    # needs a valid credential (the AUTH category) flood the audit log
    # for free simply by continuing to send requests after they're
    # already blocked. Always False for "disabled"/"unavailable" results,
    # which have no real count to compare against a limit.
    just_exceeded: bool = False


def _key(category: RateLimitCategory, identity: str) -> str:
    return f"{_KEY_PREFIX}:{category.value}:{identity}"


class RateLimiter:
    def __init__(self, *, redis_url: str | None, enabled: bool, policies: dict[RateLimitCategory, RateLimitPolicy]) -> None:
        self._enabled = enabled
        self._policies = policies
        self._redis: Any = None
        # True only when an operator explicitly set AISOC_REDIS_URL --
        # distinguishes "never configured" (a deliberate, valid opt-out
        # of distributed limiting, degrades everywhere) from "configured
        # but currently unreachable" (an unexpected outage of something
        # this deployment was relying on -- WRITE/APPROVE fail closed).
        # See hit()'s fail-closed check and the two branches below.
        self._redis_configured = False
        self._local: dict[str, tuple[int, float]] = {}
        self._local_lock = threading.Lock()

        if not enabled:
            logger.warning(
                "AISOC_SOAR_RATE_LIMIT_ENABLED is false — soar-engine's API has NO rate limiting at all. "
                "Not recommended beyond local development; see docs/ENTERPRISE_SECURITY_REVIEW_II.md."
            )
            return
        if not redis_url:
            # A deliberate, valid operating mode -- matches every other
            # optional-infrastructure convention in this project (unset
            # AISOC_API_TOKEN, unset ANTHROPIC_API_KEY, ...): the operator
            # never asked for distributed rate limiting, so every
            # category (including WRITE/APPROVE) uses the bounded local
            # fallback rather than refusing to serve requests. This is
            # deliberately NOT the same as "Redis was configured and is
            # now down" below -- self._redis_configured stays False, so
            # hit()'s fail-closed branch never engages for this case.
            logger.warning(
                "AISOC_REDIS_URL is not set — soar-engine rate limiting is a process-local, "
                "non-distributed fallback for every category. Set AISOC_REDIS_URL for shared, "
                "distributed rate limiting across replicas."
            )
            return
        self._redis_configured = True
        try:
            import redis

            client = redis.Redis.from_url(
                redis_url, decode_responses=True,
                socket_connect_timeout=_REDIS_SOCKET_TIMEOUT_SECONDS, socket_timeout=_REDIS_SOCKET_TIMEOUT_SECONDS,
            )
            client.ping()
        except Exception:
            # Unlike the "never configured" branch above: an operator
            # HERE deliberately opted into shared, distributed rate
            # limiting, and it just broke. WRITE/APPROVE now genuinely
            # fail closed (503) rather than silently reverting to a
            # per-replica-only guard that would look enforced but isn't
            # -- see module docstring.
            logger.exception(
                "could not connect to Redis at %s for rate limiting — AUTH/READ fall back to a local, "
                "non-distributed limiter; WRITE/APPROVE fail CLOSED (503) until Redis recovers",
                redis_url,
            )
            return
        self._redis = client
        logger.info("soar-engine rate limiting is Redis-backed and shared across replicas")

    def close(self) -> None:
        if self._redis is not None:
            try:
                self._redis.close()
            except Exception:
                pass

    # -- public API ------------------------------------------------------

    def hit(self, category: RateLimitCategory, identity: str) -> RateLimitResult:
        """Atomically counts one request against `identity`'s bucket for
        `category` and reports whether it's within the policy's limit.
        Used for READ/WRITE/APPROVE -- every permitted request counts,
        unconditionally."""
        policy = self._policies[category]
        if not self._enabled:
            return RateLimitResult(allowed=True, limit=policy.limit, remaining=policy.limit, reset_seconds=0, backend="disabled")

        key = _key(category, identity)
        if self._redis is not None:
            try:
                return self._hit_redis(key, policy)
            except Exception:
                logger.warning("redis rate-limit check failed for category=%s — degrading for this request", category.value, exc_info=True)

        # Fail-closed only applies when Redis was actually configured
        # (an operator relying on shared limiting whose Redis just broke
        # or was never reachable) -- never when AISOC_REDIS_URL was
        # simply left unset, which is a valid, deliberate opt-out that
        # every category (including this one) degrades gracefully from,
        # same as every other optional dependency in this project. See
        # __init__'s "not redis_url" branch and self._redis_configured.
        if category in _FAIL_CLOSED_CATEGORIES and self._redis_configured:
            return RateLimitResult(allowed=False, limit=policy.limit, remaining=0, reset_seconds=policy.window_seconds, backend="unavailable")
        return self._hit_local(key, policy)

    def peek_auth_blocked(self, identity: str) -> RateLimitResult:
        """Read-only -- does NOT increment. Called before the (cheap but
        nonzero-cost) bearer-token comparison, so a caller already over
        the AUTH-attempt budget is rejected without that comparison ever
        running."""
        policy = self._policies[RateLimitCategory.AUTH]
        if not self._enabled:
            return RateLimitResult(allowed=True, limit=policy.limit, remaining=policy.limit, reset_seconds=0, backend="disabled")

        key = _key(RateLimitCategory.AUTH, identity)
        if self._redis is not None:
            try:
                return self._peek_redis(key, policy)
            except Exception:
                logger.warning("redis auth-rate-limit peek failed — degrading to local fallback for this request", exc_info=True)

        # AUTH always has a local fallback, never fail-closed -- see module docstring.
        return self._peek_local(key, policy)

    def record_failed_auth(self, identity: str) -> RateLimitResult:
        """Atomically increments the AUTH-attempt counter. Call ONLY when
        a presented credential actually failed validation -- a normal,
        successfully-authenticated caller's traffic must never touch
        this budget (it is a brute-force guard, not a ceiling on all
        traffic; see module docstring). Returns the RateLimitResult so
        callers (auth.py, Phase 3 File 9) can check `.just_exceeded` and
        audit the moment this identity first became blocked -- exactly
        once, not once per subsequent already-blocked request."""
        policy = self._policies[RateLimitCategory.AUTH]
        if not self._enabled:
            return RateLimitResult(allowed=True, limit=policy.limit, remaining=policy.limit, reset_seconds=0, backend="disabled")
        key = _key(RateLimitCategory.AUTH, identity)
        if self._redis is not None:
            try:
                return self._hit_redis(key, policy)
            except Exception:
                logger.warning("redis auth-failure recording failed — degrading to local fallback", exc_info=True)
        return self._hit_local(key, policy)

    # -- Redis backend -----------------------------------------------------

    def _hit_redis(self, key: str, policy: RateLimitPolicy) -> RateLimitResult:
        pipe = self._redis.pipeline()
        pipe.incr(key)
        pipe.expire(key, policy.window_seconds, nx=True)
        count, _ = pipe.execute()
        reset_seconds = self._redis_ttl_or_default(key, policy.window_seconds)
        return RateLimitResult(
            allowed=count <= policy.limit, limit=policy.limit, remaining=max(policy.limit - count, 0),
            reset_seconds=reset_seconds, backend="redis", just_exceeded=count == policy.limit + 1,
        )

    def _peek_redis(self, key: str, policy: RateLimitPolicy) -> RateLimitResult:
        raw = self._redis.get(key)
        count = int(raw) if raw else 0
        reset_seconds = self._redis_ttl_or_default(key, policy.window_seconds)
        return RateLimitResult(
            allowed=count < policy.limit, limit=policy.limit, remaining=max(policy.limit - count, 0),
            reset_seconds=reset_seconds, backend="redis",
        )

    def _redis_ttl_or_default(self, key: str, default: int) -> int:
        ttl = self._redis.ttl(key)
        return ttl if isinstance(ttl, int) and ttl > 0 else default

    # -- local fallback ------------------------------------------------------

    def _hit_local(self, key: str, policy: RateLimitPolicy) -> RateLimitResult:
        now = time.time()
        with self._local_lock:
            count, window_start = self._local_window_locked(key, now, policy.window_seconds)
            count += 1
            self._local[key] = (count, window_start)
            self._evict_if_over_capacity_locked()
        return self._local_result(count, window_start, now, policy)

    def _peek_local(self, key: str, policy: RateLimitPolicy) -> RateLimitResult:
        now = time.time()
        with self._local_lock:
            count, window_start = self._local_window_locked(key, now, policy.window_seconds)
        return RateLimitResult(
            allowed=count < policy.limit, limit=policy.limit, remaining=max(policy.limit - count, 0),
            reset_seconds=max(int(policy.window_seconds - (now - window_start)), 0), backend="local",
        )

    def _local_window_locked(self, key: str, now: float, window_seconds: int) -> tuple[int, float]:
        count, window_start = self._local.get(key, (0, now))
        if now - window_start >= window_seconds:
            return 0, now
        return count, window_start

    def _local_result(self, count: int, window_start: float, now: float, policy: RateLimitPolicy) -> RateLimitResult:
        return RateLimitResult(
            allowed=count <= policy.limit, limit=policy.limit, remaining=max(policy.limit - count, 0),
            reset_seconds=max(int(policy.window_seconds - (now - window_start)), 0), backend="local",
            just_exceeded=count == policy.limit + 1,
        )

    def _evict_if_over_capacity_locked(self) -> None:
        """Bounds the local fallback's memory: a flood of distinct
        identities (e.g. many different source IPs hammering AUTH while
        Redis happens to be down) must not grow this dict without limit.
        Caller already holds `self._local_lock`. A full clear under
        this extreme, unusual condition is a simple, safe bound -- it
        costs legitimate callers a reset window too, but only once the
        fallback is already tracking more distinct identities than any
        realistic deployment of this project would produce."""
        if len(self._local) > _LOCAL_MAX_KEYS:
            logger.warning("local rate-limit fallback exceeded %d tracked identities — clearing (bounded fallback, see module docstring)", _LOCAL_MAX_KEYS)
            self._local.clear()
