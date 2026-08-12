"""Shared-secret bearer-token authentication for soar-engine's own API.

Design decision — the exact convention `soc-dashboard-api/app/auth.py`
already established for this project, reimplemented here rather than
imported (per-service isolation, the same reasoning every other
duplicated utility in this codebase gives — see e.g. `FileTailer`'s
five-plus copies): opt-in via an env var (unset = every request
allowed, but a loud startup warning, never a silent gap), constant-time
comparison, a `require_bearer_token` FastAPI dependency, an
unauthenticated liveness probe exemption.

Design decision — a distinct token (`AISOC_SOAR_ENGINE_TOKEN`), not a
reuse of `soc-dashboard-api`'s `AISOC_API_TOKEN`: this project's own
established convention is one credential per trust boundary (Jira's
`AISOC_SOAR_JIRA_API_TOKEN` is separate from Slack's
`AISOC_SOAR_SLACK_WEBHOOK_URL`, both separate from ServiceNow's), not
one shared secret reused across services with different blast radii.
soar-engine can execute real, destructive actions; soc-dashboard-api
cannot — collapsing their credentials into one value would mean a
leak or rotation of either one compromises both.

This closes the security review's Critical finding (`docs/
ENTERPRISE_SECURITY_REVIEW_II.md` §2, C1): soar-engine's API had no
authentication of any kind and is the only backend service with a
host-published port. This file is the authentication floor; self-
approval prevention is a separate, later piece of this same
security-gate phase.

--- RBAC (below) -----------------------------------------------------

Authentication (above) answers "does this caller possess a valid
token." It says nothing about what they're then allowed to do, and
until now nothing did: every route required the same one thing, so any
valid token could trigger runs, approve destructive steps, and read
the full audit log alike.

Design decision — role identity comes from *which configured token*
was presented, never from any client-supplied field. The existing
per-route `actor` (`DecisionRequest.actor`, `StatusChangeRequest.
actor`, etc.) stays exactly what it's always been: a free-text label
recorded in the audit trail for readability, not a trust boundary. An
attacker who sends `{"actor": "admin"}` gets nothing from it — their
role was already fixed the moment their bearer token was matched,
before this dependency (or the route handler) ever looks at the
request body.

Design decision — roles are bound to *distinct, optional* tokens
rather than a single token carrying an encoded claim (a JWT, a scope
list), because this project has no identity provider and the brief is
explicit that it shouldn't grow one. `AISOC_SOAR_ENGINE_TOKEN` (File 1's
existing credential) is bound to ADMIN, so every caller who already has
it today — including `soc-dashboard-api`'s server-side proxy (File 2)
— keeps exactly the access they have now: this is what "authorization
must be enforced once the token is configured" means in practice, not
a new restriction on existing callers. The four `_READONLY`/`_ANALYST`/
`_OPERATOR`/`_APPROVER` tokens are net-new and entirely optional: unset
(the default) simply means no caller can authenticate as that role —
an operator who later wants a scoped-down integration credential (e.g.
a read-only export job) sets one, without touching this file again.

Design decision — when NO role token is configured at all (none of the
five env vars set), authorization is fully open, matching File 1's own
opt-in convention and keeping every existing test that runs with auth
unset green without modification. The moment any one of the five is
set, authorization is enforced for every route gated by `require_
permission` — there is no partial state where authentication is on but
authorization is silently skipped.
"""

from __future__ import annotations

import logging
import os
import secrets
from enum import Enum

from fastapi import HTTPException, Request, status

from .rate_limit import RateLimitCategory, RateLimitResult, RateLimiter

logger = logging.getLogger("soar_engine.auth")

_TOKEN_ENV_VAR = "AISOC_SOAR_ENGINE_TOKEN"


def _rate_limiter(request: Request) -> RateLimiter | None:
    return getattr(request.app.state, "rate_limiter", None)


def _client_peer(request: Request) -> str:
    # The one safe, non-spoofable network-level identifier available --
    # NOT X-Forwarded-For (nothing in this project's nginx config or
    # soc-dashboard-api's proxy establishes/sanitizes it; see File 7's
    # inspection notes). In the real deployed topology this is almost
    # always soc-dashboard-api's own container IP (a single shared
    # value for all real browser users), since File 5 removed SOAR's
    # host port and File 6 confirmed the browser never reaches this
    # service directly -- it still correctly distinguishes real callers
    # for anything else that reaches soar-engine directly on the Docker
    # network, or a bare-metal local-dev process.
    return request.client.host if request.client is not None else "unknown"


def _resource_ids_from_path(request: Request) -> dict[str, str | None]:
    # Route param names (run_id/step_execution_id/playbook_id) match
    # AuditEntry's own dedicated columns exactly -- see service.py's
    # route definitions -- so this is a direct lookup, not a parser.
    # Phase 3 File 9: lets a denial/rate-limit audit event say WHICH
    # run/step/playbook was involved whenever the route's own path
    # names one, not just "some request was denied."
    params = request.path_params
    return {"run_id": params.get("run_id"), "step_execution_id": params.get("step_execution_id"), "playbook_id": params.get("playbook_id")}


def _append_audit_safe(
    request: Request, *, event_type: str, actor: str, detail: dict | None = None,
    run_id: str | None = None, step_execution_id: str | None = None, playbook_id: str | None = None,
) -> None:
    """Shared, best-effort audit write for this module's authentication/
    authorization/rate-limit events (Phase 3 File 9) -- mirrors the
    established "never let audit-writing turn a clean security decision
    into a 500" pattern _record_denial already used (File 3). `detail`
    is redacted at the store's own write boundary (store.append_audit),
    not here -- one centralized sanitizer, not one per call site."""
    store = getattr(request.app.state, "store", None)
    if store is None:
        return
    try:
        from .models import AuditEntry

        store.append_audit(AuditEntry(
            event_type=event_type, actor=actor, detail=detail or {},
            run_id=run_id, step_execution_id=step_execution_id, playbook_id=playbook_id,
        ))
    except Exception:
        logger.exception("failed to record %s audit event — continuing", event_type)


def _raise_rate_limited(result: RateLimitResult) -> None:
    # "unavailable" = Redis required for this category and is down --
    # fail-closed (see rate_limit.py's module docstring) -- distinct
    # from a caller genuinely being over their limit, so this is a 503,
    # not a 429: we can't safely verify the limit right now, we aren't
    # claiming they exceeded it.
    if result.backend == "unavailable":
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="rate limiting temporarily unavailable — try again shortly",
            headers={"Retry-After": str(result.reset_seconds)},
        )
    raise HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail="rate limit exceeded",
        headers={
            "Retry-After": str(result.reset_seconds),
            "X-RateLimit-Limit": str(result.limit),
            "X-RateLimit-Remaining": str(result.remaining),
            "X-RateLimit-Reset": str(result.reset_seconds),
        },
    )


def _configured_token() -> str | None:
    # Re-read the environment on every call, not cached at import time —
    # tests set/unset this env var per-case and expect the change to
    # take effect without a process restart (see soc-dashboard-api's
    # own auth.py for the identical reasoning).
    return os.environ.get(_TOKEN_ENV_VAR) or None


def _matches(candidate: str | None, expected: str) -> bool:
    if not candidate:
        return False
    return secrets.compare_digest(candidate, expected)


def warn_if_unauthenticated() -> None:
    """Called once at startup so a missing token is a loud, honest gap,
    never a silent one. soar-engine can trigger real playbook runs,
    approve pending destructive steps, and execute actions like
    kill_process/block_ip/isolate_endpoint — an unset token here is a
    materially worse exposure than the same gap on the read-only
    dashboard API."""
    if _configured_token() is None:
        logger.warning(
            "%s is not set — soar-engine's API is running with NO authentication. "
            "Any caller who can reach this service can trigger playbook runs, approve "
            "pending steps, and execute real response actions. Set %s before exposing "
            "this beyond local development.",
            _TOKEN_ENV_VAR,
            _TOKEN_ENV_VAR,
        )


def require_bearer_token(request: Request) -> None:
    """FastAPI dependency — attach to every route that serves or mutates
    real SOAR state. Deliberately NOT attached to `/health` (see
    service.py): container orchestration needs an unauthenticated
    liveness probe, and that endpoint returns no SOAR data and performs
    no action."""
    expected = _configured_token()
    if expected is None:
        return  # no token configured — see module docstring on why this is allowed, not silent

    header = request.headers.get("authorization", "")
    scheme, _, candidate = header.partition(" ")
    if scheme.lower() != "bearer" or not _matches(candidate, expected):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid or missing bearer token")


class Permission(str, Enum):
    SOAR_READ = "SOAR_READ"
    SOAR_PLAYBOOK_WRITE = "SOAR_PLAYBOOK_WRITE"
    SOAR_EXECUTE = "SOAR_EXECUTE"
    SOAR_APPROVE = "SOAR_APPROVE"
    SOAR_AUDIT = "SOAR_AUDIT"


class Role(str, Enum):
    READ_ONLY = "READ_ONLY"
    ANALYST = "ANALYST"
    OPERATOR = "OPERATOR"
    APPROVER = "APPROVER"
    ADMIN = "ADMIN"


# Deliberately minimal: READ_ONLY can only look; ANALYST adds audit-log
# visibility (forensics, still no ability to act); OPERATOR can manage
# playbooks and trigger/rollback runs but not approve destructive steps
# or read the audit trail; APPROVER's whole job is the approval queue
# plus enough READ to see what it's approving; ADMIN — today, in
# practice, whoever holds AISOC_SOAR_ENGINE_TOKEN — has every
# permission, identical to what that one token already grants pre-RBAC.
_ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.READ_ONLY: frozenset({Permission.SOAR_READ}),
    Role.ANALYST: frozenset({Permission.SOAR_READ, Permission.SOAR_AUDIT}),
    Role.OPERATOR: frozenset({Permission.SOAR_READ, Permission.SOAR_PLAYBOOK_WRITE, Permission.SOAR_EXECUTE}),
    Role.APPROVER: frozenset({Permission.SOAR_READ, Permission.SOAR_APPROVE}),
    Role.ADMIN: frozenset(Permission),
}

# One env var per role, each optional except the ADMIN one (which is
# File 1's pre-existing AISOC_SOAR_ENGINE_TOKEN, kept unrenamed so every
# already-configured deployment keeps working). See module docstring
# for why distinct tokens, not an encoded claim, is the right shape here.
_ROLE_TOKEN_ENV_VARS: dict[Role, str] = {
    Role.ADMIN: "AISOC_SOAR_ENGINE_TOKEN",
    Role.READ_ONLY: "AISOC_SOAR_ENGINE_TOKEN_READONLY",
    Role.ANALYST: "AISOC_SOAR_ENGINE_TOKEN_ANALYST",
    Role.OPERATOR: "AISOC_SOAR_ENGINE_TOKEN_OPERATOR",
    Role.APPROVER: "AISOC_SOAR_ENGINE_TOKEN_APPROVER",
}


def _configured_role_tokens() -> dict[Role, str]:
    # Re-read per call, same reasoning as _configured_token() above.
    tokens: dict[Role, str] = {}
    for role, var in _ROLE_TOKEN_ENV_VARS.items():
        value = os.environ.get(var)
        if value:
            tokens[role] = value
    return tokens


def _authenticate_role(request: Request) -> Role | None:
    """Resolves the Role the caller actually authenticated as, from the
    bearer token they presented — never from any client-supplied field.
    Returns None only when zero role tokens are configured anywhere
    (full opt-out, matching require_bearer_token's own unset-token
    behavior above). Raises 401 the moment at least one role token IS
    configured and the caller's header doesn't match any of them —
    there is no silent downgrade to "unauthenticated but allowed."

    File 7 -- brute-force guarding: before comparing anything, checks
    (read-only, does NOT itself count as an attempt) whether this peer
    has already exhausted the AUTH-attempt budget, and fails fast with
    429 if so, skipping the comparison entirely. Only a credential that
    then actually fails validation increments that budget
    (`record_failed_auth`) -- a normal, successfully-authenticated
    caller's traffic never touches it. See rate_limit.py's module
    docstring for why this is deliberately NOT a ceiling on all traffic.

    File 9 -- audits every outcome: `authentication_success` (actor is
    the resolved role, never a client-supplied field), `authentication_
    failure` (actor is "anonymous" -- there is no established identity
    for a failed attempt, only a network-level peer, which goes in
    `detail`, never as `actor`), and `authentication_rate_limited`
    exactly once per identity that crosses the threshold -- never once
    per rejected request after that, which would let an attacker flood
    the audit log for free (see the `result.remaining == 0` comment
    below for exactly how that single crossing is detected for this
    peek-then-record pattern specifically). Never logs the presented
    token/credential itself in any of these.
    """
    configured = _configured_role_tokens()
    if not configured:
        return None

    limiter = _rate_limiter(request)
    peer = _client_peer(request)
    if limiter is not None:
        check = limiter.peek_auth_blocked(peer)
        if not check.allowed:
            _raise_rate_limited(check)

    header = request.headers.get("authorization", "")
    scheme, _, candidate = header.partition(" ")
    if scheme.lower() == "bearer":
        for role, token in configured.items():
            if _matches(candidate, token):
                _append_audit_safe(
                    request, event_type="authentication_success", actor=f"role:{role.value}",
                    detail={"method": request.method, "path": request.url.path},
                )
                return role

    _append_audit_safe(
        request, event_type="authentication_failure", actor="anonymous",
        detail={"peer": peer, "method": request.method, "path": request.url.path},
    )
    if limiter is not None:
        result = limiter.record_failed_auth(peer)
        # NOT result.just_exceeded (that's count == limit + 1, correct
        # for hit()'s always-increments-even-when-blocked semantics --
        # see require_permission below). This call site is different:
        # peek_auth_blocked() above blocks BEFORE record_failed_auth
        # ever runs again once the count reaches the limit, so the
        # count can never actually reach limit + 1 here -- it saturates
        # at exactly `limit` and every later peek sees the same value.
        # `remaining == 0` is the one call where that saturation first
        # happens (count just reached `limit`), which is exactly once
        # per window for this identity -- the correct crossing signal
        # for a peek-then-conditionally-record pattern.
        if result.remaining == 0:
            _append_audit_safe(
                request, event_type="authentication_rate_limited", actor="anonymous",
                detail={"peer": peer, "category": RateLimitCategory.AUTH.value, "reason": "authentication attempt budget exceeded"},
            )
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid or missing bearer token")


def _record_denial(request: Request, *, role: Role, permission: Permission) -> None:
    """Best-effort audit trail for a 403 — must never itself be able to
    turn a clean denial into a 500, so failures here are logged and
    swallowed, not raised. Reuses SOARStore.append_audit (store.py),
    the exact same sink engine.py writes run/step/approval events to —
    one audit_log table, not a second parallel one for this concern.

    File 9 -- strengthened over File 3's original version: now also
    records the specific run/step/playbook ID from the route's own path
    params when the denied route names one (e.g. a 403 on
    POST /runs/{run_id}/rollback now says which run), and an explicit
    human-readable `reason` rather than leaving it implicit in
    `required_permission` alone."""
    ids = _resource_ids_from_path(request)
    _append_audit_safe(
        request, event_type="authorization_denied", actor=f"role:{role.value}",
        detail={
            "method": request.method, "path": request.url.path, "required_permission": permission.value,
            "reason": f"role '{role.value}' lacks permission '{permission.value}'",
        },
        **ids,
    )


# File 7 -- which rate-limit bucket each RBAC permission counts against.
# SOAR_READ and SOAR_AUDIT share "read" (both GET-only, no side
# effects); SOAR_PLAYBOOK_WRITE and SOAR_EXECUTE share "write" (the
# suggested starting policy gives WRITE/EXECUTE one combined limit, not
# two independent ones); SOAR_APPROVE is its own category since it
# gates the actual release of a paused destructive step.
_RATE_LIMIT_CATEGORY_FOR_PERMISSION: dict[Permission, RateLimitCategory] = {
    Permission.SOAR_READ: RateLimitCategory.READ,
    Permission.SOAR_AUDIT: RateLimitCategory.READ,
    Permission.SOAR_PLAYBOOK_WRITE: RateLimitCategory.WRITE,
    Permission.SOAR_EXECUTE: RateLimitCategory.WRITE,
    Permission.SOAR_APPROVE: RateLimitCategory.APPROVE,
}


def require_permission(permission: Permission):
    """FastAPI dependency factory — attach the *specific* permission each
    route needs (see the table in this file's docstring / service.py's
    route wiring), not a single blanket "has a token" gate. A caller
    with a valid token whose role lacks `permission` gets 403, not 200:
    this is what turns "the API requires a token" (require_bearer_token,
    above) into "the API restricts what an authenticated caller can do."

    File 7 -- once authenticated and authorized, every request also
    counts against its category's per-principal rate limit (see
    rate_limit.py) -- keyed by the same trusted principal self-approval
    prevention (File 4) already uses, never anything client-supplied.
    """

    def _dependency(request: Request) -> None:
        role = _authenticate_role(request)
        if role is None:
            return  # no role token configured anywhere -- fully open, see module docstring
        if permission not in _ROLE_PERMISSIONS[role]:
            _record_denial(request, role=role, permission=permission)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"role '{role.value}' does not have permission '{permission.value}'",
            )

        limiter = _rate_limiter(request)
        if limiter is not None:
            category = _RATE_LIMIT_CATEGORY_FOR_PERMISSION[permission]
            result = limiter.hit(category, principal_from_role(role))
            if not result.allowed:
                # File 9: audited exactly once per identity that crosses
                # the threshold (just_exceeded), never once per rejected
                # request after that -- same amplification concern as
                # authentication_rate_limited above. The "unavailable"
                # (Redis down, fail-closed) case is deliberately not
                # audited here -- not one of the two rate-limit event
                # types this file's taxonomy calls for.
                if result.just_exceeded:
                    ids = _resource_ids_from_path(request)
                    _append_audit_safe(
                        request, event_type="authorization_rate_limited", actor=f"role:{role.value}",
                        detail={"category": category.value, "permission": permission.value, "path": request.url.path, "reason": "rate limit exceeded"},
                        **ids,
                    )
                _raise_rate_limited(result)

        request.state.soar_role = role

    return _dependency


# --- self-approval prevention (File 4) --------------------------------

# The fixed principal recorded as `requested_by` for a playbook run the
# TriggerWorker started on its own (see worker.py) -- never attributed to
# a human, and never able to collide with a real `role:*` principal, so
# a human approver can never accidentally (or deliberately) be treated
# as having "requested" an automated run.
SYSTEM_TRIGGER_WORKER_PRINCIPAL = "system:trigger-worker"

# Same `system:*` identity namespace, for the startup sample-playbook
# seeder (bootstrap.py, Phase 3 File 11) -- a bootstrap-created playbook
# must never look like a human administrator authored it (checked via
# playbook_versions.author / the resulting audit entry's actor).
SYSTEM_SOAR_BOOTSTRAP_PRINCIPAL = "system:soar-bootstrap"


def principal_from_role(role: Role) -> str:
    """The strongest caller identity this project's shared-role-token
    model can actually produce: WHICH role's token authenticated the
    request, not a per-human identity. If two people are handed the same
    role's token, this system cannot tell them apart -- that is a real,
    documented limitation of a shared-credential design, not something
    self-approval prevention (service.py) can paper over by pretending a
    client-supplied field is trustworthy. See this file's Role/Permission
    docstring for why distinct-token-per-role was the model chosen here."""
    return f"role:{role.value}"


def current_principal(request: Request) -> str | None:
    """The authenticated principal for this request, using the Role
    require_permission already resolved and stashed on request.state
    (never re-derived from anything client-supplied). Returns None when
    no role token is configured anywhere -- the same fully-open dev-mode
    case require_permission itself treats as open; there is no trusted
    identity to hand back, and callers (service.py) must treat None as
    "self-approval prevention cannot apply here," not as a wildcard."""
    role = getattr(request.state, "soar_role", None)
    return principal_from_role(role) if role is not None else None
