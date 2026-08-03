"""Shared-secret bearer-token authentication.

Design decision — a floor, not a ceiling: the enterprise security review
(see ../../../docs/ENTERPRISE_SECURITY_REVIEW.md §2.2) found the dashboard
API had zero authentication of any kind, relying entirely on "nginx sits
in front of it" — an assumption the project's own DEPLOYMENT.md documents
several realistic ways to violate (scaling, a port-forward, a
NetworkPolicy gap). A single shared secret is not real multi-user
identity/RBAC (that's real follow-up work, tracked in
docs/FUTURE_SCOPE.md §6) — it is the smallest change that closes the
"anonymous caller gets the whole SOC's evidence" gap for the common case
of a small analyst team behind one trusted boundary.

Design decision — opt-in, not mandatory: if AISOC_API_TOKEN is unset, every
request is allowed through, exactly like before this module existed. This
matches this project's established pattern (every optional dependency
degrades to a disclosed state rather than refusing to start) and, more
concretely, keeps local development, the existing test suite, and the
documented quick-start (`docker compose up -d`, no token setup) working
unchanged. What's new is that the degraded state is no longer silent: a
missing token now logs a startup warning loud enough to notice, instead of
just quietly having no protection.
"""

from __future__ import annotations

import logging
import os
import secrets

from fastapi import HTTPException, Request, WebSocket, status

logger = logging.getLogger("dashboard.auth")

_TOKEN_ENV_VAR = "AISOC_API_TOKEN"


def _configured_token() -> str | None:
    # Re-read the environment on every call rather than caching at import
    # time — tests set/unset this env var per-case and expect the change
    # to take effect without a process restart.
    return os.environ.get(_TOKEN_ENV_VAR) or None


def _matches(candidate: str | None, expected: str) -> bool:
    if not candidate:
        return False
    return secrets.compare_digest(candidate, expected)


def warn_if_unauthenticated() -> None:
    """Called once at startup so a missing token is a loud, honest gap,
    never a silent one — see module docstring."""
    if _configured_token() is None:
        logger.warning(
            "%s is not set — the dashboard API is running with NO authentication. "
            "Every alert, host, and evidence record is readable by anyone who can "
            "reach this API. Set %s before exposing this beyond local development.",
            _TOKEN_ENV_VAR,
            _TOKEN_ENV_VAR,
        )


def require_bearer_token(request: Request) -> None:
    """FastAPI dependency — attach to every router that serves real data.

    Deliberately NOT attached to /healthz (see main.py): container
    orchestration needs an unauthenticated liveness probe, and that
    endpoint returns no SOC data, only "process is up."
    """
    expected = _configured_token()
    if expected is None:
        return  # no token configured — see module docstring on why this is allowed, not silent

    header = request.headers.get("authorization", "")
    scheme, _, candidate = header.partition(" ")
    if scheme.lower() != "bearer" or not _matches(candidate, expected):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid or missing bearer token")


async def authorize_websocket(websocket: WebSocket) -> bool:
    """Returns True if the connection may proceed. Caller is responsible
    for closing the socket (with a clear policy-violation code) on False —
    a dependency-raised HTTPException doesn't map cleanly onto the
    WebSocket handshake, so this is checked explicitly in the route body
    instead of via Depends().

    Browsers' native WebSocket API cannot set an Authorization header, so
    the token is accepted as a query parameter here — the standard
    workaround for this exact limitation. Query-string tokens are logged
    by most reverse proxies by default; this project's nginx config
    disables access logging specifically on the /ws/ location to avoid
    writing the token to access.log in plaintext (see
    docker/nginx/nginx.conf's /ws/ location comment).
    """
    expected = _configured_token()
    if expected is None:
        return True  # no token configured — see module docstring

    candidate = websocket.query_params.get("token")
    return _matches(candidate, expected)
