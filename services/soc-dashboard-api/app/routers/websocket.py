"""Live monitoring — WebSocket push, with auto-refresh REST polling as the
fallback the frontend always has available.

Design decision — both a WebSocket and plain REST polling exist, on
purpose, not as a redundant belt-and-suspenders: "live monitoring" and
"auto refresh" are two different requirements, satisfied two different
ways. The WebSocket is genuinely event-driven — a new alert is pushed the
moment `DataStore.refresh()` (or, in demo mode, `inject_demo_tick()`) sees
one, no polling delay. The frontend's `useAutoRefresh` hook (see
`hooks.ts`) independently re-fetches the REST endpoints on an interval
regardless of the socket, so the dashboard still updates even if a
WebSocket connection drops or is blocked by a restrictive network — the
socket makes updates *faster*, the polling makes them *resilient*.

Design decision — `ConnectionManager` only ever fans out to sockets on
*this* process, on purpose: it has no idea whether it's the only replica
running or one of several. Cross-replica fan-out (a client on replica A
needs to see an alert replica B's background loop noticed) is a separate
concern, handled by `../live_notifier.py`'s `LiveNotifier` — which
degrades to calling straight into this `ConnectionManager` when no Redis
is configured, so a single-instance deployment pays nothing for
infrastructure it doesn't need. See that module's docstring for the full
reasoning.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, WebSocket, WebSocketDisconnect, status

from ..auth import authorize_websocket
from ..config import allowed_origins

logger = logging.getLogger("dashboard.websocket")


def _is_allowed_origin(origin: str, websocket: WebSocket) -> bool:
    """True same-origin (the Origin header's host:port matches this
    request's own Host header) is always allowed, in addition to whatever
    AISOC_CORS_ORIGINS explicitly lists.

    This exists because a first version of this check only consulted
    allowed_origins(), whose default value is scoped to the local Vite
    dev-server origins (see config.py) -- verified live against the real
    nginx-fronted deployment that this silently rejected every legitimate
    connection, since the browser's real Origin there (e.g.
    "http://localhost", no :5173) was never in that dev-only default
    list. Same-origin is the actual common case this project's own
    architecture documents (nginx serves both the SPA and proxies /ws/
    from one origin — see docker/nginx/nginx.conf); AISOC_CORS_ORIGINS is
    for the opposite, explicitly-configured case where the SPA is
    deliberately served from a different origin than the API.
    """
    if origin in allowed_origins():
        return True
    host_header = websocket.headers.get("host")
    if not host_header:
        return False
    return urlsplit(origin).netloc == host_header

router = APIRouter()


class ConnectionManager:
    def __init__(self) -> None:
        self._connections: set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        async with self._lock:
            self._connections.add(websocket)

    async def disconnect(self, websocket: WebSocket) -> None:
        async with self._lock:
            self._connections.discard(websocket)

    async def broadcast(self, message: dict[str, Any]) -> None:
        async with self._lock:
            connections = list(self._connections)
        dead: list[WebSocket] = []
        for websocket in connections:
            try:
                await websocket.send_json(message)
            except Exception:
                dead.append(websocket)
        if dead:
            async with self._lock:
                for websocket in dead:
                    self._connections.discard(websocket)


manager = ConnectionManager()


@router.websocket("/ws/live")
async def live(websocket: WebSocket) -> None:
    # Two independent checks, both closing early rather than after
    # accept() — see ../auth.py's module docstring and the enterprise
    # security review (docs/ENTERPRISE_SECURITY_REVIEW.md §2.2) for why
    # both are needed: WebSocket handshakes bypass CORS/SOP entirely, so
    # a page on another origin could otherwise open this connection and
    # silently receive the live alert feed regardless of AISOC_API_TOKEN.
    #
    # Origin is only checked when present — browsers always send it (that's
    # the scenario this defends against); non-browser clients (a CLI
    # client, an internal service, this project's own docs examples) often
    # don't send one at all, and are gated by the token check below instead.
    origin = websocket.headers.get("origin")
    if origin is not None and not _is_allowed_origin(origin, websocket):
        logger.warning("rejected /ws/live connection from disallowed origin %r", origin)
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return
    if not await authorize_websocket(websocket):
        logger.warning("rejected /ws/live connection: missing or invalid token")
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    await manager.connect(websocket)
    try:
        while True:
            # This connection is push-only from the server's side; we still
            # need to await *something* so a client disconnect is detected
            # (a closed socket surfaces here as WebSocketDisconnect) rather
            # than leaking a connection this process thinks is still open.
            await websocket.receive_text()
    except WebSocketDisconnect:
        await manager.disconnect(websocket)
