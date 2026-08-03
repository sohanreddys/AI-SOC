# Fans events out to every connected dashboard/tooling client over a
# WebSocket, so downstream consumers get push delivery instead of having to
# poll a REST endpoint (the thing this whole pipeline replaces). Uses the
# asyncio-native `websockets.asyncio.server.broadcast()` (not the top-level
# `websockets.broadcast()`, which targets the legacy implementation's
# connection type and silently fails to write against `ServerConnection`
# objects from the modern asyncio server), which sends to every client
# without letting one slow client's TCP backpressure stall delivery to the
# others — the analogous problem to a slow subscriber queue, solved at the
# socket layer this time instead of the bus layer.
#
# drop_oldest is the right policy for this consumer's own bus queue: a
# WebSocket client that's behind only cares about the current state of the
# world, not a perfectly complete backlog — the archive sink is the
# durable record for anyone who needs that.

from __future__ import annotations

import asyncio
import json
import logging

from websockets.asyncio.server import ServerConnection, broadcast, serve

from ..models import Event
from .base import BaseConsumer

logger = logging.getLogger(__name__)


class WebSocketBroadcaster(BaseConsumer):
    queue_maxsize = 2000
    drop_policy = "drop_oldest"

    def __init__(self, host: str, port: int) -> None:
        self.name = "websocket-broadcaster"
        self._host = host
        self._port = port
        self._clients: set[ServerConnection] = set()

    async def run(self, queue: "asyncio.Queue[Event]") -> None:
        async with serve(self._handle_client, self._host, self._port):
            logger.info("websocket broadcaster listening on ws://%s:%d", self._host, self._port)
            while True:
                event = await queue.get()
                if self._clients:
                    broadcast(self._clients, json.dumps(event.to_ws_message()))

    async def _handle_client(self, websocket: ServerConnection) -> None:
        self._clients.add(websocket)
        logger.info("client connected (%d total)", len(self._clients))
        try:
            await websocket.wait_closed()
        finally:
            self._clients.discard(websocket)
            logger.info("client disconnected (%d total)", len(self._clients))

    @property
    def connected_clients(self) -> int:
        return len(self._clients)
