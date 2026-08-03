# Cross-replica WebSocket fan-out — the piece websocket.py's original
# design deliberately left out ("this process is the only writer... Redis
# pub/sub here would be infrastructure for a scale this single-instance
# dashboard doesn't have"), which stopped being true the moment this
# service runs as multiple container replicas behind nginx (see
# docker-compose.yml's dashboard-api service and DEPLOYMENT.md's scaling
# section). A client connected to replica A's WebSocket needs to see an
# alert replica B's background loop noticed — a purely local
# ConnectionManager can't do that; only something both replicas can see
# can. Redis pub/sub is the smallest thing that provides "both replicas
# can see it": no message durability, ordering, or delivery guarantees are
# needed here, just "everyone currently subscribed gets a copy," which is
# exactly what PUBLISH/SUBSCRIBE is.
#
# With AISOC_REDIS_URL unset, `publish()` degrades to exactly the original
# local-only broadcast — a single-replica deployment (the default; see
# docker-compose.yml) never needs Redis for this at all, and doesn't pay
# for it.

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

from .routers.websocket import manager

logger = logging.getLogger("dashboard.live_notifier")

CHANNEL = "aisoc:live"


class LiveNotifier:
    def __init__(self, redis_url: str | None) -> None:
        self._redis_url = redis_url
        self._redis: Any = None
        self._pubsub: Any = None
        self._listen_task: asyncio.Task | None = None

    @property
    def distributed(self) -> bool:
        return self._redis is not None

    async def start(self) -> None:
        if not self._redis_url:
            logger.info("AISOC_REDIS_URL not set — WebSocket fan-out is local to this replica only")
            return
        try:
            import redis.asyncio as redis

            client = redis.from_url(self._redis_url, decode_responses=True)
            await client.ping()
            pubsub = client.pubsub()
            # Subscribing here, before start() returns, closes a real
            # race: if the subscription were only registered inside the
            # background _listen() task, a publish() called immediately
            # after start() could fire before that task ever got
            # scheduled, and the message would be silently missed. Doing
            # it inline means "start() returned" genuinely implies "this
            # replica is now receiving broadcasts."
            await pubsub.subscribe(CHANNEL)
        except Exception:
            logger.exception("could not connect to Redis at %s — falling back to local-only fan-out", self._redis_url)
            return
        self._redis = client
        self._pubsub = pubsub
        self._listen_task = asyncio.create_task(self._listen())
        logger.info("connected to Redis — WebSocket fan-out is now cross-replica")

    async def _listen(self) -> None:
        pubsub = self._pubsub
        try:
            async for message in pubsub.listen():
                if message["type"] != "message":
                    continue
                try:
                    payload = json.loads(message["data"])
                except json.JSONDecodeError:
                    logger.warning("dropping malformed message on %s", CHANNEL)
                    continue
                await manager.broadcast(payload)
        finally:
            await pubsub.unsubscribe(CHANNEL)

    async def publish(self, message: dict[str, Any]) -> None:
        if self._redis is None:
            await manager.broadcast(message)
            return
        # Deliberately not also calling manager.broadcast() here: this
        # replica's own _listen() task is itself subscribed to CHANNEL and
        # will receive this exact message back, so every replica —
        # including this one — reacts through the identical code path.
        # That symmetry is what keeps local-only and cross-replica mode
        # behaviorally the same from publish()'s caller's point of view.
        await self._redis.publish(CHANNEL, json.dumps(message))

    async def stop(self) -> None:
        if self._listen_task is not None:
            self._listen_task.cancel()
            try:
                await self._listen_task
            except asyncio.CancelledError:
                pass
        if self._redis is not None:
            await self._redis.aclose()
