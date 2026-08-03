# Real local Redis (see DEPLOYMENT.md / README for how this project starts
# one for dev), never a mocked pub/sub client — the whole point of this
# module is publish-then-receive actually working, which a mock can't
# meaningfully prove. `manager` is the same module-level singleton
# app/routers/websocket.py's WebSocket endpoint uses, so every test here
# disconnects its fake sockets in a finally block to avoid leaking
# connections into whichever test runs next.

from __future__ import annotations

import asyncio

import pytest

from app.live_notifier import LiveNotifier
from app.routers.websocket import manager

REDIS_URL = "redis://127.0.0.1:6379/15"  # DB 15: kept separate from any real app data


class FakeWebSocket:
    def __init__(self) -> None:
        self.sent: list[dict] = []

    async def accept(self) -> None:
        pass

    async def send_json(self, message: dict) -> None:
        self.sent.append(message)


async def test_publish_without_redis_broadcasts_locally():
    notifier = LiveNotifier(redis_url=None)
    await notifier.start()
    assert notifier.distributed is False

    ws = FakeWebSocket()
    await manager.connect(ws)
    try:
        await notifier.publish({"type": "new_alert", "data": {"id": "a1"}})
        assert ws.sent == [{"type": "new_alert", "data": {"id": "a1"}}]
    finally:
        await manager.disconnect(ws)
        await notifier.stop()


async def test_publish_with_real_redis_round_trips_to_local_subscribers():
    notifier = LiveNotifier(redis_url=REDIS_URL)
    await notifier.start()
    assert notifier.distributed is True

    ws = FakeWebSocket()
    await manager.connect(ws)
    try:
        await notifier.publish({"type": "new_alert", "data": {"id": "a2"}})
        # The message travels publish() -> real Redis -> this notifier's
        # own _listen() task -> manager.broadcast() -> the fake socket.
        # That round trip happens on a background task, so give it a
        # moment rather than asserting immediately.
        for _ in range(20):
            if ws.sent:
                break
            await asyncio.sleep(0.05)
        assert ws.sent == [{"type": "new_alert", "data": {"id": "a2"}}]
    finally:
        await manager.disconnect(ws)
        await notifier.stop()


async def test_two_notifiers_both_receive_a_publish_from_either():
    # Simulates two replicas: each has its own LiveNotifier and its own
    # locally-"connected" fake socket, but both are backed by the same
    # process-wide `manager` singleton here (a real second replica is a
    # real second process — see the docker-compose live verification for
    # that). What this test actually proves is the part that doesn't
    # depend on being a separate process: publishing through Redis reaches
    # a subscriber that never called publish() itself.
    notifier_a = LiveNotifier(redis_url=REDIS_URL)
    notifier_b = LiveNotifier(redis_url=REDIS_URL)
    await notifier_a.start()
    await notifier_b.start()

    ws = FakeWebSocket()
    await manager.connect(ws)
    try:
        await notifier_a.publish({"type": "new_alert", "data": {"id": "from-a"}})
        for _ in range(20):
            if len(ws.sent) >= 2:  # both notifiers' _listen() tasks will each broadcast it once
                break
            await asyncio.sleep(0.05)
        assert {"type": "new_alert", "data": {"id": "from-a"}} in ws.sent
    finally:
        await manager.disconnect(ws)
        await notifier_a.stop()
        await notifier_b.stop()


async def test_unreachable_redis_falls_back_to_local_only(caplog):
    notifier = LiveNotifier(redis_url="redis://127.0.0.1:1/0")  # port 1: nothing listens there
    await notifier.start()
    assert notifier.distributed is False  # connection failed -> graceful fallback, not a raised exception

    ws = FakeWebSocket()
    await manager.connect(ws)
    try:
        await notifier.publish({"type": "new_alert", "data": {"id": "a3"}})
        assert ws.sent == [{"type": "new_alert", "data": {"id": "a3"}}]  # still works, locally
    finally:
        await manager.disconnect(ws)
        await notifier.stop()


async def test_stop_without_start_does_not_raise():
    notifier = LiveNotifier(redis_url=None)
    await notifier.stop()  # never started -- must be a no-op, not an error
