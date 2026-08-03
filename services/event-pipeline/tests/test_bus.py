from __future__ import annotations

import asyncio

from pipeline.bus import EventBus

from .conftest import make_event


async def test_fan_out_to_multiple_subscribers():
    bus = EventBus()
    q1 = bus.subscribe("a", maxsize=10)
    q2 = bus.subscribe("b", maxsize=10)
    event = make_event(1)

    await bus.publish(event)

    assert q1.get_nowait() is event
    assert q2.get_nowait() is event


async def test_multiple_producers_fan_in_to_one_subscriber():
    bus = EventBus()
    q = bus.subscribe("only", maxsize=1000)

    async def producer(offset: int) -> None:
        for i in range(10):
            await bus.publish(make_event(offset + i))

    await asyncio.gather(producer(0), producer(100), producer(200))

    assert q.qsize() == 30
    assert bus.stats.published == 30


async def test_drop_oldest_bounds_queue_size_and_keeps_latest_events():
    bus = EventBus()
    q = bus.subscribe("slow", maxsize=3, drop_policy="drop_oldest")

    for i in range(10):
        await bus.publish(make_event(i))

    assert q.qsize() == 3
    remaining_ids = [q.get_nowait().payload["id"] for _ in range(3)]
    assert remaining_ids == ["7", "8", "9"]
    assert bus.stats.dropped == 7
    assert bus.stats.per_subscriber_dropped["slow"] == 7


async def test_block_policy_applies_backpressure_to_publisher():
    bus = EventBus()
    q = bus.subscribe("durable", maxsize=1, drop_policy="block")
    await bus.publish(make_event(0))
    assert q.qsize() == 1

    publish_task = asyncio.create_task(bus.publish(make_event(1)))
    await asyncio.sleep(0.05)
    assert not publish_task.done()

    q.get_nowait()
    await asyncio.wait_for(publish_task, timeout=1)
    assert q.qsize() == 1


async def test_unsubscribe_stops_further_delivery():
    bus = EventBus()
    q = bus.subscribe("temp", maxsize=10)

    bus.unsubscribe("temp")
    await bus.publish(make_event(0))

    assert q.qsize() == 0
    assert "temp" not in bus.subscriber_names


async def test_subscribing_the_same_name_twice_raises():
    bus = EventBus()
    bus.subscribe("dup", maxsize=10)
    try:
        bus.subscribe("dup", maxsize=10)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for duplicate subscriber name")
