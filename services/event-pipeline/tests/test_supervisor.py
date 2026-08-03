from __future__ import annotations

import asyncio

from pipeline.supervisor import Supervisor


async def test_supervisor_restarts_a_crashed_task():
    supervisor = Supervisor(restart_backoff_seconds=0.05, restart_backoff_max_seconds=0.2)
    attempts = 0

    async def flaky() -> None:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise RuntimeError("boom")
        await asyncio.sleep(10)

    supervisor.add("flaky", flaky)
    run_task = asyncio.create_task(supervisor.run())
    try:
        await asyncio.sleep(0.6)
        assert attempts >= 3
    finally:
        supervisor.request_shutdown()
        await asyncio.wait_for(run_task, timeout=2)


async def test_supervisor_graceful_shutdown_runs_task_cleanup():
    supervisor = Supervisor()
    cleaned_up = False

    async def task_fn() -> None:
        nonlocal cleaned_up
        try:
            await asyncio.sleep(10)
        finally:
            cleaned_up = True

    supervisor.add("t", task_fn)
    run_task = asyncio.create_task(supervisor.run())
    await asyncio.sleep(0.2)
    supervisor.request_shutdown()
    await asyncio.wait_for(run_task, timeout=2)

    assert cleaned_up


async def test_supervisor_runs_multiple_tasks_concurrently():
    supervisor = Supervisor()
    counters = {"a": 0, "b": 0}

    async def make_task(name: str) -> None:
        while True:
            counters[name] += 1
            await asyncio.sleep(0.03)

    supervisor.add("a", lambda: make_task("a"))
    supervisor.add("b", lambda: make_task("b"))
    run_task = asyncio.create_task(supervisor.run())
    await asyncio.sleep(0.3)
    supervisor.request_shutdown()
    await asyncio.wait_for(run_task, timeout=2)

    assert counters["a"] > 0
    assert counters["b"] > 0


async def test_supervisor_one_crashing_task_does_not_affect_others():
    supervisor = Supervisor(restart_backoff_seconds=0.05, restart_backoff_max_seconds=0.2)
    healthy_ticks = 0

    async def crashes_forever() -> None:
        raise RuntimeError("always fails")

    async def healthy() -> None:
        nonlocal healthy_ticks
        while True:
            healthy_ticks += 1
            await asyncio.sleep(0.03)

    supervisor.add("crashes", crashes_forever)
    supervisor.add("healthy", healthy)
    run_task = asyncio.create_task(supervisor.run())
    await asyncio.sleep(0.4)
    supervisor.request_shutdown()
    await asyncio.wait_for(run_task, timeout=2)

    assert healthy_ticks > 5
