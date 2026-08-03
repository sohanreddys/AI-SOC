from __future__ import annotations

import asyncio

from alert_engine.grouping import AlertGrouper

from .conftest import make_alert


def test_alerts_with_same_host_join_one_group():
    grouper = AlertGrouper(window_seconds=60)
    grouper.add(make_alert(1, host="h1"))
    grouper.add(make_alert(2, host="h1"))
    assert grouper.pending_count == 1


def test_alerts_with_different_hosts_form_separate_groups():
    grouper = AlertGrouper(window_seconds=60)
    grouper.add(make_alert(1, host="h1"))
    grouper.add(make_alert(2, host="h2"))
    assert grouper.pending_count == 2


def test_pop_ready_returns_nothing_before_window_elapses():
    grouper = AlertGrouper(window_seconds=60)
    grouper.add(make_alert(1, host="h1"))
    assert grouper.pop_ready() == []


async def test_pop_ready_returns_group_after_window_elapses():
    grouper = AlertGrouper(window_seconds=0.1)
    grouper.add(make_alert(1, host="h1"))
    grouper.add(make_alert(2, host="h1"))
    await asyncio.sleep(0.15)
    ready = grouper.pop_ready()
    assert len(ready) == 1
    assert ready[0].count == 2
    assert grouper.pending_count == 0


def test_pop_all_flushes_regardless_of_window():
    grouper = AlertGrouper(window_seconds=999)
    grouper.add(make_alert(1, host="h1"))
    grouper.add(make_alert(2, host="h2"))
    groups = grouper.pop_all()
    assert len(groups) == 2
    assert grouper.pending_count == 0


def test_max_severity_reflects_worst_alert_in_group():
    grouper = AlertGrouper(window_seconds=60)
    grouper.add(make_alert(1, host="h1", severity="low"))
    grouper.add(make_alert(2, host="h1", severity="critical"))
    grouper.add(make_alert(3, host="h1", severity="medium"))
    group = grouper.pop_all()[0]
    assert group.max_severity == "critical"
