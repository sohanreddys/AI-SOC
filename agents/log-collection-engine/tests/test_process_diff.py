from engine.collectors.network_monitor import ConnKey, diff_connections
from engine.collectors.process_monitor import ProcSnapshot, diff_process_snapshots


def _snap(pid, create_time, **info):
    return ProcSnapshot(pid=pid, create_time=create_time, info={"pid": pid, "create_time": create_time, **info})


def test_new_pid_is_a_start_event():
    previous = {}
    current = {100: _snap(100, 1.0, name="curl")}
    started, stopped = diff_process_snapshots(previous, current)
    assert [s.pid for s in started] == [100]
    assert stopped == []


def test_disappeared_pid_is_a_stop_event():
    previous = {100: _snap(100, 1.0, name="curl")}
    current = {}
    started, stopped = diff_process_snapshots(previous, current)
    assert started == []
    assert [s.pid for s in stopped] == [100]


def test_unchanged_pid_produces_no_events():
    previous = {100: _snap(100, 1.0, name="curl")}
    current = {100: _snap(100, 1.0, name="curl")}
    started, stopped = diff_process_snapshots(previous, current)
    assert started == []
    assert stopped == []


def test_pid_reuse_is_a_stop_and_a_start_not_a_no_op():
    # Same PID, different create_time => the OS recycled the PID for an
    # unrelated process. Treating this as "no change" would silently merge
    # two different processes into one history.
    previous = {100: _snap(100, 1.0, name="curl")}
    current = {100: _snap(100, 99.0, name="malicious_binary")}
    started, stopped = diff_process_snapshots(previous, current)
    assert [s.pid for s in started] == [100]
    assert started[0].info["name"] == "malicious_binary"
    assert [s.pid for s in stopped] == [100]
    assert stopped[0].info["name"] == "curl"


def test_network_diff_opened_and_closed():
    a = ConnKey(pid=1, laddr="127.0.0.1:1234", raddr="1.2.3.4:443", status="ESTABLISHED")
    b = ConnKey(pid=1, laddr="127.0.0.1:5555", raddr="1.2.3.4:443", status="ESTABLISHED")

    previous = {a}
    current = {b}
    opened, closed = diff_connections(previous, current)
    assert opened == [b]
    assert closed == [a]


def test_network_diff_unchanged_connection_is_silent():
    a = ConnKey(pid=1, laddr="127.0.0.1:1234", raddr="1.2.3.4:443", status="ESTABLISHED")
    opened, closed = diff_connections({a}, {a})
    assert opened == []
    assert closed == []
