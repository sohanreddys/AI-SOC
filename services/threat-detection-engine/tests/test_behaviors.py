from detection.behavior_engine import BehaviorEngine
from detection.behaviors import (
    CredentialAttackDetector,
    DataExfiltrationDetector,
    DnsTunnelingVolumeDetector,
    LateralMovementDetector,
    MalwareDropperBeaconDetector,
    PortScanDetector,
)

from .factories import auth_event, file_event, iso, network_event, zeek_conn_event, zeek_dns_event


def _run(detector_cls, events):
    engine = BehaviorEngine([detector_cls()])
    fired = []
    for event in events:
        fired.extend(engine.evaluate(event))
    return fired


# --- port scanning -----------------------------------------------------------
def test_port_scan_fires_on_many_distinct_ports():
    events = [
        network_event(500, "10.0.0.5:50000", f"10.0.0.9:{4000 + i}", timestamp=iso(i * 2))
        for i in range(16)
    ]
    fired = _run(PortScanDetector, events)
    assert any(d.rule_id == "BEHAVIOR-PORTSCAN-001" for d in fired)


def test_port_scan_does_not_fire_below_threshold():
    events = [
        network_event(500, "10.0.0.5:50000", f"10.0.0.9:{4000 + i}", timestamp=iso(i * 2))
        for i in range(5)
    ]
    fired = _run(PortScanDetector, events)
    assert fired == []


def test_port_scan_does_not_fire_outside_window():
    # Same 16 ports, but spread over 20 minutes — well outside the 60s window,
    # so no single window ever accumulates enough distinct ports.
    events = [
        network_event(500, "10.0.0.5:50000", f"10.0.0.9:{4000 + i}", timestamp=iso(i * 80))
        for i in range(16)
    ]
    fired = _run(PortScanDetector, events)
    assert fired == []


# --- credential attacks -------------------------------------------------------
def test_credential_attack_fires_on_five_failures():
    events = [auth_event("bob", "failure", timestamp=iso(i * 5)) for i in range(5)]
    fired = _run(CredentialAttackDetector, events)
    assert any(d.rule_id == "BEHAVIOR-CREDATTACK-001" for d in fired)


def test_credential_attack_does_not_fire_on_successes():
    events = [auth_event("bob", "success", timestamp=iso(i * 5)) for i in range(5)]
    fired = _run(CredentialAttackDetector, events)
    assert fired == []


def test_credential_attack_cooldown_suppresses_immediate_refire():
    events = [auth_event("bob", "failure", timestamp=iso(i * 5)) for i in range(12)]
    fired = _run(CredentialAttackDetector, events)
    # 12 failures would otherwise refire on every event past the threshold —
    # cooldown should collapse that to a single finding.
    assert len(fired) == 1


# --- data exfiltration --------------------------------------------------------
def test_data_exfiltration_fires_on_cumulative_bytes():
    events = [
        zeek_conn_event("10.0.0.5", 50000 + i, "203.0.113.9", 443, orig_bytes=6_000_000, timestamp=iso(i * 10))
        for i in range(5)
    ]  # 30 MB cumulative > 20 MB threshold
    fired = _run(DataExfiltrationDetector, events)
    assert any(d.rule_id == "BEHAVIOR-EXFIL-001" for d in fired)


def test_data_exfiltration_does_not_fire_below_threshold():
    events = [zeek_conn_event("10.0.0.5", 50000, "203.0.113.9", 443, orig_bytes=1000, timestamp=iso(0))]
    fired = _run(DataExfiltrationDetector, events)
    assert fired == []


# --- dns tunneling (volumetric) -----------------------------------------------
def test_dns_tunneling_fires_on_high_query_volume():
    events = [zeek_dns_event(f"{i:04d}abcd.tunnel.evil.net", timestamp=iso(i * 0.5)) for i in range(35)]
    fired = _run(DnsTunnelingVolumeDetector, events)
    assert any(d.rule_id == "BEHAVIOR-DNSTUNNEL-001" for d in fired)


def test_dns_tunneling_does_not_fire_on_normal_browsing():
    domains = ["www.apple.com", "www.google.com", "cdn.example.com"]
    events = [zeek_dns_event(d, timestamp=iso(i)) for i, d in enumerate(domains)]
    fired = _run(DnsTunnelingVolumeDetector, events)
    assert fired == []


# --- lateral movement ----------------------------------------------------------
def test_lateral_movement_fires_on_success_after_failures():
    events = [auth_event("bob", "failure", timestamp=iso(i * 5)) for i in range(4)]
    events.append(auth_event("bob", "success", timestamp=iso(30)))
    fired = _run(LateralMovementDetector, events)
    assert any(d.rule_id == "BEHAVIOR-LATERAL-001" for d in fired)


def test_lateral_movement_does_not_fire_on_lone_success():
    events = [auth_event("bob", "success", timestamp=iso(0))]
    fired = _run(LateralMovementDetector, events)
    assert fired == []


def test_lateral_movement_ignores_events_without_a_user():
    events = [auth_event(None, "failure", timestamp=iso(i * 5)) for i in range(4)]
    events.append(auth_event(None, "success", timestamp=iso(30)))
    fired = _run(LateralMovementDetector, events)
    assert fired == []  # no `user` means no key to group by — documented limitation


# --- malware dropper + beacon ---------------------------------------------------
def test_dropper_then_beacon_fires_when_both_signals_present():
    events = [
        file_event("/Users/x/Library/LaunchAgents/evil.plist", timestamp=iso(0)),
        network_event(999, "10.0.0.5:50000", "203.0.113.9:443", timestamp=iso(5)),
    ]
    fired = _run(MalwareDropperBeaconDetector, events)
    assert any(d.rule_id == "BEHAVIOR-MALWARE-001" for d in fired)


def test_persistence_write_alone_does_not_fire_dropper_beacon():
    events = [file_event("/Users/x/Library/LaunchAgents/evil.plist", timestamp=iso(0))]
    fired = _run(MalwareDropperBeaconDetector, events)
    assert fired == []


def test_network_activity_alone_does_not_fire_dropper_beacon():
    events = [network_event(999, "10.0.0.5:50000", "203.0.113.9:443", timestamp=iso(0))]
    fired = _run(MalwareDropperBeaconDetector, events)
    assert fired == []


# --- cross-cutting: one detector raising must not block the others -------------
def test_behavior_detector_exception_does_not_block_others():
    class BrokenDetector(PortScanDetector):
        behavior_id = "BROKEN-BEHAVIOR"

        def extract_key(self, event, structured):
            raise RuntimeError("simulated bug")

    engine = BehaviorEngine([BrokenDetector(), CredentialAttackDetector()])
    events = [auth_event("bob", "failure", timestamp=iso(i * 5)) for i in range(5)]
    fired = []
    for event in events:
        fired.extend(engine.evaluate(event))
    assert any(d.rule_id == "BEHAVIOR-CREDATTACK-001" for d in fired)
