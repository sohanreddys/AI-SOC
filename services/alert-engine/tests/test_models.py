from __future__ import annotations

from alert_engine.models import Alert

from .conftest import make_alert


def test_from_raw_extracts_known_fields():
    alert = Alert.from_raw("detection", {
        "detection_id": "d1",
        "severity": "HIGH",
        "host": "macbook-air-01",
        "category": "persistence",
        "title": "Suspicious LaunchAgent",
        "description": "A file was written to LaunchAgents",
    })
    assert alert.alert_id == "d1"
    assert alert.severity == "high"  # normalized to lowercase
    assert alert.host == "macbook-air-01"
    assert alert.category == "persistence"
    assert alert.title == "Suspicious LaunchAgent"


def test_from_raw_defaults_unknown_severity_to_info():
    alert = Alert.from_raw("detection", {"detection_id": "d1", "severity": "apocalyptic"})
    assert alert.severity == "info"


def test_from_raw_generates_id_when_missing():
    alert = Alert.from_raw("detection", {"severity": "low"})
    assert alert.alert_id  # non-empty, uuid4-derived


def test_fingerprint_is_stable_for_same_host_category_severity():
    a1 = make_alert(1, severity="high", host="h1", category="port_scanning")
    a2 = make_alert(2, severity="high", host="h1", category="port_scanning")
    assert a1.fingerprint == a2.fingerprint


def test_fingerprint_differs_when_host_differs():
    a1 = make_alert(1, host="h1")
    a2 = make_alert(2, host="h2")
    assert a1.fingerprint != a2.fingerprint


def test_fingerprint_differs_when_category_differs():
    a1 = make_alert(1, category="port_scanning")
    a2 = make_alert(2, category="persistence")
    assert a1.fingerprint != a2.fingerprint
