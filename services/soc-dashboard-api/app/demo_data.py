"""Synthetic seed data — so the dashboard is populated and demoable
immediately, without first standing up all six prior phases on real
macOS telemetry.

Design decision — generated in the *exact* JSONL shapes Phases 3 and 4
actually produce, not a shortcut "dashboard-shaped" fixture: `data_store.py`
has exactly one transform path from raw JSONL to API response models,
used identically whether the underlying line came from a real detection
engine run or from here. If demo data used a different shape, this module
would silently stop being a faithful stand-in the moment the real schema
changed elsewhere in the pipeline.

Every response that used this data is marked `is_demo_data: true` — the
frontend surfaces a visible "DEMO DATA" indicator whenever it's true (see
`Layout.tsx`). Being honest about synthetic vs. real data matters here for
the same reason it mattered in every prior phase's fallback path: a
graded or demoed dashboard full of fabricated incidents, presented as if
they were real, would be actively misleading.
"""

from __future__ import annotations

import random
import uuid
from datetime import datetime, timedelta, timezone

_HOSTS = ["macbook-air-01", "macbook-pro-eng", "build-runner-03", "workstation-finance-12", "laptop-intern-07"]
_REMOTE_IPS = [
    "185.220.101.7", "45.153.160.2", "94.156.35.12", "103.224.182.9", "23.94.15.201",
    "192.168.1.4", "10.0.0.9", "172.16.0.55",
]
_USERS = ["sohan", "alice", "bob", "ci-runner", None]

_CATEGORY_TEMPLATES = [
    ("port_scanning", "rule", "PORTSCAN-001", "Rapid connections to many distinct ports",
     [("T1046", "Network Service Discovery", "Discovery", "medium")]),
    ("persistence", "rule", "PERSIST-001", "File written to LaunchAgents/LaunchDaemons",
     [("T1547.011", "Boot or Logon Autostart Execution: Plist Modification", "Persistence", "high")]),
    ("credential_attack", "behavior", "BEHAVIOR-CREDATTACK-001", "Repeated authentication failures",
     [("T1110", "Brute Force", "Credential Access", "medium")]),
    ("data_exfiltration", "behavior", "BEHAVIOR-EXFIL-001", "Large outbound data transfer to a single destination",
     [("T1041", "Exfiltration Over C2 Channel", "Exfiltration", "medium")]),
    ("suspicious_download", "rule", "DOWNLOAD-001", "Suspicious download of a script/installer",
     [("T1105", "Ingress Tool Transfer", "Command and Control", "medium")]),
    ("malware_behavior", "rule", "MALWARE-001", "Process masquerading as a system process",
     [("T1036", "Masquerading", "Defense Evasion", "medium")]),
    ("reverse_shell", "rule", "REVSHELL-001", "Reverse-shell-capable binary launched",
     [("T1059.004", "Command and Scripting Interpreter: Unix Shell", "Execution", "high"),
      ("T1071", "Application Layer Protocol", "Command and Control", "medium")]),
    ("dns_tunneling", "behavior", "BEHAVIOR-DNSTUNNEL-001", "High-volume DNS queries to one domain",
     [("T1071.004", "Application Layer Protocol: DNS", "Command and Control", "medium")]),
    ("privilege_escalation", "rule", "PRIVESC-001", "Privilege-granting command executed",
     [("T1548", "Abuse Elevation Control Mechanism", "Privilege Escalation", "medium")]),
    ("lateral_movement", "behavior", "BEHAVIOR-LATERAL-001", "Successful login after multiple failures",
     [("T1078", "Valid Accounts", "Lateral Movement", "medium")]),
]

_SEVERITY_BY_RISK = [(85, "critical"), (65, "high"), (40, "medium"), (15, "low"), (0, "info")]


def _severity_for(risk: int) -> str:
    return next(sev for floor, sev in _SEVERITY_BY_RISK if risk >= floor)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def generate_demo_detections(n: int = 48, seed: int = 42, hours_back: int = 48) -> list[dict]:
    rng = random.Random(seed)
    now = datetime.now(timezone.utc)
    detections = []

    for _ in range(n):
        category, engine, rule_id, title, techniques = rng.choice(_CATEGORY_TEMPLATES)
        host = rng.choice(_HOSTS)
        user = rng.choice(_USERS)
        ts = now - timedelta(minutes=rng.randint(0, hours_back * 60))
        base_risk = {"critical": 90, "high": 72, "medium": 50, "low": 22}[
            rng.choices(["critical", "high", "medium", "low"], weights=[15, 30, 35, 20])[0]
        ]
        risk_score = max(0, min(100, base_risk + rng.randint(-8, 8)))
        severity = _severity_for(risk_score)

        remote = rng.choice(_REMOTE_IPS)
        description = f"{title} on {host} (remote: {remote})" if "network" in title.lower() or category in {
            "port_scanning", "data_exfiltration", "reverse_shell", "dns_tunneling",
        } else f"{title} on {host}"

        evidence = [
            {
                "event_id": str(uuid.uuid4()),
                "timestamp": _iso(ts - timedelta(seconds=rng.randint(0, 30) * i)),
                "summary": f"Supporting event {i + 1} for {title.lower()}",
            }
            for i in range(rng.randint(1, 5))
        ]

        detections.append(
            {
                "detection_id": str(uuid.uuid4()),
                "timestamp": _iso(ts),
                "host": host,
                "user": user,
                "process": {"name": rng.choice(["nc", "curl", "bash", "python3", None])} if rng.random() > 0.4 else None,
                "category": category,
                "engine": engine,
                "rule_id": rule_id,
                "title": title,
                "description": description,
                "severity": severity,
                "risk_score": risk_score,
                "mitre_mapping": [
                    {"technique_id": t, "technique_name": name, "tactic": tactic, "confidence": conf}
                    for t, name, tactic, conf in techniques
                ],
                "evidence": evidence,
                "detection_metadata": {"remote_ip": remote},
            }
        )

    detections.sort(key=lambda d: d["timestamp"])
    return detections


def generate_demo_network_pairs(detections: list[dict], seed: int = 43) -> list[dict]:
    """Host <-> remote-IP pairs derived from the demo detections, for the
    network graph — kept a thin derived view rather than a fully separate
    synthetic event stream, so the graph stays consistent with the alerts
    the rest of the dashboard shows."""
    rng = random.Random(seed)
    pairs = []
    for d in detections:
        remote = d.get("detection_metadata", {}).get("remote_ip")
        if not remote:
            continue
        pairs.append(
            {
                "host": d["host"],
                "remote": remote,
                "risk_score": d["risk_score"],
                "suspicious": d["risk_score"] >= 65,
                "weight": rng.randint(1, 8),
            }
        )
    return pairs
