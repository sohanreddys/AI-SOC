# MITRE ATT&CK Mapping

This project maps detections to ATT&CK at **two different layers**, by
design — they answer different questions and are deliberately not merged
into one table.

1. **`log-normalization-engine`'s per-event mapper**
   (`normalizer/mitre.py`) — a lightweight, pattern-based mapper applied
   to *every single normalized event*, regardless of whether anything
   downstream ever flags it as a detection. This is the "does this one
   event look suspicious in isolation" layer.
2. **`threat-detection-engine`'s per-category mapper**
   (`detection/mitre.py`) — a fixed lookup table applied once a rule or
   behavior detector has already decided an event (or window of events)
   constitutes one of the engine's 10 threat categories. Because each
   category's detector only ever fires for one specific kind of activity,
   its MITRE mapping is a deliberate, curated constant — not inferred
   from content the way the per-event mapper has to be.

Both tables are intentionally small, curated subsets of the ~600-technique
ATT&CK corpus — scoped to what this project's collectors and detectors
can actually observe on a macOS/Linux host, not a wholesale STIX import.
A dedicated `mitre-mapper` service backed by the full STIX 2.1 corpus is
noted as real future scope (see [`FUTURE_SCOPE.md`](FUTURE_SCOPE.md)).

## Layer 1 — per-event mapping (`log-normalization-engine`)

| Source | Trigger condition | Technique | Tactic | Confidence |
|---|---|---|---|---|
| system (Unified Log) | `csrutil disable` / `spctl --master-disable` / `codesign --remove-signature` in message | **T1562.001** — Impair Defenses: Disable or Modify Tools | Defense Evasion | high |
| auth | login result `failure`, or fail/denied/incorrect keyword | **T1110** — Brute Force | Credential Access | medium |
| process | `curl\|wget ... \| bash/sh/zsh` piped-shell pattern | **T1059.004** — Command and Scripting Interpreter: Unix Shell | Execution | high |
| process | process name is `nc`/`ncat`/`netcat`/`socat` | **T1059.004** — Command and Scripting Interpreter: Unix Shell | Execution | medium |
| process | process name is `python`/`perl`/`ruby`/`php` etc. | **T1059** — Command and Scripting Interpreter | Execution | low |
| process | process name is `osascript` | **T1059.002** — Command and Scripting Interpreter: AppleScript | Execution | low |
| process | executable path under `LaunchAgents`/`LaunchDaemons` | **T1543.001** — Create or Modify System Process: Launch Agent | Persistence | high |
| network | remote port in `{4444, 1337, 31337, 6666, 8081}` | **T1071** — Application Layer Protocol | Command and Control | high |
| wireshark/tshark | destination port 23 (Telnet) or 21 (FTP) | **T1021** — Remote Services (cleartext) | Lateral Movement | low |
| wireshark/tshark | destination port in the reverse-shell port set above | **T1071** — Application Layer Protocol | Command and Control | medium |
| Zeek `conn.log` | `orig_bytes` > 50 MB in one connection | **T1041** — Exfiltration Over C2 Channel | Exfiltration | low |
| Zeek `dns.log` | query TLD in `{tk, ml, ga, cf, gq, xyz, top, work, click}` | **T1071.004** — Application Layer Protocol: DNS | Command and Control | low |
| Zeek `dns.log` | query subdomain looks like a DGA (entropy > 3.3 bits/char, ≥8 chars) | **T1568.002** — Dynamic Resolution: Domain Generation Algorithms | Command and Control | low |
| Zeek `http.log` | empty `User-Agent` header | **T1105** — Ingress Tool Transfer | Command and Control | low |
| Zeek `ssl.log` | certificate `validation_status` present and not `ok` | **T1573** — Encrypted Channel | Command and Control | low |
| file | path under `LaunchAgents`/`LaunchDaemons` | **T1547.011** — Boot or Logon Autostart Execution: Plist Modification | Persistence | high |
| file | path touches `/etc/hosts` | **T1565.001** — Data Manipulation: Stored Data Manipulation | Impact | low |
| crash report | has a populated `exception_type` | **T1203** — Exploitation for Client Execution | Execution | low |

Every mapping here carries a confidence value that is **not decorative**
— it feeds directly into risk scoring, so an overconfident rule would
silently inflate risk scores across the entire pipeline. "High" is
reserved for patterns hard to justify innocently (a piped `curl | bash`,
a listener on a classic reverse-shell port); "low" covers anything that
could plausibly be legitimate (a long CDN hostname that happens to look
high-entropy, a software updater hitting an unfamiliar port).

## Layer 2 — per-category mapping (`threat-detection-engine`)

| Threat category | Technique(s) | Tactic(s) | Confidence |
|---|---|---|---|
| Port scanning | **T1046** — Network Service Discovery | Discovery | medium |
| Persistence | **T1547.011** — Boot or Logon Autostart Execution: Plist Modification; **T1543.001** — Create or Modify System Process: Launch Agent | Persistence | high |
| Credential attack | **T1110** — Brute Force | Credential Access | medium |
| Data exfiltration | **T1041** — Exfiltration Over C2 Channel | Exfiltration | medium |
| Suspicious download | **T1105** — Ingress Tool Transfer | Command and Control | medium |
| Malware behavior | **T1036** — Masquerading; **T1105** — Ingress Tool Transfer | Defense Evasion, Command and Control | medium |
| Reverse shell | **T1059.004** — Command and Scripting Interpreter: Unix Shell; **T1071** — Application Layer Protocol | Execution, Command and Control | high, medium |
| DNS tunneling | **T1071.004** — Application Layer Protocol: DNS; **T1048.003** — Exfiltration Over Unencrypted Non-C2 Protocol | Command and Control, Exfiltration | medium, low |
| Privilege escalation | **T1548** — Abuse Elevation Control Mechanism | Privilege Escalation | medium |
| Lateral movement | **T1078** — Valid Accounts | Lateral Movement | medium |

This is the table consumed by `threat-detection-engine/detection/mitre.py`'s
`techniques_for(category)` and is what actually populates every alert's
`mitre_mapping` field in the dashboard API (see [`API.md`](API.md)) and
what drives the [MITRE heatmap](USER_GUIDE.md#7-interpreting-the-mitre-heatmap-and-network-graph).

## Layer 3 — attack-simulator ground truth

`attack-simulator`'s 9 simulations, and the technique each is labeled
with in `dataset-pipeline`'s auto-labeling (`collection.py`'s
`_ATTACK_METADATA` table — this is the deterministic ground truth used to
label the training dataset, distinct from either detection-time mapping
above):

| Simulation script | Label | Technique |
|---|---|---|
| `01_port_scan.sh` | `port_scan` | **T1046** — Network Service Discovery |
| `02_arp_spoof_sim.sh` | `arp_spoofing` | **T1557.002** — Adversary-in-the-Middle: ARP Cache Poisoning |
| `03_dns_tunneling_sim.sh` | `dns_tunneling` | **T1071.004** — Application Layer Protocol: DNS |
| `04_reverse_shell_sim.sh` | `reverse_shell` | **T1059** — Command and Scripting Interpreter |
| `05_persistence_sim.sh` | `persistence` | **T1543.001** — Create or Modify System Process: Launch Agent |
| `06_privilege_escalation_sim.sh` | `privilege_escalation` | **T1548.001** — Abuse Elevation Control Mechanism: Setuid/Setgid |
| `07_credential_attack_sim.sh` | `credential_attack` | **T1110** — Brute Force |
| `08_ransomware_behavior_sim.sh` | `ransomware_behavior` | **T1486** — Data Encrypted for Impact |
| `09_data_exfiltration_sim.sh` | `data_exfiltration` | **T1560** — Archive Collected Data |

## Coverage summary

| ATT&CK Tactic | Techniques covered |
|---|---|
| Discovery | T1046 |
| Persistence | T1543.001, T1547.011 |
| Privilege Escalation | T1548, T1548.001 |
| Defense Evasion | T1036, T1562.001 |
| Credential Access | T1110 |
| Lateral Movement | T1021, T1078 |
| Execution | T1059, T1059.002, T1059.004, T1203 |
| Command and Control | T1071, T1071.004, T1105, T1568.002, T1573 |
| Exfiltration | T1041, T1048.003 |
| Impact | T1486, T1565.001 |
| Collection | T1560 |
| (via ARP spoof sim) | T1557.002 (Adversary-in-the-Middle) |

**26 distinct techniques** across 12 tactics — a deliberately curated
subset chosen to match what this project's actual collectors (Unified
Log, auth log, process/network/file monitors, Zeek, Wireshark) can
observe, not a claim of full ATT&CK coverage. Extending coverage means
extending a collector's visibility first (you can't map a technique your
telemetry can't see), then adding the mapping — see
[`DEVELOPER_GUIDE.md` §5](DEVELOPER_GUIDE.md#5-adding-a-new-detection-rule-or-behavior).
