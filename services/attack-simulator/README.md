# AI-SOC Attack Simulator

Nine safe, self-cleaning macOS shell scripts that reproduce the
*observable behavior pattern* of nine real attack techniques — for
testing this project's own detection pipeline (`agents/log-collection-
engine` → `services/log-normalization-engine` → `services/threat-
detection-engine` → the dashboard/alert engine), not for use against any
system you don't own and control.

## The safety model

Every simulation is built on three hard rules, enforced centrally in
`lib/common.sh` rather than trusted to each script individually:

1. **macOS only.** Every script refuses to run if `uname` isn't `Darwin`.
2. **Loopback only.** Every simulation that touches the network — port
   scan, DNS tunneling, reverse shell, credential attack, data
   exfiltration — connects only to `127.0.0.1`, hardcoded, with no target
   argument anywhere in this codebase. There is no way to point any of
   these at another host, by accident or otherwise. ARP spoofing is the
   one technique with no safe loopback equivalent (ARP is inherently a
   shared-LAN protocol), so it's the one simulation that transmits
   nothing at all — see its own section below.
3. **Sandboxed and self-cleaning.** Every file these scripts create lives
   under `~/AISOC-Simulations/` (override with `AISOC_SIM_ROOT`). No
   simulation ever reads, writes, or deletes anything outside that
   directory or `~/Library/LaunchAgents/` (persistence only, and only its
   own clearly-labeled plist). Every script that creates a lasting
   artifact removes it via a `trap ... EXIT` before exiting, including on
   Ctrl-C. `cleanup.sh` is the safety net for the one case a trap can't
   catch — a `kill -9` or a closed terminal mid-run.

**No simulation here performs the real technique.** Each one produces a
real, locally-observable signal (a real process launch with a
recognizable argv, a real loopback network connection, a real file
write) shaped like the technique's fingerprint, engineered so the
*harmful part* of the real technique — actual data theft, actual
encryption of real files, actual remote code execution, actual network
disruption — is structurally impossible, not just avoided by choice. See
each script's own header comment for exactly how.

## The nine simulations

| # | Script | MITRE ATT&CK | What it actually does |
|---|---|---|---|
| 1 | `01_port_scan.sh` | T1046 | Real TCP connects across 50 ports on `127.0.0.1` only |
| 2 | `02_arp_spoof_sim.sh` | T1557.002 | Constructs forged ARP reply frames in memory and logs their hex — **never opens a socket, transmits nothing** |
| 3 | `03_dns_tunneling_sim.sh` | T1071.004 | A mock resolver on an unprivileged loopback port receives base32-encoded-looking "queries" from a client in the same script |
| 4 | `04_reverse_shell_sim.sh` | T1059 | A real `bash .../dev/tcp/...` connect-back to a listener this script starts, carrying one hardcoded banner string — **stdin/stdout are never wired to the socket**, so no command can ever be run through it |
| 5 | `05_persistence_sim.sh` | T1543.001 | Writes and briefly loads a real LaunchAgent plist whose payload is `/usr/bin/true` (a no-op) — unloaded and deleted automatically before the script exits |
| 6 | `06_privilege_escalation_sim.sh` | T1548.001 / T1069 | Runs genuinely read-only recon commands (`id`, `groups`, `find -perm -4000`) — never invokes `sudo`, never attempts real elevation |
| 7 | `07_credential_attack_sim.sh` | T1110 | Brute-forces a mock auth service (started by this script, always rejects) with a fake wordlist — **never touches a real macOS account** |
| 8 | `08_ransomware_behavior_sim.sh` | T1486 | Creates its own dummy files, XOR-obfuscates them (reversible, not real encryption) with a `.simlocked` extension, drops a clearly-labeled fake ransom note, then deletes the whole sandboxed directory on exit |
| 9 | `09_data_exfiltration_sim.sh` | T1560 / T1041 | Archives fabricated placeholder "sensitive" files and sends the archive to a listener this script starts — **destination is always this machine** |

## Running them

```bash
cd services/attack-simulator
./run_all.sh          # every simulation, in sequence, with pauses
```

Or individually:

```bash
bash simulations/01_port_scan.sh
```

To actually see AI-SOC catch these, run the collection engine first in
another terminal:

```bash
cd agents/log-collection-engine && python3 main.py
```

then run a simulation and watch `logs/detections.jsonl` (or the
dashboard) light up. `05` (persistence) and `08` (ransomware behavior)
are the two most reliably detected by this project's existing
threat-detection-engine rules — both were validated against real planted
artifacts during that phase's own testing.

```bash
./cleanup.sh           # safety net — removes anything left behind
```

## What each script leaves behind mid-run (and why it's still safe)

For the seconds a simulation is actually executing, `05` has a real
(harmless) LaunchAgent loaded and `08`/`09` have real files sitting in
`~/AISOC-Simulations/data/` — that's deliberate: the point is to give
AI-SOC's real collectors something real to observe. Every one of those is
removed by the same script before it returns control to you. If you
interrupt a script mid-run, its `EXIT` trap still fires (that's what traps
are for) — only a hard `kill -9` skips it, which is exactly what
`cleanup.sh` is for.

## Extending this

Add a new simulation by creating `simulations/NN_name_sim.sh`, sourcing
`lib/common.sh`, calling `sim_banner`/`sim_log`/`sim_done`, and following
the same three rules above. Add it to `run_all.sh`'s `SIMULATIONS` array.
If it creates any lasting artifact, give it an `EXIT` trap that removes
that artifact — don't rely on `cleanup.sh` as the primary mechanism; it's
the backstop, not the plan.
