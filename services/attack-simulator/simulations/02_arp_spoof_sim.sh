#!/bin/bash
# ARP spoofing simulation — MITRE T1557.002 (Adversary-in-the-Middle: ARP
# Cache Poisoning)
#
# Technique being represented: an attacker crafts forged ARP reply
# packets claiming their MAC address owns the gateway's IP, poisoning
# nearby hosts' ARP caches to redirect traffic through them.
#
# Safety: this simulation NEVER transmits a real ARP packet on any
# network interface. ARP spoofing only makes sense against other real
# devices on a shared LAN segment — there is no "loopback-only" version of
# the real attack, so unlike the other simulations here, the honest safe
# choice is to not perform the network action at all. Instead, a small
# Python helper *constructs* a well-formed forged ARP reply frame
# (Ethernet + ARP headers, byte-for-byte what a real tool like arpspoof
# would send) entirely in memory, logs its hex representation for
# inspection, and exits — no socket of any kind is opened, so nothing
# leaves this machine, and no other device's ARP cache is touched. This
# still produces the process-launch signal (a process with ARP-spoofing-
# shaped behavior in its logic) that a real EDR/behavior rule keys on,
# without the real-world risk of the actual technique.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
source lib/common.sh

sim_banner "ARP Spoofing" "T1557.002 - ARP Cache Poisoning"
sim_log "constructing forged ARP reply frames in-memory (nothing will be transmitted)"

python3 - "$SIM_LOG_DIR/arp_spoof_sim.log" <<'PYEOF'
import struct
import sys
import time

log_path = sys.argv[1]

def build_arp_reply(sender_mac: bytes, sender_ip: bytes, target_mac: bytes, target_ip: bytes) -> bytes:
    # Ethernet header: dst MAC, src MAC, EtherType (0x0806 = ARP)
    eth = struct.pack("!6s6sH", target_mac, sender_mac, 0x0806)
    # ARP header: htype, ptype, hlen, plen, oper(2=reply), sha, spa, tha, tpa
    arp = struct.pack(
        "!HHBBH6s4s6s4s",
        1, 0x0800, 6, 4, 2,
        sender_mac, sender_ip, target_mac, target_ip,
    )
    return eth + arp

attacker_mac = bytes.fromhex("aa" * 6)          # simulated attacker MAC — fictitious, never a real NIC
spoofed_gateway_ip = bytes([192, 0, 2, 1])       # 192.0.2.0/24 is TEST-NET-1 (RFC 5737) — reserved for documentation, never a real gateway
victim_mac = bytes.fromhex("bb" * 6)             # simulated victim MAC — fictitious
victim_ip = bytes([192, 0, 2, 50])               # also TEST-NET-1

with open(log_path, "a") as log:
    for i in range(5):
        frame = build_arp_reply(attacker_mac, spoofed_gateway_ip, victim_mac, victim_ip)
        line = (
            f"[SIMULATED, NOT SENT] forged ARP reply #{i + 1}: "
            f"telling {victim_mac.hex(':')} that {'.'.join(map(str, spoofed_gateway_ip))} "
            f"is at {attacker_mac.hex(':')} -- frame ({len(frame)} bytes): {frame.hex()}"
        )
        print(line)
        log.write(line + "\n")
        time.sleep(0.05)

print("\n[SIMULATED] no socket was opened; no packet left this process.")
PYEOF

sim_log "ARP spoof simulation complete — zero packets transmitted"
sim_done
