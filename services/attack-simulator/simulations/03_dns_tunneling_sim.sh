#!/bin/bash
# DNS tunneling simulation — MITRE T1071.004 (Application Layer Protocol:
# DNS) / T1048 (Exfiltration Over Alternative Protocol)
#
# Technique being represented: encoding stolen data into a high volume of
# DNS-query-shaped labels (base32/hex-looking subdomains) sent rapidly to
# a resolver — the high-entropy, high-frequency query pattern
# threat-detection-engine's dns_tunneling behavior rule watches for.
#
# Safety: this never queries a real DNS server or the real internet. A
# throwaway UDP listener is started on 127.0.0.1 on an unprivileged port
# (never port 53, so no root is needed and the real system resolver is
# never touched), and a client in the same script sends the encoded-
# looking "queries" to that listener over loopback only. The listener
# just counts what it receives and shuts down — it does not resolve,
# forward, or act on anything.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
source lib/common.sh

sim_banner "DNS Tunneling" "T1071.004 - Application Layer Protocol: DNS"
sim_log "starting a loopback-only mock resolver, then sending encoded-looking queries to it"

python3 - "$LOOPBACK" "$SIM_LOG_DIR/dns_tunneling_sim.log" <<'PYEOF'
import base64
import os
import socket
import sys
import threading
import time

loopback, log_path = sys.argv[1], sys.argv[2]

server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind((loopback, 0))  # OS-assigned unprivileged port -- never 53
port = server.getsockname()[1]
server.settimeout(2.0)

received = []

def run_mock_resolver():
    # Just counts datagrams; never resolves, forwards, or executes
    # anything with the received bytes.
    while True:
        try:
            data, _ = server.recvfrom(512)
        except socket.timeout:
            return
        received.append(data)

resolver_thread = threading.Thread(target=run_mock_resolver, daemon=True)
resolver_thread.start()

client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
fake_payload_chunks = [os.urandom(24) for _ in range(20)]  # stand-in for "exfiltrated" bytes -- random, not real data

with open(log_path, "a") as log:
    for i, chunk in enumerate(fake_payload_chunks):
        label = base64.b32encode(chunk).decode().rstrip("=").lower()
        query = f"{label}.simulated-tunnel.test".encode()
        client.sendto(query, (loopback, port))
        line = f"sent tunneled-looking query #{i + 1}: {label}.simulated-tunnel.test ({len(query)} bytes) -> 127.0.0.1:{port}"
        print(line)
        log.write(line + "\n")
        time.sleep(0.02)  # rapid, matching the real technique's query burst pattern

time.sleep(0.5)
resolver_thread.join(timeout=3)
client.close()
server.close()
print(f"\nmock resolver received {len(received)}/{len(fake_payload_chunks)} queries on loopback port {port}")
PYEOF

sim_log "DNS tunneling simulation complete"
sim_done
