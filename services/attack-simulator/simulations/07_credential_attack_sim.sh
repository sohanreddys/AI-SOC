#!/bin/bash
# Credential attack simulation — MITRE T1110 (Brute Force)
#
# Technique being represented: rapid repeated authentication attempts
# against a service, trying many credential guesses in a short window —
# the failed-auth-burst pattern threat-detection-engine's
# credential_attack behavior rule watches for.
#
# Safety: this NEVER attempts to authenticate against real macOS
# accounts, SSH, or any real service (which could trigger real account
# lockout policies or leave real auth-failure entries tied to real
# accounts). Instead, a throwaway mock "login service" is started on
# loopback by this same script, and the "attack" is a client trying a
# wordlist of fake credentials against that mock service only. The mock
# service doesn't guard anything real — it always rejects, by design.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
source lib/common.sh

sim_banner "Credential Brute Force" "T1110 - Brute Force"

python3 - "$LOOPBACK" "$SIM_LOG_DIR/credential_attack_sim.log" <<'PYEOF'
import socket
import sys
import threading
import time

loopback, log_path = sys.argv[1], sys.argv[2]

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind((loopback, 0))
port = server.getsockname()[1]
server.listen(5)
print(f"mock auth service up on {loopback}:{port} (always rejects -- guards nothing real)")

stop = threading.Event()

def run_mock_auth_service():
    server.settimeout(0.5)
    while not stop.is_set():
        try:
            conn, _ = server.accept()
        except socket.timeout:
            continue
        with conn:
            conn.recv(256)
            conn.sendall(b"AUTH_FAILED\n")  # always rejects; this service protects nothing

server_thread = threading.Thread(target=run_mock_auth_service, daemon=True)
server_thread.start()

fake_usernames = ["admin", "root", "service", "backup", "test"]
fake_passwords = ["password123", "admin123", "letmein", "changeme", "qwerty123"]

attempts, failures = 0, 0
with open(log_path, "a") as log:
    for user in fake_usernames:
        for pw in fake_passwords:
            client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            client.connect((loopback, port))
            client.sendall(f"{user}:{pw}".encode())
            response = client.recv(64)
            client.close()
            attempts += 1
            if response.strip() == b"AUTH_FAILED":
                failures += 1
            line = f"attempt {attempts}: {user}/{pw} -> {response.decode().strip()}"
            log.write(line + "\n")
            time.sleep(0.03)

stop.set()
server_thread.join(timeout=2)
server.close()
print(f"\n{attempts} login attempts against the mock service, {failures} failed (all of them -- it never accepts)")
PYEOF

sim_log "credential attack simulation complete — no real account was ever touched"
sim_done
