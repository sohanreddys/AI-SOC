#!/bin/bash
# Reverse shell simulation — MITRE T1059 (Command and Scripting
# Interpreter) / T1071 (reverse shell as C2 channel)
#
# Technique being represented: a shell process connects outbound to an
# attacker-controlled listener using bash's /dev/tcp feature and wires
# its stdin/stdout/stderr to that socket, giving the remote end an
# interactive shell — the exact argv shape (`bash ... /dev/tcp/...`)
# threat-detection-engine's reverse_shell rule pattern-matches on.
#
# Safety: the "client" process below opens a REAL loopback TCP connection
# to a listener this same script starts (both ends are this script; no
# external host is ever involved), using the real /dev/tcp syntax so the
# process argv genuinely matches the technique's fingerprint. Critically,
# it does NOT redirect its stdin/stdout/stderr into that socket the way a
# real reverse shell does — it only writes one fixed banner line and
# closes the connection. There is no point at which a remote party could
# run a command through this: the channel carries exactly one
# hardcoded, harmless string and nothing else.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
source lib/common.sh

sim_banner "Reverse Shell" "T1059 - Command and Scripting Interpreter (C2 channel)"

python3 - "$LOOPBACK" "$SIM_LOG_DIR/reverse_shell_sim.log" <<'PYEOF'
import socket
import subprocess
import sys
import threading

loopback, log_path = sys.argv[1], sys.argv[2]

listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.bind((loopback, 0))
port = listener.getsockname()[1]
listener.listen(1)
print(f"listener up on {loopback}:{port} (simulating an attacker's C2 listener)")

received = {}

def accept_once():
    conn, addr = listener.accept()
    with conn:
        data = conn.recv(4096)
        received["banner"] = data.decode(errors="replace")
        received["from"] = addr

server_thread = threading.Thread(target=accept_once, daemon=True)
server_thread.start()

# The "client": a real bash process using the real /dev/tcp reverse-shell
# syntax, connecting to our own listener above -- but only ever writing
# one inert banner line, never wiring stdin/stdout to the socket.
client_cmd = (
    f'exec 3<>/dev/tcp/{loopback}/{port}; '
    f'echo "SIMULATED-REVERSE-SHELL: no real shell was attached to this connection" >&3; '
    f'exec 3<&-; exec 3>&-'
)
print(f"spawning client with argv: bash -c '{client_cmd}'")
subprocess.run(["bash", "-c", client_cmd], check=True)

server_thread.join(timeout=3)
listener.close()

print(f"\nlistener received: {received.get('banner', '<nothing>')!r} from {received.get('from')}")
with open(log_path, "a") as log:
    log.write(f"reverse shell sim: listener={loopback}:{port} received={received.get('banner')!r}\n")
PYEOF

sim_log "reverse shell simulation complete — no interactive channel was ever established"
sim_done
