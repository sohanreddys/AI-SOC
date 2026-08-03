#!/bin/bash
# Port scan simulation — MITRE T1046 (Network Service Discovery)
#
# Technique: rapid sequential TCP connect() attempts across a range of
# ports, the textbook signature threat-detection-engine's port_scan
# behavior rule watches for (many distinct destination ports from one
# source in a short window).
#
# Safety: every connection attempt targets 127.0.0.1 ONLY — this scans
# your own machine's own ports, nothing else. There is no target
# argument; loopback is hardcoded, so this script cannot be pointed at
# another host by accident or otherwise. Most ports will simply refuse
# the connection (nothing is listening) — that's the expected, safe
# outcome; a refused connection is not a security event on its own.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
source lib/common.sh

sim_banner "Port Scan" "T1046 - Network Service Discovery"

START_PORT=20000
END_PORT=20050
sim_log "scanning ports $START_PORT-$END_PORT on $LOOPBACK (loopback only)"

open_count=0
for port in $(seq "$START_PORT" "$END_PORT"); do
  if (exec 3<>"/dev/tcp/$LOOPBACK/$port") 2>/dev/null; then
    exec 3>&- 3<&- || true
    open_count=$((open_count + 1))
    sim_log "port $port: OPEN"
  fi
  # Deliberately no delay — a real scan is fast; that speed is exactly
  # the signal the detection rule keys on.
done

sim_log "scan complete: $open_count/$((END_PORT - START_PORT + 1)) ports open on $LOOPBACK"
sim_done
