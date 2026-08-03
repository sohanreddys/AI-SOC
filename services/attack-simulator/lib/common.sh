#!/bin/bash
# Shared safety framework sourced by every simulation script. Nothing in
# this project runs without going through here first — the hard
# guarantees (macOS-only, loopback-only, sandboxed-directory-only) live in
# ONE place so every simulation inherits them instead of re-implementing
# (and potentially getting wrong) its own safety checks.
#
# Design principle: every simulation should produce REAL, locally
# observable system activity (a real process launch, a real loopback
# network connection, a real file write) — because the point is to
# exercise AI-SOC's actual collectors (agents/log-collection-engine) and
# detection rules (services/threat-detection-engine) against something
# genuine, not to fabricate log lines. "Safe" means the activity never
# leaves this machine's loopback interface and never touches anything
# outside the sandbox directory below — not that it's fake.

set -euo pipefail

# --- Hard guard: macOS only ---
if [[ "$(uname)" != "Darwin" ]]; then
  echo "[AISOC-SIM] refusing to run: this simulation suite is macOS-only (uname reported $(uname))" >&2
  exit 1
fi

# --- Sandbox: every artifact these simulations create lives under here ---
SIM_ROOT="${AISOC_SIM_ROOT:-$HOME/AISOC-Simulations}"
SIM_LOG_DIR="$SIM_ROOT/logs"
SIM_DATA_DIR="$SIM_ROOT/data"

# --- Network guard: simulations that touch the network may ONLY use this ---
readonly LOOPBACK="127.0.0.1"

sim_init() {
  mkdir -p "$SIM_LOG_DIR" "$SIM_DATA_DIR"
}

sim_banner() {
  local name="$1"
  local mitre="$2"
  echo ""
  echo "=================================================================="
  echo " AISOC ATTACK SIMULATION — $name"
  echo " MITRE ATT&CK: $mitre"
  echo " This is a SAFE, NON-DESTRUCTIVE simulation for testing AI-SOC's"
  echo " own detection pipeline. It touches only $SIM_ROOT and, for"
  echo " network activity, only the loopback interface ($LOOPBACK)."
  echo "=================================================================="
}

sim_log() {
  local script_name
  script_name="$(basename "${BASH_SOURCE[1]:-sim}")"
  echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] [$script_name] $*" | tee -a "$SIM_LOG_DIR/simulation.log"
}

sim_done() {
  echo ""
  echo "-- done. Artifacts (if any) are under $SIM_ROOT --"
  echo "-- run services/attack-simulator/cleanup.sh to remove everything --"
}

# Every simulation that creates a background process registers its PID
# here so cleanup.sh (and each script's own EXIT trap) can find and kill
# it even if the script is interrupted midway.
sim_track_pid() {
  echo "$1" >> "$SIM_ROOT/tracked_pids"
}

sim_kill_tracked() {
  local pid
  [[ -f "$SIM_ROOT/tracked_pids" ]] || return 0
  while read -r pid; do
    [[ -n "$pid" ]] && kill "$pid" 2>/dev/null || true
  done < "$SIM_ROOT/tracked_pids"
  rm -f "$SIM_ROOT/tracked_pids"
}

sim_init
