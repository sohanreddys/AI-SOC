#!/bin/bash
# Safety net: every simulation cleans up after itself automatically (via
# EXIT traps), so under normal use this script has nothing to do. It
# exists for the abnormal case — a simulation killed with SIGKILL (which
# traps can't catch) or a terminal closed mid-run — to guarantee no
# artifact ever outlives an interrupted run.

set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

SIM_ROOT="${AISOC_SIM_ROOT:-$HOME/AISOC-Simulations}"

echo "AISOC attack-simulator cleanup"
echo "================================"

# Kill anything a simulation registered as still running.
if [[ -f "$SIM_ROOT/tracked_pids" ]]; then
  while read -r pid; do
    [[ -n "$pid" ]] && kill "$pid" 2>/dev/null && echo "killed leftover tracked process $pid"
  done < "$SIM_ROOT/tracked_pids"
fi

# Unload and remove any AISOC simulation LaunchAgent that might have
# survived an interrupted persistence simulation.
for plist in "$HOME/Library/LaunchAgents"/com.aisoc.simulation.*.plist; do
  [[ -e "$plist" ]] || continue
  launchctl unload "$plist" >/dev/null 2>&1 || true
  rm -f "$plist"
  echo "removed leftover simulation LaunchAgent: $plist"
done

# Remove the entire sandbox — logs, staged files, everything.
if [[ -d "$SIM_ROOT" ]]; then
  rm -rf "$SIM_ROOT"
  echo "removed $SIM_ROOT"
else
  echo "$SIM_ROOT does not exist -- nothing to remove"
fi

echo "================================"
echo "cleanup complete."
