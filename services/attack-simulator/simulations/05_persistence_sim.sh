#!/bin/bash
# Persistence simulation — MITRE T1543.001 (Create or Modify System
# Process: Launch Agent)
#
# Technique being represented: dropping a LaunchAgent .plist into
# ~/Library/LaunchAgents/ so a payload survives reboot/login — this is a
# REAL macOS persistence mechanism and the exact file-write location this
# project's own threat-detection-engine has a rule for (a planted
# LaunchAgent was one of the original real-world detections verified
# during this project's Phase 4 testing).
#
# Safety: the plist's payload is `/usr/bin/true` (a no-op that does
# nothing and exits 0) — it can never do anything harmful even if loaded.
# The agent is loaded only briefly to prove the mechanism is genuinely
# functional (not just a static file), then unloaded and deleted by this
# same script before it exits, via a trap that runs even if the script is
# interrupted. Nothing survives this script's execution.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
source lib/common.sh

sim_banner "Persistence via LaunchAgent" "T1543.001 - Launch Agent"

LABEL="com.aisoc.simulation.persistence"
PLIST_PATH="$HOME/Library/LaunchAgents/${LABEL}.plist"

cleanup_persistence() {
  launchctl unload "$PLIST_PATH" >/dev/null 2>&1 || true
  rm -f "$PLIST_PATH"
  sim_log "cleanup: removed $PLIST_PATH and unloaded the agent"
}
trap cleanup_persistence EXIT

cat > "$PLIST_PATH" <<PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>${LABEL}</string>
    <key>Comment</key>
    <string>AISOC ATTACK SIMULATION — safe, self-removing, no-op payload. Not real malware.</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/bin/true</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
PLISTEOF

sim_log "wrote LaunchAgent plist: $PLIST_PATH (payload: /usr/bin/true, a harmless no-op)"

if launchctl load "$PLIST_PATH" 2>/dev/null; then
  sim_log "loaded the agent to confirm it's a genuinely functional persistence mechanism"
  sleep 1
else
  sim_log "launchctl load reported an error (non-fatal — the file-write signal already happened)"
fi

sim_done
# cleanup_persistence runs automatically here via the EXIT trap
