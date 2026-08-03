#!/usr/bin/env bash
set -euo pipefail

PLIST_LABEL="com.aisoc.logcollector"
PLIST_DEST="${HOME}/Library/LaunchAgents/${PLIST_LABEL}.plist"

if [[ -f "${PLIST_DEST}" ]]; then
  launchctl unload "${PLIST_DEST}" 2>/dev/null || true
  rm -f "${PLIST_DEST}"
  echo "Unloaded and removed ${PLIST_DEST}"
else
  echo "Nothing installed at ${PLIST_DEST}"
fi
