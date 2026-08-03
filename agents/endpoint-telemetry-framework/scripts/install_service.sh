#!/usr/bin/env bash
# Installs the Endpoint Telemetry Framework as a per-user launchd service.
# Same shape as log-collection-engine/scripts/install_service.sh on
# purpose (see FOLDER_STRUCTURE.md) -- textual substitution into the
# plist template because the absolute venv-python path and this repo's
# absolute location on disk are both only known at install time.
set -euo pipefail

ETF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PLIST_LABEL="com.aisoc.etf"
PLIST_SRC="${ETF_DIR}/config/${PLIST_LABEL}.plist"
PLIST_DEST="${HOME}/Library/LaunchAgents/${PLIST_LABEL}.plist"

PYTHON_BIN="${ETF_DIR}/.venv/bin/python"
if [[ ! -x "${PYTHON_BIN}" ]]; then
  echo "No venv found at ${ETF_DIR}/.venv — falling back to 'python3' on PATH." >&2
  echo "Run: python3 -m venv .venv && .venv/bin/pip install -r requirements.txt" >&2
  PYTHON_BIN="$(command -v python3)"
fi

mkdir -p "${HOME}/Library/LaunchAgents" "${ETF_DIR}/../../logs"

sed -e "s#__PYTHON_BIN__#${PYTHON_BIN}#g" \
    -e "s#__WORKDIR__#${ETF_DIR}#g" \
    "${PLIST_SRC}" > "${PLIST_DEST}"

launchctl unload "${PLIST_DEST}" 2>/dev/null || true
launchctl load "${PLIST_DEST}"

echo "Installed and loaded ${PLIST_LABEL} -> ${PLIST_DEST}"
echo "Logs: ${ETF_DIR}/../../logs/"
echo "Status: launchctl list | grep ${PLIST_LABEL}"
echo ""
echo "Note: launch_daemon is disabled by default in config/plugins.yaml"
echo "because it needs root to read /Library/LaunchDaemons reliably --"
echo "see README.md before enabling it under a LaunchAgent."
