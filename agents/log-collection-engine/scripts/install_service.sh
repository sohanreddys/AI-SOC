#!/usr/bin/env bash
# Installs the log collection engine as a per-user launchd service.
#
# Design decision — a shell script that does textual substitution into the
# plist template, rather than a hardcoded plist: the plist has to reference
# an absolute path to a Python interpreter (ideally the venv's, so the
# service gets psutil/watchdog/PyYAML without relying on system Python) and
# this repo's absolute location on disk, neither of which is known until
# install time on a given machine.
set -euo pipefail

ENGINE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PLIST_LABEL="com.aisoc.logcollector"
PLIST_SRC="${ENGINE_DIR}/config/${PLIST_LABEL}.plist"
PLIST_DEST="${HOME}/Library/LaunchAgents/${PLIST_LABEL}.plist"

PYTHON_BIN="${ENGINE_DIR}/.venv/bin/python"
if [[ ! -x "${PYTHON_BIN}" ]]; then
  echo "No venv found at ${ENGINE_DIR}/.venv — falling back to 'python3' on PATH." >&2
  echo "Run: python3 -m venv .venv && .venv/bin/pip install -r requirements.txt" >&2
  PYTHON_BIN="$(command -v python3)"
fi

mkdir -p "${HOME}/Library/LaunchAgents" "${ENGINE_DIR}/../../logs"

sed -e "s#__PYTHON_BIN__#${PYTHON_BIN}#g" \
    -e "s#__WORKDIR__#${ENGINE_DIR}#g" \
    "${PLIST_SRC}" > "${PLIST_DEST}"

launchctl unload "${PLIST_DEST}" 2>/dev/null || true
launchctl load "${PLIST_DEST}"

echo "Installed and loaded ${PLIST_LABEL} -> ${PLIST_DEST}"
echo "Logs: ${ENGINE_DIR}/../../logs/"
echo "Status: launchctl list | grep ${PLIST_LABEL}"
