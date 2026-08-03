#!/bin/sh
# llm-security-analyst has no built-in continuous "follow" mode (see its
# README — `analyze` runs once against whatever's accumulated so far,
# which is the right shape for a human running it on demand). For a
# long-running container, this wraps it in the simplest possible periodic
# loop rather than adding daemon-mode complexity to the analyst itself:
# analyze, sleep, repeat. ANALYSIS_INTERVAL_SECONDS controls the cadence
# (default 5 minutes — LLM analysis is the most expensive step in this
# whole pipeline per invocation, so it deliberately runs far less often
# than the streaming engines upstream of it).
set -eu

INTERVAL="${ANALYSIS_INTERVAL_SECONDS:-300}"

while true; do
  python main.py analyze \
    --events /data/logs/normalized/normalized_events.jsonl \
    --detections /data/logs/detections/detections.jsonl \
    --output-dir /data/logs/analyst_reports \
    --provider "${AISOC_LLM_PROVIDER:-chain}" \
    || echo "analyze pass failed (non-fatal, retrying after ${INTERVAL}s)" >&2
  sleep "$INTERVAL"
done
