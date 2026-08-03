"""wazuh_bridge — tails a real Wazuh agent's local alerts.json and
re-emits each alert as one more TelemetryEvent source.

Design decision — tail the agent's own output, don't reimplement it:
per ARCHITECTURE.md §5, the Wazuh agent is a separately installed,
separately maintained compiled binary (enrolled against the `wazuh.manager`
service already in docker-compose.yml's `siem` profile) running its own
independent rule/decoder engine. This plugin's only job is to surface
what that engine already decided into ETF's pipeline, the same way every
other file-tailing consumer in this project works (`FileTailer`, proven
since Phase 2) — not to parse raw log sources Wazuh itself already
parses, and not to duplicate its detection logic.

Design decision — `rule.level` maps to Severity, not a fixed severity:
Wazuh's own rule levels (0-15, higher = more severe) are a real signal
already assigned by security engineers who wrote those rules; discarding
that in favor of one flat severity for every alert would throw away
information ETF's downstream correlation/alerting already knows how to
use for every other source.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..models import EventType, Severity
from ..plugin_base import CollectorPlugin, PluginManifest
from ..utils.file_tail import FileTailer
from ..utils.timestamp_utils import from_wazuh_timestamp

_MANIFEST = PluginManifest(
    name="wazuh_bridge",
    source="wazuh_alert",
    supported_platforms=frozenset({"darwin", "win32", "linux"}),
    requires_privilege=False,
    requires_esf=False,
    description="Tails a local Wazuh agent's alerts.json and re-emits each alert as a TelemetryEvent.",
)

DEFAULT_ALERTS_PATH = "/Library/Ossec/logs/alerts/alerts.json"


def wazuh_level_to_severity(level: int) -> Severity:
    """Wazuh's documented rule-level bands (0-15) collapsed onto this
    project's 5-value Severity scale."""
    if level >= 12:
        return Severity.CRITICAL
    if level >= 9:
        return Severity.HIGH
    if level >= 6:
        return Severity.MEDIUM
    if level >= 3:
        return Severity.LOW
    return Severity.INFO


def extract_mitre(rule: dict) -> dict:
    """Wazuh rules optionally carry a `mitre` block (`{"id": [...],
    "tactic": [...], "technique": [...]}`) when the rule author mapped
    one. Passed through as-is when present; an empty dict when absent
    (not fabricated) so downstream code can tell "no mapping" from
    "mapped to nothing."""
    mitre = rule.get("mitre")
    return mitre if isinstance(mitre, dict) else {}


class WazuhBridgePlugin(CollectorPlugin):
    manifest = _MANIFEST

    def run(self) -> None:
        path = Path(self.config.get("alerts_path", DEFAULT_ALERTS_PATH))
        tailer = FileTailer(path, from_start=False, poll_interval=self.config.get("poll_interval_seconds", 0.5))
        for raw_line in tailer.lines(lambda: self.should_stop):
            self._handle_line(raw_line)

    def _handle_line(self, raw_line: str) -> None:
        raw_line = raw_line.strip()
        if not raw_line:
            return
        try:
            record = json.loads(raw_line)
        except json.JSONDecodeError:
            self.logger.debug("skipping non-JSON wazuh alert line: %s", raw_line[:120])
            return

        rule = record.get("rule") or {}
        level = rule.get("level")
        severity = wazuh_level_to_severity(level) if isinstance(level, int) else Severity.INFO

        timestamp = record.get("timestamp")
        ts_utc = from_wazuh_timestamp(timestamp) if timestamp else None

        agent = record.get("agent") or {}

        self.emit(
            EventType.WAZUH_ALERT,
            {
                "rule_id": rule.get("id"),
                "rule_level": level,
                "rule_description": rule.get("description"),
                "rule_groups": rule.get("groups"),
                "mitre": extract_mitre(rule),
                "agent_id": agent.get("id"),
                "agent_name": agent.get("name"),
                "location": record.get("location"),
                "full_log": record.get("full_log"),
            },
            severity=severity,
            raw=raw_line,
            timestamp_utc=ts_utc,
        )
