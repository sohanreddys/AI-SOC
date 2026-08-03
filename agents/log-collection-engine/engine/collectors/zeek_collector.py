"""Tails Zeek's JSON logs (conn/dns/http/ssl).

Design decision — this collector does not run Zeek itself. Zeek is a
long-running network-monitoring process in its own right (managed by
`zeekctl`/`zeekctl deploy`, its own privilege and interface requirements),
already accounted for as its own component (`sensors/network-sensor/`) in
the overall SOC architecture. This collector's only job is to be the bridge
between "Zeek writes rotating log files" and "the SOC pipeline speaks
NormalizedEvent JSON" — same division of labor as the packet-capture
collector not being responsible for interface configuration.

Design decision — requires Zeek configured with `LogAscii::use_json = T;`
(one line in `local.zeek`) rather than parsing Zeek's default
tab-separated-value format. Zeek's TSV format is positional, with the column
order declared in a `#fields` header line that can change between log types
and Zeek versions — a working parser would effectively be re-implementing a
subset of Zeek's own log reader. JSON output means `json.loads()` per line,
consistent with how every other structured source in this engine is parsed.

Design decision — one background thread per watched log file, all owned by
this single collector (not one collector instance per file): conn.log,
dns.log, http.log, and ssl.log rotate independently and need independent
tailers, but from the supervisor's point of view this should still be a
single named collector with one enabled/disabled switch and one restart
policy — "the Zeek integration" is conceptually one thing.
"""

from __future__ import annotations

import json
import threading
from pathlib import Path

from ..base_collector import BaseCollector
from ..models import EventType, Severity
from ..timestamp_utils import from_unix_epoch
from ..utils.file_tail import FileTailer

_LOG_EVENT_TYPES = {
    "conn.log": EventType.ZEEK_CONN,
    "dns.log": EventType.ZEEK_DNS,
    "http.log": EventType.ZEEK_HTTP,
    "ssl.log": EventType.ZEEK_SSL,
}


class ZeekLogCollector(BaseCollector):
    name = "zeek"
    source = "zeek"

    def run(self) -> None:
        log_dir = Path(self.config.get("log_dir", "/opt/zeek/logs/current"))
        watch_files = self.config.get("watch_files", list(_LOG_EVENT_TYPES.keys()))

        threads: list[threading.Thread] = []
        for filename in watch_files:
            event_type = _LOG_EVENT_TYPES.get(filename)
            if event_type is None:
                self.logger.warning("no event-type mapping for zeek log %s, skipping", filename)
                continue
            thread = threading.Thread(
                target=self._tail_file,
                args=(log_dir / filename, event_type),
                name=f"zeek-tail-{filename}",
                daemon=True,
            )
            thread.start()
            threads.append(thread)

        # This thread's only remaining job is to stay alive until told to
        # stop, so the supervisor has one join-able thread representing "the
        # Zeek collector" as a whole.
        self._stop_event.wait()
        for thread in threads:
            thread.join(timeout=5)

    def _tail_file(self, path: Path, event_type: EventType) -> None:
        tailer = FileTailer(path, from_start=False, poll_interval=self.config.get("poll_interval_seconds", 0.5))
        for raw_line in tailer.lines(stop_check=lambda: self.should_stop):
            self._handle_line(raw_line, event_type)

    def _handle_line(self, raw_line: str, event_type: EventType) -> None:
        try:
            record = json.loads(raw_line)
        except json.JSONDecodeError:
            self.logger.debug("skipping malformed zeek json line: %s", raw_line[:120])
            return

        ts = record.pop("ts", None)
        self.emit(
            event_type,
            record,
            severity=Severity.INFO,
            raw=raw_line,
            timestamp_utc=from_unix_epoch(ts) if ts is not None else None,
        )
