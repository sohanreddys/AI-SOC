# Log Collection Engine

Phase 2 of the AI-SOC project: the component that turns nine different macOS
telemetry sources into one stream of normalized JSON events, running
continuously as a background service. Everything downstream in the SOC
architecture (Kafka ingestion, Sigma detection, ML anomaly scoring, the LLM
triage service) depends on this engine producing one consistent event shape
— it never has to know whether an event originated from `log stream`,
`tshark`, or a filesystem callback.

## Why Python, not the originally-planned Swift/EndpointSecurity agent

The Phase 0 architecture spec called for the macOS agent to be built on
Apple's EndpointSecurity (ES) framework — the same kernel-adjacent API real
EDR products use for push-based process/file events. In practice, ES
requires `com.apple.developer.endpoint-security.client`, an entitlement
Apple grants case-by-case to vetted vendors, not to individual developers or
student projects, regardless of code quality. Rather than build against an
API this project can never actually run, this engine reaches equivalent
coverage using public tools available to any macOS user: the `log` CLI for
Unified Logging, `tshark` for packet capture, `watchdog` (FSEvents) for
filesystem events, and `psutil` poll-and-diff for process/network state.
This is a legitimate, common pattern for research and security tooling built
without vendor entitlements — and the honest tradeoffs it introduces
(covered per-collector below) are worth stating plainly rather than glossing
over, both because it's more truthful and because articulating a constraint
and its mitigation is exactly what a real architecture review looks for.

## Folder structure

```
log-collection-engine/
├── engine/
│   ├── main.py              # entry point, wires config -> collectors -> sink
│   ├── config.py             # collectors.yaml -> typed EngineConfig
│   ├── models.py              # NormalizedEvent, EventType, Severity
│   ├── base_collector.py       # BaseCollector ABC every collector extends
│   ├── supervisor.py            # per-collector thread + crash isolation + backoff
│   ├── sink.py                    # queue -> rotating, gzip'd JSONL writer
│   ├── timestamp_utils.py          # every source's timestamp -> UTC ISO-8601
│   ├── collectors/
│   │   ├── unified_log.py           # `log stream` (broad)
│   │   ├── auth_log.py               # `log stream` (auth-targeted predicate)
│   │   ├── process_monitor.py         # psutil poll-and-diff
│   │   ├── network_monitor.py          # psutil poll-and-diff
│   │   ├── packet_capture.py            # tshark
│   │   ├── zeek_collector.py             # tails Zeek's JSON logs
│   │   ├── file_monitor.py                # watchdog / FSEvents
│   │   └── crash_report.py                 # watchdog on DiagnosticReports
│   └── utils/
│       ├── subprocess_stream.py    # shared subprocess-tailing (log, tshark)
│       └── file_tail.py             # shared file-tailing w/ rotation handling (Zeek)
├── config/
│   ├── collectors.yaml       # what's enabled, and with what settings
│   └── com.aisoc.logcollector.plist   # launchd service template
├── scripts/
│   ├── install_service.sh    # renders the plist, loads it via launchctl
│   └── uninstall_service.sh
├── tests/                    # pure-logic unit tests, no OS/root needed
└── requirements.txt
```

## The 9 sources -> 8 collectors

"macOS Unified Logs" and "`log stream`" are one collector, not two —
`log stream` *is* the supported way to tail Unified Logging live, so there
is exactly one mechanism, used twice with different predicates: broadly in
`unified_log.py`, and narrowly (auth/authorization subsystems) in
`auth_log.py`. The other seven sources map one-to-one onto the remaining
seven collector classes.

| Source | Collector | Mechanism | Push or poll? |
|---|---|---|---|
| macOS Unified Logs / `log stream` | `unified_log.py` | `log stream --style ndjson` | push (OS-buffered stream) |
| Authentication logs | `auth_log.py` | `log stream` with an auth-targeted predicate | push |
| Process monitoring | `process_monitor.py` | `psutil` poll-and-diff | poll (2s default) |
| Network monitoring | `network_monitor.py` | `psutil` poll-and-diff, per-process | poll (2s default) |
| Wireshark/TShark | `packet_capture.py` | `tshark -T fields` | push (packet arrival) |
| Zeek | `zeek_collector.py` | tails Zeek's JSON logs | push (file append) |
| File monitoring | `file_monitor.py` | `watchdog` (FSEvents) | push (kernel notification) |
| Crash reports | `crash_report.py` | `watchdog` on DiagnosticReports | push |

## Design decisions (the short version — full rationale is in each module's docstring)

- **Shared event contract, not per-source formats.** Every collector emits
  `NormalizedEvent` (`engine/models.py`). Detection/ML/LLM stages downstream
  never special-case a source.
- **Thread-per-collector, not asyncio.** Every source blocks on OS-level I/O
  (subprocess pipes, FSEvents callbacks, polling syscalls); a plain thread is
  simpler to isolate and restart than wrapping eight different blocking APIs
  in `run_in_executor`.
- **Supervisor with per-collector crash isolation and exponential backoff.**
  One collector crashing (missing `tshark`, a Zeek log dir that doesn't
  exist yet) never takes down the other seven, and a permanently-broken
  collector backs off instead of spinning.
- **Bounded, non-blocking queue between collectors and disk.** `emit()` is
  O(1) and never blocks on I/O; a single writer thread drains the queue.
  Under sustained overload the queue drops the *oldest* event and counts the
  drop rather than growing unbounded or blocking a collector mid-syscall.
- **Rotation is size- *and* time-based**, whichever comes first, and rotated
  files are gzip-compressed and pruned past `backup_count` — a 24/7
  collector must never fill the disk unattended.
- **Timestamps always normalize through one module.** Five different raw
  formats go in; timezone-aware UTC ISO-8601 always comes out. Parsing never
  raises — a bad timestamp falls back to "now" rather than dropping an
  otherwise-good security event.
- **`psutil.process_iter(attrs=[...], ad_value=None)`**, not per-attribute
  calls on individual `Process` objects — one batched syscall pass per poll
  instead of one syscall per attribute per process, and `ad_value=None`
  prevents an `AccessDenied` exception object from silently becoming a
  field's value.

## What broke during real testing, and how it was fixed

This matters more than the design notes above: `network_monitor.py`'s first
version crashed on the very first poll when run unprivileged. The
module-level `psutil.net_connections()` walks every process on the system
internally and raises `psutil.AccessDenied` the moment it reaches a process
it doesn't own — it does not skip and continue, it aborts the whole call.
The fix (now in the shipped code) walks `psutil.process_iter()` directly and
catches `AccessDenied`/`NoSuchProcess` **per process**, so one inaccessible
process is silently skipped instead of taking down the snapshot. Verified by
running the engine live: before the fix, the collector crash-looped every
poll; after, it ran clean for the full test and emitted real
`network_connection_open`/`close` events. This is exactly the gap between
"the code compiles" and "the code was actually run" — worth keeping in mind
before enabling `network_monitor` in any environment this hasn't been tested
on yet (e.g. a different macOS version).

Also observed live: the default `auth_log` predicate (`eventMessage
CONTAINS[c] "authentication"`) is a substring match, so it also catches
unrelated messages that happen to contain the word — e.g. Spotlight's
`NSFileProtectionCompleteUntilFirstUserAuthentication`. It's not a bug (the
predicate does exactly what it says), but it is noisier than "authentication
events" implies. Worth tightening once you see what your own machine's log
volume looks like — the predicate is one line in `collectors.yaml`, not a
code change.

## Setup

```bash
cd agents/log-collection-engine
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

Run in the foreground (Ctrl-C to stop):

```bash
.venv/bin/python -m engine.main --config config/collectors.yaml
```

Install as a 24/7 background service (launchd, per-user):

```bash
./scripts/install_service.sh
```

launchd, not cron and not `nohup ... &`, is the right primitive for "24/7
background service" specifically because of `KeepAlive`/`RunAtLoad` in the
plist: launchd restarts this process if it dies and starts it automatically
at login, which neither cron nor a backgrounded shell process does.

## Requires, per collector

| Collector | Requires |
|---|---|
| `unified_log`, `auth_log` | nothing beyond the OS; some fields redact to `<private>` when run unprivileged |
| `process_monitor` | nothing beyond the OS |
| `network_monitor` | nothing to *run*; unprivileged, it only sees the current user's own processes' connections (see above) |
| `file_monitor`, `crash_report` | nothing for user-owned paths; `/Library/...` system-wide paths need root |
| `packet_capture` | `tshark` (`brew install --cask wireshark`) + either root or Wireshark's ChmodBPF helper for unprivileged capture |
| `zeek` | a separately-running Zeek instance (see `sensors/network-sensor/` in the main architecture) configured with `LogAscii::use_json = T;` |

`packet_capture` and `zeek` default to `enabled: false` in
`collectors.yaml` for exactly this reason — they're opt-in once their
prerequisite is actually installed.

## Tests

```bash
.venv/bin/python -m pytest tests/ -v
```

20 tests, all pure-logic (timestamp parsing, event serialization, rotation/
compression/pruning, process- and connection-diffing) — none need root,
network access, or the external `log`/`tshark`/Zeek binaries, so they run
the same in CI as on a laptop.
