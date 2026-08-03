# Endpoint Telemetry Framework (ETF)

The macOS-primary, plugin-architected endpoint sensor for AI-SOC. It
replaces `agents/log-collection-engine/` as the thing that turns raw OS
signal into `TelemetryEvent`s — not a rewrite-from-scratch, a
formalization: 5 of its 12 collectors wrap the already-proven collectors
from that engine behind a real plugin interface; the other 7 are new
telemetry sources (LaunchAgent/LaunchDaemon persistence artifacts,
scheduled tasks, USB devices, distinct login-session and app-launch
signals, and a Wazuh agent bridge) plus one correlation module
(persistence-chain detection). Everything downstream is unchanged:
`log-normalization-engine` still reads `raw/*.jsonl` and still dispatches
on the `source` field, exactly as it does today.

See [`ARCHITECTURE.md`](ARCHITECTURE.md) for the full design rationale
(deliverable 1) and [`FOLDER_STRUCTURE.md`](FOLDER_STRUCTURE.md) for the
layout (deliverable 2). This document explains the decisions those two
don't cover: why the plugin interface looks the way it does, what "async
collectors" and "ESF abstraction" actually mean in an environment with no
signed system extension, and the three real bugs live testing caught
while building this.

## Wire compatibility — the constraint that shaped everything

`log-normalization-engine/normalizer/parsers/__init__.py`'s `REGISTRY`
dict dispatches on five exact `source` string values:
`process_monitor`, `network_monitor`, `file_monitor`,
`macos_unified_log`, `macos_auth_log`. The five wrapped plugins
(`process_exec.py`, `network_conn.py`, `file_activity.py`,
`unified_log_plugin.py`, `auth_log_plugin.py`) preserve those exact
strings in their `PluginManifest.source` — verified by reading the
registry directly, not assumed — so normalization needs zero changes for
those five sources. The 7 new sources (`login_session`, `app_launch`,
`launch_agent`, `launch_daemon`, `scheduled_task`, `usb_device`,
`wazuh_alert`) honestly fall through to `GenericNormalizer` today; wiring
dedicated parsers for them is real, disclosed follow-up work (see
`docs/FUTURE_SCOPE.md`), not silently pretended to already exist.

## `CollectorPlugin` — a superset of `BaseCollector`, not a replacement

`run()`/`stop()`/`should_stop`/`emit()`/`is_healthy()` keep the exact
shape `log-collection-engine/engine/base_collector.py` already proved:
blocking, synchronous `run()`, not `async def`. Every real OS telemetry
source here is I/O-bound through a blocking primitive — a subprocess
pipe, a polling syscall, a future `es_subscribe` callback loop — so
making `run()` itself `async` would only add a fake `await` around
blocking code, not real concurrency. What "async collectors" (the
original requirement) actually describes is the *framework* being
asyncio-adjacent at the orchestration layer: `PluginManager` runs each
plugin's blocking `run()` on its own thread and bridges its output back
through `emit()` — the same thread-per-blocking-source pattern
`event-pipeline`'s `FileWatchProducer` already uses successfully for
`watchfiles`. What's added beyond `BaseCollector`'s shape is
`PluginManifest` metadata (`supported_platforms`, `requires_privilege`,
`requires_esf`) — facts the framework needs to resolve *which* plugins
can run on *this* host, which the original single-platform engine never
had to reason about.

## ESF abstraction — real polyfill, honest stub

Apple's Endpoint Security Framework (`es_new_client`/`es_subscribe`) is
the actual kernel-adjacent source of truth for process/file/network
events on modern macOS — but it requires a signed system extension with
the `com.apple.developer.endpoint-security.client` entitlement, which
Apple grants to vetted organizations, not individual or student
projects. `ESFClient` is a real ABC with two backends selected by
`select_backend()`, logged loudly either way:

- **`PolyfillESFBackend`** (the one that actually runs here) — real
  telemetry built from primitives already proven in this project:
  `psutil.process_iter` diffing (mirroring `process_monitor.py`'s own
  `(pid, create_time)` PID-reuse-safe identity, and its "baseline before
  the loop" design — see the bug below), and per-process
  `psutil.Process.connections()` walking for network state (mirroring
  `network_monitor.py`'s own documented fix for `psutil.net_connections()`'s
  abort-on-first-`AccessDenied` bug).
- **`RealESFBackend`** — a real implementation against a compiled helper
  binary contract (subprocess emitting NDJSON, drained via the same
  `stream_subprocess_lines()` every subprocess-tailing plugin uses), but
  honestly reports itself unavailable and refuses to construct, since no
  signed helper/entitlement exists in this environment. See
  `esf_helper/README.md` for the extension point.

`process_exec` and `network_conn` share **one** `ESFClient` instance
(wired in `main.py`'s `build_plugins()`), not one each —
`PolyfillESFBackend.subscribe()` keeps all its diffing state in local
variables, so two plugin threads calling it concurrently on the same
instance is safe, and sharing avoids two independent backend-selection
log lines / subprocess connections for what is conceptually one
kernel-level event source.

## Three real bugs live testing caught (not code review)

Consistent with this project's standard of trusting execution over
assumed-correct code, especially for timing/concurrency logic:

1. **First-poll-flood cascade.** `PolyfillESFBackend`'s process/connection
   diffing started `known_pids`/`known_conns` empty *inside* the
   `subscribe()` loop, so the first poll treated every one of ~770
   already-running processes as "just started" — each spurious event
   triggering a real `codesign` subprocess call whose own short-lived
   process then looked like *another* new process on the next poll. Fixed
   by snapshotting the baseline once, before the loop starts (mirroring
   `process_monitor.py`'s own explicit design). Locked in by
   `test_polyfill_does_not_flood_exec_events_for_already_running_processes`.
2. **Connection-enumeration abort.** The module-level
   `psutil.net_connections(kind="inet")` call aborts its *entire* walk on
   the first `AccessDenied` from any one process — a real bug
   `network_monitor.py`'s own docstring documents from its author
   actually hitting it unprivileged. `esf_client.py`'s connection polling
   was calling exactly that. Fixed by walking `psutil.process_iter()` and
   catching `AccessDenied` per-process instead of once globally.
3. **Shutdown hang in `subprocess_stream.py`.** The original
   `for line in proc.stdout:` blocking iteration only checks
   `should_stop()` *between* lines, so a quiet subprocess (a `log stream`
   predicate matching nothing, `/bin/sleep 30`) left the reader blocked
   indefinitely. Fixed by moving the blocking read to a background thread
   feeding a `queue.Queue`, with the generator polling that queue and
   re-checking `should_stop()` every 0.5s. Locked in by
   `test_stops_promptly_even_when_the_subprocess_produces_no_output` using
   a real `/bin/sleep 30`.

## Persistence detection — correlation, not a 13th collector

There's no OS API to poll for "something set itself up to survive
reboot" — it's a pattern across events already collected.
`PersistenceDetector` (`etf/correlation/persistence_detector.py`)
subscribes to `PluginManager`'s event stream via a post-construction
hook (`add_correlation_hook`, needed because the detector's own
`emit_chain` constructor argument is `manager.handle_event` — a circular
dependency at construction time otherwise), holds a TTL- and
capacity-bounded pending-artifact table, and links a
`launch_agent`/`launch_daemon`/`scheduled_task` write to a later
`process_exec` whose `exe` matches the artifact's `program_path`:

| Source | MITRE technique |
|---|---|
| `launch_agent` | T1547.011 — Boot or Logon Autostart Execution: Plist Modification |
| `launch_daemon` | T1543.001 — Create or Modify System Process: Launch Agent |
| `scheduled_task` | T1053 — Scheduled Task/Job |

Honest limitation: only the still-in-flight `process_exec` event gets its
`correlation_id` set (in place, before it reaches dedup/sink) — the
earlier artifact-write event can't be retroactively tagged, since it's
already been written to disk by the time the match happens.

## Config: `enabled: false` is a privilege/dependency statement, not neglect

`config/plugins.yaml` disables exactly two plugins by default:
`launch_daemon` (needs root to read `/Library/LaunchDaemons` reliably —
see `scripts/install_service.sh`'s LaunchAgent-vs-LaunchDaemon note) and
`wazuh_bridge` (needs a real Wazuh agent installed and enrolled against
`wazuh.manager` first — see `docker-compose.yml`'s `siem` profile). Same
convention `log-collection-engine/config/collectors.yaml` already
established for `packet_capture`/`crash_report`.

## Testing

151 tests, all real — no mocked OS calls for anything this project can
exercise directly (real subprocess spawns for `subprocess_stream.py` and
`log stream`-backed plugins, real files on disk with real rotation for
`file_tail.py`, real `psutil`/`system_profiler`/`codesign` calls for the
ESF polyfill and `usb_device`, real `plistlib` parsing for the
LaunchAgent/LaunchDaemon plugins). The one deliberate exception:
`scheduled_task.py`'s tests never touch the real system crontab —
`monkeypatch` injects a fake `_read_crontab`, matching this project's
established caution around destructive/state-modifying test actions.

```bash
cd agents/endpoint-telemetry-framework
python -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q tests/
```

End-to-end wiring (config load → plugin resolution → ESF polyfill →
dedup → sink) was also verified live: running `python -m etf.main`,
spawning a real `/bin/sleep` subprocess, and confirming the resulting
`process_exec` event (with real code-signature enrichment) landed in
`raw/etf_events.jsonl` before a clean `SIGTERM` shutdown.

## Running it

```bash
# one-off, foreground
.venv/bin/python -m etf.main --config config/plugins.yaml

# as a persistent per-user launchd service (auto-restart on crash, starts at login)
scripts/install_service.sh
scripts/uninstall_service.sh
```

`launch_daemon` needs elevated privilege to read reliably — install as a
LaunchDaemon in `/Library/LaunchDaemons` instead if you enable it (same
LaunchAgent-vs-LaunchDaemon split `log-collection-engine`'s README
already documents for `packet_capture`/`crash_report`).

## What's next

See `docs/FUTURE_SCOPE.md` for the longer list; the two seams this
framework was built to make cheap: a real `esf_helper` compiled
extension once an entitlement is available (zero plugin-logic changes
needed — `process_exec`/`file_activity`/`network_conn` already code
against `ESFClient`, not a concrete backend), and Windows/Linux plugin
sets (`etf/plugins/registry.py`'s `resolve_plugins(platform)` already
filters by `supported_platforms` — adding a platform means adding files
there, not touching the framework core).
