# ETF — Folder Structure

Deliverable 2 of 5. Matches this project's established per-service
convention (own `requirements.txt`, own `.venv`, own `tests/`, no shared
monorepo-wide dependency file — see `../../docs/DEVELOPER_GUIDE.md` §1).

```
agents/endpoint-telemetry-framework/
├── ARCHITECTURE.md              # deliverable 1
├── FOLDER_STRUCTURE.md          # this file
├── README.md                    # design-decision writeup (deliverable 5, end)
├── requirements.txt
├── pytest.ini
│
├── config/
│   ├── plugins.yaml              # per-plugin enable/disable + options, mirrors
│   │                              # log-collection-engine/config/collectors.yaml's
│   │                              # convention exactly (same key shape) so an
│   │                              # operator already familiar with one reads
│   │                              # the other for free
│   └── plugins.linux.yaml        # placeholder for the future Linux backend set —
│                                  # not loaded by default, documents the seam
│
├── etf/                          # importable package
│   ├── __init__.py
│   ├── main.py                   # CLI entrypoint: load config, build PluginManager,
│   │                              # wire dedup -> correlation -> sink, run forever
│   ├── models.py                 # TelemetryEvent schema (deliverable 3)
│   ├── plugin_base.py            # CollectorPlugin ABC (deliverable 4)
│   ├── esf_client.py             # ESFClient protocol + Polyfill/Real backends (deliverable 4)
│   ├── plugin_manager.py         # lifecycle, supervised restart, circuit breaker, health
│   ├── dedup.py                  # content-fingerprint dedup gate
│   ├── sink.py                   # rotating JSONL writer (same proven design as
│   │                              # log-collection-engine/engine/sink.py, reimplemented
│   │                              # here rather than cross-imported — see
│   │                              # DEVELOPER_GUIDE.md on why services stay self-contained)
│   ├── config.py                 # loads plugins.yaml + env var overrides
│   │
│   ├── correlation/
│   │   ├── __init__.py
│   │   └── persistence_detector.py   # §6 of ARCHITECTURE.md — the one correlation module
│   │
│   ├── utils/
│   │   ├── __init__.py
│   │   ├── subprocess_stream.py  # reused pattern: line-stream a long-running subprocess
│   │   │                          # with clean shutdown (same shape as log-collection-engine's)
│   │   └── timestamp_utils.py    # UTC ISO helpers, Unified-Log timestamp parsing
│   │
│   └── plugins/                  # one file = one plugin = one CollectorPlugin subclass
│       ├── __init__.py
│       ├── registry.py           # PLATFORM_PLUGINS: dict[str, list[type[CollectorPlugin]]] —
│       │                          # the one place the plugin manager discovers what
│       │                          # exists; adding a plugin means adding one entry here
│       │
│       ├── process_exec.py       # wraps/extends process_monitor.py's proven psutil diffing
│       ├── file_activity.py      # wraps/extends file_monitor.py's watchdog-based collector
│       ├── network_conn.py       # wraps/extends network_monitor.py
│       ├── unified_log_plugin.py # wraps unified_log.py's `log stream` subprocess collector
│       ├── auth_log_plugin.py    # wraps the just-hardened auth_log.py (see
│       │                          # docs/ENTERPRISE_SECURITY_REVIEW.md §2.1)
│       │
│       ├── login_session.py      # NEW — session open/close, distinct from auth_log
│       ├── app_launch.py         # NEW — GUI app launches via launchservices subsystem
│       ├── launch_agent.py       # NEW — user-scope persistence artifacts
│       ├── launch_daemon.py      # NEW — root-scope persistence artifacts
│       ├── scheduled_task.py     # NEW — launchd periodic triggers + legacy cron/periodic
│       ├── usb_device.py         # NEW — IOKit device attach/detach
│       └── wazuh_bridge.py       # NEW — tails the real Wazuh agent's local output
│
├── esf_helper/
│   └── README.md                 # extension point for the future compiled Swift/ObjC
│                                  # helper backing RealESFBackend — documented, not
│                                  # implemented (see ARCHITECTURE.md §4 on why: no
│                                  # entitlement available in this environment)
│
├── scripts/
│   ├── install_service.sh        # launchd plist install, same shape as
│   │                              # log-collection-engine/scripts/install_service.sh
│   └── uninstall_service.sh
│
└── tests/
    ├── __init__.py
    ├── test_models.py
    ├── test_plugin_base.py
    ├── test_esf_client.py
    ├── test_plugin_manager.py
    ├── test_dedup.py
    ├── test_sink.py
    ├── test_correlation.py
    └── plugins/
        ├── __init__.py
        ├── test_launch_agent.py
        ├── test_launch_daemon.py
        ├── test_scheduled_task.py
        ├── test_login_session.py
        ├── test_app_launch.py
        ├── test_usb_device.py
        ├── test_wazuh_bridge.py
        └── test_wrapped_plugins.py   # process_exec/file_activity/network_conn/unified_log/auth_log
```

## Conventions carried over from `log-collection-engine` on purpose

- **One plugin, one file, one class.** No plugin imports another plugin —
  the only shared surface is `plugin_base.py`'s ABC and `models.py`'s
  schema, matching the existing `collectors/` directory's own rule.
- **`registry.py` is the single wiring point.** Adding a 14th telemetry
  source means adding one file plus one line in `registry.py` — never
  touching `plugin_manager.py` or any other existing plugin, the same
  guarantee `DEVELOPER_GUIDE.md` §5 already documents for
  `threat-detection-engine`'s rule/behavior modules.
- **Config shape matches `collectors.yaml`.** `enabled: false` remains
  the default for anything needing elevated privilege or an external
  binary the host might not have yet (`launch_daemon` needs root;
  `wazuh_bridge` needs the Wazuh agent actually installed) — same
  reasoning as `packet_capture`/`crash_report` in the existing config.
- **Tests mirror source layout.** `tests/plugins/` for plugin-specific
  tests, top-level `tests/` for framework core — matching
  `log-collection-engine/tests/`'s existing shape.
