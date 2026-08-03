# AI-SOC Alert Engine

Turns Phase 4/6 findings (`detections.jsonl`, `analyst_reports.jsonl`) into
routed, deduplicated, grouped, and escalated notifications across six
channels. Async Python (asyncio), same JSONL-file-contract convention as
every other service in this project — no cross-service imports, no shared
database.

## Requirements → design mapping

| Requirement | Where |
|---|---|
| Email | `channels/email_channel.py` — stdlib `smtplib` via `asyncio.to_thread` |
| Slack | `channels/slack_channel.py` — incoming webhook POST |
| Discord | `channels/discord_channel.py` — webhook POST, content-length capped |
| Webhook | `channels/webhook_channel.py` — structured JSON POST, optional HMAC signature |
| Desktop notification | `channels/desktop_channel.py` — real local `osascript` (macOS) |
| SMS abstraction | `channels/sms_channel.py` — `SMSProvider` ABC, `ConsoleSMSProvider` default, `TwilioSMSProvider` stub |
| Escalation policies | `escalation.py` — ordered timed steps, cancellable by acknowledgement |
| Alert suppression | `suppression.py` — host/category mute rules with optional expiry |
| Alert grouping | `grouping.py` — batches same-host alerts within a window |
| Deduplication | `dedup.py` — fingerprint + time-window collapsing with occurrence count |

## Pipeline

```
detections.jsonl ─┐
analyst_reports.jsonl ─┴─► FileTailer (per source) ─► Alert.from_raw()
                                                            │
                                                            ▼
                                                 SuppressionEngine.is_suppressed?
                                                    │ yes            │ no
                                                    ▼                ▼
                                          log "suppressed"    Deduplicator.check()
                                                                │ dup        │ new
                                                                ▼            ▼
                                                        log only,    severity in
                                                        no notify   {critical, high}?
                                                                    │ yes        │ no
                                                                    ▼            ▼
                                                          EscalationManager   AlertGrouper
                                                          .start(alert)      .add(alert)
                                                                │                │
                                                                ▼                ▼ (window elapses)
                                                        step 0 (t+0s) ──►  flush_loop
                                                        step 1 (t+5m) ──►  pop_ready()
                                                        step 2 (t+15m)         │
                                                                │              │
                                                                ▼              ▼
                                                          NotificationChannel.send()  (email/slack/discord/webhook/desktop/sms)
                                                                │
                                                                ▼
                                                      notifications.jsonl (audit log)
```

An `alert_commands.jsonl` file, tailed the same way as the source files,
is the control channel: `{"action": "acknowledge", "alert_id": ...}` and
`{"action": "suppress"/"unsuppress", ...}` let an operator (or the CLI —
`alert-engine ack <id>` / `alert-engine suppress --host ...`) drive a
*running* engine process without a socket or RPC layer, reusing the
project's existing "communicate via JSONL files" convention instead of
building a new one for two commands.

## Why these four policies are separate, composable stages

- **Suppression** runs first because it's an operator's explicit "I don't
  want to hear about this" — it should short-circuit everything else,
  including deduplication bookkeeping.
- **Deduplication** collapses *repeats of the same problem* (identical
  host + category + severity fingerprint) within a window — a flapping
  rule shouldn't page anyone once per flap.
- **Severity-based routing** then splits the remaining traffic: critical/
  high severity alerts are individually important enough to skip batching
  and escalate immediately; everything else is a candidate for grouping.
- **Grouping** batches *distinct* problems on the same host that arrive
  close together — the storm case a burst of unrelated medium-severity
  findings creates — into one notification instead of one per finding.

Each stage solves a different notification-storm cause; collapsing them
into one mechanism would have to overload one concept (a "window") to mean
three different things.

## Escalation and acknowledgement

`EscalationPolicy` is an ordered list of `(delay, channel-set)` steps —
the default is immediate Slack+desktop, email at +5 minutes, SMS at +15 —
each running as its own scheduled `asyncio.Task` (mirroring
`event-pipeline`'s `Supervisor`, just per-alert instead of per-service).
Acknowledging an alert (`alert-engine ack <id>`) cancels every step that
hasn't fired yet; a step that already fired stays fired — there's no way
to un-notify someone.

## Channel honesty

Every channel reports `configured: bool` truthfully and every `send()`
returns a `DeliveryResult` that never claims success it didn't achieve —
an unconfigured Slack webhook reports `"no Slack webhook URL configured"`
rather than silently no-op'ing, so `notifications.jsonl` is always an
accurate record of what actually happened, not what was attempted. This
matches the graceful-degradation stance Phase 5/6 took for missing LLM
credentials.

**SMS is an abstraction, not a wired integration.** `SMSProvider` is the
seam; `ConsoleSMSProvider` (logs instead of transmitting) is the only
provider this project's own code path ever exercises, including in the
live verification run below. `TwilioSMSProvider` shows the real shape a
production provider takes but stays inert unless an operator sets
`AISOC_SMS_PROVIDER=twilio` with real Twilio credentials — this project
has no authorization to send a real text message to a real phone number
on its own.

## Configuration

All channel credentials come from environment variables (see
`config.py`): `AISOC_SMTP_HOST`/`_PORT`/`_USERNAME`/`_PASSWORD`,
`AISOC_ALERT_EMAIL_FROM`/`_TO`, `AISOC_SLACK_WEBHOOK_URL`,
`AISOC_DISCORD_WEBHOOK_URL`, `AISOC_ALERT_WEBHOOK_URL`/`_SECRET`,
`AISOC_SMS_PROVIDER`/`_TO`, `AISOC_TWILIO_*`. None are required — with
nothing configured, the engine still runs and still delivers via the
desktop channel (the only channel with no external destination to
misconfigure).

## Running it

```bash
python3 -m venv .venv && ./.venv/bin/pip install -r requirements.txt
AISOC_LOGS_DIR=/path/to/AISOC/logs ./.venv/bin/python -m alert_engine.main run
```

```bash
alert-engine ack <alert_id>
alert-engine suppress --host build-runner-03 --duration-seconds 3600 --reason "nightly job is noisy"
```

## Testing

```bash
./.venv/bin/python -m pytest -q
```

51 tests, stable across repeated runs, against real behavior wherever the
component has an I/O boundary:

- `test_models.py`, `test_dedup.py`, `test_grouping.py`,
  `test_suppression.py`, `test_escalation.py` — pure logic, including real
  `asyncio` timing (window expiry, step ordering, acknowledgement race
  safety).
- `test_channels.py` — Slack/Discord/Webhook against a real local
  `http.server` capturing actual HTTP requests (not mocked httpx); Email
  against a real local `aiosmtpd` SMTP server reading a real received
  message; Desktop against a real `osascript` call on macOS (skipped
  elsewhere); SMS against the real `ConsoleSMSProvider`.
- `test_engine.py` — full orchestration including real file tailing (a
  temp `detections.jsonl` written to from the test while a real
  `FileTailer` follows it) and the real `alert_commands.jsonl` control
  channel for `ack`/`suppress`.

Beyond the automated suite, the engine was run as a real standalone
process against the shared `logs/` directory: a critical detection
triggered real escalation-step-0 delivery (Slack correctly reported
unconfigured; a real macOS notification was displayed and confirmed via
its own success result in `notifications.jsonl`), two distinct
low-severity detections on the same host were correctly batched into one
`alert_group` notification after the grouping window, a third duplicate
detection was deduplicated and never renotified, the real `suppress` CLI
command muted a host live while the process was running, and the real
`ack` CLI command cancelled the critical alert's still-pending escalation
step — all visible in the engine's own log and the `notifications.jsonl`
audit trail. `SIGTERM` produced a clean shutdown with no orphaned process.

## One documented gap

Escalation state (acknowledgements, in-flight step timers) is in-memory
only — an engine restart mid-escalation loses track of what was already
acknowledged. `alert_commands.jsonl` and `notifications.jsonl` are durable
audit trails of *what happened*, but they aren't replayed as engine state
on startup. Given this engine's expected uptime pattern (long-running
background service, rare restarts), that's an acceptable tradeoff over
building persistent escalation state for a first version — noted here
rather than left implicit.
