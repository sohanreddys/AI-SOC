# AI-SOC Real-Time Event Pipeline

An async, in-process event bus that turns the Phase 2-6 services' JSONL
output files into a live, push-based stream — over WebSockets, with no
polling anywhere in the ingestion or delivery path. It sits alongside
`soc-dashboard-api` (which still serves the dashboard's REST/`/ws/live`
API by polling+tailing those same files) as a lower-latency, queue-based
alternative transport; see "Where this fits" below for how the two relate.

## Requirements → design mapping

| Requirement | How it's met |
|---|---|
| Continuous monitoring | `Supervisor` runs every producer/consumer as a supervised `asyncio.Task`, auto-restarting crashed ones with exponential backoff (`supervisor.py`) |
| WebSockets | `WebSocketBroadcaster` consumer pushes every event to all connected clients (`consumers/websocket_broadcaster.py`) |
| Async Python | Everything is `asyncio` — no threads, no multiprocessing, one event loop |
| Queue architecture | `EventBus` fans events out over per-subscriber `asyncio.Queue`s (`bus.py`) |
| No polling | Producers wake on OS filesystem events via `watchfiles.awatch` (FSEvents/inotify), not a `sleep()` loop (`producers/file_watch_producer.py`) |
| Efficient memory usage | Bounded queues with backpressure, O(subscribers) event fan-out (references, not copies), bounded rolling-metrics window, batched archive writes — see "Memory efficiency" below |
| Multiple producers | One `FileWatchProducer` per Phase 2-6 output file (5 total) |
| Multiple consumers | 4 independent consumers with different jobs and different backpressure needs |

## Architecture

```
 ┌─────────────────┐   ┌─────────────────┐   ┌─────────────────┐   ┌─────────────────┐   ┌─────────────────┐
 │ raw_events.jsonl │   │normalized_events │   │ detections.jsonl │   │ ai_findings.jsonl│   │analyst_reports   │
 │  (collection)    │   │   .jsonl (norm)  │   │   (detection)    │   │   (ai-engine)    │   │.jsonl (analyst)  │
 └────────┬─────────┘   └────────┬─────────┘   └────────┬─────────┘   └────────┬─────────┘   └────────┬─────────┘
          │ fs event             │ fs event              │ fs event             │ fs event             │ fs event
          ▼                      ▼                       ▼                      ▼                      ▼
 ┌─────────────────────────────────────────────────────────────────────────────────────────────────────────────┐
 │  5x FileWatchProducer  — watchfiles.awatch (no polling) + byte-offset tail, rotation-safe                    │
 └───────────────────────────────────────────┬───────────────────────────────────────────────────────────────-─┘
                                               │  bus.publish(event)
                                               ▼
                                     ┌───────────────────┐
                                     │      EventBus      │   fan-out to N bounded asyncio.Queues
                                     └──┬───────┬───────┬─┘
              drop_oldest ┌─────────────┘       │       └─────────────┐ drop_oldest
                          ▼                     ▼                     ▼
              ┌─────────────────────┐ ┌───────────────────┐ ┌─────────────────────┐    block ┌──────────────┐
              │ WebSocketBroadcaster │ │ MetricsAggregator  │ │   AlertNotifier      │◄─────── │ ArchiveSink   │
              │  ws://host:8090      │ │  rolling counters   │ │ critical/high → log  │         │ durable JSONL │
              │  → dashboard clients │ │  → periodic log     │ │                      │         │ write-behind  │
              └─────────────────────┘ └───────────────────┘ └─────────────────────┘         └──────────────┘
```

`Supervisor` owns all 9 tasks (5 producers + 4 consumers) above, restarting
any that crash and cancelling all of them cleanly on SIGINT/SIGTERM.

## Backpressure and memory efficiency

The one hard constraint that shapes this whole design: a pipeline that's
supposed to run indefinitely ("continuous monitoring") must have a memory
profile that doesn't grow with uptime. Three separate mechanisms enforce
that:

1. **Bounded fan-out queues.** Every subscriber's `asyncio.Queue` has a
   fixed `maxsize`. A queue can never grow past that bound, so a stalled or
   slow consumer cannot make the process's heap grow without limit —
   contrast with an unbounded queue or a plain `list`, which would.
2. **Two backpressure policies, chosen per consumer** (declared as class
   attributes right on the consumer, see `consumers/base.py`):
   - `drop_oldest` (WebSocketBroadcaster, MetricsAggregator, AlertNotifier)
     — once full, evict the oldest event to make room for the newest. These
     three consumers only care about *current* state — a dashboard client
     that's fallen behind wants what's happening now, not a stale backlog.
   - `block` (ArchiveSink) — `publish()` awaits until space frees up,
     because losing archive entries defeats the point of a durable sink.
     This is the correct place for backpressure to propagate to producers:
     the archive is the system of record.
3. **No consumer holds unbounded history.** `MetricsAggregator` keeps a
   `deque` evicted by a sliding time window (bounded by event rate × window
   length, not by total events ever seen). `ArchiveSink` buffers at most
   `flush_batch` events before writing and clearing. `WebSocketBroadcaster`
   holds no history at all — it's pure pass-through. Nothing in this
   pipeline accumulates the full event stream in memory.

Fan-out itself is cheap: every subscriber queue holds a *reference* to the
same immutable (`MappingProxyType`-wrapped, frozen-dataclass) `Event`
object, not a per-subscriber copy — so publishing to N subscribers costs
O(N) pointers, not O(N) event copies.

## Why no external broker (Kafka/Redis/RabbitMQ)?

Five producers, four consumers, single-host, single-process. An external
broker adds a network hop, a second process to operate, and a durability
guarantee (replicated log) this project doesn't need — the durable record
here is the archive sink's JSONL file, in a system that already
communicates services entirely through JSONL files by convention (see
`soc-dashboard-api`'s design notes). `asyncio.Queue`-based fan-out gives
the two properties that actually matter — multiple independent consumers,
backpressure — without the operational cost. If this pipeline needed to
span multiple hosts or survive a process restart without replaying from
the source files, that's the signal to introduce a real broker; not before.

## Why `watchfiles` instead of a poll loop?

Every earlier phase's file tailer (e.g.
`log-normalization-engine/normalizer/file_tail.py`) uses `time.sleep(N)` +
size/inode checks — a deliberate, documented choice for those *synchronous*
services. This pipeline's explicit requirement is "no polling," so
`FileWatchProducer` instead blocks on `watchfiles.awatch()`, which wraps
the OS's native change-notification API (FSEvents on macOS, inotify on
Linux) in a background thread and only wakes the coroutine when the
watched file's directory actually changes. Rotation safety (inode-change
detection, seeking to 0 on truncation) is preserved from the original
tailer design — only the wakeup source changed, from a timer to the OS.

## Running it

```bash
python3 -m venv .venv && ./.venv/bin/pip install -r requirements.txt
AISOC_LOGS_DIR=/path/to/AISOC/logs ./.venv/bin/python -m pipeline.main
```

Connect a client to `ws://127.0.0.1:8090` (configurable via
`AISOC_PIPELINE_WS_PORT`) to receive every event live:

```python
import asyncio, json
from websockets.asyncio.client import connect

async def main():
    async with connect("ws://127.0.0.1:8090") as ws:
        async for raw in ws:
            print(json.loads(raw))

asyncio.run(main())
```

## Where this fits next to `soc-dashboard-api`

`soc-dashboard-api` already serves the dashboard and isn't being replaced
here — this pipeline is additive infrastructure verified to work
end-to-end on its own. The natural integration path, if/when the dashboard
adopts it: point `soc-dashboard-api`'s `/ws/live` broadcaster at this
pipeline's WebSocket feed (or add it as a fifth consumer that re-publishes
into the dashboard API's own `ConnectionManager`) instead of the
dashboard's internal poll-and-tail loop — the message shape
(`to_ws_message()`) is already close to what the dashboard's `LiveMessage`
type expects. That swap is deliberately not made in this change: it's a
cross-service integration decision with its own testing surface, separate
from proving this pipeline works.

## Testing

```bash
./.venv/bin/python -m pytest -q
```

24 tests, all against real behavior — no mocked bus, no mocked filesystem,
no mocked WebSocket connection:

- `test_bus.py` — fan-out to multiple subscribers, multiple concurrent
  producers publishing into one subscriber, `drop_oldest` bounding queue
  size while keeping the newest events, `block` applying real backpressure
  to a publisher, unsubscribe.
- `test_producers.py` — a real temp file watched by a real
  `watchfiles.awatch()`, appended to from another coroutine; verifies
  pickup latency, `from_start` semantics, rotation survival, and malformed-
  JSON-line skipping.
- `test_consumers.py` — a real `websockets.asyncio.server` bound to an
  ephemeral port with a real client connection receiving a real broadcast
  message; `ArchiveSink`'s batch/interval/shutdown flush behavior verified
  by reading the file it actually wrote; `MetricsAggregator` and
  `AlertNotifier` verified via their public counters.
- `test_supervisor.py` — a task that raises twice before succeeding
  actually gets restarted with backoff; graceful shutdown actually runs a
  task's `finally` cleanup; one permanently-crashing task doesn't stop a
  healthy sibling task from progressing.

Beyond the automated suite, the pipeline was run as a real standalone
process against the shared `logs/` directory with a real WebSocket client
connected, while synthetic lines were appended to `raw_events.jsonl`,
`detections.jsonl`, and `ai_findings.jsonl` from a separate process. All
three events arrived at the connected client within the same second they
were written, `AlertNotifier` logged the critical/high ones and skipped
the info one, `ArchiveSink` durably wrote all three, `MetricsAggregator`'s
periodic snapshot reflected the correct totals, and `SIGTERM` produced a
clean shutdown log (`cancelling 9 tasks` → `all tasks stopped`) with no
orphaned process left behind.
