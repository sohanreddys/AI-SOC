# Interview Questions and Answers

Prepared Q&A for discussing this project in a technical interview —
architecture decisions, trade-offs, and the real bugs found while
building it. Answers are written the way you'd actually say them out
loud: specific, grounded in what was built, honest about limitations.

## Architecture and design

**Q: Walk me through the overall architecture.**

A: It's a linear pipeline — host telemetry collection, normalization,
detection, AI enrichment, alerting — with three consumers (dashboard,
storage, alerting) reading off the pipeline's output independently. The
key architectural decision is that every engine is a file-watching
process, not an RPC server: producers append JSONL records to a shared
volume, consumers watch that path with event-driven notification and
process new records as they arrive. That one decision is why any engine
can be developed, tested, restarted, or redeployed independently — the
volume is the only integration point.

**Q: Why file-watching instead of a message queue like Kafka or an RPC
framework?**

A: For this scope, a message queue would add operational complexity
(a broker to run, deploy, and monitor) without buying much — the pipeline
is a linear chain, not a fan-out to dozens of consumers needing delivery
guarantees, replay, or partitioning. A shared append-only file with
event-driven watching gets you most of the same properties (durable,
replayable from any offset, decoupled producer/consumer) with zero extra
infrastructure. I'd revisit this if the system needed to scale to
multiple hosts feeding one central pipeline — see the future-scope
section on fleet deployment — that's a genuine case where a real message
broker earns its complexity.

**Q: Why is detection split into "rule engine" and "behavior engine"
instead of one detection module?**

A: Because they have fundamentally different statefulness requirements. A
rule detector is a pure function of one event — no memory needed. A
behavior detector needs to track state across a window of events (like
counting failed logins in a time window). If you don't separate these,
it's very easy to accidentally smuggle cross-event state into something
that's supposed to be a stateless, horizontally-scalable single-event
check — and just as easy to end up with rule detectors that quietly
depend on call order. Enforcing the split at the module/directory level
means you can tell a detector's statefulness just from where it lives in
the codebase, without reading the implementation.

**Q: Why does the LLM only summarize detections instead of doing the
detection itself?**

A: Reliability. If the LLM is the detector, then a bad day for the LLM
provider — rate limiting, a degraded model, a hallucinated response — is
a bad day for the whole SOC's detection capability. By keeping the LLM
downstream of a structured, rule/ML-based detection layer, the actual
alert (evidence, MITRE mapping, risk score) exists and gets delivered
regardless of whether the LLM is even reachable. The LLM only adds a
natural-language summary and root-cause hypothesis on top — genuinely
useful for an analyst, but never load-bearing for whether an alert fires
at all. There's also a three-way fallback chain (Claude → OpenAI → local
Ollama) specifically so a single provider outage doesn't remove the
summarization feature entirely.

## MITRE ATT&CK mapping

**Q: How do you decide the MITRE technique for a detection?**

A: There are actually two separate mapping layers, and I kept them
separate on purpose. The normalization engine has a lightweight
per-event mapper — pattern matching on keywords, paths, ports — applied
to every single event, since at that stage you don't yet know if
something's actually a detection. The detection engine has a completely
different, much simpler mapper: once a rule or behavior detector has
already decided "this is a port scan," the MITRE technique is just a
fixed lookup by category, because that category-to-technique
relationship is fixed at the time you write the detector — there's no
ambiguity left to resolve by re-examining the event content.

**Q: Why not just use the full ATT&CK STIX corpus?**

A: Because at this project's scope — a handful of specific, hand-written
detectors — you only ever need the techniques those detectors can
actually produce. Pulling in the full ~600-technique STIX bundle would
mean either vendoring a multi-megabyte file into what should be a fast,
offline transform, or adding a network dependency for something that
doesn't need one. I was explicit about this being a deliberate scope
boundary, not a shortcut — a dedicated `mitre-mapper` service backed by
the real corpus is real, named future work once the detector surface
actually grows past what a curated table can represent.

## Scaling and distributed systems

**Q: How does the dashboard handle multiple replicas — doesn't a
WebSocket connection get "stuck" on one server?**

A: Yes, and that's exactly the problem I had to solve. The dashboard
API's connection manager is per-process by design — it only tracks
sockets connected to that specific process. Scale to 3 replicas behind a
load balancer, and a client connected to replica A has no way to see an
alert that only replica B noticed. I added a Redis pub/sub layer: every
replica publishes new alerts to a shared channel and every replica
subscribes to it, so any replica can push to any of its own connected
clients regardless of which replica originally noticed the alert.

**Q: How did you verify that actually works, versus just trusting the
code?**

A: I scaled the API to 3 real containers, connected one real WebSocket
client through the real nginx proxy, and just watched what arrived over
about 20 seconds. Each replica independently ticks out a demo alert every
8 seconds on its own timer, unsynchronized with the others. If the fan-out
weren't working, that one client — pinned to exactly one replica by its
single persistent connection — could only ever see one alert per 8-second
interval. What I actually saw was 3 distinct alert IDs arriving in a
tight cluster every ~8 seconds — 9 total over 22 seconds. That's only
explainable if all three replicas' independent alerts are reaching that
one client, which is direct proof the Redis bridge works, not just an
assertion that the code looks right.

**Q: What's a bug you found specifically because of that kind of live
testing, that a unit test wouldn't have caught?**

A: A subscribe-before-publish race condition in that same Redis
integration. The initial implementation subscribed to the Redis channel
inside a background asyncio task, and returned from `start()` without
waiting for that subscription to actually be confirmed. In practice, that
meant a publish call immediately after `start()` could race ahead of the
subscription being registered and just get silently dropped. A unit test
against a mocked Redis client wouldn't exercise that timing window at all
— it only showed up once I ran it against a real Redis server and the
test flakily failed with an empty message list. The fix was moving the
`subscribe()` call inline into `start()` itself, so "start() returned"
now genuinely means "the subscription is live" — no race window left.

## Bugs and debugging

**Q: Tell me about a subtle bug you found and fixed.**

A: There's a Python gotcha I ran into repeatedly: `os.environ.get(KEY,
default_expr)` always evaluates `default_expr`, even when `KEY` is
actually set — because Python evaluates function arguments eagerly,
regardless of which one ends up being used. Several of my services
computed their default log-directory path as
`Path(__file__).resolve().parents[3]` and passed that as the default to
`.get()`. That path assumption held fine in local development, but inside
a Docker container the file sits at a different directory depth, so that
expression raised an `IndexError` — even in containers where the
environment variable was correctly set and should have made the default
irrelevant. Worse, I found the same bug independently duplicated across
five different services' config files, because I'd made the same
reasonable-looking mistake each time I wrote a new config module. Once I
found the first instance, I grepped the whole codebase for the pattern
and fixed all five in one pass, changing every instance to
`os.environ.get(KEY) or default_expr`, which only evaluates the default
when it's actually going to be used.

**Q: What's a bug you found through direct execution rather than
automated tests?**

A: The attack simulator doesn't have a pytest suite at all — by design,
because its actual correctness claim ("this really happened, and it left
nothing behind") isn't something a unit test can verify; it needs to be
observed. Running it for real surfaced a `set -e` inheritance bug: one
simulation script deliberately ran with `set +e` so a non-fatal command
failure wouldn't kill the whole script, but it sourced a shared safety
library *after* that, and that library itself did `set -euo pipefail` —
which silently re-enabled strict-error-exit in the calling shell. The
script then died on the first command that returned non-zero for a
completely expected reason (a permission-denied directory during a find).
The fix was just reordering — do `set +e` after sourcing the shared
library, not before — but I'd never have found it without actually
running the script and watching it exit early.

## Testing philosophy

**Q: Why real dependencies instead of mocks in your test suites?**

A: Because a mock only tests that your code calls the mock the way you
expect — it can't catch a real behavioral mismatch between your
assumption and the real dependency's actual behavior. Two concrete
examples from this project: OpenPhish's feed URL 302-redirects to a
GitHub mirror, and I only found that because a test hit the real feed and
got back HTML instead of the expected list — a mocked HTTP client would
have just returned whatever I told it to and the bug would have shipped.
Separately, URLHaus's API started requiring an auth key at some point
after I'd written the provider assuming it didn't — a real request
against the real API returned a real 401, which a mock configured from my
own (by then outdated) assumptions never would have surfaced. So across
the project — Redis, Postgres, MongoDB, Elasticsearch, real HTTP servers,
real WebSocket connections, real trained models — the test suites hit the
actual thing wherever that's practical.

**Q: How do you handle a dependency that genuinely isn't configured, like
a missing API key?**

A: Every optional dependency degrades to an honestly disclosed state
rather than either crashing or silently pretending to work. A threat-intel
provider without a configured key reports itself as "not configured" and
is simply excluded from that lookup's aggregation, rather than the whole
enrichment failing. The dashboard flags every response `is_demo_data:
true` when no real pipeline data exists yet, rather than either erroring
or quietly serving fabricated numbers as if they were real. That
consistency — fail honest, not silent — was a deliberate rule I applied
across every service, not just wherever it happened to be convenient.

## Trade-offs and self-critique

**Q: What's the biggest limitation of this system as it stands?**

A: There's no authentication on the dashboard API at all right now —
it's designed to sit behind the nginx edge proxy on a private network,
and I made that scope boundary explicit rather than pretending it's
production-ready for a multi-analyst or internet-facing deployment. If I
were taking this further, that's the first gap I'd close, before anything
on the roadmap like Kubernetes or UEBA.

**Q: If you had to scale this to monitor 1,000 hosts instead of one, what
would break first?**

A: The shared-volume contract, directly. Right now every engine assumes
one shared filesystem path reachable from every container — that only
works because everything's on one host (or one Docker Compose network).
A thousand hosts means a thousand independent `log-collection-engine`
instances that can't all write to the same local volume; you'd need a
real ingestion endpoint they ship events to over the network, plus
per-host identity and authentication for that path, plus almost certainly
swapping the shared-JSONL consumption pattern for a real message queue on
the ingestion side, since "watch one shared file" doesn't shard across a
thousand producers. I have this scoped out in the future-work notes
specifically because I think it's the single biggest architectural change
needed to go from single-host to fleet-scale.

**Q: Why build 9 separate small services instead of one monolith?**

A: Independent testability and independent failure domains, mainly.
Each service has a narrow, well-defined responsibility and its own test
suite — I can be confident the threat-intel engine works correctly
without needing the whole pipeline running, and I can restart it without
touching anything else. The cost is real: more Dockerfiles, more
requirements.txt files, more moving pieces to wire together in Compose.
For a project at this scope I think that trade was worth it, especially
because it meant I could build and validate each stage in isolation
before ever needing the full pipeline connected — but I'd be honest that
for a much smaller project, a monolith would probably have been faster to
ship.
