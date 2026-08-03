# LLM Security Analyst

Phase 6: a dedicated, provider-agnostic analyst service. Where the AI
engine (Phase 5) bolted two gated, per-detection LLM capabilities onto an
otherwise classical-ML pipeline, this service's entire purpose *is* the
LLM — given the accumulated output of a run (potentially thousands of
normalized events and however many detections Phase 4 produced), it
produces the full range of deliverables a human security analyst would
otherwise write by hand: incident summaries, attacker behavior profiles,
plain-English attack narratives, MITRE ATT&CK mappings, remediation plans,
impact estimates, an executive report, an analyst report, per-detection SOC
comments — and, as a genuine tenth capability rather than internal
plumbing, the ability to generate *new* prompt templates for analysis
tasks this library doesn't cover yet.

## Three providers, one interface, real fallback — not just three options

`analyst/providers/base.py` defines one contract
(`LLMProvider.complete_structured`) that `ClaudeProvider` (Anthropic SDK),
`OpenAIProvider` (OpenAI SDK), and `LlamaProvider` (a local model via
[Ollama](https://ollama.com)'s HTTP API) each implement. `ChainedProvider`
wraps all three and *is itself* an `LLMProvider` — `analyst.py` never
knows or cares whether it's talking to one backend or a fallback chain of
three. "Support OpenAI, Claude, and local Llama" is satisfied by actual
resilience, not just interchangeability: if the configured cloud provider
has no key, is rate-limited, or the network is down, the chain tries the
next one, ending with a local Ollama instance that has no external
dependency at all.

Every provider fails the identical way — `None`, never an exception — and
every provider maps a `model_tier` (`"fast"` / `"quality"`) to its own
concrete model, so a SOC comment (cheap, high-volume) and an executive
report (generated once per run, needs real reasoning) get different models
automatically, on every backend, without any capability code naming a
model directly.

| Provider | `"fast"` | `"quality"` | Notes |
|---|---|---|---|
| `claude` | `claude-haiku-4-5` | `claude-opus-4-8` | Structured output via `messages.parse()` |
| `openai` | `gpt-4o-mini` | `gpt-4o` | JSON mode + inlined schema + Pydantic validation on receipt (see `openai_provider.py` on why not the newer strict `json_schema` mode) |
| `llama` | `llama3.2:3b`* | `llama3.1:70b`* | Via Ollama's `/api/chat`; same JSON-mode + validate pattern. *Model names are overridable — whatever's actually been `ollama pull`-ed. |

## Turning "thousands of logs" into something an LLM can reason over

`aggregation.py` is the answer to the scale problem this phase's prompt
names directly. Two compression strategies, one per input stream:

- **`LogDigest`** — thousands of normalized events compressed into one
  statistical summary (counts by category/severity/host, top processes,
  a small sample of the highest-risk individual events). This is what the
  two roll-up reports reason over — the shape of the whole run, not every
  line in it.
- **`IncidentCluster`** — Phase 4's detections (already high-signal)
  grouped into coarser incidents by host and time-proximity chaining. A
  persistence write, a reverse shell, and a dozen port-scan detections on
  one host within an hour are one attacker story; the six per-incident
  capabilities (summary, attacker behavior, explanation, MITRE mapping,
  remediation, impact) reason over one cluster at a time, at the
  granularity an analyst actually works in.

## The tenth capability is the system generating its own tools

Every one of the other nine capabilities is backed by a `PromptTemplate`
object in `templates.py`'s registry — not a string buried inside a
function. That's what makes "generate prompt templates"
(`SecurityAnalyst.generate_prompt_template()`) a coherent capability
instead of an odd one out: it asks the LLM to draft a new `PromptTemplate`
for an analysis task the library doesn't cover ("detect insider data
hoarding patterns"), then registers it into the same library the other
nine live in — genuinely extending the system's own capability set at
runtime, verified for real (see below).

## A generic fallback for every capability, including ones that don't exist yet

Every capability's output is a Pydantic schema. `build_generic_fallback()`
in `analyst.py` introspects any schema's fields via reflection — `[]` for a
list field, `"unknown"` for a categorical-looking one (`confidence`,
`severity`, `priority`, ...), an explicit labeled note for the main
free-text field — and produces a safe, real-schema-conformant placeholder
when every provider in the chain fails. This is what lets a template
*generated at runtime* by capability ten get a working fallback for free,
with no bespoke fallback function required for it.

## Verified for real — including where a small local model actually fails

**46 unit tests** (mocked providers, `pytest -q`, <1s) cover the provider
contract and chain fallback logic, template rendering and registration,
log digest and incident clustering (including a chained-detections edge
case where no single gap exceeds the window but the first-to-last span
does), the generic fallback builder, and all ten capabilities against both
a working and a failing provider.

**Then it was run against real accumulated logs from the actual five-phase
pipeline** — Phase 2 captured real telemetry plus a planted persistence
artifact, Phase 3 normalized it, Phase 4 produced real detections — using
**a genuinely running local LLM** (Ollama serving `phi3.5`, found already
installed on the development machine; not mocked, not simulated):

```
14 findings: 10 from the real local LLM, 4 gracefully degraded to template fallback
```

The four fallbacks are the interesting result, not a failure: `phi3.5` (a
small, 3.8B-parameter model) didn't reliably respect exact field names on
the more structurally complex schemas (`ImpactEstimate`, `ExecutiveReport`)
— on one attempt it echoed the JSON *schema* back instead of filling it in.
`llama_provider.py`'s docstring predicted exactly this before it was ever
run ("locally-run Llama models... are far less reliable at strict schema
adherence than a frontier hosted model") — this run is that prediction
confirmed, not assumed, and the fallback path handled it exactly as
designed: no crash, a labeled placeholder, the run completed. The ten
successful completions were real and specific — the incident summary
correctly named the planted `com.fake.persistence.plist` file and its risk
score; the analyst report reconstructed an accurate evidence timeline; the
SOC comments were genuinely ticket-ready ("Persistent LaunchAgent detected,
writing files in .../watch; automatic execution on boot").

## Running it

```bash
cd services/llm-security-analyst
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt

# Analyze accumulated logs, trying Claude -> OpenAI -> local Llama in order
.venv/bin/python main.py analyze \
  --events ../../logs/normalized/normalized_events.jsonl \
  --detections ../../logs/detections/detections.jsonl \
  --output-dir ../../logs/analyst_reports \
  --provider chain

# Force a single provider
.venv/bin/python main.py analyze ... --provider llama

# Generate a new prompt template for a task the library doesn't cover yet
.venv/bin/python main.py generate-template --description "detect insider data hoarding patterns"
```

No `--mode follow` — unlike Phases 2-5, this service's premise is
explicitly a batch job over accumulated history, not per-event enrichment.
Run it on a schedule (cron, launchd, or a scheduled job calling this CLI
repeatedly) over whatever's accumulated since the last run.

```bash
.venv/bin/python -m pytest tests/ -v
```

Set `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` for the cloud providers, or run
`ollama serve` (and `ollama pull <model>`) for the local one — the chain
degrades to template fallback automatically if none are available, exactly
as verified above.
