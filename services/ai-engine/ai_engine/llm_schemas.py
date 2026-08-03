"""Structured output schemas for the two LLM-powered capabilities.

Design decision — Pydantic models passed as `output_format` to
`client.messages.parse()`, not a hand-rolled JSON-schema dict parsed with
`json.loads()`: the Claude API's structured-outputs feature validates the
model's response against the schema server-side and the SDK returns an
already-parsed, already-typed instance (`response.parsed_output`). That
means a malformed field, a missing required key, or a wrong type never
reaches this codebase as a dict-shaped landmine to defensively `.get()`
around — the type checker and the API enforce the contract together. Every
field carries a `Field(description=...)` because that description is what
Claude actually reads to know what belongs in each field — it's prompt
content, not documentation, even though it doubles as both.
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class IncidentSummary(BaseModel):
    summary: str = Field(
        description="2-4 sentence plain-language summary of what happened, written for a SOC "
        "analyst who has not yet looked at the raw evidence."
    )
    severity_justification: str = Field(
        description="One or two sentences on why the assigned severity is appropriate given the "
        "evidence — or, if you disagree with it, say so and why."
    )
    likely_intent: str = Field(
        description="The attacker's most likely goal (e.g. 'establish persistent access', "
        "'exfiltrate data'), or 'undetermined' if the evidence doesn't support a confident guess."
    )
    recommended_actions: list[str] = Field(
        description="Concrete, ordered next steps for the analyst — specific enough to act on "
        "immediately (e.g. 'isolate host X from the network', not 'investigate further')."
    )
    confidence: str = Field(description="Your own confidence in this assessment: 'low', 'medium', or 'high'.")


class RootCauseAnalysis(BaseModel):
    root_cause: str = Field(
        description="The single most likely underlying cause or entry point — the earliest point "
        "in the causal chain the evidence actually supports, not a guess beyond it."
    )
    causal_chain: list[str] = Field(
        description="Ordered steps from the root cause to the observed detection, each one a short "
        "factual statement grounded in the evidence provided — not speculation."
    )
    contributing_factors: list[str] = Field(
        description="Conditions that allowed this to happen (e.g. 'no MFA on this account', "
        "'process ran with unnecessary privileges'). Empty list if none are evident."
    )
    similar_past_incidents: list[str] = Field(
        description="One-line references to any similar past incidents you were given as context, "
        "noting what's similar. Empty list if no similar past incidents were provided or none are "
        "actually similar."
    )
    confidence: str = Field(description="Your own confidence in this root cause assessment: 'low', 'medium', or 'high'.")
