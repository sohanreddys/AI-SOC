"""Structured output schemas — one per capability, plus the meta-capability.

Same reasoning as the AI engine's `llm_schemas.py` (Phase 5): every field
carries a `Field(description=...)` because that description is prompt
content the model actually reads, not documentation for humans. Kept in one
file, unlike the ten-file-per-capability layout the rest of this service
uses for prompts and logic — schemas have no behavior to isolate, so
splitting them across files would just make the ten shapes harder to
compare side by side.
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class IncidentSummaryOutput(BaseModel):
    title: str = Field(description="A short, specific incident title (under 12 words).")
    summary: str = Field(description="2-4 sentence summary of what happened, for someone who hasn't seen the raw evidence.")
    severity_assessment: str = Field(description="One sentence on why this severity is warranted.")
    confidence: str = Field(description="'low', 'medium', or 'high' confidence in this summary.")


class AttackerBehaviorProfile(BaseModel):
    behavior_pattern: str = Field(description="e.g. 'opportunistic/automated', 'targeted/manual', 'reconnaissance-only'.")
    tactics_observed: list[str] = Field(description="Short phrases naming the attacker's apparent tactics, grounded in evidence.")
    tools_or_techniques: list[str] = Field(description="Specific tools, binaries, or techniques observed (e.g. 'netcat reverse shell').")
    persistence_indicators: list[str] = Field(description="Any evidence of attempts to survive reboot/logout. Empty list if none.")
    sophistication_level: str = Field(description="'low', 'medium', or 'high' — how sophisticated this activity appears.")


class AttackExplanation(BaseModel):
    narrative: str = Field(description="A plain-English, step-by-step story of the attack a non-specialist could follow.")
    key_steps: list[str] = Field(description="Ordered, short bullet-style steps extracted from the narrative.")
    entry_point: str = Field(description="The most likely initial entry point or trigger, or 'undetermined' if unclear.")


class MitreTechniqueMapping(BaseModel):
    technique_id: str = Field(description="MITRE ATT&CK technique ID, e.g. 'T1059.004'.")
    technique_name: str = Field(description="The technique's official name.")
    tactic: str = Field(description="The ATT&CK tactic this technique belongs to.")
    justification: str = Field(description="One sentence tying this technique to specific evidence given.")
    confidence: str = Field(description="'low', 'medium', or 'high'.")


class MitreMappingOutput(BaseModel):
    techniques: list[MitreTechniqueMapping] = Field(description="Every technique the evidence supports. Empty list if none.")


class RemediationPlan(BaseModel):
    immediate_actions: list[str] = Field(description="Actions to take within the hour (e.g. isolate host, kill process).")
    short_term_actions: list[str] = Field(description="Actions for the next few days (e.g. rotate credentials, patch).")
    long_term_actions: list[str] = Field(description="Structural changes to prevent recurrence (e.g. policy, monitoring gaps).")
    priority: str = Field(description="'low', 'medium', 'high', or 'critical' overall remediation priority.")


class ImpactEstimate(BaseModel):
    confidentiality_impact: str = Field(description="'none', 'low', 'medium', or 'high'.")
    integrity_impact: str = Field(description="'none', 'low', 'medium', or 'high'.")
    availability_impact: str = Field(description="'none', 'low', 'medium', or 'high'.")
    business_impact_summary: str = Field(description="1-2 sentences on likely business consequences if unaddressed.")
    estimated_severity: str = Field(description="'low', 'medium', 'high', or 'critical' overall.")


class ExecutiveReport(BaseModel):
    headline: str = Field(description="One sentence a non-technical executive would understand immediately.")
    business_summary: str = Field(description="A short paragraph, no jargon, on what happened and why it matters to the business.")
    risk_level: str = Field(description="'low', 'medium', 'high', or 'critical'.")
    key_recommendations: list[str] = Field(description="At most 5 recommendations, each one sentence, non-technical.")


class AnalystReport(BaseModel):
    technical_summary: str = Field(description="A technical paragraph assuming a SOC analyst audience.")
    timeline: list[str] = Field(description="Ordered '[timestamp] event' style entries reconstructing the incident timeline.")
    indicators_of_compromise: list[str] = Field(description="File paths, IPs, ports, process names, etc. worth tracking.")
    mitre_techniques: list[str] = Field(description="Technique IDs referenced, e.g. ['T1059.004', 'T1547.011'].")
    next_steps: list[str] = Field(description="Concrete technical next steps for the analyst on shift.")


class SocComment(BaseModel):
    comment: str = Field(description="One or two sentences, ready to paste directly into a ticket. No preamble.")


class GeneratedPromptTemplate(BaseModel):
    name: str = Field(description="A short snake_case identifier for this new template.")
    description: str = Field(description="One sentence on what this template is for.")
    system_prompt: str = Field(description="The system prompt for this new analysis task.")
    user_prompt_template: str = Field(
        description="A Python str.format()-style template with named {placeholders} for the context this task needs."
    )
    suggested_output_fields: list[str] = Field(
        description="Field names (with a one-line description each, as 'name: description') the output schema for this "
        "task should probably have."
    )
