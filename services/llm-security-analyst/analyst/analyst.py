"""SecurityAnalyst — the orchestrator tying provider + templates + aggregation
into the ten capabilities.

Design decision — one `_run_template()` execution path, ten thin capability
methods: every capability reduces to the same shape — render a template
against some context, call the provider, degrade to a fallback if it
returns `None`. This is the same "one shared engine, many small hooks"
pattern used everywhere else in this project (Phase 3's `BaseNormalizer`,
Phase 4's `Rule`/`BehaviorDetector`), applied here to LLM capabilities
instead of detection logic. Adding an eleventh capability is one template
in `templates.py`, one schema in `schemas.py`, and one three-line method
here — never a change to how execution, fallback, or provider selection
works.

Design decision — a *generic*, reflection-based fallback builder
(`build_generic_fallback`), not ten bespoke fallback functions: every one of
this service's ten schemas fails the exact same way (the provider chain
returned `None` — no credentials anywhere, every API down, or a local
Ollama not running), so the ten fallback bodies would otherwise be near-
identical boilerplate. Introspecting `schema.model_fields` and picking a
type-appropriate placeholder (`[]` for a list field, `"unknown"` for a
categorical-looking one, an explicit note for the main free-text field)
gets every capability a safe, labeled degraded output for free — including
new capabilities registered later at runtime by `generate_prompt_template`,
which have no bespoke fallback code *to* write.
"""

from __future__ import annotations

import logging
import typing
from typing import Any, TypeVar

from pydantic import BaseModel

from .aggregation import IncidentCluster, LogDigest, cluster_context, digest_to_text
from .providers.base import LLMProvider
from .schemas import (
    AnalystReport,
    AttackerBehaviorProfile,
    AttackExplanation,
    ExecutiveReport,
    GeneratedPromptTemplate,
    ImpactEstimate,
    IncidentSummaryOutput,
    MitreMappingOutput,
    RemediationPlan,
    SocComment,
)
from .templates import PromptTemplate, PromptTemplateLibrary

logger = logging.getLogger("analyst.analyst")

T = TypeVar("T", bound=BaseModel)

# Field names that read as categorical/enum-like rather than free text — a
# heuristic (see module docstring), not a type-system guarantee. Good enough
# because fallback output is explicitly a labeled degraded placeholder, not
# meant to pass for a real LLM response.
_CATEGORICAL_FIELD_HINTS = ("confidence", "severity", "priority", "level", "impact", "tier")


def build_generic_fallback(schema: type[T], reason: str, primary_text: str) -> T:
    values: dict[str, Any] = {}
    assigned_primary = False
    for name, field_info in schema.model_fields.items():
        annotation = field_info.annotation
        origin = typing.get_origin(annotation)
        if origin is list:
            values[name] = []
        elif annotation is int:
            values[name] = 0
        elif annotation is float:
            values[name] = 0.0
        elif annotation is bool:
            values[name] = False
        elif any(hint in name.lower() for hint in _CATEGORICAL_FIELD_HINTS):
            values[name] = "unknown"
        elif not assigned_primary:
            values[name] = f"{primary_text} (LLM unavailable: {reason})"
            assigned_primary = True
        else:
            values[name] = f"unavailable (LLM unavailable: {reason})"
    return schema.model_validate(values)


class SecurityAnalyst:
    def __init__(self, provider: LLMProvider, template_library: PromptTemplateLibrary | None = None):
        self.provider = provider
        self.templates = template_library or PromptTemplateLibrary()

    def _run_template(self, template_name: str, schema: type[T], fallback_text: str, **context: Any) -> tuple[T, bool]:
        template = self.templates.get(template_name)
        user_prompt = template.render(**context)
        result = self.provider.complete_structured(
            system=template.system_prompt, user_prompt=user_prompt, schema=schema, model_tier=template.model_tier
        )
        if result is not None:
            return result, True
        return build_generic_fallback(schema, "provider chain exhausted", fallback_text), False

    # ------------------------------------------------------------------ #
    # Per-incident capabilities (1-6)
    # ------------------------------------------------------------------ #
    def summarize_incident(self, cluster: IncidentCluster) -> dict[str, Any]:
        context = cluster_context(cluster)
        fallback = f"{len(cluster.detections)} detection(s) on {cluster.host}: {', '.join(cluster.categories)}"
        result, used_llm = self._run_template("incident_summary", IncidentSummaryOutput, fallback, **context)
        return self._wrap("incident_summary", cluster.cluster_id, used_llm, result)

    def identify_attacker_behavior(self, cluster: IncidentCluster) -> dict[str, Any]:
        context = cluster_context(cluster)
        result, used_llm = self._run_template("attacker_behavior", AttackerBehaviorProfile, "unclear", **context)
        return self._wrap("attacker_behavior", cluster.cluster_id, used_llm, result)

    def explain_attack(self, cluster: IncidentCluster) -> dict[str, Any]:
        context = cluster_context(cluster)
        fallback = f"See detection evidence for {cluster.host} directly — no narrative available"
        result, used_llm = self._run_template("attack_explanation", AttackExplanation, fallback, **context)
        return self._wrap("attack_explanation", cluster.cluster_id, used_llm, result)

    def map_mitre(self, cluster: IncidentCluster) -> dict[str, Any]:
        context = cluster_context(cluster)
        result, used_llm = self._run_template("mitre_mapping", MitreMappingOutput, "", **context)
        return self._wrap("mitre_mapping", cluster.cluster_id, used_llm, result)

    def suggest_remediation(self, cluster: IncidentCluster) -> dict[str, Any]:
        context = cluster_context(cluster)
        result, used_llm = self._run_template("remediation", RemediationPlan, "Review evidence manually", **context)
        return self._wrap("remediation", cluster.cluster_id, used_llm, result)

    def estimate_impact(self, cluster: IncidentCluster) -> dict[str, Any]:
        context = cluster_context(cluster)
        fallback = f"Impact undetermined for {cluster.max_severity}-severity incident on {cluster.host}"
        result, used_llm = self._run_template("impact_estimate", ImpactEstimate, fallback, **context)
        return self._wrap("impact_estimate", cluster.cluster_id, used_llm, result)

    # ------------------------------------------------------------------ #
    # Roll-up reports (7-8)
    # ------------------------------------------------------------------ #
    def generate_executive_report(
        self, clusters: list[IncidentCluster], digest: LogDigest, incident_summaries: list[dict[str, Any]]
    ) -> dict[str, Any]:
        context = self._report_context(clusters, digest, incident_summaries)
        fallback = f"{len(clusters)} incident(s) detected across the analyzed period."
        result, used_llm = self._run_template("executive_report", ExecutiveReport, fallback, **context)
        return self._wrap("executive_report", "run", used_llm, result)

    def generate_analyst_report(
        self, clusters: list[IncidentCluster], digest: LogDigest, incident_summaries: list[dict[str, Any]]
    ) -> dict[str, Any]:
        context = self._report_context(clusters, digest, incident_summaries)
        fallback = f"{len(clusters)} incident(s) detected — see per-incident findings for detail."
        result, used_llm = self._run_template("analyst_report", AnalystReport, fallback, **context)
        return self._wrap("analyst_report", "run", used_llm, result)

    @staticmethod
    def _report_context(
        clusters: list[IncidentCluster], digest: LogDigest, incident_summaries: list[dict[str, Any]]
    ) -> dict[str, Any]:
        summaries_text = "\n".join(
            f"- [{s.get('cluster_id')}] {s.get('title', '')}: {s.get('summary', '')}" for s in incident_summaries
        ) or "(no incidents)"
        return {
            "log_digest_text": digest_to_text(digest),
            "incident_count": len(clusters),
            "incident_summaries_text": summaries_text,
        }

    # ------------------------------------------------------------------ #
    # SOC comment (9) — per individual detection, fast tier
    # ------------------------------------------------------------------ #
    def generate_soc_comment(self, detection: dict[str, Any]) -> dict[str, Any]:
        context = {
            "title": detection.get("title", ""),
            "category": detection.get("category", ""),
            "severity": detection.get("severity", ""),
            "description": detection.get("description", ""),
        }
        fallback = f"{detection.get('title')} — {detection.get('severity')} severity, needs analyst review."
        result, used_llm = self._run_template("soc_comment", SocComment, fallback, **context)
        return self._wrap("soc_comment", detection.get("detection_id", ""), used_llm, result)

    # ------------------------------------------------------------------ #
    # Prompt template generation (10) — the meta-capability
    # ------------------------------------------------------------------ #
    def generate_prompt_template(self, task_description: str) -> dict[str, Any]:
        system = (
            "You are a prompt engineering specialist designing a new structured-output analysis task for a "
            "security operations LLM pipeline. The task will receive incident context (host, time range, "
            "detection descriptions, evidence summaries) as named placeholders."
        )
        user_prompt = (
            f"Design a prompt template for this analysis task: {task_description}\n\n"
            "Define the system prompt, a user prompt template using {curly_brace} named placeholders for "
            "whatever context this task needs, and the output fields the result should have."
        )
        result = self.provider.complete_structured(
            system=system, user_prompt=user_prompt, schema=GeneratedPromptTemplate, model_tier="quality"
        )
        if result is None:
            return {
                "capability": "prompt_template_generation",
                "source": "unavailable",
                "task_description": task_description,
                "registered": False,
            }

        new_template = PromptTemplate(
            name=result.name,
            description=result.description,
            system_prompt=result.system_prompt,
            user_prompt_template=result.user_prompt_template,
            model_tier="quality",
        )
        try:
            self.templates.register(new_template)
            registered = True
        except ValueError:
            logger.warning("generated template name '%s' collides with an existing one — not registered", result.name)
            registered = False

        return {
            "capability": "prompt_template_generation",
            "source": "llm",
            "task_description": task_description,
            "registered": registered,
            **result.model_dump(),
        }

    # ------------------------------------------------------------------ #
    # Full-run orchestration
    # ------------------------------------------------------------------ #
    def analyze_run(self, events: list[dict[str, Any]], detections: list[dict[str, Any]]) -> list[dict[str, Any]]:
        from .aggregation import build_log_digest, cluster_detections

        digest = build_log_digest(events)
        clusters = cluster_detections(detections)

        findings: list[dict[str, Any]] = []
        incident_summaries: list[dict[str, Any]] = []
        for cluster in clusters:
            summary = self.summarize_incident(cluster)
            findings.append(summary)
            incident_summaries.append(summary)
            findings.append(self.identify_attacker_behavior(cluster))
            findings.append(self.explain_attack(cluster))
            findings.append(self.map_mitre(cluster))
            findings.append(self.suggest_remediation(cluster))
            findings.append(self.estimate_impact(cluster))

        if clusters:
            findings.append(self.generate_executive_report(clusters, digest, incident_summaries))
            findings.append(self.generate_analyst_report(clusters, digest, incident_summaries))

        for detection in detections:
            findings.append(self.generate_soc_comment(detection))

        return findings

    @staticmethod
    def _wrap(capability: str, subject_id: str, used_llm: bool, result: BaseModel) -> dict[str, Any]:
        return {
            "capability": capability,
            "subject_id": subject_id,
            "source": "llm" if used_llm else "template_fallback",
            **result.model_dump(),
        }
