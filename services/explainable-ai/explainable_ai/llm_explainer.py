"""Generates the two natural-language summaries every alert explanation
carries: a SOC analyst summary (technical, names specific features/
techniques/numbers) and an executive summary (business-risk framing, no
jargon) -- via a real Claude call when credentials are available,
degrading honestly to a deterministic template otherwise.

Design decision — lazy client construction, never raising, same pattern
`ai-engine/ai_engine/llm_client.py`'s `ClaudeClient` already established
(reimplemented here per-service, not imported, for the usual isolation
reasons): `anthropic.Anthropic()` resolves credentials from environment
automatically, so construction is attempted unconditionally rather than
gated on an explicit env-var check (an env var being unset doesn't mean
no credentials exist -- an `ant auth login` profile is another real
path). A construction or call failure degrades to the template path,
never propagates as an exception up to the API layer.

Design decision — `llm_generated` is always set honestly on the
returned summaries, never assumed True: a caller (the API, the
frontend) needs to know whether it's showing a genuinely LLM-authored
narrative or a deterministic templated one, the same "never claim an
LLM wrote something a template actually generated" posture
`AlertExplanation.llm_generated`'s own docstring states.

Design decision — `client.messages.create()` is called with an explicit,
bounded `timeout`, not the Anthropic SDK's own default: this was the
real root cause behind `GET /api/explain/{alertId}` intermittently
returning 503 with nothing else visibly wrong. Without an explicit
timeout here, a slow Claude response could run well past
`soc-dashboard-api`'s 30s proxy timeout (see that service's
`app/main.py`), which would then see a read-timeout and report the
whole route as "unreachable" -- a request that was never actually
broken, just slower than the caller was willing to wait, with the two
timeout budgets never having been coordinated. `LLM_TIMEOUT_SECONDS` is
kept comfortably under that 30s budget so this call is always the one
to give up first, in a way this module already handles cleanly (falling
back to the template), rather than the proxy giving up on the whole
request from the outside.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass

from .models import (
    FeatureContribution,
    HistoricalComparison,
    MitreExplanation,
    RemediationStep,
    RiskReasoning,
)

logger = logging.getLogger("explainable_ai.llm_explainer")

DEFAULT_MODEL = "claude-opus-4-8"

# Well under soc-dashboard-api's 30s proxy timeout (app/main.py) --
# leaves headroom for SHAP/feature-importance/decision-path compute and
# serialization that happens before and after this call in the same
# request. See this module's own docstring for why an explicit timeout
# here matters at all.
LLM_TIMEOUT_SECONDS = 12.0


@dataclass(slots=True)
class SummaryContext:
    detection_id: str
    trigger_reason: str
    category: str
    severity: str
    host: str
    top_features: list[FeatureContribution]
    historical_comparisons: list[HistoricalComparison]
    behavioral_deviation_summary: str
    mitre_explanations: list[MitreExplanation]
    risk_reasoning: RiskReasoning
    remediation: list[RemediationStep]


@dataclass(slots=True)
class GeneratedSummaries:
    analyst_summary: str
    executive_summary: str
    llm_generated: bool


class LLMExplainer:
    _client_lock = threading.Lock()

    def __init__(self, model: str = DEFAULT_MODEL) -> None:
        self.model = model
        self._client = None
        self._unavailable = False

    def _get_client(self):
        if self._client is not None or self._unavailable:
            return self._client
        with self._client_lock:
            if self._client is not None or self._unavailable:
                return self._client
            try:
                import anthropic

                self._client = anthropic.Anthropic()
            except Exception:
                logger.warning("could not construct Anthropic client -- falling back to template summaries", exc_info=True)
                self._unavailable = True
        return self._client

    def generate(self, ctx: SummaryContext) -> GeneratedSummaries:
        if not self._unavailable:
            client = self._get_client()
            if client is not None:
                result = self._generate_via_llm(client, ctx)
                if result is not None:
                    return result
        return self._generate_via_template(ctx)

    def _generate_via_llm(self, client, ctx: SummaryContext) -> GeneratedSummaries | None:
        import anthropic

        prompt = _build_prompt(ctx)
        started_at = time.monotonic()
        try:
            response = client.messages.create(
                model=self.model,
                max_tokens=1024,
                system=(
                    "You are a security analyst writing two short explanations of one detected alert: "
                    "first a technical summary for a SOC analyst (name specific features, numbers, and "
                    "MITRE techniques), then a plain-English summary for a non-technical executive "
                    "(business risk, no jargon). Separate the two with a line containing exactly '---'. "
                    "Each summary should be 2-4 sentences. Do not invent facts not present in the input."
                ),
                messages=[{"role": "user", "content": prompt}],
                timeout=LLM_TIMEOUT_SECONDS,
            )
            text = "".join(block.text for block in response.content if hasattr(block, "text"))
            if "---" not in text:
                logger.warning(
                    "Claude response for detection_id=%s missing the '---' separator -- falling back to template",
                    ctx.detection_id,
                )
                return None
            analyst_part, executive_part = text.split("---", 1)
            logger.info(
                "generated LLM summaries for detection_id=%s in %.2fs", ctx.detection_id, time.monotonic() - started_at,
            )
            return GeneratedSummaries(
                analyst_summary=analyst_part.strip(), executive_summary=executive_part.strip(), llm_generated=True,
            )
        except anthropic.APITimeoutError:
            logger.warning(
                "Claude call for detection_id=%s exceeded %.0fs -- falling back to template summaries",
                ctx.detection_id, LLM_TIMEOUT_SECONDS,
            )
            return None
        except anthropic.APIError:
            logger.warning(
                "Claude call failed for detection_id=%s -- falling back to template summaries",
                ctx.detection_id, exc_info=True,
            )
            return None
        except Exception:
            logger.exception(
                "unexpected error generating LLM summaries for detection_id=%s -- falling back to template",
                ctx.detection_id,
            )
            return None

    @staticmethod
    def _generate_via_template(ctx: SummaryContext) -> GeneratedSummaries:
        top_feature_phrase = (
            ", ".join(f"{f.feature_name} ({f.value:.2f})" for f in ctx.top_features[:3])
            if ctx.top_features else "no model features available"
        )
        technique_phrase = (
            ", ".join(f"{m.technique_id} ({m.technique_name})" for m in ctx.mitre_explanations)
            if ctx.mitre_explanations else "no MITRE technique mapped"
        )
        analyst = (
            f"{ctx.trigger_reason} on host {ctx.host}, classified as {ctx.category} at {ctx.severity} severity "
            f"(risk score {ctx.risk_reasoning.total_risk_score}). Top contributing signals: {top_feature_phrase}. "
            f"Mapped to: {technique_phrase}. {ctx.behavioral_deviation_summary} "
            f"Recommended first action: {ctx.remediation[0].action if ctx.remediation else 'review the raw evidence'}."
        )
        executive = (
            f"A {ctx.severity}-severity security event was detected on {ctx.host}. "
            f"{_plain_english_category(ctx.category)} {ctx.behavioral_deviation_summary} "
            f"The security team has been notified and is following the standard response process for this "
            f"type of event."
        )
        return GeneratedSummaries(analyst_summary=analyst, executive_summary=executive, llm_generated=False)


def _plain_english_category(category: str) -> str:
    phrases = {
        "persistence": "The activity suggests an attempt to maintain long-term access to this system.",
        "credential_attack": "The activity suggests an attempt to guess or steal login credentials.",
        "port_scanning": "The activity suggests reconnaissance of network services on this system.",
        "data_exfiltration": "The activity suggests data may be leaving the network without authorization.",
        "suspicious_download": "The activity suggests a potentially malicious file was downloaded.",
        "malware_behavior": "The activity matches patterns commonly associated with malicious software.",
        "reverse_shell": "The activity suggests an attacker gained interactive remote control of this system.",
        "dns_tunneling": "The activity suggests data may be covertly leaving the network through DNS traffic.",
        "privilege_escalation": "The activity suggests an attempt to gain higher access privileges than authorized.",
        "lateral_movement": "The activity suggests an attacker may be moving between systems using valid credentials.",
    }
    return phrases.get(category, "The activity was flagged by the security monitoring system for review.")


def _build_prompt(ctx: SummaryContext) -> str:
    lines = [
        f"Trigger: {ctx.trigger_reason}",
        f"Host: {ctx.host}",
        f"Category: {ctx.category}",
        f"Severity: {ctx.severity}",
        f"Risk score: {ctx.risk_reasoning.total_risk_score}",
        f"Risk factors: {', '.join(f'{f.name} (+{f.contribution_points})' for f in ctx.risk_reasoning.factors)}",
    ]
    if ctx.top_features:
        lines.append(
            "Top model features: "
            + ", ".join(f"{f.feature_name}={f.value:.2f} ({f.direction}, contribution={f.contribution:.3f})" for f in ctx.top_features[:5])
        )
    if ctx.mitre_explanations:
        lines.append("MITRE techniques: " + "; ".join(f"{m.technique_id} {m.technique_name} ({m.tactic})" for m in ctx.mitre_explanations))
    if ctx.behavioral_deviation_summary:
        lines.append(f"Behavioral deviation: {ctx.behavioral_deviation_summary}")
    if ctx.remediation:
        lines.append("Recommended remediation: " + "; ".join(r.action for r in ctx.remediation))
    return "\n".join(lines)
