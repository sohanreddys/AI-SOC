from __future__ import annotations

from explainable_ai.llm_explainer import LLM_TIMEOUT_SECONDS, LLMExplainer, SummaryContext, _plain_english_category, _build_prompt
from explainable_ai.models import FeatureContribution, MitreExplanation, RiskFactor, RiskReasoning, RemediationStep


def _sample_context() -> SummaryContext:
    return SummaryContext(
        detection_id="det-abc123",
        trigger_reason="PERSIST-001: File written to LaunchAgents/LaunchDaemons",
        category="persistence", severity="high", host="workstation-07",
        top_features=[FeatureContribution("severity_rank", 3.0, 6.05, "increased_risk")],
        historical_comparisons=[],
        behavioral_deviation_summary="Behavioral deviation detected: file.persistence_path_write_count is 5.1x typical.",
        mitre_explanations=[MitreExplanation("T1547.011", "Boot or Logon Autostart", "Persistence", "high", "narrative text")],
        risk_reasoning=RiskReasoning(95, [RiskFactor("Base severity", 70, "desc"), RiskFactor("MITRE ATT&CK confidence", 25, "desc")]),
        remediation=[RemediationStep(1, "Remove the persistence artifact", "rationale")],
    )


def test_template_fallback_produces_grounded_analyst_summary():
    explainer = LLMExplainer()
    result = explainer._generate_via_template(_sample_context())
    assert result.llm_generated is False
    assert "workstation-07" in result.analyst_summary
    assert "persistence" in result.analyst_summary
    assert "95" in result.analyst_summary
    assert "severity_rank" in result.analyst_summary
    assert "T1547.011" in result.analyst_summary
    assert "Remove the persistence artifact" in result.analyst_summary


def test_template_fallback_executive_summary_has_no_jargon_feature_names():
    explainer = LLMExplainer()
    result = explainer._generate_via_template(_sample_context())
    assert "severity_rank" not in result.executive_summary
    assert "high-severity security event" in result.executive_summary
    assert "long-term access" in result.executive_summary


def test_template_fallback_handles_empty_features_and_mitre():
    ctx = SummaryContext(
        detection_id="det-xyz789",
        trigger_reason="RULE-1", category="unknown_category", severity="low", host="h1",
        top_features=[], historical_comparisons=[], behavioral_deviation_summary="No significant behavioral deviation detected across the compared features.",
        mitre_explanations=[], risk_reasoning=RiskReasoning(20, []), remediation=[],
    )
    explainer = LLMExplainer()
    result = explainer._generate_via_template(ctx)
    assert "no model features available" in result.analyst_summary
    assert "no MITRE technique mapped" in result.analyst_summary
    assert "review the raw evidence" in result.analyst_summary


def test_plain_english_category_known_and_unknown():
    assert "long-term access" in _plain_english_category("persistence")
    assert _plain_english_category("totally_unknown") == "The activity was flagged by the security monitoring system for review."


def test_build_prompt_includes_key_facts():
    prompt = _build_prompt(_sample_context())
    assert "workstation-07" in prompt
    assert "Risk score: 95" in prompt
    assert "T1547.011" in prompt
    assert "severity_rank" in prompt


def test_generate_falls_back_to_template_when_client_unavailable():
    explainer = LLMExplainer()
    explainer._unavailable = True  # simulate no credentials, as this environment actually has
    result = explainer.generate(_sample_context())
    assert result.llm_generated is False
    assert result.analyst_summary


class _FakeTextBlock:
    def __init__(self, text: str) -> None:
        self.text = text


class _FakeResponse:
    def __init__(self, text: str) -> None:
        self.content = [_FakeTextBlock(text)]


class _RecordingMessages:
    """Captures the kwargs `.create()` was called with -- the only way
    to actually verify the timeout fix (a missing `timeout=` kwarg is
    invisible unless something asserts it was passed)."""

    def __init__(self, response=None, to_raise: Exception | None = None) -> None:
        self.response = response
        self.to_raise = to_raise
        self.calls: list[dict] = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        if self.to_raise is not None:
            raise self.to_raise
        return self.response


class _FakeAnthropicClient:
    def __init__(self, messages: _RecordingMessages) -> None:
        self.messages = messages


def test_llm_call_is_made_with_an_explicit_bounded_timeout():
    messages = _RecordingMessages(response=_FakeResponse("analyst part\n---\nexecutive part"))
    explainer = LLMExplainer()
    explainer._client = _FakeAnthropicClient(messages)

    result = explainer.generate(_sample_context())

    assert result.llm_generated is True
    assert len(messages.calls) == 1
    assert messages.calls[0]["timeout"] == LLM_TIMEOUT_SECONDS
    assert LLM_TIMEOUT_SECONDS < 30.0  # must stay under soc-dashboard-api's proxy timeout


def test_llm_timeout_falls_back_to_template_not_an_exception():
    import anthropic
    import httpx

    request = httpx.Request("POST", "https://api.anthropic.com/v1/messages")
    messages = _RecordingMessages(to_raise=anthropic.APITimeoutError(request=request))
    explainer = LLMExplainer()
    explainer._client = _FakeAnthropicClient(messages)

    result = explainer.generate(_sample_context())

    assert result.llm_generated is False
    assert result.analyst_summary  # the template path still produced a real summary


def test_get_client_never_raises_when_construction_fails(monkeypatch):
    explainer = LLMExplainer()

    class _BrokenAnthropicModule:
        @staticmethod
        def Anthropic(*args, **kwargs):
            raise RuntimeError("no credentials configured")

    import sys

    monkeypatch.setitem(sys.modules, "anthropic", _BrokenAnthropicModule())
    client = explainer._get_client()
    assert client is None
    assert explainer._unavailable is True
