from pydantic import BaseModel

from analyst.aggregation import cluster_detections
from analyst.analyst import SecurityAnalyst, build_generic_fallback
from analyst.providers.base import LLMProvider
from analyst.schemas import (
    GeneratedPromptTemplate,
    IncidentSummaryOutput,
    MitreMappingOutput,
    SocComment,
)


class _FakeProvider(LLMProvider):
    name = "fake"

    def __init__(self, responses: dict[type, BaseModel] | None = None):
        self.responses = responses or {}
        self.calls: list[dict] = []

    @property
    def is_configured(self) -> bool:
        return True

    def complete_structured(self, *, system, user_prompt, schema, model_tier="quality", max_tokens=4096):
        self.calls.append({"system": system, "user_prompt": user_prompt, "schema": schema, "model_tier": model_tier})
        return self.responses.get(schema)


class _NoneProvider(LLMProvider):
    name = "none"

    @property
    def is_configured(self) -> bool:
        return True

    def complete_structured(self, **kwargs):
        return None


def _detections():
    return [
        {
            "detection_id": "d1", "host": "h1", "timestamp": "2026-07-28T10:00:00Z",
            "category": "reverse_shell", "severity": "critical", "risk_score": 95,
            "title": "Reverse-shell-capable binary launched", "rule_id": "REVSHELL-001",
            "evidence": [{"timestamp": "2026-07-28T10:00:00Z", "summary": "nc started"}],
        }
    ]


def _events():
    return [
        {"source": "process", "severity": "critical", "host": "h1", "timestamp": "2026-07-28T10:00:00Z",
         "risk_score": 95, "description": "reverse shell", "process": {"name": "nc"}}
    ]


class TestGenericFallback:
    def test_string_fields_get_placeholder_text(self):
        fallback = build_generic_fallback(SocComment, "no provider", "detection X needs review")
        assert "detection X needs review" in fallback.comment

    def test_list_fields_become_empty_list(self):
        fallback = build_generic_fallback(MitreMappingOutput, "no provider", "")
        assert fallback.techniques == []

    def test_categorical_field_names_get_unknown(self):
        fallback = build_generic_fallback(IncidentSummaryOutput, "no provider", "primary")
        assert fallback.confidence == "unknown"

    def test_result_validates_against_the_real_schema(self):
        # If this doesn't raise, the fallback satisfies the schema's own validation.
        fallback = build_generic_fallback(IncidentSummaryOutput, "reason", "text")
        assert isinstance(fallback, IncidentSummaryOutput)


class TestSecurityAnalystWithWorkingProvider:
    def test_summarize_incident_uses_llm_response(self):
        fake_summary = IncidentSummaryOutput(title="T", summary="S", severity_assessment="SA", confidence="high")
        provider = _FakeProvider({IncidentSummaryOutput: fake_summary})
        analyst = SecurityAnalyst(provider=provider)

        cluster = cluster_detections(_detections())[0]
        result = analyst.summarize_incident(cluster)

        assert result["source"] == "llm"
        assert result["title"] == "T"
        assert result["capability"] == "incident_summary"
        assert provider.calls[0]["model_tier"] == "quality"

    def test_soc_comment_uses_fast_tier(self):
        provider = _FakeProvider({SocComment: SocComment(comment="ready to paste")})
        analyst = SecurityAnalyst(provider=provider)
        result = analyst.generate_soc_comment(_detections()[0])
        assert result["comment"] == "ready to paste"
        assert provider.calls[0]["model_tier"] == "fast"

    def test_generate_prompt_template_registers_new_template(self):
        generated = GeneratedPromptTemplate(
            name="insider_threat_profile",
            description="Profile insider data-hoarding patterns",
            system_prompt="You detect insider threats.",
            user_prompt_template="Host: {host}, files accessed: {file_count}",
            suggested_output_fields=["risk_level: str", "flagged_files: list[str]"],
        )
        provider = _FakeProvider({GeneratedPromptTemplate: generated})
        analyst = SecurityAnalyst(provider=provider)

        result = analyst.generate_prompt_template("detect insider data hoarding patterns")
        assert result["source"] == "llm"
        assert result["registered"] is True
        assert "insider_threat_profile" in analyst.templates


class TestSecurityAnalystWithNoProvider:
    def test_every_capability_degrades_to_template_fallback(self):
        analyst = SecurityAnalyst(provider=_NoneProvider())
        cluster = cluster_detections(_detections())[0]

        for method in (
            analyst.summarize_incident, analyst.identify_attacker_behavior, analyst.explain_attack,
            analyst.map_mitre, analyst.suggest_remediation, analyst.estimate_impact,
        ):
            result = method(cluster)
            assert result["source"] == "template_fallback"

    def test_prompt_template_generation_reports_unavailable(self):
        analyst = SecurityAnalyst(provider=_NoneProvider())
        result = analyst.generate_prompt_template("some new task")
        assert result["source"] == "unavailable"
        assert result["registered"] is False


class TestAnalyzeRun:
    def test_produces_nine_findings_for_one_cluster_one_detection(self):
        analyst = SecurityAnalyst(provider=_NoneProvider())
        findings = analyst.analyze_run(_events(), _detections())
        capabilities = [f["capability"] for f in findings]
        assert capabilities.count("soc_comment") == 1
        assert "executive_report" in capabilities
        assert "analyst_report" in capabilities
        assert len(findings) == 9  # 6 per-incident + 2 roll-ups + 1 soc comment

    def test_no_detections_produces_no_roll_up_reports(self):
        analyst = SecurityAnalyst(provider=_NoneProvider())
        findings = analyst.analyze_run(_events(), detections=[])
        assert findings == []

    def test_analyze_run_never_raises_with_a_failing_provider(self):
        analyst = SecurityAnalyst(provider=_NoneProvider())
        # Should complete without raising even though every capability degrades.
        findings = analyst.analyze_run(_events(), _detections())
        assert all("source" in f for f in findings)
