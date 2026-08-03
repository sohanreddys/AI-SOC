from pydantic import BaseModel

from analyst.providers.base import LLMProvider
from analyst.providers.chain import ChainedProvider
from analyst.providers.claude_provider import ClaudeProvider
from analyst.providers.llama_provider import LlamaProvider
from analyst.providers.openai_provider import OpenAIProvider
from analyst.providers.registry import DEFAULT_CHAIN_ORDER, build_chain, build_provider


class _Answer(BaseModel):
    value: str


class _FakeProvider(LLMProvider):
    def __init__(self, name: str, configured: bool, response: _Answer | None):
        self.name = name
        self._configured = configured
        self._response = response
        self.calls = 0

    @property
    def is_configured(self) -> bool:
        return self._configured

    def complete_structured(self, *, system, user_prompt, schema, model_tier="quality", max_tokens=4096):
        self.calls += 1
        return self._response


def test_registry_builds_all_three_named_providers():
    assert build_provider("claude").name == "claude"
    assert build_provider("openai").name == "openai"
    assert build_provider("llama").name == "llama"


def test_registry_rejects_unknown_provider_name():
    import pytest

    with pytest.raises(ValueError):
        build_provider("gpt5000")


def test_default_chain_order_is_claude_openai_llama():
    assert DEFAULT_CHAIN_ORDER == ("claude", "openai", "llama")


def test_claude_provider_is_an_llm_provider_instance():
    assert isinstance(ClaudeProvider(), LLMProvider)


def test_openai_provider_is_an_llm_provider_instance():
    assert isinstance(OpenAIProvider(), LLMProvider)


def test_llama_provider_is_an_llm_provider_instance():
    assert isinstance(LlamaProvider(), LLMProvider)


class TestChainedProvider:
    def test_skips_unconfigured_providers(self):
        unconfigured = _FakeProvider("a", configured=False, response=_Answer(value="from a"))
        configured = _FakeProvider("b", configured=True, response=_Answer(value="from b"))
        chain = ChainedProvider([unconfigured, configured])

        result = chain.complete_structured(system="s", user_prompt="u", schema=_Answer)
        assert result.value == "from b"
        assert unconfigured.calls == 0
        assert configured.calls == 1

    def test_falls_through_to_next_provider_on_none_result(self):
        failing = _FakeProvider("a", configured=True, response=None)
        succeeding = _FakeProvider("b", configured=True, response=_Answer(value="from b"))
        chain = ChainedProvider([failing, succeeding])

        result = chain.complete_structured(system="s", user_prompt="u", schema=_Answer)
        assert result.value == "from b"
        assert failing.calls == 1
        assert succeeding.calls == 1

    def test_returns_none_when_every_provider_fails(self):
        chain = ChainedProvider(
            [_FakeProvider("a", configured=True, response=None), _FakeProvider("b", configured=True, response=None)]
        )
        assert chain.complete_structured(system="s", user_prompt="u", schema=_Answer) is None

    def test_is_configured_true_if_any_member_is_configured(self):
        chain = ChainedProvider(
            [_FakeProvider("a", configured=False, response=None), _FakeProvider("b", configured=True, response=None)]
        )
        assert chain.is_configured is True

    def test_is_configured_false_if_no_member_is_configured(self):
        chain = ChainedProvider([_FakeProvider("a", configured=False, response=None)])
        assert chain.is_configured is False

    def test_rejects_empty_provider_list(self):
        import pytest

        with pytest.raises(ValueError):
            ChainedProvider([])


def test_build_chain_respects_custom_order():
    chain = build_chain(order=("llama", "claude"))
    assert [p.name for p in chain.providers] == ["llama", "claude"]
