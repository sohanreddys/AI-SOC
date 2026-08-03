"""Provider factory — turns a name (or a list of names) into `LLMProvider` instance(s).

Kept as one small function rather than scattering `if name == "claude":
ClaudeProvider()` across `main.py` and tests — the CLI's `--provider` flag,
the default chain, and every test that needs "a provider by name" all go
through this one place.
"""

from __future__ import annotations

from .base import LLMProvider
from .chain import ChainedProvider
from .claude_provider import ClaudeProvider
from .llama_provider import LlamaProvider
from .openai_provider import OpenAIProvider

_PROVIDER_CLASSES: dict[str, type[LLMProvider]] = {
    "claude": ClaudeProvider,
    "openai": OpenAIProvider,
    "llama": LlamaProvider,
}

# Cloud providers first (typically higher quality when configured), local
# Llama last as the no-external-dependency fallback of last resort.
DEFAULT_CHAIN_ORDER = ("claude", "openai", "llama")


def build_provider(name: str) -> LLMProvider:
    if name not in _PROVIDER_CLASSES:
        raise ValueError(f"unknown provider '{name}' — choose from {sorted(_PROVIDER_CLASSES)}")
    return _PROVIDER_CLASSES[name]()


def build_chain(order: tuple[str, ...] = DEFAULT_CHAIN_ORDER) -> ChainedProvider:
    return ChainedProvider([build_provider(name) for name in order])
