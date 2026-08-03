"""Multi-provider resilience — try providers in order, not just pick one.

Design decision — a `ChainedProvider` that wraps a list and tries each in
turn, rather than the caller picking a single provider and living with
whatever happens when it's unavailable: "support OpenAI, Claude, and local
Llama" is most meaningfully satisfied by actual fallback behavior, not just
three interchangeable options a user manually swaps between. If the
configured cloud provider has no API key, or is rate-limited, or the
network is down, a local Ollama instance — slower and lower-quality, but
running right there on the same machine with no external dependency — is a
strictly better outcome than an empty result. Each provider already reports
`is_configured` cheaply; the chain uses that to skip a provider that can't
possibly succeed before spending a request's worth of latency finding that
out, then actually attempts each `is_configured` one in order and returns
the first real success.

Design decision — the chain itself satisfies the same `LLMProvider`
interface it's built from: `analyst.py` never needs to know whether it's
talking to one provider or three chained together — a `ChainedProvider`
*is* an `LLMProvider`, so every capability method's code is identical
either way.
"""

from __future__ import annotations

import logging
from typing import TypeVar

from pydantic import BaseModel

from .base import LLMProvider

logger = logging.getLogger("analyst.providers.chain")

T = TypeVar("T", bound=BaseModel)


class ChainedProvider(LLMProvider):
    name = "chain"

    def __init__(self, providers: list[LLMProvider]):
        if not providers:
            raise ValueError("ChainedProvider needs at least one provider")
        self.providers = providers

    @property
    def is_configured(self) -> bool:
        return any(p.is_configured for p in self.providers)

    def complete_structured(
        self, *, system: str, user_prompt: str, schema: type[T], model_tier: str = "quality", max_tokens: int = 4096
    ) -> T | None:
        for provider in self.providers:
            if not provider.is_configured:
                logger.debug("skipping provider %s (not configured)", provider.name)
                continue
            result = provider.complete_structured(
                system=system, user_prompt=user_prompt, schema=schema, model_tier=model_tier, max_tokens=max_tokens
            )
            if result is not None:
                return result
            logger.info("provider %s failed or declined — trying next provider in chain", provider.name)
        return None
