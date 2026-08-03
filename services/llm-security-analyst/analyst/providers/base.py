"""The provider contract every LLM backend implements — Claude, OpenAI, and
local Llama (via Ollama) are three different SDKs, three different auth
models, three different structured-output mechanisms. Everything above this
layer (`analyst.py`, the ten capabilities) is written against one interface
and never imports `anthropic`, `openai`, or `requests` directly.

Design decision — `model_tier`, not a concrete model name, in the public
call signature: the ten capabilities span very different cost/quality
needs. A SOC comment is a one-sentence ticket note generated per detection,
potentially hundreds of times a run; an executive report is generated once
per run and needs the provider's best reasoning. Forcing every capability
to name a concrete model would mean `analyst.py` hardcoding
`"claude-opus-4-8"` in nine places and silently ignoring that OpenAI and
Llama have entirely different model names. `model_tier` is a two-value
enum (`"fast"`, `"quality"`) each provider maps to its own concrete model —
switching providers never means editing capability code.

Design decision — every provider fails the same way: `complete_structured`
returns `None` on *any* failure (no credentials, no network, no local
Ollama server running, a malformed response, a refusal) rather than
raising. This mirrors the AI engine's `ClaudeClient` from Phase 5 exactly,
generalized to three backends instead of one — a third-party API (or a
local server that isn't running) failing must never take down a batch
analysis run over thousands of logs. `analyst.py`'s generic fallback
builder (see its docstring) is what turns that `None` into something a
report can still contain.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TypeVar

from pydantic import BaseModel

T = TypeVar("T", bound=BaseModel)

MODEL_TIERS = ("fast", "quality")


class LLMProvider(ABC):
    name: str

    @abstractmethod
    def complete_structured(
        self,
        *,
        system: str,
        user_prompt: str,
        schema: type[T],
        model_tier: str = "quality",
        max_tokens: int = 4096,
    ) -> T | None:
        """Returns a validated instance of `schema`, or None on any failure."""

    @property
    @abstractmethod
    def is_configured(self) -> bool:
        """Best-effort, cheap check of whether this provider has what it
        needs to *attempt* a call (an API key present, a local server
        reachable) — used by `chain.py` to skip providers that are
        obviously unusable before spending a request's worth of latency
        finding that out. Not a guarantee the call will succeed."""
