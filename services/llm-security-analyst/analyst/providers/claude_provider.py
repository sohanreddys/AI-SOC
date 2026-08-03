"""Claude provider — Anthropic SDK, `client.messages.parse()` for structured output.

Same error-handling shape as the AI engine's `ClaudeClient` (Phase 5),
generalized here to the `model_tier` interface every provider shares — see
that module's docstring for the full reasoning on catching-not-raising and
the "disable after the first no-credentials failure" short-circuit (a real
bug caught and fixed there; reproduced correctly here from the start).

Model tier mapping: `claude-haiku-4-5` for `"fast"` (SOC comments — high
volume, low complexity, cost-sensitive), `claude-opus-4-8` for `"quality"`
(everything that needs real reasoning — attack narratives, executive
reports, MITRE mapping). This mirrors the Claude API's own guidance on
model selection by task complexity, applied concretely to this service's
actual task mix.
"""

from __future__ import annotations

import logging
import threading
from typing import TypeVar

from pydantic import BaseModel

from .base import LLMProvider

logger = logging.getLogger("analyst.providers.claude")

T = TypeVar("T", bound=BaseModel)

_MODELS = {"fast": "claude-haiku-4-5", "quality": "claude-opus-4-8"}


class ClaudeProvider(LLMProvider):
    name = "claude"
    _client_lock = threading.Lock()

    def __init__(self, models: dict[str, str] | None = None):
        self.models = models or _MODELS
        self._client = None
        self._unavailable = False

    @property
    def is_configured(self) -> bool:
        import os

        return bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"))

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
                logger.warning("could not construct Anthropic client", exc_info=True)
                self._unavailable = True
        return self._client

    def complete_structured(
        self, *, system: str, user_prompt: str, schema: type[T], model_tier: str = "quality", max_tokens: int = 4096
    ) -> T | None:
        if self._unavailable:
            return None
        client = self._get_client()
        if client is None:
            return None

        import anthropic

        try:
            response = client.messages.parse(
                model=self.models.get(model_tier, self.models["quality"]),
                max_tokens=max_tokens,
                system=system,
                thinking={"type": "adaptive"},
                messages=[{"role": "user", "content": user_prompt}],
                output_format=schema,
            )
        except anthropic.AuthenticationError:
            logger.warning("Claude authentication failed — disabling this provider for the run")
            self._unavailable = True
            return None
        except TypeError as exc:
            if "Could not resolve authentication method" in str(exc):
                logger.warning("no Claude credentials configured — disabling this provider for the run")
                self._unavailable = True
                return None
            raise
        except anthropic.RateLimitError:
            logger.warning("Claude rate limited — skipping this request")
            return None
        except anthropic.APIConnectionError:
            logger.warning("could not reach the Claude API — skipping this request")
            return None
        except anthropic.APIStatusError as exc:
            logger.warning("Claude API error (%s) — skipping this request", exc.status_code)
            return None
        except Exception:
            logger.exception("unexpected error calling Claude — skipping this request")
            return None

        if getattr(response, "stop_reason", None) == "refusal":
            logger.warning("Claude declined this request")
            return None
        return response.parsed_output
