"""OpenAI provider — Chat Completions API with JSON-mode structured output.

Design decision — JSON mode + an inlined schema description, not the
newer strict `json_schema` response format: OpenAI's strict structured-
outputs mode requires the schema to satisfy constraints (every property
listed in `required`, `additionalProperties: false` throughout) that
Pydantic's default `model_json_schema()` doesn't produce without extra
per-model configuration, and API surface details here are more likely to
have drifted from what's in this codebase's training data than Claude's
(no equivalent up-to-date OpenAI reference was available while building
this). `response_format={"type": "json_object"}` — plain JSON mode — has
been stable for far longer and only requires that the word "json" appear
somewhere in the prompt. This provider gets structured output the more
portable way instead: the Pydantic schema is rendered to text and given to
the model as an explicit instruction, and the response is validated against
the real schema on receipt. A `pydantic.ValidationError` here is treated
exactly like a network failure — logged, `None` returned, never raised —
because a model that ignored the requested shape is exactly as unusable to
the caller as one that couldn't be reached.

Model tier mapping: `gpt-4o-mini` for `"fast"`, `gpt-4o` for `"quality"` —
OpenAI's own cost-tiered pair, matching the same fast/quality split every
other provider makes.
"""

from __future__ import annotations

import json
import logging
import threading
from typing import TypeVar

import pydantic
from pydantic import BaseModel

from .base import LLMProvider

logger = logging.getLogger("analyst.providers.openai")

T = TypeVar("T", bound=BaseModel)

_MODELS = {"fast": "gpt-4o-mini", "quality": "gpt-4o"}


class OpenAIProvider(LLMProvider):
    name = "openai"
    _client_lock = threading.Lock()

    def __init__(self, models: dict[str, str] | None = None):
        self.models = models or _MODELS
        self._client = None
        self._unavailable = False

    @property
    def is_configured(self) -> bool:
        import os

        return bool(os.environ.get("OPENAI_API_KEY"))

    def _get_client(self):
        if self._client is not None or self._unavailable:
            return self._client
        with self._client_lock:
            if self._client is not None or self._unavailable:
                return self._client
            try:
                import openai

                self._client = openai.OpenAI()
            except Exception:
                logger.warning("could not construct OpenAI client", exc_info=True)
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

        import openai

        schema_text = json.dumps(schema.model_json_schema(), indent=2)
        system_with_schema = (
            f"{system}\n\nRespond with a single JSON object matching exactly this schema "
            f"(no markdown fences, no commentary outside the JSON):\n{schema_text}"
        )

        try:
            response = client.chat.completions.create(
                model=self.models.get(model_tier, self.models["quality"]),
                max_tokens=max_tokens,
                response_format={"type": "json_object"},
                messages=[
                    {"role": "system", "content": system_with_schema},
                    {"role": "user", "content": user_prompt},
                ],
            )
        except openai.AuthenticationError:
            logger.warning("OpenAI authentication failed — disabling this provider for the run")
            self._unavailable = True
            return None
        except openai.RateLimitError:
            logger.warning("OpenAI rate limited — skipping this request")
            return None
        except openai.APIConnectionError:
            logger.warning("could not reach the OpenAI API — skipping this request")
            return None
        except openai.APIStatusError as exc:
            logger.warning("OpenAI API error (%s) — skipping this request", exc.status_code)
            return None
        except Exception:
            logger.exception("unexpected error calling OpenAI — skipping this request")
            return None

        content = response.choices[0].message.content
        if not content:
            logger.warning("OpenAI returned an empty response")
            return None
        try:
            data = json.loads(content)
            return schema.model_validate(data)
        except (json.JSONDecodeError, pydantic.ValidationError):
            logger.warning("OpenAI response did not match the requested schema — skipping", exc_info=True)
            return None
