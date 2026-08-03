"""Local Llama provider — via Ollama's HTTP API, not a bundled model.

Design decision — Ollama, not `llama-cpp-python` or a raw weights file:
Ollama is the standard, lowest-friction way a student or analyst actually
runs a local Llama model — `ollama pull llama3.1` and a background server
on `localhost:11434` is the whole setup. Vendoring model weights or a
C++ inference binding into this project would trade a few hundred
milliseconds of HTTP overhead for a much heavier, platform-specific
dependency, for a service where "local, no cloud dependency, no API key"
is the entire point of this provider existing at all.

Design decision — same JSON-mode + schema-in-prompt + Pydantic-validate
pattern as `openai_provider.py`, not Ollama's own JSON-schema `format`
parameter: consistency across providers matters more here than using the
most feature-specific option each API happens to expose — a maintainer who
understands one provider's structured-output strategy already understands
all three. It's also the more conservative choice given locally-run Llama
models (especially smaller ones a laptop can actually run) are far less
reliable at strict schema adherence than a frontier hosted model; validating
after the fact and degrading to `None` on a mismatch, rather than trusting
a provider-side schema enforcement mechanism to always work, is the safer
assumption for exactly the backend most likely to produce a malformed
response.

Model tier mapping is intentionally overridable at construction — unlike
Claude and OpenAI, "which model" for a local Llama depends entirely on what
the operator has actually pulled (`ollama pull ...`), which this codebase
has no way to know in advance. `llama3.2:3b` / `llama3.1:70b` are sane
small/large defaults, not a guarantee either is installed.
"""

from __future__ import annotations

import json
import logging
import threading
from typing import TypeVar

import pydantic
from pydantic import BaseModel

from .base import LLMProvider

logger = logging.getLogger("analyst.providers.llama")

T = TypeVar("T", bound=BaseModel)

_DEFAULT_MODELS = {"fast": "llama3.2:3b", "quality": "llama3.1:70b"}
_DEFAULT_BASE_URL = "http://localhost:11434"


class LlamaProvider(LLMProvider):
    name = "llama"

    def __init__(
        self,
        models: dict[str, str] | None = None,
        base_url: str = _DEFAULT_BASE_URL,
        timeout_seconds: float = 120.0,
    ):
        self.models = models or _DEFAULT_MODELS
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self._unavailable = False
        self._lock = threading.Lock()

    @property
    def is_configured(self) -> bool:
        # "Configured" for a local server means "reachable," which is cheap
        # enough to check directly rather than inferring from environment
        # variables the way the two cloud providers do.
        import requests

        try:
            response = requests.get(f"{self.base_url}/api/tags", timeout=2.0)
            return response.status_code == 200
        except requests.RequestException:
            return False

    def complete_structured(
        self, *, system: str, user_prompt: str, schema: type[T], model_tier: str = "quality", max_tokens: int = 4096
    ) -> T | None:
        if self._unavailable:
            return None

        import requests

        schema_text = json.dumps(schema.model_json_schema(), indent=2)
        system_with_schema = (
            f"{system}\n\nRespond with a single JSON object matching exactly this schema "
            f"(no markdown fences, no commentary outside the JSON):\n{schema_text}"
        )

        payload = {
            "model": self.models.get(model_tier, self.models["quality"]),
            "messages": [
                {"role": "system", "content": system_with_schema},
                {"role": "user", "content": user_prompt},
            ],
            "format": "json",
            "stream": False,
            "options": {"num_predict": max_tokens},
        }

        try:
            response = requests.post(f"{self.base_url}/api/chat", json=payload, timeout=self.timeout_seconds)
        except requests.exceptions.ConnectionError:
            logger.warning(
                "could not reach Ollama at %s (is it running? `ollama serve`) — disabling this provider for the run",
                self.base_url,
            )
            with self._lock:
                self._unavailable = True
            return None
        except requests.exceptions.Timeout:
            logger.warning("Ollama request timed out after %.0fs — skipping this request", self.timeout_seconds)
            return None
        except requests.RequestException:
            logger.exception("unexpected error calling Ollama — skipping this request")
            return None

        if response.status_code != 200:
            logger.warning("Ollama returned HTTP %d — skipping this request (model pulled? `ollama pull ...`)", response.status_code)
            return None

        try:
            content = response.json()["message"]["content"]
            data = json.loads(content)
            return schema.model_validate(data)
        except (KeyError, json.JSONDecodeError, pydantic.ValidationError):
            logger.warning("Ollama response did not match the requested schema — skipping", exc_info=True)
            return None
