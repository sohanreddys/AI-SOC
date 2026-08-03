"""Thin wrapper around the Anthropic SDK — the only place this engine talks to Claude.

Why an LLM at all for these two capabilities, when the rest of this engine
is classical ML: Incident Summarization and Root Cause Analysis are
fundamentally generative and explanatory tasks — turning a pile of
structured evidence into a coherent, readable narrative a human analyst can
act on in seconds. None of Isolation Forest, Random Forest, or XGBoost
produce prose; they produce a label, a score, a probability. An LLM is the
only component in this stack that can read "these five things happened, in
this order, on this host" and write "this looks like a dropper that wrote
its persistence entry, then phoned home ten seconds later" — a genuinely
different kind of task from everything else this engine does, which is
exactly why it gets a genuinely different kind of model.

Design decision — `client.messages.parse()` with a Pydantic schema, not a
free-text prompt parsed by hand: both LLM-powered capabilities need
structured fields downstream (a `recommended_actions` list the pipeline
writes verbatim into output JSON, a `confidence` string used to decide
whether to trust the result). Constraining generation to a schema
server-side means this code never has to regex a bullet list out of prose
or handle "the model wrapped the JSON in a markdown code fence today."

Design decision — this is one of the few places in the whole AI-SOC project
that can fail for a reason entirely outside this codebase's control: no
API key configured, the network being unreachable, Anthropic's API being
temporarily overloaded. A 24/7 pipeline cannot let a third-party API outage
take down anomaly detection, log classification, or false-positive scoring
— none of which depend on the LLM at all. So every failure mode here is
caught, logged once, and turned into `None` — callers (`incident_summarizer.py`,
`root_cause_analyzer.py`) are written to treat "the LLM was unavailable" as
an expected, handled outcome, not an exception to propagate.

Design decision — `claude-opus-4-8` is the default model, not a cheaper
tier: a triage summary or root-cause narrative that reads as generic or
gets the causal chain wrong is worse than not having one — a SOC analyst
who's been burned by a bad LLM summary stops reading them. This is
reasoning-quality-sensitive work, not high-volume classification (that's
what the classical models upstream are for), so it gets the model built for
exactly that. The model is still a constructor parameter — nothing here
forces the choice on a caller who has their own cost constraints.
"""

from __future__ import annotations

import logging
import threading
from typing import TypeVar

from pydantic import BaseModel

logger = logging.getLogger("ai_engine.llm_client")

T = TypeVar("T", bound=BaseModel)

DEFAULT_MODEL = "claude-opus-4-8"


class ClaudeClient:
    _client_lock = threading.Lock()

    def __init__(self, model: str = DEFAULT_MODEL):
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

                # Anthropic() resolves credentials from ANTHROPIC_API_KEY,
                # ANTHROPIC_AUTH_TOKEN, or an `ant auth login` profile — an
                # unset env var does not by itself mean no credentials
                # exist, so construction is attempted unconditionally
                # rather than gated on an env var check.
                self._client = anthropic.Anthropic()
            except Exception:
                logger.warning("could not construct Anthropic client — LLM features will be skipped", exc_info=True)
                self._unavailable = True
        return self._client

    def complete_structured(
        self,
        *,
        system: str,
        user_prompt: str,
        schema: type[T],
        max_tokens: int = 4096,
    ) -> T | None:
        """Returns a validated instance of `schema`, or None if the LLM
        couldn't be reached, refused, or ran out of a client to talk to.
        Never raises — see module docstring on why.
        """
        if self._unavailable:
            # Checked here, not just inside _get_client(): construction can
            # succeed (a client object exists) even when every *call* is
            # doomed to fail — no credentials configured is discovered only
            # once a request is attempted, not at construction time. Without
            # this early return, _get_client() would keep handing back the
            # already-built client and every call would re-attempt, and
            # re-fail, the same request.
            return None

        client = self._get_client()
        if client is None:
            return None

        import anthropic

        try:
            response = client.messages.parse(
                model=self.model,
                max_tokens=max_tokens,
                system=system,
                thinking={"type": "adaptive"},
                messages=[{"role": "user", "content": user_prompt}],
                output_format=schema,
            )
        except anthropic.AuthenticationError:
            logger.warning("Anthropic API authentication failed — disabling LLM features for this run")
            self._unavailable = True
            return None
        except TypeError as exc:
            # The SDK raises a plain TypeError (not AuthenticationError) when
            # it can't resolve *any* credential source at all — no API key,
            # no auth token, no on-disk profile — because that failure
            # happens client-side while building request headers, before a
            # request is ever sent to validate. Caught by message rather
            # than letting it fall to the generic handler below so a 24/7
            # run with no credentials configured disables LLM features once
            # instead of re-attempting (and re-failing) the same doomed
            # request on every single detection.
            if "Could not resolve authentication method" in str(exc):
                logger.warning("no Anthropic API credentials configured — disabling LLM features for this run")
                self._unavailable = True
                return None
            raise
        except anthropic.PermissionDeniedError:
            logger.warning("Anthropic API key lacks permission for this model — disabling LLM features")
            self._unavailable = True
            return None
        except anthropic.RateLimitError:
            logger.warning("Anthropic API rate limited (after SDK retries) — skipping this request")
            return None
        except anthropic.APIConnectionError:
            logger.warning("could not reach the Anthropic API — skipping this request", exc_info=True)
            return None
        except anthropic.APIStatusError as exc:
            logger.warning("Anthropic API returned an error (%s) — skipping this request", exc.status_code)
            return None
        except Exception:
            logger.exception("unexpected error calling the Anthropic API — skipping this request")
            return None

        if getattr(response, "stop_reason", None) == "refusal":
            logger.warning("Claude declined to answer this request")
            return None

        return response.parsed_output
