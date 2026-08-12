"""Recursive secret redaction at soar-engine's external response boundary
(Phase 3 File 8, closing the High-severity finding in docs/
ENTERPRISE_SECURITY_REVIEW_II.md).

Design decision -- redact scalar leaves by key name, never blanket-replace
a whole container just because *its own* key name matches: a container
like `rollback_token` (open_jira_ticket.py/generate_servicenow_incident.py)
can hold a mix of a real secret (`api_token`, `password`) and legitimate,
useful identifiers (`issue_key`, `base_url`, `config_ref`) in the
same dict. Always recursing into dicts/lists regardless of the container
key's own name, and only ever replacing a *scalar* value whose key
matches, keeps that structure intact while still guaranteeing the actual
secret never survives -- "Do NOT accidentally destroy legitimate
structured result data" without under-redacting either.

Design decision -- match by key name, not by scanning values: this
project's threat model (docs/ENTERPRISE_SECURITY_REVIEW_II.md, and the
Phase 3 File 8 spec) explicitly distinguishes credentials from ordinary
identifiers (a Jira issue key, a ServiceNow sys_id, a run/step/playbook
ID) that must stay visible. Every credential this service ever handles
already lives under a predictably-named field (`api_token`, `password`,
`webhook_url`, ...) -- see config.py's *_config() loaders and each
action's own `rollback_token`/`params` construction -- so key-name
matching is precise here, unlike a generic value-shaped heuristic (which
would also have to guess at what a "secret-looking string" is and would
risk redacting a legitimate long identifier).

This module intentionally has no dependency on FastAPI/the store/models
-- it operates on plain dicts/lists only, so it's reusable at any
response-shaping boundary (service.py's _step_dict/_playbook_dict/GET
/audit today) without coupling redaction policy to any one call site.
"""

from __future__ import annotations

from typing import Any

REDACTED = "[REDACTED]"

# Every credential this service's actions/config currently produce is
# covered by one of these fragments (api_token, password, webhook_url --
# see config.py). auth_token/api_key/secret/credential/authorization are
# included for defense-in-depth against future actions, even though no
# current field uses those exact names.
_SENSITIVE_KEY_FRAGMENTS = (
    "token",
    "password",
    "secret",
    "api_key",
    "auth_token",
    "webhook_url",
    "credential",
    "authorization",
)


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower()
    return any(fragment in lowered for fragment in _SENSITIVE_KEY_FRAGMENTS)


def redact(value: Any) -> Any:
    """Returns a deep copy of `value` with every scalar dict value whose
    key matches a sensitive fragment replaced by REDACTED. dicts and
    lists are always recursed into (never wholesale-replaced); anything
    else (str/int/float/bool/None, and dict values under a non-matching
    key) passes through unchanged."""
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, sub_value in value.items():
            if _is_sensitive_key(key) and not isinstance(sub_value, (dict, list)):
                result[key] = REDACTED
            else:
                result[key] = redact(sub_value)
        return result
    if isinstance(value, list):
        return [redact(item) for item in value]
    return value
