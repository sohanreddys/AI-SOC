# Slack incoming webhooks accept a flat {"text": ...} payload — no bot
# token or OAuth scope needed, which is why it's the default choice over
# the Slack Web API for a one-way notification channel like this.

from __future__ import annotations

import httpx

from ..config import WebhookConfig
from ..models import DeliveryResult
from .base import NotificationChannel, describe_http_error, format_message

_SEVERITY_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}


def _escape_slack_mrkdwn(text: str) -> str:
    """Slack's own docs require &, <, > to be escaped in mrkdwn text --
    unescaped, a literal `<!channel>`/`<!here>` or `<https://evil/|label>`
    sequence is rendered as a real mention or clickable link. Alert
    titles/descriptions trace back to host telemetry (a process or file
    name) an attacker can fully control once a host is compromised — see
    docs/ENTERPRISE_SECURITY_REVIEW.md §2.1 for the concrete scenario this
    closes (a file named to ping the whole SOC channel or inject a
    phishing link)."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class SlackChannel(NotificationChannel):
    name = "slack"

    def __init__(self, config: WebhookConfig, client: httpx.AsyncClient | None = None) -> None:
        self._config = config
        self._client = client

    @property
    def configured(self) -> bool:
        return self._config.configured

    async def send(self, item) -> DeliveryResult:
        if not self.configured:
            return DeliveryResult(self.name, False, "no Slack webhook URL configured")
        title, body = format_message(item)
        severity = getattr(item, "max_severity", None) or getattr(item, "severity", "info")
        text = _escape_slack_mrkdwn(f"{_SEVERITY_EMOJI.get(severity, '')} *{title}*\n{body}")
        client = self._client or httpx.AsyncClient(timeout=10.0)
        owns_client = self._client is None
        try:
            response = await client.post(self._config.url, json={"text": text})
            response.raise_for_status()
            return DeliveryResult(self.name, True, f"HTTP {response.status_code}")
        except httpx.HTTPError as exc:
            return DeliveryResult(self.name, False, describe_http_error(exc))
        finally:
            if owns_client:
                await client.aclose()
