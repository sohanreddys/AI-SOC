# Discord webhooks accept {"content": ...}. Content is capped at 2000
# characters by Discord itself — truncate defensively rather than let the
# API reject an oversized grouped-alert message outright.

from __future__ import annotations

import httpx

from ..config import WebhookConfig
from ..models import DeliveryResult
from .base import NotificationChannel, describe_http_error, format_message

_SEVERITY_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}
_DISCORD_CONTENT_LIMIT = 2000


class DiscordChannel(NotificationChannel):
    name = "discord"

    def __init__(self, config: WebhookConfig, client: httpx.AsyncClient | None = None) -> None:
        self._config = config
        self._client = client

    @property
    def configured(self) -> bool:
        return self._config.configured

    async def send(self, item) -> DeliveryResult:
        if not self.configured:
            return DeliveryResult(self.name, False, "no Discord webhook URL configured")
        title, body = format_message(item)
        severity = getattr(item, "max_severity", None) or getattr(item, "severity", "info")
        content = f"{_SEVERITY_EMOJI.get(severity, '')} **{title}**\n{body}"[:_DISCORD_CONTENT_LIMIT]
        client = self._client or httpx.AsyncClient(timeout=10.0)
        owns_client = self._client is None
        try:
            # allowed_mentions: parse=[] disables Discord's default
            # @everyone/@here/role-mention resolution in `content` -- alert
            # titles/descriptions trace back to host telemetry (a file or
            # process name) an attacker fully controls once a host is
            # compromised; without this, a file named to contain
            # "@everyone" would ping the entire channel. See
            # docs/ENTERPRISE_SECURITY_REVIEW.md §2.1.
            response = await client.post(
                self._config.url,
                json={"content": content, "allowed_mentions": {"parse": []}},
            )
            response.raise_for_status()
            return DeliveryResult(self.name, True, f"HTTP {response.status_code}")
        except httpx.HTTPError as exc:
            return DeliveryResult(self.name, False, describe_http_error(exc))
        finally:
            if owns_client:
                await client.aclose()
