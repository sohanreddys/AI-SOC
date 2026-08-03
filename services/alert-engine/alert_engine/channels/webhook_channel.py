# The escape hatch for any receiver this engine doesn't know about
# (PagerDuty, a custom incident bot, ...): a structured JSON POST of the
# full alert/group, optionally HMAC-signed so the receiver can verify it
# actually came from this engine and not from whoever guessed the URL.

from __future__ import annotations

import hashlib
import hmac
import json

import httpx

from ..config import WebhookConfig
from ..models import DeliveryResult
from .base import NotificationChannel, describe_http_error, to_payload_dict


class WebhookChannel(NotificationChannel):
    name = "webhook"

    def __init__(self, config: WebhookConfig, client: httpx.AsyncClient | None = None) -> None:
        self._config = config
        self._client = client

    @property
    def configured(self) -> bool:
        return self._config.configured

    async def send(self, item) -> DeliveryResult:
        if not self.configured:
            return DeliveryResult(self.name, False, "no webhook URL configured")
        body = json.dumps(to_payload_dict(item)).encode()
        headers = {"Content-Type": "application/json"}
        if self._config.secret:
            signature = hmac.new(self._config.secret.encode(), body, hashlib.sha256).hexdigest()
            headers["X-AISOC-Signature"] = f"sha256={signature}"
        client = self._client or httpx.AsyncClient(timeout=10.0)
        owns_client = self._client is None
        try:
            response = await client.post(self._config.url, content=body, headers=headers)
            response.raise_for_status()
            return DeliveryResult(self.name, True, f"HTTP {response.status_code}")
        except httpx.HTTPError as exc:
            return DeliveryResult(self.name, False, describe_http_error(exc))
        finally:
            if owns_client:
                await client.aclose()
