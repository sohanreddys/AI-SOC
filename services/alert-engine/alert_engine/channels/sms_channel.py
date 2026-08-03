# "SMS abstraction" per the brief, not a wired SMS integration: SMSProvider
# is the seam, ConsoleSMSProvider (logs instead of transmitting) is the
# only provider this project actually exercises. TwilioSMSProvider shows
# the real shape a production provider takes — real REST call, real
# credential wiring via env vars — but stays inert unless an operator sets
# AISOC_SMS_PROVIDER=twilio with real Twilio credentials. This project has
# no authorization to send a real text message to a real phone number on
# its own, the same boundary AlertNotifier documented in the event
# pipeline for its own external-notification seam.

from __future__ import annotations

import logging
import os
from abc import ABC, abstractmethod

import httpx

from ..config import SmsConfig
from ..models import DeliveryResult
from .base import NotificationChannel, format_message

logger = logging.getLogger(__name__)


class SMSProvider(ABC):
    @abstractmethod
    async def send_sms(self, to: str, body: str) -> tuple[bool, str]:
        raise NotImplementedError


class ConsoleSMSProvider(SMSProvider):
    async def send_sms(self, to: str, body: str) -> tuple[bool, str]:
        logger.info("SMS (console provider — not actually transmitted) to %s: %s", to, body)
        return True, "logged only (console provider — no real SMS gateway configured)"


class TwilioSMSProvider(SMSProvider):
    def __init__(self, account_sid: str, auth_token: str, from_number: str, client: httpx.AsyncClient | None = None) -> None:
        self._sid = account_sid
        self._token = auth_token
        self._from = from_number
        self._client = client

    async def send_sms(self, to: str, body: str) -> tuple[bool, str]:
        url = f"https://api.twilio.com/2010-04-01/Accounts/{self._sid}/Messages.json"
        client = self._client or httpx.AsyncClient(timeout=10.0)
        owns_client = self._client is None
        try:
            response = await client.post(
                url,
                data={"From": self._from, "To": to, "Body": body},
                auth=(self._sid, self._token),
            )
            response.raise_for_status()
            return True, f"HTTP {response.status_code}"
        except httpx.HTTPError as exc:
            return False, str(exc)
        finally:
            if owns_client:
                await client.aclose()


def build_sms_provider(config: SmsConfig) -> SMSProvider:
    if config.provider == "twilio":
        sid = os.environ.get("AISOC_TWILIO_ACCOUNT_SID")
        token = os.environ.get("AISOC_TWILIO_AUTH_TOKEN")
        from_number = os.environ.get("AISOC_TWILIO_FROM_NUMBER")
        if sid and token and from_number:
            return TwilioSMSProvider(sid, token, from_number)
        logger.warning("AISOC_SMS_PROVIDER=twilio but credentials are missing — falling back to console")
    return ConsoleSMSProvider()


class SMSChannel(NotificationChannel):
    name = "sms"

    def __init__(self, config: SmsConfig, provider: SMSProvider | None = None) -> None:
        self._config = config
        self._provider = provider or build_sms_provider(config)

    @property
    def configured(self) -> bool:
        return bool(self._config.to_numbers)

    async def send(self, item) -> DeliveryResult:
        if not self.configured:
            return DeliveryResult(self.name, False, "no SMS recipient numbers configured")
        title, body = format_message(item)
        text = f"[AI-SOC] {title}: {body}"[:300]
        outcomes = [await self._provider.send_sms(number, text) for number in self._config.to_numbers]
        failures = [detail for ok, detail in outcomes if not ok]
        if failures:
            return DeliveryResult(self.name, False, f"{len(failures)}/{len(outcomes)} failed: {failures[0]}")
        return DeliveryResult(self.name, True, f"sent to {len(outcomes)} number(s) via {type(self._provider).__name__}")
