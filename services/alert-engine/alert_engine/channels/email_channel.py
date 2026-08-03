# stdlib smtplib (sync) wrapped in asyncio.to_thread rather than pulling in
# an async SMTP dependency — smtplib already does everything this needs,
# and to_thread is the same pattern event-pipeline used for blocking file
# I/O (see FileWatchProducer). Real integration tests run this against a
# local aiosmtpd test server, never a real mailbox.

from __future__ import annotations

import asyncio
import smtplib
from email.mime.text import MIMEText

from ..config import EmailConfig
from ..models import DeliveryResult
from .base import NotificationChannel, format_message


class EmailChannel(NotificationChannel):
    name = "email"

    def __init__(self, config: EmailConfig) -> None:
        self._config = config

    @property
    def configured(self) -> bool:
        return self._config.configured

    async def send(self, item) -> DeliveryResult:
        if not self.configured:
            return DeliveryResult(self.name, False, "SMTP not configured")
        title, body = format_message(item)
        try:
            await asyncio.to_thread(self._send_sync, title, body)
            return DeliveryResult(self.name, True, f"sent to {len(self._config.recipients)} recipient(s)")
        except (OSError, smtplib.SMTPException) as exc:
            return DeliveryResult(self.name, False, str(exc))

    def _send_sync(self, title: str, body: str) -> None:
        message = MIMEText(body)
        message["Subject"] = f"[AI-SOC] {title}"
        message["From"] = self._config.sender
        message["To"] = ", ".join(self._config.recipients)
        with smtplib.SMTP(self._config.host, self._config.port, timeout=10) as smtp:
            if self._config.use_tls:
                try:
                    smtp.starttls()
                except smtplib.SMTPNotSupportedError:
                    pass
            if self._config.username and self._config.password:
                smtp.login(self._config.username, self._config.password)
            smtp.sendmail(self._config.sender, list(self._config.recipients), message.as_string())
