from __future__ import annotations

import asyncio
import json
import platform

import pytest

from alert_engine.channels.desktop_channel import DesktopChannel
from alert_engine.channels.discord_channel import DiscordChannel
from alert_engine.channels.email_channel import EmailChannel
from alert_engine.channels.slack_channel import SlackChannel
from alert_engine.channels.sms_channel import ConsoleSMSProvider, SMSChannel
from alert_engine.channels.webhook_channel import WebhookChannel
from alert_engine.config import EmailConfig, SmsConfig, WebhookConfig

from .conftest import free_port, make_alert
from .http_capture import CapturingHTTPServer

# -- Slack --


async def test_slack_channel_posts_real_http_request_with_text():
    server = CapturingHTTPServer()
    server.start()
    try:
        channel = SlackChannel(WebhookConfig(url=server.url))
        assert channel.configured is True
        result = await channel.send(make_alert(1, severity="critical", host="h1"))
        assert result.success is True
        assert len(server.requests) == 1
        body = json.loads(server.requests[0]["body"])
        assert "text" in body
        assert "h1" in body["text"]
    finally:
        server.stop()


async def test_slack_channel_reports_unconfigured_without_url():
    channel = SlackChannel(WebhookConfig(url=None))
    assert channel.configured is False
    result = await channel.send(make_alert(1))
    assert result.success is False
    assert "not configured" in result.detail or "no Slack" in result.detail


async def test_slack_channel_reports_failure_on_http_error():
    server = CapturingHTTPServer(status=500)
    server.start()
    try:
        channel = SlackChannel(WebhookConfig(url=server.url))
        result = await channel.send(make_alert(1))
        assert result.success is False
    finally:
        server.stop()


async def test_slack_channel_never_leaks_webhook_url_into_failure_detail():
    # Regression guard for docs/ENTERPRISE_SECURITY_REVIEW.md §2.3: the
    # webhook URL *is* the bearer credential for a Slack incoming webhook.
    # str(httpx.HTTPStatusError) embeds the full request URL, and this
    # channel used to write that verbatim into notifications.jsonl on
    # every ordinary delivery failure.
    server = CapturingHTTPServer(status=500)
    server.start()
    fake_secret_url = f"{server.url}/services/T00000/B00000/FAKESECRETTOKEN"
    try:
        channel = SlackChannel(WebhookConfig(url=fake_secret_url))
        result = await channel.send(make_alert(1))
        assert result.success is False
        assert "FAKESECRETTOKEN" not in result.detail
        assert result.detail == "HTTP 500"
    finally:
        server.stop()


def test_slack_mrkdwn_escaping_prevents_channel_mention_injection():
    # A file/process named to contain "<!channel>" or "@everyone" is
    # attacker-controllable telemetry once a host is compromised -- see
    # docs/ENTERPRISE_SECURITY_REVIEW.md §2.1.
    from alert_engine.channels.slack_channel import _escape_slack_mrkdwn

    assert _escape_slack_mrkdwn("<!channel> ping") == "&lt;!channel&gt; ping"
    assert _escape_slack_mrkdwn("<https://evil/|click>") == "&lt;https://evil/|click&gt;"
    assert _escape_slack_mrkdwn("A & B") == "A &amp; B"


# -- Discord --


async def test_discord_channel_posts_real_http_request_with_content():
    server = CapturingHTTPServer()
    server.start()
    try:
        channel = DiscordChannel(WebhookConfig(url=server.url))
        result = await channel.send(make_alert(1, host="h2"))
        assert result.success is True
        body = json.loads(server.requests[0]["body"])
        assert "content" in body
        assert "h2" in body["content"]
    finally:
        server.stop()


async def test_discord_channel_disables_mention_resolution():
    # A title/description containing "@everyone" or a role mention is
    # attacker-controllable telemetry once a host is compromised -- see
    # docs/ENTERPRISE_SECURITY_REVIEW.md §2.1. Discord resolves mentions
    # in `content` by default unless allowed_mentions explicitly says not to.
    server = CapturingHTTPServer()
    server.start()
    try:
        channel = DiscordChannel(WebhookConfig(url=server.url))
        await channel.send(make_alert(1, host="h2"))
        body = json.loads(server.requests[0]["body"])
        assert body["allowed_mentions"] == {"parse": []}
    finally:
        server.stop()


async def test_discord_channel_never_leaks_webhook_url_into_failure_detail():
    server = CapturingHTTPServer(status=404)
    server.start()
    fake_secret_url = f"{server.url}/api/webhooks/000/FAKESECRETTOKEN"
    try:
        channel = DiscordChannel(WebhookConfig(url=fake_secret_url))
        result = await channel.send(make_alert(1))
        assert result.success is False
        assert "FAKESECRETTOKEN" not in result.detail
        assert result.detail == "HTTP 404"
    finally:
        server.stop()


# -- Webhook --


async def test_webhook_channel_posts_structured_payload():
    server = CapturingHTTPServer()
    server.start()
    try:
        channel = WebhookChannel(WebhookConfig(url=server.url))
        alert = make_alert(1, severity="high", host="h3", category="dns_tunneling")
        result = await channel.send(alert)
        assert result.success is True
        body = json.loads(server.requests[0]["body"])
        assert body["type"] == "alert"
        assert body["host"] == "h3"
        assert body["category"] == "dns_tunneling"
    finally:
        server.stop()


async def test_webhook_channel_signs_payload_when_secret_configured():
    server = CapturingHTTPServer()
    server.start()
    try:
        channel = WebhookChannel(WebhookConfig(url=server.url, secret="s3cret"))
        await channel.send(make_alert(1))
        headers = server.requests[0]["headers"]
        assert "X-AISOC-Signature" in headers
        assert headers["X-AISOC-Signature"].startswith("sha256=")
    finally:
        server.stop()


async def test_webhook_channel_never_leaks_signed_url_into_failure_detail():
    server = CapturingHTTPServer(status=503)
    server.start()
    fake_secret_url = f"{server.url}/hooks/FAKESECRETPATH"
    try:
        channel = WebhookChannel(WebhookConfig(url=fake_secret_url, secret="s3cret"))
        result = await channel.send(make_alert(1))
        assert result.success is False
        assert "FAKESECRETPATH" not in result.detail
        assert result.detail == "HTTP 503"
    finally:
        server.stop()


async def test_webhook_channel_serializes_alert_group():
    server = CapturingHTTPServer()
    server.start()
    try:
        from alert_engine.grouping import AlertGrouper

        grouper = AlertGrouper(window_seconds=999)
        grouper.add(make_alert(1, host="h4"))
        grouper.add(make_alert(2, host="h4"))
        group = grouper.pop_all()[0]

        channel = WebhookChannel(WebhookConfig(url=server.url))
        result = await channel.send(group)
        assert result.success is True
        body = json.loads(server.requests[0]["body"])
        assert body["type"] == "alert_group"
        assert body["count"] == 2
    finally:
        server.stop()


# -- Email (real local SMTP test server via aiosmtpd) --


async def test_email_channel_sends_via_real_local_smtp_server():
    aiosmtpd_controller = pytest.importorskip("aiosmtpd.controller")

    received = []

    class _Handler:
        async def handle_DATA(self, server, session, envelope):  # noqa: N802
            received.append(envelope)
            return "250 OK"

    controller = aiosmtpd_controller.Controller(_Handler(), hostname="127.0.0.1", port=free_port())
    controller.start()
    try:
        config = EmailConfig(
            host="127.0.0.1",
            port=controller.port,
            sender="soc@example.test",
            recipients=("oncall@example.test",),
            use_tls=False,
        )
        channel = EmailChannel(config)
        assert channel.configured is True
        result = await channel.send(make_alert(1, severity="critical", host="h5", category="reverse_shell"))
        assert result.success is True
        assert len(received) == 1
        assert received[0].mail_from == "soc@example.test"
        assert "oncall@example.test" in received[0].rcpt_tos
        content = received[0].content.decode()
        assert "h5" in content
    finally:
        controller.stop()


async def test_email_channel_reports_unconfigured_without_recipients():
    config = EmailConfig(host="127.0.0.1", port=25, sender="a@b.com", recipients=())
    channel = EmailChannel(config)
    assert channel.configured is False
    result = await channel.send(make_alert(1))
    assert result.success is False


# -- Desktop (real local notification, macOS only) --


@pytest.mark.skipif(platform.system() != "Darwin", reason="desktop notifications are macOS-only")
async def test_desktop_channel_displays_real_notification():
    channel = DesktopChannel()
    assert channel.configured is True
    result = await channel.send(make_alert(1, severity="low", host="local-test-host"))
    assert result.success is True


async def test_desktop_channel_reports_unconfigured_when_osascript_missing(monkeypatch):
    import alert_engine.channels.desktop_channel as mod

    monkeypatch.setattr(mod.shutil, "which", lambda name: None)
    channel = DesktopChannel()
    assert channel.configured is False
    result = await channel.send(make_alert(1))
    assert result.success is False


# -- SMS (abstraction; console provider only, no real gateway) --


async def test_sms_channel_uses_console_provider_by_default_and_logs():
    config = SmsConfig(provider="console", to_numbers=("+15550001111",))
    channel = SMSChannel(config)
    assert isinstance(channel._provider, ConsoleSMSProvider)
    assert channel.configured is True
    result = await channel.send(make_alert(1, severity="high"))
    assert result.success is True
    assert "console" in result.detail.lower() or "ConsoleSMSProvider" in result.detail


async def test_sms_channel_reports_unconfigured_without_numbers():
    channel = SMSChannel(SmsConfig(provider="console", to_numbers=()))
    assert channel.configured is False
    result = await channel.send(make_alert(1))
    assert result.success is False


async def test_sms_channel_reports_failures_from_provider():
    class FailingProvider:
        async def send_sms(self, to, body):
            return False, "gateway unreachable"

    config = SmsConfig(provider="console", to_numbers=("+1", "+2"))
    channel = SMSChannel(config, provider=FailingProvider())
    result = await channel.send(make_alert(1))
    assert result.success is False
    assert "2/2 failed" in result.detail
