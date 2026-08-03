# Same AISOC_LOGS_DIR convention as every other phase (see
# soc-dashboard-api/app/config.py, event-pipeline/pipeline/config.py) so
# this points at the shared output directory with no extra setup. Channel
# credentials come from environment variables only — never hardcoded, never
# committed — and every channel treats "credentials missing" as a normal,
# reportable state (`configured == False`) rather than a startup crash, the
# same graceful-degradation stance Phase 5/6 took for missing LLM API keys.

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _repo_root() -> Path:
    # Safe against shallower layouts (e.g. a container image copying this
    # package to /app/alert_engine instead of a full repo checkout, where
    # .parents[3] doesn't exist) -- falls back to cwd instead of raising
    # IndexError. Every container sets AISOC_LOGS_DIR explicitly anyway.
    parents = Path(__file__).resolve().parents
    return parents[3] if len(parents) > 3 else Path.cwd()


def _split_env_list(value: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in value.split(",") if part.strip())


@dataclass(frozen=True, slots=True)
class SourceSpec:
    name: str
    path: Path


@dataclass(frozen=True, slots=True)
class EmailConfig:
    host: str | None = None
    port: int = 587
    username: str | None = None
    password: str | None = None
    sender: str | None = None
    recipients: tuple[str, ...] = ()
    use_tls: bool = True

    @property
    def configured(self) -> bool:
        return bool(self.host and self.sender and self.recipients)


@dataclass(frozen=True, slots=True)
class WebhookConfig:
    url: str | None = None
    secret: str | None = None

    @property
    def configured(self) -> bool:
        return bool(self.url)


@dataclass(frozen=True, slots=True)
class SmsConfig:
    provider: str = "console"
    to_numbers: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class AlertEngineConfig:
    sources: tuple[SourceSpec, ...]
    notifications_log_path: Path
    commands_path: Path
    dedup_window_seconds: float = 300.0
    grouping_window_seconds: float = 30.0
    min_severity: str = "low"
    default_channels: tuple[str, ...] = ("desktop",)
    escalated_severities: tuple[str, ...] = ("critical", "high")
    email: EmailConfig = field(default_factory=EmailConfig)
    slack: WebhookConfig = field(default_factory=WebhookConfig)
    discord: WebhookConfig = field(default_factory=WebhookConfig)
    webhook: WebhookConfig = field(default_factory=WebhookConfig)
    sms: SmsConfig = field(default_factory=SmsConfig)


def load_config() -> AlertEngineConfig:
    # `or`, not `.get(KEY, default)` -- the default argument is evaluated
    # eagerly even when the key is present, so this would call
    # _repo_root() (and, before the fix above, crash) on every
    # invocation regardless of whether AISOC_LOGS_DIR was actually set.
    logs_dir = Path(os.environ.get("AISOC_LOGS_DIR") or _repo_root() / "logs").expanduser()
    sources = (
        SourceSpec("detection", logs_dir / "detections.jsonl"),
        SourceSpec("llm-analyst", logs_dir / "analyst_reports.jsonl"),
    )
    email = EmailConfig(
        host=os.environ.get("AISOC_SMTP_HOST"),
        port=int(os.environ.get("AISOC_SMTP_PORT", "587")),
        username=os.environ.get("AISOC_SMTP_USERNAME"),
        password=os.environ.get("AISOC_SMTP_PASSWORD"),
        sender=os.environ.get("AISOC_ALERT_EMAIL_FROM"),
        recipients=_split_env_list(os.environ.get("AISOC_ALERT_EMAIL_TO", "")),
        use_tls=os.environ.get("AISOC_SMTP_USE_TLS", "true").lower() != "false",
    )
    slack = WebhookConfig(url=os.environ.get("AISOC_SLACK_WEBHOOK_URL"))
    discord = WebhookConfig(url=os.environ.get("AISOC_DISCORD_WEBHOOK_URL"))
    webhook = WebhookConfig(
        url=os.environ.get("AISOC_ALERT_WEBHOOK_URL"),
        secret=os.environ.get("AISOC_ALERT_WEBHOOK_SECRET"),
    )
    sms = SmsConfig(
        provider=os.environ.get("AISOC_SMS_PROVIDER", "console"),
        to_numbers=_split_env_list(os.environ.get("AISOC_SMS_TO", "")),
    )
    return AlertEngineConfig(
        sources=sources,
        notifications_log_path=logs_dir / "notifications.jsonl",
        commands_path=logs_dir / "alert_commands.jsonl",
        email=email,
        slack=slack,
        discord=discord,
        webhook=webhook,
        sms=sms,
    )
