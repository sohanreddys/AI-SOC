# `ack`/`suppress` are separate short-lived CLI invocations, not RPC calls
# into the running `run` process — they append a command to the same
# commands.jsonl file the running engine tails (see engine.py's
# _tail_commands), reusing the project's existing "communicate via JSONL
# file" convention instead of building a control socket or HTTP API just
# for two operator actions.

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import signal

from .channels.desktop_channel import DesktopChannel
from .channels.discord_channel import DiscordChannel
from .channels.email_channel import EmailChannel
from .channels.slack_channel import SlackChannel
from .channels.sms_channel import SMSChannel
from .channels.webhook_channel import WebhookChannel
from .config import AlertEngineConfig, load_config
from .engine import AlertEngine
from .escalation import DEFAULT_ESCALATION_POLICY
from .suppression import MAX_SUPPRESSION_SECONDS

logger = logging.getLogger(__name__)


def build_channels(config: AlertEngineConfig) -> dict:
    return {
        "email": EmailChannel(config.email),
        "slack": SlackChannel(config.slack),
        "discord": DiscordChannel(config.discord),
        "webhook": WebhookChannel(config.webhook),
        "desktop": DesktopChannel(),
        "sms": SMSChannel(config.sms),
    }


async def run_engine() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    config = load_config()
    channels = build_channels(config)
    configured = [name for name, channel in channels.items() if channel.configured] or ["(none)"]
    logger.info("alert engine starting — configured channels: %s", configured)

    engine = AlertEngine(config, channels, DEFAULT_ESCALATION_POLICY)
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, engine.stop)
        except NotImplementedError:
            pass
    await engine.run()
    logger.info("alert engine stopped")


def _write_command(config: AlertEngineConfig, command: dict) -> None:
    config.commands_path.parent.mkdir(parents=True, exist_ok=True)
    with open(config.commands_path, "a") as fh:
        fh.write(json.dumps(command))
        fh.write("\n")


def main() -> None:
    parser = argparse.ArgumentParser(prog="alert-engine")
    subparsers = parser.add_subparsers(dest="cmd", required=True)

    subparsers.add_parser("run", help="start the alert engine")

    ack_parser = subparsers.add_parser("ack", help="acknowledge an alert, cancelling further escalation")
    ack_parser.add_argument("alert_id")

    suppress_parser = subparsers.add_parser(
        "suppress",
        help="suppress future alerts matching host and/or category, for a bounded duration",
    )
    suppress_parser.add_argument("--host")
    suppress_parser.add_argument("--category")
    suppress_parser.add_argument(
        "--duration-seconds",
        type=float,
        required=True,
        help=f"required, max {int(MAX_SUPPRESSION_SECONDS)}s (24h) — re-run before it expires for a longer mute",
    )
    suppress_parser.add_argument("--reason", default="")

    args = parser.parse_args()

    if args.cmd == "run":
        asyncio.run(run_engine())
    elif args.cmd == "ack":
        config = load_config()
        _write_command(config, {"action": "acknowledge", "alert_id": args.alert_id})
        print(f"acknowledge command queued for alert {args.alert_id}")
    elif args.cmd == "suppress":
        # Same policy engine.py's _apply_command enforces server-side (see
        # suppression.py's module docstring) -- checked again here so a
        # mistake is caught immediately at the CLI, with a clear message,
        # instead of only showing up later as a silent rejection in the
        # engine's logs.
        if args.host is None and args.category is None:
            parser.error("suppress requires --host and/or --category — an unscoped suppression is not allowed")
        if args.duration_seconds <= 0 or args.duration_seconds > MAX_SUPPRESSION_SECONDS:
            parser.error(f"--duration-seconds must be between 0 and {int(MAX_SUPPRESSION_SECONDS)} (24h)")
        config = load_config()
        _write_command(
            config,
            {
                "action": "suppress",
                "host": args.host,
                "category": args.category,
                "duration_seconds": args.duration_seconds,
                "reason": args.reason,
            },
        )
        print("suppress command queued")


if __name__ == "__main__":
    main()
