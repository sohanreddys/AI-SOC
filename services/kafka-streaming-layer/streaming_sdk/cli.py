"""Operator CLI: `python -m streaming_sdk.cli <command>`.

- create-topics  -- runs admin.ensure_topics(), idempotent
- describe       -- prints admin.describe_topics()'s inventory
- replay         -- drives replay.replay_topic() and re-publishes each
                     event back onto its own origin topic, forcing the
                     live consumer group to reprocess it -- the concrete
                     answer to "replay everything since an incident was
                     first suspected" an operator actually needs, not
                     just a library function nothing calls.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from datetime import datetime, timezone

from .admin import describe_topics, ensure_topics
from .producer import IdempotentProducer
from .replay import replay_into

logger = logging.getLogger("streaming_sdk.cli")


def _parse_iso_to_ms(raw: str) -> int:
    dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp() * 1000)


def cmd_create_topics(_args: argparse.Namespace) -> None:
    result = ensure_topics()
    for name, outcome in sorted(result.items()):
        print(f"{name}: {outcome}")
    if any(v.startswith("error") for v in result.values()):
        sys.exit(1)


def cmd_describe(_args: argparse.Namespace) -> None:
    for name, info in sorted(describe_topics().items()):
        print(f"{name}: {json.dumps(info)}")


def cmd_replay(args: argparse.Namespace) -> None:
    from_ms = _parse_iso_to_ms(args.since) if args.since else None
    to_ms = _parse_iso_to_ms(args.until) if args.until else None

    producer = IdempotentProducer()
    target_topic = args.republish_to or args.topic

    def handler(event) -> None:
        producer.produce(target_topic, event)

    count = replay_into(
        topic=args.topic,
        replay_group_id=args.group_id,
        handler=handler,
        from_timestamp_ms=from_ms,
        to_timestamp_ms=to_ms,
    )
    producer.flush()
    print(f"replayed {count} event(s) from {args.topic} -> {target_topic}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="streaming_sdk.cli")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("create-topics", help="idempotently create every topic in the registry").set_defaults(
        func=cmd_create_topics
    )
    sub.add_parser("describe", help="show what's actually on the cluster").set_defaults(func=cmd_describe)

    replay_parser = sub.add_parser("replay", help="replay a topic's history by timestamp window")
    replay_parser.add_argument("--topic", required=True)
    replay_parser.add_argument("--group-id", required=True, help="ephemeral replay consumer group name")
    replay_parser.add_argument("--since", help="ISO-8601 timestamp, e.g. 2026-07-31T10:00:00Z")
    replay_parser.add_argument("--until", help="ISO-8601 timestamp, replay stops once reached")
    replay_parser.add_argument(
        "--republish-to", help="defaults to --topic itself, forcing the live consumer group to reprocess"
    )
    replay_parser.set_defaults(func=cmd_replay)

    return parser


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
