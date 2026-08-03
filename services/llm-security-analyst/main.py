"""Entry point.

    python main.py analyze --events ../../logs/normalized/normalized_events.jsonl \
                            --detections ../../logs/detections/detections.jsonl \
                            --output-dir ../../logs/analyst_reports \
                            --provider chain

    python main.py generate-template --description "detect insider data hoarding patterns"

Design decision — no `--mode follow`, unlike every prior phase: this
service's premise is explicitly "given thousands of logs" — a batch
analysis over accumulated history, not a per-event enrichment stage. The
natural operating cadence is "run every N minutes/hours over what's
accumulated since the last run" (driven by cron, launchd, or a scheduled
job calling this CLI repeatedly), not an internal file tailer reacting to
every new line. Phases 2-5 each process one event/detection at a time as it
arrives; this phase's whole value is looking at many of them together —
building a `LogDigest` or clustering detections into incidents makes no
sense one line at a time.

`--provider` selects `claude`, `openai`, `llama`, or `chain` (the default —
tries all three in order, see `analyst/providers/chain.py`).
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

logger = logging.getLogger("analyst.main")


def _read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    records = []
    with open(path, "r") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return records


def _build_analyst(provider_name: str):
    from analyst.analyst import SecurityAnalyst
    from analyst.providers.registry import build_chain, build_provider

    provider = build_chain() if provider_name == "chain" else build_provider(provider_name)
    return SecurityAnalyst(provider=provider)


def cmd_analyze(args: argparse.Namespace) -> int:
    from analyst.sink import RotatingJSONLWriter

    events = _read_jsonl(Path(args.events))
    detections = _read_jsonl(Path(args.detections))
    logger.info("analyzing %d event(s) and %d detection(s) with provider=%s", len(events), len(detections), args.provider)

    analyst = _build_analyst(args.provider)
    findings = analyst.analyze_run(events, detections)

    sink = RotatingJSONLWriter(directory=args.output_dir)
    llm_count = 0
    for finding in findings:
        sink.write(finding)
        if finding.get("source") == "llm":
            llm_count += 1
    sink.close()

    logger.info(
        "wrote %d finding(s) (%d from an LLM, %d from template fallback) to %s",
        len(findings), llm_count, len(findings) - llm_count, args.output_dir,
    )
    return 0


def cmd_generate_template(args: argparse.Namespace) -> int:
    analyst = _build_analyst(args.provider)
    result = analyst.generate_prompt_template(args.description)
    print(json.dumps(result, indent=2, default=str))
    return 0 if result.get("source") == "llm" else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AI-SOC LLM security analyst")
    parser.add_argument("--log-level", default="INFO")
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze_parser = subparsers.add_parser("analyze", help="analyze accumulated logs and detections")
    analyze_parser.add_argument("--events", required=True, help="path to normalized_events.jsonl")
    analyze_parser.add_argument("--detections", required=True, help="path to detections.jsonl")
    analyze_parser.add_argument("--output-dir", default=str(Path(__file__).parent / "../../logs/analyst_reports"))
    analyze_parser.add_argument("--provider", choices=["claude", "openai", "llama", "chain"], default="chain")
    analyze_parser.set_defaults(func=cmd_analyze)

    template_parser = subparsers.add_parser("generate-template", help="generate a new prompt template")
    template_parser.add_argument("--description", required=True, help="plain-English description of the new analysis task")
    template_parser.add_argument("--provider", choices=["claude", "openai", "llama", "chain"], default="chain")
    template_parser.set_defaults(func=cmd_generate_template)

    args = parser.parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
    )
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
