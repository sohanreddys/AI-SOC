"""CLI entrypoint: `python -m detection_engineering_platform.main <command>`.

Every subcommand operates on the rule store (`store.py`) at
`AISOC_DETECTION_PLATFORM_DB` (see `config.py`), except `validate`
(operates on a bare YAML file, no store needed -- validating a rule you
haven't committed to the store yet is exactly the point) and `test`/
`simulate` (accept either a rule file directly or a `--rule-id` already
in the store, since testing/simulating a not-yet-created candidate rule
is a real, common step before `create`).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .config import default_db_path
from .execution_engine import ExecutionEngine
from .models import Rule, RuleStatus, RuleType
from .risk_aggregator import aggregate_risk
from .rule_tester import FixtureParseError, run_rule_tests
from .simulator import SimulationError, load_events_jsonl, simulate_rule
from .store import DuplicateRuleError, RuleNotFoundError, RuleStore, RuleValidationError
from .validator import validate_rule_source


def _read(path: str) -> str:
    return Path(path).read_text()


def _print_issues(issues) -> None:
    for issue in issues:
        marker = "ERROR" if issue.severity == "error" else "WARN "
        location = f" [{issue.path}]" if issue.path else ""
        print(f"  {marker} {issue.message}{location}")


def cmd_validate(args: argparse.Namespace) -> int:
    source = _read(args.file)
    result = validate_rule_source(source)
    if result.rule is not None:
        print(f"rule_id={result.rule.rule_id} type={result.rule.rule_type.value} level={result.rule.level.value}")
    _print_issues(result.issues)
    if result.is_valid:
        print("VALID" + (f" ({len(result.warnings)} warning(s))" if result.warnings else ""))
        return 0
    print(f"INVALID ({len(result.errors)} error(s))")
    return 1


def cmd_create(args: argparse.Namespace) -> int:
    store = RuleStore(default_db_path())
    try:
        rule = store.create_rule(_read(args.file), author=args.author, change_note=args.note)
    except (DuplicateRuleError, RuleValidationError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()
    print(f"created {rule.rule_id} v{rule.version} ({rule.status.value})")
    return 0


def cmd_update(args: argparse.Namespace) -> int:
    store = RuleStore(default_db_path())
    try:
        rule = store.update_rule(args.rule_id, _read(args.file), author=args.author, change_note=args.note)
    except (RuleNotFoundError, RuleValidationError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()
    print(f"updated {rule.rule_id} -> v{rule.version} ({rule.status.value})")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    store = RuleStore(default_db_path())
    status = RuleStatus(args.status) if args.status else None
    rule_type = RuleType(args.type) if args.type else None
    rules = store.list_rules(status=status, rule_type=rule_type)
    store.close()
    if not rules:
        print("no rules match")
        return 0
    for rule in rules:
        print(f"{rule.rule_id:30s} v{rule.version:<4} {rule.rule_type.value:12s} {rule.status.value:9s} {rule.level.value:14s} {rule.title}")
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    store = RuleStore(default_db_path())
    rule = store.get_version(args.rule_id, args.version) if args.version else store.get_rule(args.rule_id)
    store.close()
    if rule is None:
        print(f"error: no such rule/version: {args.rule_id} {args.version or ''}", file=sys.stderr)
        return 1
    print(rule.source_yaml)
    return 0


def cmd_versions(args: argparse.Namespace) -> int:
    store = RuleStore(default_db_path())
    versions = store.list_versions(args.rule_id)
    store.close()
    for v in versions:
        print(f"v{v.version}  {v.status.value:9s}  by {v.author or '?':10s}  {v.change_note}")
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    store = RuleStore(default_db_path())
    try:
        print(store.diff(args.rule_id, args.version_a, args.version_b))
    except RuleNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()
    return 0


def cmd_rollback(args: argparse.Namespace) -> int:
    store = RuleStore(default_db_path())
    try:
        rule = store.rollback(args.rule_id, args.version, author=args.author)
    except RuleNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()
    print(f"rolled back {rule.rule_id} to content of v{args.version} (new version v{rule.version})")
    return 0


def cmd_enable(args: argparse.Namespace) -> int:
    return _set_status(args, enable=True)


def cmd_disable(args: argparse.Namespace) -> int:
    return _set_status(args, enable=False)


def _set_status(args: argparse.Namespace, *, enable: bool) -> int:
    store = RuleStore(default_db_path())
    try:
        rule = store.enable(args.rule_id, author=args.author) if enable else store.disable(args.rule_id, author=args.author)
    except RuleNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()
    print(f"{rule.rule_id} is now {rule.status.value}")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    store = RuleStore(default_db_path())
    entries = store.audit_log(rule_id=args.rule_id, limit=args.limit)
    store.close()
    for e in entries:
        print(f"{e.created_at:.0f}  {e.rule_id:25s} {e.action:12s} v{e.version or '-':<4} by {e.author or '?'} {e.detail}")
    return 0


def _load_rule_for_tooling(args: argparse.Namespace) -> Rule | None:
    if args.file:
        result = validate_rule_source(_read(args.file))
        if not result.is_valid or result.rule is None:
            print("rule failed validation:", file=sys.stderr)
            _print_issues(result.issues)
            return None
        return result.rule
    store = RuleStore(default_db_path())
    rule = store.get_rule(args.rule_id)
    store.close()
    if rule is None:
        print(f"error: no such rule: {args.rule_id}", file=sys.stderr)
    return rule


def cmd_test(args: argparse.Namespace) -> int:
    rule = _load_rule_for_tooling(args)
    if rule is None:
        return 1
    try:
        report = run_rule_tests(rule, _read(args.fixture))
    except FixtureParseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for r in report.results:
        mark = "PASS" if r.passed else "FAIL"
        detail = f" ({r.error})" if r.error else ""
        print(f"  [{mark}] {r.name}: expected {r.expected}, got {r.actual}{detail}")
    print(f"{report.pass_count}/{len(report.results)} passed")
    return 0 if report.all_passed else 1


def cmd_simulate(args: argparse.Namespace) -> int:
    rule = _load_rule_for_tooling(args)
    if rule is None:
        return 1
    try:
        events, malformed = load_events_jsonl(args.events)
    except SimulationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    report = simulate_rule(rule, events, sample_size=args.samples)
    print(f"scanned {report.events_scanned} events ({malformed} malformed lines skipped)")
    print(f"detections: {report.detection_count} across {len(report.distinct_entities)} distinct entities")
    if report.estimated_detections_per_day is not None:
        print(f"estimated rate: {report.estimated_detections_per_day:.2f} detections/day")
    for d in report.sample_detections:
        print(f"  - {d.entity} | {d.evidence_summary}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    store = RuleStore(default_db_path())
    engine = ExecutionEngine.from_store(store)
    store.close()
    print(f"running {engine.rule_count} enabled rule(s) against {args.events}")
    events, malformed = load_events_jsonl(args.events)
    detections = engine.process_events(events)
    print(f"{len(detections)} detection(s) from {len(events)} events ({malformed} malformed lines skipped)")
    for d in detections:
        print(f"  - {d.rule_id} [{d.rule_type.value}] {d.entity} | {d.evidence_summary}")

    aggregated = aggregate_risk(detections, correlation_window_seconds=args.correlation_window)
    if aggregated:
        print("\naggregated risk:")
        for a in sorted(aggregated, key=lambda x: -x.total_risk_score):
            print(f"  - {a.entity} risk={a.total_risk_score} rules={list(a.contributing_rule_ids)}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="detection_engineering_platform")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("validate", help="validate a rule YAML file without storing it")
    p.add_argument("file")
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("create", help="validate and add a new rule to the store")
    p.add_argument("file")
    p.add_argument("--author", default="")
    p.add_argument("--note", default="")
    p.set_defaults(func=cmd_create)

    p = sub.add_parser("update", help="validate and store a new version of an existing rule")
    p.add_argument("rule_id")
    p.add_argument("file")
    p.add_argument("--author", default="")
    p.add_argument("--note", default="")
    p.set_defaults(func=cmd_update)

    p = sub.add_parser("list", help="list rules")
    p.add_argument("--status", choices=[s.value for s in RuleStatus])
    p.add_argument("--type", choices=[t.value for t in RuleType])
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("show", help="print a rule's source YAML")
    p.add_argument("rule_id")
    p.add_argument("--version", type=int)
    p.set_defaults(func=cmd_show)

    p = sub.add_parser("versions", help="list a rule's version history")
    p.add_argument("rule_id")
    p.set_defaults(func=cmd_versions)

    p = sub.add_parser("diff", help="diff two versions of a rule")
    p.add_argument("rule_id")
    p.add_argument("version_a", type=int)
    p.add_argument("version_b", type=int)
    p.set_defaults(func=cmd_diff)

    p = sub.add_parser("rollback", help="create a new version matching an old version's content")
    p.add_argument("rule_id")
    p.add_argument("version", type=int)
    p.add_argument("--author", default="")
    p.set_defaults(func=cmd_rollback)

    p = sub.add_parser("enable", help="enable a rule")
    p.add_argument("rule_id")
    p.add_argument("--author", default="")
    p.set_defaults(func=cmd_enable)

    p = sub.add_parser("disable", help="disable a rule")
    p.add_argument("rule_id")
    p.add_argument("--author", default="")
    p.set_defaults(func=cmd_disable)

    p = sub.add_parser("audit", help="show the audit log")
    p.add_argument("rule_id", nargs="?")
    p.add_argument("--limit", type=int, default=100)
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser("test", help="run a rule's YAML test fixture")
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--rule-id", dest="rule_id")
    group.add_argument("--file")
    p.add_argument("fixture")
    p.set_defaults(func=cmd_test)

    p = sub.add_parser("simulate", help="dry-run a rule against real historical events")
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--rule-id", dest="rule_id")
    group.add_argument("--file")
    p.add_argument("events")
    p.add_argument("--samples", type=int, default=10)
    p.set_defaults(func=cmd_simulate)

    p = sub.add_parser("run", help="run every enabled rule against an events file and aggregate risk")
    p.add_argument("events")
    p.add_argument("--correlation-window", type=float, default=900.0)
    p.set_defaults(func=cmd_run)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
