"""CLI for local dev / one-off operations, mirroring every other
service's `main.py` shape in this project. `serve` runs the full
FastAPI app + background worker via uvicorn; the rest are direct,
synchronous store/engine operations for scripting and debugging without
needing the HTTP layer up.
"""

from __future__ import annotations

import argparse
import json
import sys

from .engine import PlaybookEngine
from .models import ApprovalStatus, PlaybookStatus
from .playbook_yaml import PlaybookYAMLError, parse_playbook_yaml
from .store import SOARStore


def _cmd_serve(args: argparse.Namespace) -> None:
    import uvicorn

    uvicorn.run("soar_engine.service:app", host=args.host, port=args.port, reload=args.reload)


def _cmd_create_playbook(args: argparse.Namespace) -> None:
    source = open(args.file).read()
    try:
        playbook = parse_playbook_yaml(source)
    except PlaybookYAMLError as exc:
        print(f"invalid playbook YAML: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    store = SOARStore()
    saved = store.save_playbook(playbook, source_yaml=source, author=args.author, change_note=args.change_note)
    print(f"saved {saved.playbook_id} v{saved.version} ({len(saved.steps)} steps)")
    store.close()


def _cmd_list_playbooks(args: argparse.Namespace) -> None:
    store = SOARStore()
    status = PlaybookStatus(args.status) if args.status else None
    for row in store.list_playbooks(status=status):
        print(f"{row['playbook_id']:30s} v{row['latest_version']:<3d} {row['status']:10s} {row['name']}")
    store.close()


def _cmd_simulate(args: argparse.Namespace) -> None:
    store = SOARStore()
    engine = PlaybookEngine(store)
    playbook = store.get_playbook(args.playbook_id)
    if playbook is None:
        print(f"no such playbook: {args.playbook_id}", file=sys.stderr)
        raise SystemExit(1)
    detection = json.loads(open(args.detection_file).read()) if args.detection_file else {}
    run = engine.start_run(playbook, detection=detection, simulate=True, actor="cli:simulate")
    print(f"run {run.id}: {run.status.value}")
    for step in store.list_step_executions(run.id):
        print(f"  [{step.status.value}] {step.step_id} ({step.action.value}): {(step.result or {}).get('message')}")
    store.close()


def _cmd_approve(args: argparse.Namespace) -> None:
    store = SOARStore()
    engine = PlaybookEngine(store)
    # File 9 (audit follow-up): prefixed, not the raw --actor value --
    # otherwise a CLI-supplied actor is indistinguishable in the audit
    # trail from an HTTP-authenticated "role:X" principal or the
    # "system:trigger-worker" automated identity. This CLI is a trusted,
    # direct-server-access tool (same trust boundary File 4 already
    # established), not an HTTP attack surface, so this is about
    # forensic clarity, not defending against a hostile CLI operator.
    step = engine.approve_step(args.step_execution_id, actor=f"cli:{args.actor}", reason=args.reason)
    print(f"step {step.id}: {step.status.value}")
    store.close()


def _cmd_reject(args: argparse.Namespace) -> None:
    store = SOARStore()
    engine = PlaybookEngine(store)
    step = engine.reject_step(args.step_execution_id, actor=f"cli:{args.actor}", reason=args.reason)
    print(f"step {step.id}: {step.status.value}")
    store.close()


def _cmd_pending_approvals(args: argparse.Namespace) -> None:
    store = SOARStore()
    for approval in store.list_pending_approvals():
        print(f"{approval.id}  run={approval.run_id}  step={approval.step_execution_id}  requested_at={approval.requested_at}")
    store.close()


def _cmd_rollback(args: argparse.Namespace) -> None:
    store = SOARStore()
    engine = PlaybookEngine(store)
    results = engine.rollback_run(args.run_id, actor=f"cli:{args.actor}")
    for result in results:
        print(f"[{'ok' if result['success'] else 'FAILED'}] {result['step_id']} ({result['action']}): {result['message']}")
    store.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="soar-engine")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("serve", help="run the FastAPI app + background trigger worker")
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=8010)
    p.add_argument("--reload", action="store_true")
    p.set_defaults(func=_cmd_serve)

    p = sub.add_parser("create-playbook", help="parse and save a playbook YAML file")
    p.add_argument("file")
    p.add_argument("--author", required=True)
    p.add_argument("--change-note", default="")
    p.set_defaults(func=_cmd_create_playbook)

    p = sub.add_parser("list-playbooks")
    p.add_argument("--status", choices=[s.value for s in PlaybookStatus])
    p.set_defaults(func=_cmd_list_playbooks)

    p = sub.add_parser("simulate", help="dry-run a playbook against a detection JSON file (or {} if omitted)")
    p.add_argument("playbook_id")
    p.add_argument("--detection-file")
    p.set_defaults(func=_cmd_simulate)

    p = sub.add_parser("approve")
    p.add_argument("step_execution_id")
    p.add_argument("--actor", required=True)
    p.add_argument("--reason")
    p.set_defaults(func=_cmd_approve)

    p = sub.add_parser("reject")
    p.add_argument("step_execution_id")
    p.add_argument("--actor", required=True)
    p.add_argument("--reason")
    p.set_defaults(func=_cmd_reject)

    p = sub.add_parser("pending-approvals")
    p.set_defaults(func=_cmd_pending_approvals)

    p = sub.add_parser("rollback")
    p.add_argument("run_id")
    p.add_argument("--actor", required=True)
    p.set_defaults(func=_cmd_rollback)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
