#!/usr/bin/env python3
"""Unified CLI entrypoint for DualGate."""
from __future__ import annotations

import argparse
from dataclasses import asdict
import json
import os
from pathlib import Path
import sys

from . import __version__
from .config import active_profile_config, load_config, recipient_id, save_active_profile
from .i18n import ensure_utf8_stdio
from .orchestrator import Orchestrator, resolve_runs_dir
from .plan_template import PLAN_LANGUAGES, scaffold_plan
from .recovery import LIMITS, recover, terminal_confirmation
from .trials import TrialStore
from .policy import SecurityViolationError
from .reviewer import ReviewNotSentError, ReviewerExecutionError, ReviewerUnavailableError, SandboxEnvironmentError
from .router import route_prompt
from .state import list_tasks, load_sessions

SUBAGENT_ENV_MARKERS = ("DUALGATE_SUBAGENT", "DUALGATE_WORKER_ID")
CONTROL_CMDS = frozenset({
    "trial",
    "request-extension", "grant-extension", "adjudicate", "re-evaluate", "supersede", "retire",
    "begin", "write-plan", "set-ac", "plan-review", "final-review", "authorize",
    "validate", "profile use", "init", "write-response", "resume", "health --probe",
    "schedule-init", "register-worker", "verify-node", "rework-node", "accept", "arbitrate", "pause", "reconcile",
})


def _check_caller_privilege(runs_dir: Path, cmd: str, conv_id: str = "") -> None:
    if cmd not in CONTROL_CMDS:
        return
    for key in SUBAGENT_ENV_MARKERS:
        if os.environ.get(key, "").strip():
            raise SecurityViolationError(f"Subagent marker '{key}' cannot invoke orchestrator command '{cmd}'")
    env_conv = os.environ.get("DUALGATE_CONVERSATION_ID", "").strip()
    arg_conv = str(conv_id or "").strip()
    candidates: list[str] = []
    for cid in (env_conv, arg_conv):
        if cid and cid not in candidates:
            candidates.append(cid)
    if candidates:
        sessions = load_sessions(runs_dir)
        for cid in candidates:
            if sessions.get(cid, {}).get("is_subagent"):
                raise SecurityViolationError(f"Subagent session '{cid}' cannot invoke orchestrator command '{cmd}'")


def _print_json(obj: object) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True))


def _confirm_live_grant(grant: dict) -> bool:
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        return False
    print(json.dumps(grant, indent=2, ensure_ascii=True), file=sys.stderr)
    prefix = grant["stage_version"]["preview_sha256"][:12]
    print("Check the preview and recipient. Type the first 12 preview hash characters to approve: ",
          file=sys.stderr, end="", flush=True)
    return sys.stdin.readline().strip() == prefix


def _csv(raw: str | None) -> list[str]:
    return [x.strip() for x in (raw or "").split(",") if x.strip()]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="dualgate", description="DualGate multi-platform dual-agent review orchestrator")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--workspace-root", help="Workspace root directory (default: cwd)")
    p.add_argument("--runs-dir", help="Override state runs directory")
    p.add_argument("--profile", help="Override active tier profile for this invocation")
    sub = p.add_subparsers(dest="cmd", required=True)

    template = sub.add_parser("scaffold-plan", help="Print a nine-section Markdown draft without creating a task")
    template.add_argument("--lang", choices=PLAN_LANGUAGES, default="en", help="Draft language (default: en)")

    p_prof = sub.add_parser("profile", help="Inspect or switch reviewer tier profiles")
    psub = p_prof.add_subparsers(dest="profile_cmd", required=True)
    psub.add_parser("list", help="List available profiles")
    p_pshow = psub.add_parser("show", help="Show profile details")
    p_pshow.add_argument("name", nargs="?")
    p_puse = psub.add_parser("use", help="Persist active profile in .dualgate.local.toml (or dualgate.toml)")
    p_puse.add_argument("name")
    p_puse.add_argument("--project", action="store_true", help="Write to project dualgate.toml instead of .dualgate.local.toml")

    p_h = sub.add_parser("health", help="Check active reviewer backend health")
    p_h.add_argument("--probe", action="store_true", help="Run non-charging startup probe")

    p_r = sub.add_parser("route", help="Classify prompt into Level 0-3")
    p_r.add_argument("--text", help="Prompt text (or read from stdin)")
    p_r.add_argument("--scope", help="Comma-separated candidate paths")

    p_b = sub.add_parser("begin", help="Create a formal task (reads goal from stdin)")
    p_b.add_argument("--type", dest="task_type")
    p_b.add_argument("--level", type=int, choices=[1, 2, 3])
    p_b.add_argument("--scope", required=True)
    p_b.add_argument("--non-goals", default="")
    p_b.add_argument("--conversation-id", default="")
    p_b.add_argument("--task-id")
    p_b.add_argument("--logical-task-id", default="")
    p_b.add_argument("--parent-task-id", default="")

    for name in ("write-plan", "set-ac", "write-response"):
        sp_c = sub.add_parser(name)
        sp_c.add_argument("task_id")

    for stage_cmd in ("plan-review", "final-review"):
        sp_r = sub.add_parser(stage_cmd)
        sp_r.add_argument("task_id")
        sp_r.add_argument("--preview-only", action="store_true")
        sp_r.add_argument("--send", metavar="PREVIEW_SHA256")

    p_a = sub.add_parser("authorize", help="Record explicit 6-field outbound review authorization")
    p_a.add_argument("task_id")
    p_a.add_argument("--fingerprint", required=True)
    p_a.add_argument("--stage", default="")
    p_a.add_argument("--recipient", default="")
    p_a.add_argument("--purpose", default="")
    p_a.add_argument("--scope", required=True)
    p_a.add_argument("--fields", required=True)
    p_a.add_argument("--user-source", required=True)
    p_a.add_argument("--conversation-id", default="")

    p_sc = sub.add_parser("schedule-init")
    p_sc.add_argument("task_id")

    p_rw = sub.add_parser("register-worker")
    p_rw.add_argument("task_id")
    p_rw.add_argument("--worker-id", required=True)
    p_rw.add_argument("--role", required=True)
    p_rw.add_argument("--scope", default="")
    p_rw.add_argument("--read-scope", default="")
    p_rw.add_argument("--mode", choices=["writer", "readonly_verifier"], default="writer")

    p_cw = sub.add_parser("complete-worker")
    p_cw.add_argument("task_id")
    p_cw.add_argument("--worker-id", required=True)
    p_cw.add_argument("--epoch", type=int)
    p_cw.add_argument("--lease-id", default="")

    p_vn = sub.add_parser("verify-node")
    p_vn.add_argument("task_id")
    p_vn.add_argument("--node-id", required=True)
    p_vn.add_argument("--verify-cmd", default="")

    p_rn = sub.add_parser("rework-node")
    p_rn.add_argument("task_id")
    p_rn.add_argument("--node-id", required=True)
    p_rn.add_argument("--reason", default="upstream_rework")

    p_ls = sub.add_parser("leases")
    p_ls.add_argument("--task-id", default="")

    p_val = sub.add_parser("validate")
    p_val.add_argument("task_id")
    p_val.add_argument("--cmd", dest="verify_cmds", action="append", default=[])
    p_val.add_argument("--tier", default="unit_tests")
    p_val.add_argument("--precheck", action="store_true")

    p_arb = sub.add_parser("arbitrate")
    p_arb.add_argument("task_id")
    p_arb.add_argument("--issue-id", required=True)
    p_arb.add_argument("--decision", choices=["accept", "rebut", "defer"], required=True)
    p_arb.add_argument("--rationale", required=True)
    p_arb.add_argument("--evidence", default="")

    p_acc = sub.add_parser("accept")
    p_acc.add_argument("task_id")
    p_acc.add_argument("--snapshot", required=True)
    p_acc.add_argument("--ac-json")

    p_est = sub.add_parser("estimate-packet")
    p_est.add_argument("task_id")
    p_est.add_argument("--estimated-diff-chars", type=int, default=0)
    p_est.add_argument("--planned-new-chars", type=int, default=0)

    p_st = sub.add_parser("status")
    p_st.add_argument("task_id", nargs="?")
    p_st.add_argument("--unfinished-only", action="store_true")

    p_pg = sub.add_parser("progress")
    p_pg.add_argument("task_id")

    p_rs = sub.add_parser("resume")
    p_rs.add_argument("task_id", nargs="?")
    p_rs.add_argument("--conversation-id", default="")

    p_pa = sub.add_parser("pause")
    p_pa.add_argument("task_id")
    p_pa.add_argument("--reason", default="User paused")
    p_pa.add_argument("--conversation-id", default="")

    p_rc = sub.add_parser("reconcile")
    p_rc.add_argument("task_id")
    p_rc.add_argument("--action", choices=["pause", "recover"], default="pause")
    p_rc.add_argument("--reason", default="")

    sub.add_parser("logical-status")
    trial = sub.add_parser("trial")
    trial.add_argument("--area", required=True)
    trial.add_argument("operation", choices=("create", "record", "compare", "inspect", "propose"))
    trial.add_argument("identifier", help="Task ID for creation or trial ID for an existing trial")
    trial.add_argument("--purpose", default="")
    trial.add_argument("--name", default="")
    sub.add_parser("explain").add_argument("task_id")
    for command in ("request-extension", "grant-extension", "adjudicate", "re-evaluate", "supersede", "retire"):
        action = sub.add_parser(command)
        action.add_argument("task_id")
        action.add_argument("--reason", required=True)
        if command == "request-extension":
            action.add_argument("--kind", choices=LIMITS, required=True)
            action.add_argument("--amount", type=int, default=1)
        if command == "grant-extension":
            action.add_argument("--request-id", required=True)
        if command in ("adjudicate", "re-evaluate"):
            action.add_argument("--stage", choices=("plan", "final"), required=True)
        if command == "adjudicate":
            action.add_argument("--issue-id", required=True)
            action.add_argument("--evidence", required=True)
        if command == "supersede":
            action.add_argument("--successor", required=True)

    p_hk = sub.add_parser("hook", help="Lifecycle hook dispatcher for Antigravity, Claude Code, and Git pre-commit")
    p_hk.add_argument("--host", choices=["antigravity", "claude-code", "git-pre-commit"], required=True)
    p_hk.add_argument("event")

    p_init = sub.add_parser("init", help="Scaffold host integrations (Antigravity, Claude Code, Codex/MCP)")
    p_init.add_argument("--host", choices=["antigravity", "claude-code", "codex", "all"], default="all")
    p_init.add_argument("--target", help="Target workspace directory (default: workspace-root)")
    p_init.add_argument("--dry-run", action="store_true")
    p_init.add_argument("--force", action="store_true")

    sub.add_parser("mcp-serve", help="Run zero-dependency JSON-RPC 2.0 stdio MCP server")
    return p


def main(argv: list[str] | None = None) -> int:
    ensure_utf8_stdio()
    args = build_parser().parse_args(argv)
    if args.cmd == "scaffold-plan":
        sys.stdout.write(scaffold_plan(args.lang))
        return 0

    ws_root = Path(args.workspace_root).resolve() if args.workspace_root else Path.cwd().resolve()

    try:
        if args.cmd == "profile":
            cfg = load_config(ws_root)
            if args.profile_cmd == "list":
                rows = [
                    {"name": n, "active": n == cfg.active_profile, "backend": pr.backend, "model": pr.model, "effort": pr.effort, "recipient": recipient_id(pr), "description": pr.description}
                    for n, pr in sorted(cfg.profiles.items())
                ]
                _print_json({"active_profile": cfg.active_profile, "profiles": rows})
                return 0
            if args.profile_cmd == "show":
                prof = active_profile_config(cfg, args.name)
                data = asdict(prof)
                data["recipient"] = recipient_id(prof)
                _print_json(data)
                return 0
            _check_caller_privilege(resolve_runs_dir(ws_root, cfg, args.runs_dir), "profile use")
            saved = save_active_profile(ws_root, args.name, local=not args.project)
            _print_json({"active_profile": args.name, "saved_to": str(saved)})
            return 0

        if args.cmd == "init":
            from .hosts.installer import install_host_integrations
            target = Path(args.target).resolve() if args.target else ws_root
            if not args.dry_run:
                _check_caller_privilege(resolve_runs_dir(ws_root, load_config(ws_root), args.runs_dir), "init")
            _print_json(install_host_integrations(target, host=args.host, dry_run=args.dry_run, force=args.force))
            return 0

        if args.cmd == "hook":
            from .hosts import dispatch_host_hook
            return dispatch_host_hook(args.host, args.event, workspace_root=ws_root, runs_dir=Path(args.runs_dir).resolve() if args.runs_dir else None)

        if args.cmd == "mcp-serve":
            from .mcp_server import serve_stdio
            return serve_stdio(workspace_root=ws_root, runs_dir=Path(args.runs_dir).resolve() if args.runs_dir else None, profile_name=args.profile)

        if args.cmd == "route":
            cfg = load_config(ws_root)
            text = args.text if args.text is not None else sys.stdin.read()
            _print_json(route_prompt(text, target_paths=_csv(args.scope) or None, security_cfg=cfg.security))
            return 0

        orch = Orchestrator(workspace_root=ws_root, runs_dir=args.runs_dir, profile_name=args.profile)
        _check_caller_privilege(orch.runs_dir, args.cmd, getattr(args, "conversation_id", ""))

        if args.cmd == "trial":
            store = TrialStore(orch, args.area)
            if args.operation == "create":
                result = store.create(args.identifier, args.purpose, confirm=terminal_confirmation)
            elif args.operation == "record":
                result = store.record(args.identifier, args.name, sys.stdin.read(1048577))
            elif args.operation == "compare":
                values = json.loads(sys.stdin.read(1048577))
                if not isinstance(values, dict) or set(values) != {"observed", "expected"}:
                    raise ValueError("A comparison requires observed and expected values")
                result = store.compare(args.identifier, args.name, values["observed"], values["expected"])
            elif args.operation == "propose":
                result = store.propose(args.identifier, args.name, confirm=terminal_confirmation)
            else:
                result = store.inspect(args.identifier)
            _print_json(result)
            return 0
        if args.cmd == "explain":
            status = orch.get_status(args.task_id)
            logical = orch.logical_status()["logical_tasks"].get(status["logical_task_id"], {})
            events = logical.get("recovery_events", [])
            pending = [e["id"] for e in events if e["action"] == "request-extension"
                       and not any(g.get("request_id") == e["id"] for g in events)]
            _print_json({k: status[k] for k in ("phase", "logical_task_id", "review_budget", "block_reason", "next_action")}
                        | {"pending_extension_requests": pending, "decision_count": len(events)})
            return 0
        if args.cmd in ("request-extension", "grant-extension", "adjudicate", "re-evaluate", "supersede", "retire"):
            options = {k: v for k, v in vars(args).items() if k in
                       ("reason", "stage", "issue_id", "evidence", "kind", "amount", "request_id", "successor")}
            _print_json(recover(orch.runs_dir, args.task_id, args.cmd, confirm=terminal_confirmation, **options))
            return 0

        if args.cmd == "health":
            if args.probe:
                _check_caller_privilege(orch.runs_dir, "health --probe")
            _print_json(orch.health(probe=args.probe))
            return 0
        if args.cmd == "begin":
            _print_json(orch.begin_task(
                goal=sys.stdin.read().strip(), write_scope=_csv(args.scope), task_type=args.task_type,
                level=args.level, non_goals=_csv(args.non_goals), conversation_id=args.conversation_id,
                task_id=args.task_id, logical_task_id=args.logical_task_id, parent_task_id=args.parent_task_id,
            ))
            return 0
        if args.cmd == "write-plan":
            _print_json(orch.write_plan(args.task_id, sys.stdin.read())); return 0
        if args.cmd == "set-ac":
            _print_json(orch.set_acceptance_criteria(args.task_id, json.loads(sys.stdin.read()))); return 0
        if args.cmd == "write-response":
            _print_json(orch.write_response(args.task_id, sys.stdin.read())); return 0
        if args.cmd in ("plan-review", "final-review"):
            res = orch.run_review(args.task_id, "plan" if args.cmd == "plan-review" else "final", send_token=args.send, preview_only=args.preview_only)
            _print_json(res)
            return 2 if (res.get("mode") == "reviewed" and res["phase"] in ("REPLAN", "FIX", "BLOCKED", "STALE")) else 0
        if args.cmd == "authorize":
            _print_json(orch.authorize_outbound(
                args.task_id, args.fingerprint, stage=args.stage, recipient=args.recipient, purpose=args.purpose,
                scope=_csv(args.scope), fields=_csv(args.fields), user_source=args.user_source,
                confirm=_confirm_live_grant,
            ))
            return 0
        if args.cmd == "schedule-init":
            _print_json(orch.init_schedule(args.task_id, json.loads(sys.stdin.read()))); return 0
        if args.cmd == "register-worker":
            _print_json(orch.register_worker(args.task_id, worker_id=args.worker_id, role=args.role, write_scope=_csv(args.scope), read_scope=_csv(args.read_scope), worker_mode=args.mode))
            return 0
        if args.cmd == "complete-worker":
            _print_json(orch.complete_worker(args.task_id, args.worker_id, sys.stdin.read(), epoch=args.epoch, lease_id=args.lease_id))
            return 0
        if args.cmd == "verify-node":
            _print_json(orch.verify_node(args.task_id, args.node_id, command=args.verify_cmd)); return 0
        if args.cmd == "rework-node":
            _print_json(orch.rework_node(args.task_id, args.node_id, reason=args.reason)); return 0
        if args.cmd == "leases":
            _print_json(orch.list_leases(task_id=args.task_id or None)); return 0
        if args.cmd == "validate":
            cmds = [{"name": f"check_{i + 1}", "tier": args.tier, "cmd": c} for i, c in enumerate(args.verify_cmds)]
            res = orch.validate_task(args.task_id, commands=cmds, precheck_only=args.precheck)
            _print_json(res)
            return 0 if res["status"] in (("PASS", "PRECHECK_PASS") if args.precheck else ("PASS",)) else 1
        if args.cmd == "arbitrate":
            _print_json(orch.record_arbitration(args.task_id, issue_id=args.issue_id, decision=args.decision, rationale=args.rationale, verification_evidence=args.evidence))
            return 0
        if args.cmd == "accept":
            ac_rows = json.loads(Path(args.ac_json).read_text(encoding="utf-8")) if args.ac_json else None
            _print_json(orch.accept_task(args.task_id, args.snapshot, sys.stdin.read() if ac_rows is None else "", ac_results=ac_rows))
            return 0
        if args.cmd == "estimate-packet":
            _print_json(orch.estimate_packet_size(args.task_id, estimated_diff_chars=args.estimated_diff_chars, planned_new_chars=args.planned_new_chars))
            return 0
        if args.cmd == "status":
            _print_json(orch.get_status(args.task_id) if args.task_id else list_tasks(orch.runs_dir, include_done=not args.unfinished_only))
            return 0
        if args.cmd == "progress":
            print(orch.progress_board(args.task_id)); return 0
        if args.cmd == "resume":
            if args.task_id:
                _print_json(orch.resume_task(args.task_id, conversation_id=args.conversation_id))
            else:
                print(orch.recovery_summary())
            return 0
        if args.cmd == "pause":
            _print_json(orch.pause_task(args.task_id, reason=args.reason, conversation_id=args.conversation_id)); return 0
        if args.cmd == "reconcile":
            _print_json(orch.reconcile_interrupted_task(args.task_id, action=args.action, reason=args.reason)); return 0
        if args.cmd == "logical-status":
            _print_json(orch.logical_status()); return 0
    except SandboxEnvironmentError as exc:
        print(f"[ENVIRONMENT_SANDBOX_RESTRICTED] {exc}", file=sys.stderr); return 74
    except ReviewNotSentError as exc:
        print(f"[REVIEW_NOT_SENT] {exc}", file=sys.stderr); return 75
    except (ReviewerUnavailableError, ReviewerExecutionError) as exc:
        print(f"[REVIEWER_ERROR] {exc}", file=sys.stderr); return 3
    except (SecurityViolationError, ValueError, KeyError, TypeError, RuntimeError, OSError, json.JSONDecodeError) as exc:
        print(f"[ORCHESTRATOR_ERROR] {exc}", file=sys.stderr); return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
