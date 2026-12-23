"""Concise English progress board and cross-session recovery report."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .config import DualGateConfig, active_profile_config, recipient_id
from .governance import (
    check_stall_status, get_logical_task, is_lt_globally_exhausted, resolve_task_logical_id, review_budget_status,
)
from .state import compute_effective_state, list_tasks, read_json


def next_action_hint(phase: str, task_id: str, level: int) -> str:
    hints = {
        "RETIRED": f"Task retired. Keep its historical record ({task_id})",
        "SUPERSEDED": f"Continue with the recorded successor ({task_id})",
        "CREATED": f"Write plan.md and acceptance_criteria.json, then run plan-review ({task_id})",
        "PLANNING": f"Complete plan.md and run plan-review ({task_id})",
        "PLAN_REVIEW": f"Await independent plan review verdict ({task_id})",
        "REPLAN": f"Revise plan.md and response.md, then re-run plan-review ({task_id})",
        "READY": f"Dispatch scoped workers or apply approved edits, then run validate ({task_id})",
        "EXECUTING": f"Finish worker scope edits and run validate ({task_id})",
        "VALIDATING": f"Run final-review ({task_id})" if level >= 2 else f"Run accept after formal validation PASS ({task_id})",
        "FINAL_REVIEW": f"Await independent final review verdict ({task_id})",
        "FIX": f"Address blocking review issues, update response.md, re-run validate and final-review ({task_id})",
        "AWAIT_SIGNOFF": f"Verify AC1..ACn and run accept --snapshot <short_sha> ({task_id})",
        "DONE": f"Task signed off and complete ({task_id})",
        "BLOCKED": f"Task blocked; inspect block_reason for human decision ({task_id})",
        "STALE": f"Deliverables changed after review; re-run validate and final-review ({task_id})",
        "WAITING_AUTHORIZATION": f"Preview generated; record explicit 6-field outbound authorization ({task_id})",
    }
    return hints.get(phase, f"Inspect status {task_id}")


def task_guidance(runs_dir: Path, phase: str, task: dict[str, Any], state: dict[str, Any]) -> dict[str, Any]:
    """Keep CLI status, the progress board and host reminders on the same admission rules."""
    tid, level = task["task_id"], int(task["level"])
    lt_id = resolve_task_logical_id(runs_dir, tid, task)
    lt = get_logical_task(runs_dir, lt_id) if lt_id else None
    stage = ""
    if level >= 2:
        if phase in ("CREATED", "PLANNING", "REPLAN"):
            stage = "plan"
        elif phase in ("VALIDATING", "FIX", "STALE"):
            stage = "final"
        elif phase == "WAITING_AUTHORIZATION":
            stage = str(state.get("pending_review_stage") or "")
    budget = review_budget_status(lt, stage) if lt else {}
    reason = budget.get("block_reason", "")
    if stage and lt_id and not lt:
        reason = f"Logical task not found: {lt_id}"
    hint = next_action_hint(phase, tid, level)
    if state.get("user_paused"):
        hint = f"Paused. Wait for explicit resumption ({tid})"
    elif reason:
        if lt and lt.get("pending_calls"):
            hint = f"{reason}. Check pending calls before any retry ({tid})"
        else:
            hint = f"{reason}. Request human review or pause ({tid})"
    elif phase == "VALIDATING" and state.get("validation_stale"):
        hint = f"Run formal validation on the current plan and deliverables ({tid})"
    return {
        "logical_task_id": lt_id, "logical_budget_exhausted": is_lt_globally_exhausted(lt) if lt else False,
        "review_budget": budget, "block_reason": reason or state.get("block_reason", ""),
        "next_action": hint, "deferred_count": len(lt.get("deferred_suggestions", [])) if lt else 0,
    }


def format_progress_board(task_dir: Path, cfg: DualGateConfig | None = None) -> str:
    phase, task_obj, state_obj = compute_effective_state(task_dir)
    plan_rev = read_json(task_dir / "plan_review.json")
    final_rev = read_json(task_dir / "final_review.json")
    val_obj = read_json(task_dir / "validation.json")
    prof_name = str(task_obj.get("profile_name") or (cfg.active_profile if cfg else "standard"))
    reviewer_label = prof_name
    rounds = final_rev.get("rounds") or plan_rev.get("rounds") or []
    if rounds and rounds[-1].get("recipient"):
        reviewer_label = f"{prof_name} ({rounds[-1]['recipient']})"
    elif cfg is not None and prof_name in cfg.profiles:
        reviewer_label = f"{prof_name} ({recipient_id(active_profile_config(cfg, prof_name))})"

    lines = [
        f"[Task] {task_obj['task_id']}",
        f"[Profile] {reviewer_label}",
        f"[Level] {task_obj['level']}",
        f"[Phase] {phase}" + (" [PAUSED]" if state_obj.get("user_paused") else ""),
    ]
    guidance = task_guidance(task_dir.parent, phase, task_obj, state_obj)
    lt_id, budget = guidance["logical_task_id"], guidance["review_budget"]
    if budget:
        quotas = []
        for key in ("plan", "final", "total", "rework"):
            item = budget[key]
            label = " (at limit)" if item["at_limit"] else ""
            quotas.append(f"{key.title()} {item['used']}/{item['limit']}{label}")
        duration = budget["duration_s"]
        lines.append(
            f"[Logical] {lt_id} ({task_obj.get('attempt_id', 'attempt-1')}) | "
            f"Duration {duration['used']:.1f}s/{duration['limit']:.0f}s | "
            f"Deferred P2/P3 {guidance['deferred_count']}"
        )
        lines.append("[Budget] " + " | ".join(quotas))
        st = check_stall_status(task_dir.parent, lt_id)
        if st.get("stalled"):
            lines.append(st["report"])
    lines.append("")
    plan_state = "Drafting plan" if phase in ("CREATED", "PLANNING") else ("Revising plan" if phase == "REPLAN" else "Plan ready")
    lines.append(f"{'Orchestrator':<20}{plan_state}")
    if int(task_obj["level"]) < 2:
        lines.append(f"{'Plan Review':<20}Not required for Level 1")
    else:
        pl = plan_rev.get("latest")
        ptext = f"{pl.get('verdict')} (round {state_obj['plan_rounds']})" if pl else ("Waiting authorization" if phase == "WAITING_AUTHORIZATION" else "Pending")
        lines.append(f"{'Plan Review':<20}{ptext}")
    workers = state_obj.get("workers", {})
    if workers:
        for wid, winfo in sorted(workers.items()):
            lines.append(f"{'Worker ' + wid:<20}{winfo.get('role', wid)} ({winfo.get('status', 'assigned')})")
    else:
        lines.append(f"{'Workers':<20}None registered")
    v_status = val_obj.get("status", "NOT_RUN")
    v_label = "STALE" if (v_status == "PASS" and state_obj.get("validation_stale")) else v_status
    lines.append(f"{'Local Validation':<20}{v_label} (tests={val_obj.get('total_test_cases', 0)})")
    if int(task_obj["level"]) >= 2:
        fl = final_rev.get("latest")
        ftext = "STALE (re-review required)" if phase == "STALE" else (f"{fl.get('verdict')} (round {state_obj['final_rounds']})" if fl else "Pending")
        lines.append(f"{'Final Review':<20}{ftext}")
    lines.append(f"{'Sign-Off':<20}{'DONE' if phase == 'DONE' else 'Pending'}")
    lines.append(f"{'Next Action':<20}{guidance['next_action']}")
    return "\n".join(lines)


def format_recovery_report(runs_dir: Path) -> str:
    unfinished = list_tasks(runs_dir, include_done=False)
    if not unfinished:
        return "No unfinished DualGate tasks found."
    lines = [f"Unfinished DualGate tasks ({len(unfinished)}):"]
    for t in unfinished:
        lines.append(f"- {t['task_id']} [L{t['level']} | {t['phase']} | {t['profile_name']}] {t['sanitized_goal'][:80]}")
    return "\n".join(lines)
