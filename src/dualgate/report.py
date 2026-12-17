"""Concise English progress board and cross-session recovery report."""
from __future__ import annotations

from pathlib import Path

from .config import DualGateConfig, active_profile_config, recipient_id
from .governance import check_stall_status, get_logical_task, resolve_task_logical_id
from .state import compute_effective_state, list_tasks, read_json


def next_action_hint(phase: str, task_id: str, level: int) -> str:
    hints = {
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
    lt_id = resolve_task_logical_id(task_dir.parent, task_obj["task_id"], task_obj)
    if lt_id and (lt := get_logical_task(task_dir.parent, lt_id)):
        lim = lt.get("limits", {})
        lines.append(
            f"[Logical] {lt_id} ({task_obj.get('attempt_id', 'attempt-1')}) | "
            f"Reviews {lt.get('cumulative_review_count', 0)}/{lim.get('max_total_reviews', 4)} | "
            f"Rework {lt.get('cumulative_rework_count', 0)}/{lim.get('max_auto_reworks', 2)} | "
            f"Duration {lt.get('cumulative_review_duration', 0.0):.1f}s/{lim.get('max_review_duration_s', 900.0):.0f}s | "
            f"Deferred P2/P3 {len(lt.get('deferred_suggestions', []))}"
        )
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
    lines.append(f"{'Next Action':<20}{next_action_hint(phase, task_obj['task_id'], int(task_obj['level']))}")
    return "\n".join(lines)


def format_recovery_report(runs_dir: Path) -> str:
    unfinished = list_tasks(runs_dir, include_done=False)
    if not unfinished:
        return "No unfinished DualGate tasks found."
    lines = [f"Unfinished DualGate tasks ({len(unfinished)}):"]
    for t in unfinished:
        lines.append(f"- {t['task_id']} [L{t['level']} | {t['phase']} | {t['profile_name']}] {t['sanitized_goal'][:80]}")
    return "\n".join(lines)
