"""Local, human-confirmed recovery. Decisions never edit past review rounds or issue outbound grants."""
from __future__ import annotations

from contextlib import ExitStack
from pathlib import Path
import re

from .contracts import require_formal_validation
from .admission import Admission
from .governance import (
    _budget_dict, _logical_paths, _save_logical_registry, aggregate_shard_verdicts, build_frozen_contract,
    effective_issue_priority, load_logical_registry, verify_frozen_contract,
)
from .i18n import PLACEHOLDER_EVIDENCE_RE, SAFETY_P0_RE
from .policy import canonical_json, require, safe_outbound_text, sha256_text
from .review_protocol import task_protocol
from .reviewer import parse_review_verdict
from .state import (
    append_audit, compute_effective_state, file_lock, read_json, read_text_if_exists, task_dir_for, utc_now_iso,
    write_json,
)

LIMITS = {
    "plan": ("max_plan_reviews", "max_extra_plan_reviews"),
    "final": ("max_final_reviews", "max_extra_final_reviews"),
    "total": ("max_total_reviews", "max_extra_total_reviews"),
    "rework": ("max_auto_reworks", "max_extra_reworks"),
    "duration": ("max_review_duration_s", "max_extra_duration_s"),
}
CLOSED = ("RETIRED", "SUPERSEDED", "DONE")
SERIOUS = re.compile(r"(?i)fabricat|falsif|unauthorized|credential|privacy|leak|confidential|"
                     r"privilege|permission|sensitive data|data loss|伪造|虚假|泄露|越权|原始数据|捏造|漏洩")


def fingerprint(value):
    return sha256_text(canonical_json(value))


def terminal_confirmation(proposal):
    import sys
    if not (sys.stdin.isatty() and sys.stderr.isatty()):
        return False
    print(canonical_json(proposal), file=sys.stderr)
    code = fingerprint(proposal)[:12]
    print(f"Confirm this decision by typing {code} ", file=sys.stderr, end="", flush=True)
    return sys.stdin.readline().strip() == code


def _evidence(directory, task, state, logical, stage):
    require(stage in ("plan", "final"), "Select a review stage")
    history = read_json(directory / f"{stage}_review.json")
    rounds = history.get("rounds", [])
    require(bool(rounds), "No retained review")
    rec = rounds[-1]
    digest = fingerprint(rec)
    version = state["plan_binding_sha256" if stage == "plan" else "deliverable_sha256"]
    require(any(item.get("record_sha256") == digest for item in logical.get(f"{stage}_evidence_history", [])),
            "No matching receipt for the complete review. Explain only.")
    require(rec["task_id"] == task["task_id"] and rec["stage"] == stage and rec["verdict"] == history["latest"]
            and rec["reviewed_version_sha256"] == version and rec["reviewed_plan_sha256"] == state["plan_binding_sha256"]
            and rec["protocol_version"] == task_protocol(task) and rec["round"] == state[f"{stage}_rounds"],
            "Review is stale or inconsistent")
    response = read_text_if_exists(directory / "response.md")
    require(rec["response_sha256"] == sha256_text(response), "Response has changed")
    parts = rec["shards"]
    require(len(parts) == rec["shard_count"] > 0, "Incomplete review")
    pairs = []
    for part in parts:
        parsed = parse_review_verdict(canonical_json(part["result"]), protocol_version=rec["protocol_version"])
        checked = {entry["path"] for entry in parsed["reviewed_files"] if entry["status"] == "checked"}
        require(checked.issuperset(part["meta"]["files"]), "Missing file check-off")
        pairs.append((part["meta"], parsed))
    if stage == "final":
        ok, why, _ = verify_frozen_contract(directory, task, state, read_json(directory / "acceptance_criteria.json"))
        require(ok, why)
        require_formal_validation(task, read_json(directory / "validation.json"), version,
                                  plan_binding_sha256=state["plan_binding_sha256"])
    replay = aggregate_shard_verdicts(
        pairs, stage=stage, round_num=rec["round"], prior_open_issues=rec["prior_issues"],
        response_md=response, version_changed=rec["previous_version_sha256"] != version,
        protocol_version=rec["protocol_version"], version_sha256=version, expected_shards=[m for m, _ in pairs],
    )
    return digest, rec, replay


def _sensitive(issue):
    prose = " ".join(str(v) for v in issue.values())
    return (issue.get("prior_reference") or effective_issue_priority(issue)[0] != "P1" or issue.get("severity") == "critical"
            or SAFETY_P0_RE.search(prose) or SERIOUS.search(prose)
            or str(issue.get("id", "")).startswith("MISSING-FILE-AUDIT"))


def _quota(lt, key, amount):
    require(key in LIMITS and type(amount) is int and amount > 0, "Invalid budget request")
    require(key == "duration" or amount == 1, "Grant one review or rework at a time")
    require(not lt.get("forced_exhausted"), "A forced hold cannot be extended")
    limit, cap = LIMITS[key]
    limits = _budget_dict(lt["limits"])
    spent = sum(e["amount"] for e in lt.get("recovery_events", [])
                if e["action"] == "grant-extension" and e["kind"] == key)
    require(spent + amount <= limits[cap], f"Extension cap reached for {key}")
    return {limit: limits[limit] + amount}


def recover(runs_dir: Path, task_id: str, action: str, **options):
    with Admission(runs_dir).enter("recover", task_id):
        return _recover(runs_dir, task_id, action, **options)


def _recover(runs_dir: Path, task_id: str, action: str, *, reason="", stage="", issue_id="", evidence="",
            kind="", amount=1, request_id="", successor="", confirm=None):
    """Preview, release locks for human input, then compare against a fresh locked snapshot."""
    directory = task_dir_for(task_id, runs_dir)
    require(action in ("request-extension", "grant-extension", "adjudicate", "re-evaluate", "supersede", "retire"),
            "Unsupported recovery operation")
    require(bool(reason.strip()), "A reason is required")
    safe_outbound_text(reason + "\n" + evidence, label="decision", max_chars=4000)
    paths = [directory]
    if action == "supersede":
        require(successor and successor != task_id, "An existing distinct successor is required")
        paths.append(task_dir_for(successor, runs_dir))
    expected = None
    for committing in (False, True):
        with ExitStack() as stack:
            for path in sorted(paths):
                stack.enter_context(file_lock(path / ".lock"))
            stack.enter_context(file_lock(_logical_paths(runs_dir)[1]))
            phase, task, state = compute_effective_state(directory)
            lid = task["logical_task_id"]
            reg = load_logical_registry(runs_dir)
            lt = reg["logical_tasks"][lid]
            require(reg["task_to_logical"].get(task_id) == lid and phase not in CLOSED
                    and state["phase"] not in CLOSED, "Task closed or ownership changed")
            require(not lt.get("pending_calls") and not any(
                w.get("status") != "completed" for w in state.get("workers", {}).values()), "Drain active work first")
            events = lt.setdefault("recovery_events", [])
            binding = fingerprint([task, state, phase, lt])
            proposal = dict(action=action, task_id=task_id, logical_task_id=lid, reason=reason, binding=binding,
                            plan=state["plan_binding_sha256"], deliverable=state["deliverable_sha256"])
            update_state = False
            if action == "request-extension":
                _quota(lt, kind, amount)
                proposal.update(kind=kind, amount=amount)
                require(not any(e["action"] == action and e["kind"] == kind and e["task_id"] == task_id
                                and not any(g.get("request_id") == e["id"] for g in events) for e in events),
                        "A request is already pending")
            elif action == "grant-extension":
                req = next((e for e in events if e["action"] == "request-extension"
                            and e["id"] == request_id and e["task_id"] == task_id), None)
                require(req is not None and not any(g.get("request_id") == request_id for g in events),
                        "Unknown or already granted request")
                change = _quota(lt, req["kind"], req["amount"])
                proposal.update(request_id=request_id, kind=req["kind"], amount=req["amount"],
                                request_reason=req["reason"], new_limits=change)
                lt["limits"].update(change)
            elif action in ("retire", "supersede"):
                if action == "supersede":
                    new_phase, new_task, new_state = compute_effective_state(paths[1])
                    require(new_task["logical_task_id"] == lid and new_phase == "PLANNING"
                            and new_task["workspace_root"] == task["workspace_root"] and not new_state["plan_rounds"]
                            and new_task.get("parent_task_id") == task_id, "Successor must be a fresh child on the same ledger")
                    require(all(new_state["open_blocking_issues"].get(k) == v
                                for k, v in state["open_blocking_issues"].items()), "Successor lacks unresolved issues")
                    proposal.update(successor=successor, successor_binding=fingerprint([new_task, new_state]))
                    state["superseded_by"] = successor
                state.update(phase="RETIRED" if action == "retire" else "SUPERSEDED", user_paused=True)
                update_state = True
            else:
                require(phase == state["phase"] == ("REPLAN" if stage == "plan" else "FIX"),
                        "An unresolved review on the current version is required")
                digest, record, replay = _evidence(directory, task, state, lt, stage)
                issues = state["open_blocking_issues"]
                selected = {k: v for k, v in issues.items() if v.get("stage") == stage}
                require(selected and not any(_sensitive(v) for v in issues.values())
                        and not replay["missing_evidence"] and not record["verdict"]["missing_evidence"]
                        and not record["verdict"].get("security_promoted_ids")
                        and not record["verdict"].get("p1_validation_errors"),
                        "Missing evidence, P0 or protected issue requires independent review")
                require(all(k in {b["id"] for b in record["verdict"]["blockers"]} for k in selected),
                        "Open issues do not match this review")
                proposal.update(stage=stage, review_sha256=digest, independent_verdict=record["verdict"]["raw_verdict"])
                if action == "adjudicate":
                    require(issue_id in selected and len(evidence.strip()) >= 12
                            and not PLACEHOLDER_EVIDENCE_RE.fullmatch(evidence.strip()), "Select one P1 and give verification evidence")
                    require(not SERIOUS.search(evidence) and not SAFETY_P0_RE.search(evidence),
                            "Sensitive evidence requires independent review")
                    require(not any(_sensitive(b) for b in replay["blockers"]), "Protected issue cannot be overruled")
                    proposal.update(issue_id=issue_id, issue=selected[issue_id], evidence=evidence)
                    del issues[issue_id]
                else:
                    require(record["verdict"]["raw_verdict"] == "PASS" and replay["verdict"] == "PASS"
                            and all(p["result"]["verdict"] == "PASS" for p in record["shards"])
                            and set(selected) <= set(record["verdict"]["carried_open_ids"]),
                            "Replay did not prove an incorrect local classification")
                    proposal.update(corrected_ids=sorted(selected))
                    for iid in selected:
                        del issues[iid]
                if not any(v.get("stage") == stage for v in issues.values()):
                    if stage == "plan":
                        state.update(phase="READY", approved_plan_sha256=state["plan_binding_sha256"])
                    else:
                        state.update(phase="AWAIT_SIGNOFF", final_reviewed_sha256=state["deliverable_sha256"])
                lt["open_blocking_issues"] = issues
                update_state = True
            if committing:
                require(fingerprint(proposal) == expected, "Decision expired. Re-inspect this version.")
                event = {**proposal, "ts": utc_now_iso(), "id": expected, "human_confirmed": action != "request-extension"}
                events.append(event)
                _save_logical_registry(runs_dir, reg)
                if update_state:
                    if state["phase"] == "READY":
                        build_frozen_contract(directory, task, state, read_json(directory / "acceptance_criteria.json"))
                    state.update(updated_at=utc_now_iso(), recovery_event=expected)
                    write_json(directory / "state.json", state)
                append_audit(directory, action, {"decision_id": expected})
                return event
        expected = fingerprint(proposal)
        if action != "request-extension":
            require(confirm is not None and confirm(proposal) is True, "Explicit human confirmation required")
