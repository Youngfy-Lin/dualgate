"""Logical Task budgets, P0-P3 triage, blocker closure carry-forward, frozen contracts, and hierarchical lossless sharding."""
from __future__ import annotations

import ast
import difflib
import hashlib
import json
import math
import os
from pathlib import Path
import re
import time
from typing import Any, Callable, Iterable
import uuid

from .config import BudgetConfig, ProfileConfig, compute_effective_token_budget, estimate_packet_tokens
from .extensions import PriorWork
from .i18n import AFFIRMATIVE_CLOSED_RE, NO_OPEN_BLOCKERS_RE, SAFETY_P0_RE, UNRESOLVED_OR_NO_EVIDENCE_RE
from .policy import (
    SecurityViolationError,
    atomic_write_bytes,
    canonical_json,
    canonicalize_physical_scope_path,
    is_hard_forbidden_path,
    is_symlink_or_reparse,
    normalize_rel_path,
    require,
    require_outbound_path,
    safe_mkdir_anchored,
    safe_outbound_text,
    safe_read_bytes_anchored,
    safe_read_text,
    scopes_overlap,
    sha256_text,
)
from .review_protocol import LEGACY_PROTOCOL, STRUCTURED_PROTOCOL, assess_p1_resolutions, validate_protocol
from .state import (
    ensure_runs_root,
    file_lock,
    local_date_compact,
    read_json,
    read_text_if_exists,
    utc_now_iso,
    write_json,
)

NO_PROGRESS_ALERT_S = 600.0
PRIORITY_RANK = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
SEVERITY_TO_PRIORITY = {"critical": "P0", "high": "P1", "medium": "P2", "low": "P3", "info": "P3"}
SHARED_DOC_BASENAMES = frozenset({"readme.md", "index.md", "file_map.md", "agents.md", "claude.md", "changelog.md"})
_EN_WORD_RE = re.compile(r"[A-Za-z0-9_]{2,}")
_CJK_SPAN_RE = re.compile(r"[\u3040-\u30ff\u3400-\u9fff]+")
_DOC_HEADING_RE = re.compile(r"(?m)^(?:#{1,2}\s+.+|\\(?:sub)?section\{[^}]{1,80}\})")
_SPLIT_BOUNDARY_RE = re.compile(r"^(?:def\s+|async\s+def\s+|class\s+|##\s+|@@\s)")
_HUNK_HDR_RE = re.compile(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@")


class BudgetExhaustedError(RuntimeError):
    """Raised when a Logical Task exhausts its global review, rework, or duration budget."""


class DuplicateReviewError(RuntimeError):
    """Raised when identical review material was already dispatched on a Logical Task."""

    def __init__(self, message: str, *, already_passed: bool = False) -> None:
        super().__init__(message)
        self.already_passed = already_passed


class PacketBudgetExceededError(ValueError):
    """Raised when lossless review packets exceed configured packet or shard limits."""


def _logical_paths(runs_dir: Path) -> tuple[Path, Path]:
    rt = ensure_runs_root(runs_dir) / "_runtime"
    return rt / "logical_tasks.json", rt / "logical_tasks.lock"


def load_logical_registry(runs_dir: Path) -> dict[str, Any]:
    path, _ = _logical_paths(runs_dir)
    if not path.is_file():
        return {"schema_version": 1, "logical_tasks": {}, "task_to_logical": {}}
    data = read_json(path)
    data.setdefault("logical_tasks", {})
    data.setdefault("task_to_logical", {})
    return data


def _save_logical_registry(runs_dir: Path, reg: dict[str, Any]) -> None:
    path, _ = _logical_paths(runs_dir)
    write_json(path, reg)


def _budget_dict(cfg: BudgetConfig | dict[str, Any] | None) -> dict[str, Any]:
    if isinstance(cfg, BudgetConfig):
        return {
            "max_plan_reviews": cfg.max_plan_reviews,
            "max_final_reviews": cfg.max_final_reviews,
            "max_total_reviews": cfg.max_total_reviews,
            "max_auto_reworks": cfg.max_auto_reworks,
            "max_review_duration_s": float(cfg.max_review_duration_s),
            "full_threshold_chars": int(cfg.full_threshold_chars),
            "max_packet_chars": int(cfg.max_packet_chars),
            "sweet_spot_tokens": int(cfg.sweet_spot_tokens),
            "hard_max_shard_tokens": int(cfg.hard_max_shard_tokens),
            "max_shards_per_round": int(cfg.max_shards_per_round),
            **{name: getattr(cfg, name) for name in vars(cfg) if name.startswith("max_extra_")},
        }
    if isinstance(cfg, dict):
        d = _budget_dict(BudgetConfig())
        d.update(cfg)
        return d
    return _budget_dict(BudgetConfig())


def _extract_semantic_tokens(text: str) -> set[str]:
    low = (text or "").lower()
    toks = set(_EN_WORD_RE.findall(low))
    for span in _CJK_SPAN_RE.findall(low):
        if len(span) == 1:
            toks.add(span)
        else:
            for i in range(len(span) - 1):
                toks.add(span[i : i + 2])
    return toks


def _token_jaccard(a: str, b: str) -> float:
    ta, tb = _extract_semantic_tokens(a), _extract_semantic_tokens(b)
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


def _non_doc_scope(scope: Iterable[str]) -> list[str]:
    return [p for p in scope if Path(p).name.lower() not in SHARED_DOC_BASENAMES]


def _is_lt_finished(lt: dict[str, Any], runs_dir: Path) -> bool:
    members = lt.get("member_task_ids") or []
    if not members:
        return False
    for tid in members:
        st_path = runs_dir / tid / "state.json"
        if not st_path.is_file() or read_json(st_path).get("phase") not in ("DONE", "RETIRED", "SUPERSEDED"):
            return False
    return True


def is_lt_globally_exhausted(lt: dict[str, Any]) -> bool:
    lim = _budget_dict(lt.get("limits"))
    if lt.get("forced_exhausted"):
        return True
    if int(lt.get("cumulative_review_count", 0)) >= int(lim["max_total_reviews"]):
        return True
    if int(lt.get("cumulative_rework_count", 0)) > int(lim["max_auto_reworks"]):
        return True
    if float(lim["max_review_duration_s"]) - float(lt.get("cumulative_review_duration", 0.0)) < 1.0:
        return True
    return False


def _next_lt_id(reg: dict[str, Any]) -> str:
    tag = local_date_compact()
    lts = reg.get("logical_tasks", {})
    pat = re.compile(rf"^LT-{tag}-(\d{{3,}})$")
    hi = max((int(m.group(1)) for k in lts if (m := pat.match(k))), default=0)
    seq = hi + 1
    while f"LT-{tag}-{seq:03d}" in lts:
        seq += 1
    return f"LT-{tag}-{seq:03d}"


def resolve_or_create_logical_task(
    runs_dir: Path,
    *,
    task_id: str,
    goal: str,
    write_scope: Iterable[str],
    level: int,
    workspace_root: Path,
    budget_cfg: BudgetConfig | None = None,
    explicit_logical_task_id: str = "",
    parent_task_id: str = "",
    now_epoch: float | None = None,
    prior: PriorWork | None = None,
) -> dict[str, Any]:
    root = ensure_runs_root(runs_dir)
    _, lock_path = _logical_paths(root)
    norm_scope = sorted({normalize_rel_path(s) for s in write_scope if str(s).strip()})
    non_doc_new = _non_doc_scope(norm_scope)
    now_ep = time.time() if now_epoch is None else float(now_epoch)
    now_ts = utc_now_iso()
    limits = _budget_dict(budget_cfg)

    with file_lock(lock_path):
        reg = load_logical_registry(root)
        lts, tmap = reg["logical_tasks"], reg["task_to_logical"]
        parent_lt = ""
        if parent_task_id:
            if parent_task_id not in tmap:
                raise ValueError(f"Unknown parent_task_id: {parent_task_id}")
            parent_lt = tmap[parent_task_id]
        chosen = (explicit_logical_task_id or "").strip() or parent_lt
        if prior is not None:
            require(not chosen and task_id not in tmap and prior.logical_id not in lts
                    and re.fullmatch(r"prior-[A-Za-z0-9_-]{1,80}", prior.logical_id),
                    "Prior work already bound or conflicting lineage")
            chosen = prior.logical_id
            counters = {"cumulative_plan_reviews", "cumulative_final_reviews", "cumulative_review_count",
                        "cumulative_rework_count", "cumulative_review_duration"}
            fields = {"max_plan_reviews", "max_final_reviews", "max_total_reviews",
                      "max_review_duration_s", "max_auto_reworks"}
            require(set(prior.usage) == counters and set(prior.limits) == fields
                    and isinstance(prior.held, bool) and isinstance(prior.blockers, dict)
                    and prior.provenance.get("source_sha256") and prior.provenance.get("approval_sha256"),
                    "Incomplete prior work")
            for key, number in {**prior.usage, **prior.limits}.items():
                require((type(number) is int or ("duration" in key and type(number) is float))
                        and math.isfinite(number) and number >= 0, "Invalid prior budget")
            require(prior.usage["cumulative_plan_reviews"] + prior.usage["cumulative_final_reviews"]
                    == prior.usage["cumulative_review_count"], "Inconsistent prior counters")
            # Preserve old consumption. The embedding policy cannot increase local ceilings.
            limits.update({k: min(limits[k], v) for k, v in prior.limits.items()})
        if explicit_logical_task_id and parent_lt and explicit_logical_task_id != parent_lt:
            raise ValueError("explicit_logical_task_id conflicts with parent_task_id")

        matched: list[str] = []
        for lid, lt in sorted(lts.items()):
            if _is_lt_finished(lt, root):
                continue
            existing_scope = list(lt.get("write_scope_union") or [])
            if not (norm_scope and existing_scope and scopes_overlap(norm_scope, existing_scope)):
                continue
            non_doc_old = _non_doc_scope(existing_scope)
            if non_doc_new and non_doc_old and scopes_overlap(non_doc_new, non_doc_old):
                matched.append(lid)
            elif _token_jaccard(goal, str(lt.get("original_objective") or "")) >= 0.50:
                matched.append(lid)

        allocating_new = False
        existing_bound = tmap.get(task_id)
        if existing_bound:
            if chosen and chosen != existing_bound:
                raise ValueError(f"Task '{task_id}' is already bound to logical task '{existing_bound}', cannot rebind to '{chosen}'")
            other_matched = [m for m in matched if m != existing_bound]
            if other_matched:
                raise ValueError(
                    f"Existing task '{task_id}' (bound to '{existing_bound}') overlaps other unfinished logical task(s): {', '.join(other_matched)}"
                )
            target_id = existing_bound
        elif chosen:
            other_matched = [m for m in matched if m != chosen]
            if other_matched:
                raise ValueError(
                    f"Explicit logical_task_id '{chosen}' conflicts with other unfinished logical task(s) "
                    f"for overlapping scope: {', '.join(other_matched)}"
                )
            target_id = chosen
        elif len(matched) == 1:
            target_id = matched[0]
        elif len(matched) > 1:
            raise ValueError(f"Multiple unfinished logical tasks match scope: {', '.join(matched)}")
        else:
            target_id = _next_lt_id(reg)
            allocating_new = True

        if allocating_new and target_id in lts:
            raise ValueError(f"Allocated logical task ID '{target_id}' already exists in registry")
        if target_id in lts:
            lt = lts[target_id]
            if task_id not in lt["member_task_ids"]:
                lt["member_task_ids"].append(task_id)
            lt["write_scope_union"] = sorted(set(lt.get("write_scope_union", [])) | set(norm_scope))
            attempt_num = len(lt["member_task_ids"])
        else:
            attempt_num = 1
            lt = {
                "logical_task_id": target_id,
                "workspace_root": str(workspace_root.resolve()),
                "parent_task_id": parent_task_id or "",
                "original_objective": goal,
                "write_scope_union": norm_scope,
                "level": int(level),
                "limits": limits,
                "cumulative_plan_reviews": 0,
                "cumulative_final_reviews": 0,
                "cumulative_review_count": 0,
                "cumulative_review_duration": 0.0,
                "cumulative_rework_count": 0,
                "forced_exhausted": False,
                "last_material_progress_at": now_ts,
                "last_material_progress_epoch": now_ep,
                "pending_calls": {},
                "member_task_ids": [task_id],
                "open_blocking_issues": {},
                "plan_evidence_history": [],
                "final_evidence_history": [],
                "deferred_suggestions": [],
                "dispute_decisions": [],
            }
            if prior is not None:
                lt.update(prior.usage, open_blocking_issues=prior.blockers, forced_exhausted=prior.held,
                          continuation=dict(provenance=prior.provenance, original_limits=prior.limits,
                                            initial_usage=prior.usage, initial_blockers=prior.blockers))
            lts[target_id] = lt

        tmap[task_id] = target_id
        _save_logical_registry(root, reg)
        return {
            "logical_task_id": target_id,
            "parent_task_id": parent_task_id or "",
            "attempt_id": f"attempt-{attempt_num}",
            "limits": dict(lt["limits"]),
            "open_blocking_issues": dict(lt.get("open_blocking_issues", {})),
            "logical_task": dict(lt),
        }


def get_logical_task(runs_dir: Path, logical_task_id: str) -> dict[str, Any] | None:
    if not logical_task_id:
        return None
    lt = load_logical_registry(runs_dir)["logical_tasks"].get(logical_task_id)
    return dict(lt) if isinstance(lt, dict) else None


def resolve_task_logical_id(runs_dir: Path, task_id: str, task_obj: dict[str, Any] | None = None) -> str:
    direct = str((task_obj or {}).get("logical_task_id") or "").strip()
    if direct:
        return direct
    return str(load_logical_registry(runs_dir).get("task_to_logical", {}).get(task_id) or "")


def check_review_slot(
    lt: dict[str, Any] | None,
    logical_task_id: str,
    *,
    stage: str,
    packet_sha256: str = "",
    evidence_fp: str = "",
) -> float:
    require(isinstance(lt, dict), f"Logical task not found: {logical_task_id}")
    lim = _budget_dict(lt.get("limits"))
    if lt.get("forced_exhausted"):
        raise BudgetExhaustedError(f"Logical task {logical_task_id} is globally exhausted")
    if lt.get("pending_calls"):
        raise BudgetExhaustedError(f"Logical task {logical_task_id} has unsettled pending calls; run reconcile first")

    hist_key = "plan_evidence_history" if stage == "plan" else "final_evidence_history"
    for entry in reversed(lt.get(hist_key, [])):
        if (evidence_fp and entry.get("evidence_fp") == evidence_fp) or (
            packet_sha256 and entry.get("packet_sha256") == packet_sha256
        ):
            raise DuplicateReviewError(
                f"Identical {stage} review material already evaluated (verdict={entry.get('verdict')})",
                already_passed=(entry.get("verdict") == "PASS"),
            )

    stage_key = "cumulative_plan_reviews" if stage == "plan" else "cumulative_final_reviews"
    stage_max = int(lim["max_plan_reviews"] if stage == "plan" else lim["max_final_reviews"])
    if int(lt.get(stage_key, 0)) >= stage_max:
        raise BudgetExhaustedError(f"Stage '{stage}' review budget exhausted ({lt.get(stage_key, 0)}/{stage_max})")
    if int(lt.get("cumulative_review_count", 0)) >= int(lim["max_total_reviews"]):
        raise BudgetExhaustedError(f"Total review budget exhausted ({lt.get('cumulative_review_count', 0)}/{lim['max_total_reviews']})")
    if int(lt.get("cumulative_rework_count", 0)) > int(lim["max_auto_reworks"]):
        raise BudgetExhaustedError(f"Auto-rework budget exceeded ({lt['cumulative_rework_count']}/{lim['max_auto_reworks']})")

    remaining = float(lim["max_review_duration_s"]) - float(lt.get("cumulative_review_duration", 0.0))
    if remaining < 1.0:
        raise BudgetExhaustedError(f"Remaining review duration below 1s ({remaining:.2f}s)")
    return remaining


def review_budget_status(lt: dict[str, Any], stage: str) -> dict[str, Any]:
    """Describe quota without reserving a slot or checking a particular packet for duplication."""
    limits = _budget_dict(lt.get("limits"))
    result: dict[str, Any] = {"stage": stage, "block_reason": ""}
    for key, counter, limit in (
        ("plan", "cumulative_plan_reviews", "max_plan_reviews"),
        ("final", "cumulative_final_reviews", "max_final_reviews"),
        ("total", "cumulative_review_count", "max_total_reviews"),
        ("rework", "cumulative_rework_count", "max_auto_reworks"),
    ):
        used, cap = int(lt.get(counter, 0)), int(limits[limit])
        result[key] = {"used": used, "limit": cap, "at_limit": used >= cap}
    result["duration_s"] = {"used": float(lt.get("cumulative_review_duration", 0)),
                            "limit": float(limits["max_review_duration_s"])}
    # A rework count equal to the limit still allows review of that last revision.
    if stage in ("plan", "final"):
        try:
            check_review_slot(lt, str(lt.get("logical_task_id") or ""), stage=stage)
        except BudgetExhaustedError as exc:
            result["block_reason"] = str(exc)
    return result


def reserve_review_slot(
    runs_dir: Path,
    logical_task_id: str,
    *,
    task_id: str,
    stage: str,
    packet_sha256: str = "",
    evidence_fp: str = "",
    now_epoch: float | None = None,
) -> dict[str, Any]:
    root = ensure_runs_root(runs_dir)
    _, lock_path = _logical_paths(root)
    now_ep = time.time() if now_epoch is None else float(now_epoch)
    with file_lock(lock_path):
        reg = load_logical_registry(root)
        lt = reg["logical_tasks"].get(logical_task_id)
        remaining = check_review_slot(lt, logical_task_id, stage=stage, packet_sha256=packet_sha256, evidence_fp=evidence_fp)
        stage_key = "cumulative_plan_reviews" if stage == "plan" else "cumulative_final_reviews"
        lt[stage_key] = int(lt.get(stage_key, 0)) + 1
        lt["cumulative_review_count"] = int(lt.get("cumulative_review_count", 0)) + 1
        seq = int(lt.get("next_call_seq", 0)) + 1
        lt["next_call_seq"] = seq
        call_id = f"{task_id}:{stage}:{seq}:{int(now_ep * 1000)}:{uuid.uuid4().hex[:8]}"
        lt.setdefault("pending_calls", {})[call_id] = {
            "call_id": call_id,
            "task_id": task_id,
            "stage": stage,
            "started_epoch": now_ep,
            "pid": os.getpid(),
            "packet_sha256": packet_sha256,
            "evidence_fp": evidence_fp,
        }
        _save_logical_registry(root, reg)
        return {
            "call_id": call_id,
            "effective_timeout_s": int(math.floor(remaining)),
            "remaining_s": remaining,
            "stage_round_global": lt[stage_key],
            "total_reviews_global": lt["cumulative_review_count"],
        }


def settle_review_slot(
    runs_dir: Path,
    logical_task_id: str,
    call_id: str,
    *,
    stage: str,
    elapsed_s: float = 0.0,
    verdict: str = "",
    packet_sha256: str = "",
    evidence_fp: str = "",
    open_blockers: dict[str, Any] | None = None,
    deferred_items: list[dict[str, Any]] | None = None,
    release_unconsumed: bool = False,
    record_sha256: str = "",
) -> dict[str, Any]:
    root = ensure_runs_root(runs_dir)
    _, lock_path = _logical_paths(root)
    with file_lock(lock_path):
        reg = load_logical_registry(root)
        lt = reg["logical_tasks"].get(logical_task_id)
        require(isinstance(lt, dict), f"Logical task not found: {logical_task_id}")
        pending = lt.setdefault("pending_calls", {})
        settled = lt.setdefault("settled_calls", [])
        reservation = pending.get(call_id)
        if reservation is None:
            if call_id in settled:
                return dict(lt)
            raise ValueError(f"Unknown review reservation call_id: {call_id}")
        res_stage = str(reservation.get("stage") or "")
        if stage and res_stage and stage != res_stage:
            raise ValueError(f"Stage mismatch settling {call_id}: expected {res_stage!r}, got {stage!r}")
        eff_stage = res_stage or stage
        eff_pkt_sha = packet_sha256 or str(reservation.get("packet_sha256") or "")
        eff_ev_fp = evidence_fp or str(reservation.get("evidence_fp") or "")
        pending.pop(call_id, None)
        settled.append(call_id)
        if len(settled) > 200:
            del settled[:-200]
        stage_key = "cumulative_plan_reviews" if eff_stage == "plan" else "cumulative_final_reviews"
        if release_unconsumed:
            lt[stage_key] = max(0, int(lt.get(stage_key, 0)) - 1)
            lt["cumulative_review_count"] = max(0, int(lt.get("cumulative_review_count", 0)) - 1)
            if elapsed_s > 0.0:
                lt["cumulative_review_duration"] = round(
                    float(lt.get("cumulative_review_duration", 0.0)) + max(0.0, float(elapsed_s)), 3
                )
        else:
            lt["cumulative_review_duration"] = round(float(lt.get("cumulative_review_duration", 0.0)) + max(0.0, float(elapsed_s)), 3)
            if verdict:
                hist_key = "plan_evidence_history" if eff_stage == "plan" else "final_evidence_history"
                lt.setdefault(hist_key, []).append({
                    "ts": utc_now_iso(),
                    "verdict": verdict,
                    "packet_sha256": eff_pkt_sha,
                    "evidence_fp": eff_ev_fp,
                    **({"record_sha256": record_sha256} if record_sha256 else {}),
                })
                if verdict == "REVISE":
                    lt["cumulative_rework_count"] = int(lt.get("cumulative_rework_count", 0)) + 1
            if open_blockers is not None:
                lt["open_blocking_issues"] = dict(open_blockers)
            if deferred_items:
                lt.setdefault("deferred_suggestions", []).extend(deferred_items)
        _save_logical_registry(root, reg)
        return dict(lt)


def record_material_progress(runs_dir: Path, logical_task_id: str, *, now_epoch: float | None = None) -> None:
    if not logical_task_id:
        return
    root = ensure_runs_root(runs_dir)
    _, lock_path = _logical_paths(root)
    now_ep = time.time() if now_epoch is None else float(now_epoch)
    with file_lock(lock_path):
        reg = load_logical_registry(root)
        lt = reg["logical_tasks"].get(logical_task_id)
        if isinstance(lt, dict):
            lt["last_material_progress_at"] = utc_now_iso()
            lt["last_material_progress_epoch"] = now_ep
            _save_logical_registry(root, reg)


def check_stall_status(runs_dir: Path, logical_task_id: str, *, now_epoch: float | None = None) -> dict[str, Any]:
    lt = get_logical_task(runs_dir, logical_task_id)
    if not lt:
        return {"stalled": False, "idle_s": 0.0, "report": ""}
    now_ep = time.time() if now_epoch is None else float(now_epoch)
    idle_s = max(0.0, now_ep - float(lt.get("last_material_progress_epoch", now_ep)))
    stalled = idle_s >= NO_PROGRESS_ALERT_S
    rep = f"[STALL ALERT] No material progress for {idle_s:.0f}s on {logical_task_id}" if stalled else ""
    return {"stalled": stalled, "idle_s": round(idle_s, 1), "report": rep}


def effective_issue_priority(issue: dict[str, Any]) -> tuple[str, bool]:
    prio = str(issue.get("priority") or "").strip().upper()
    if prio not in PRIORITY_RANK:
        prio = SEVERITY_TO_PRIORITY.get(str(issue.get("severity") or "medium").lower(), "P2")
    combined = " ".join(str(issue.get(k) or "") for k in ("evidence", "impact", "suggestion", "requirement_ref"))
    if SAFETY_P0_RE.search(combined) and prio != "P0":
        return "P0", True
    return prio, False


_CANONICAL_ISSUE_ID_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?:S\d+|P[0-3]|B|F|ISSUE|BUG|BLK|FINAL|PLAN|REM)"
    r"-(?:[A-Z0-9]+-)*\d+"
    r"(?![A-Za-z0-9_-])"
)


def verify_blocker_closure_evidence(
    issue: dict[str, Any],
    *,
    current_bundle: str = "",
    response_md: str = "",
    reviewer_notes: str = "",
    dispute_decisions: list[dict[str, Any]] | None = None,
    version_changed: bool = True,
    known_issue_ids: Iterable[str] | None = None,
) -> tuple[bool, str]:
    """Require formal rebut arbitration or explicit independent reviewer verification before closing a prior P1."""
    iid = str(issue.get("id") or "").strip()
    # Historical discussion notes do not carry authorization across versions or attempts.

    if not version_changed or not iid:
        return False, f"deliverable/plan version unchanged since {iid} was opened"

    id_pat = re.compile(rf"(?<![A-Za-z0-9_-]){re.escape(iid)}(?![A-Za-z0-9_-])", re.IGNORECASE)
    has_known_set = known_issue_ids is not None
    other_known_pats = [
        re.compile(rf"(?<![A-Za-z0-9_-]){re.escape(oid)}(?![A-Za-z0-9_-])", re.IGNORECASE)
        for oid in {str(x).strip() for x in (known_issue_ids or ()) if str(x).strip()}
        if oid.lower() != iid.lower()
    ] if has_known_set else []

    def _mentions_other_issue_id(text: str) -> bool:
        if has_known_set:
            return any(p.search(text) for p in other_known_pats)
        for m in _CANONICAL_ISSUE_ID_RE.finditer(text):
            if m.group(0).lower() != iid.lower():
                return True
        return False

    def _clauses(block: str) -> Iterable[str]:
        for sentence in re.split(r"[\n.;。；]+", block):
            # Separate named outcomes, but preserve a shared list like
            # "Verified resolved: P1-1, P1-2" and unknown follow-up references.
            parts = re.split(r"([,，、]\s*(?:(?:but|and)\s+|但(?:是)?\s*|而\s*)?)", sentence, flags=re.I)
            start = 0
            for index in range(2, len(parts), 2):
                part = parts[index]
                named = id_pat.match(part) or (
                    any(p.match(part) for p in other_known_pats) if has_known_set else _CANONICAL_ISSUE_ID_RE.match(part)
                )
                prior = parts[index - 2]
                prior_id = id_pat.search(prior) or _CANONICAL_ISSUE_ID_RE.search(prior)
                has_outcome = UNRESOLVED_OR_NO_EVIDENCE_RE.search(part) or AFFIRMATIVE_CLOSED_RE.search(part)
                previous_closed = prior_id and AFFIRMATIVE_CLOSED_RE.search(prior, prior_id.end())
                if NO_OPEN_BLOCKERS_RE.fullmatch(part.strip()) or (named and (has_outcome or previous_closed)):
                    yield "".join(parts[start:index - 1]).strip()
                    start = index
            yield "".join(parts[start:]).strip()

    resp_clean = (response_md or "").strip()
    if resp_clean and id_pat.search(resp_clean):
        for line in resp_clean.splitlines():
            if id_pat.search(line) and UNRESOLVED_OR_NO_EVIDENCE_RE.search(line):
                return False, f"response.md still marks {iid} unresolved"

    notes_clean = (reviewer_notes or "").strip()
    if not notes_clean or not id_pat.search(notes_clean):
        return False, f"reviewer did not explicitly verify closure of {iid}"
    blocks = [b.strip() for b in notes_clean.split("|") if b.strip()]
    has_affirmative = False
    for block in blocks:
        active_for_iid = False
        for clause in _clauses(block):
            if not clause or NO_OPEN_BLOCKERS_RE.fullmatch(clause):
                continue
            if id_pat.search(clause):
                if UNRESOLVED_OR_NO_EVIDENCE_RE.search(clause):
                    return False, f"reviewer notes still indicate {iid} unresolved"
                active_for_iid = True
                if AFFIRMATIVE_CLOSED_RE.search(clause):
                    has_affirmative = True
            elif _mentions_other_issue_id(clause):
                active_for_iid = False
            elif active_for_iid and UNRESOLVED_OR_NO_EVIDENCE_RE.search(clause):
                return False, f"following clause marks {iid} unresolved"
    if not has_affirmative:
        return False, f"reviewer notes mentioned {iid} without affirmative verification of resolution"
    return True, "reviewer_verified_on_revised_version"


def classify_and_normalize_verdict(
    verdict_obj: dict[str, Any],
    *,
    stage: str,
    round_num: int,
    prior_open_issues: dict[str, dict[str, Any]] | list[dict[str, Any]] | None = None,
    current_bundle: str = "",
    response_md: str = "",
    dispute_decisions: list[dict[str, Any]] | None = None,
    confirmed_p0_valid: set[str] | None = None,
    version_changed: bool = True,
    protocol_version: str = LEGACY_PROTOCOL,
    version_sha256: str = "",
    p1_sources: list[tuple[str, list[dict[str, str]]]] | None = None,
) -> dict[str, Any]:
    validate_protocol(protocol_version)
    out = dict(verdict_obj)
    out.setdefault("reviewed_files", [])
    blockers: list[dict[str, Any]] = []
    deferred: list[dict[str, Any]] = []
    promoted: list[str] = []
    seen_ids: set[str] = set()
    for raw_item in list(verdict_obj.get("blockers", [])) + list(verdict_obj.get("findings", [])):
        item = dict(raw_item)
        iid = str(item.get("id") or "").strip()
        require(bool(iid) and iid not in seen_ids, f"Duplicate or empty issue id in verdict: {iid!r}")
        seen_ids.add(iid)
        prio, was_promoted = effective_issue_priority(item)
        item["priority"] = prio
        item["stage"] = stage
        item["round"] = int(round_num)
        if was_promoted:
            promoted.append(iid)
        if prio in ("P0", "P1"):
            blockers.append(item)
        else:
            deferred.append(item)

    prior_list: list[dict[str, Any]] = []
    if isinstance(prior_open_issues, dict):
        prior_list = [dict(v) for v in prior_open_issues.values() if isinstance(v, dict) and v.get("stage") == stage]
    elif isinstance(prior_open_issues, list):
        prior_list = [dict(v) for v in prior_open_issues if isinstance(v, dict) and v.get("stage") == stage]

    raw_verdict = str(verdict_obj.get("verdict") or "BLOCKED")
    raw_missing = list(verdict_obj.get("missing_evidence") or [])
    structured = protocol_version == STRUCTURED_PROTOCOL
    verified_p1: set[str] = set()
    if structured:
        sources = p1_sources if p1_sources is not None else [("S1", verdict_obj.get("p1_resolutions"))]
        verified_p1, conflicts = assess_p1_resolutions(
            sources, prior=prior_list, stage=stage, version_sha256=version_sha256,
            version_changed=version_changed, reported_ids=seen_ids,
        )
        raw_missing.extend(conflicts)
        out["protocol_version"] = protocol_version
        out["p1_validation_errors"] = conflicts
        out["p1_resolutions"] = [row for _, rows in sources for row in rows]
        out["p1_resolution_shards"] = [sid for sid, rows in sources for _ in rows]
    else:
        require(p1_sources is None and "p1_resolutions" not in verdict_obj, "Unexpected structured P1 evidence")
    has_missing = bool(raw_missing)
    carried_open_ids: list[str] = []
    if prior_list:
        blockers_by_id = {str(b.get("id") or ""): b for b in blockers}
        cur_deferred_ids = {str(f.get("id") or "") for f in deferred}
        notes_blob = " | ".join(
            [str(verdict_obj.get("summary") or "")]
            + [str(rf.get("note") or "") for rf in (verdict_obj.get("reviewed_files") or []) if isinstance(rf, dict)]
        )
        valid_p0 = confirmed_p0_valid or set()
        known_ids = {
            str(x.get("id") or "").strip()
            for x in [*prior_list, *blockers, *deferred, *(verdict_obj.get("confirmed_p0") or [])]
            if isinstance(x, dict) and str(x.get("id") or "").strip()
        } | {
            str(d.get("issue_id") or "").strip()
            for d in (dispute_decisions or [])
            if isinstance(d, dict) and str(d.get("issue_id") or "").strip()
        }
        pending_prior_p0: list[dict[str, Any]] = []
        for p_item in prior_list:
            pid = str(p_item.get("id") or "").strip()
            pprio = str(p_item.get("priority") or "P1").upper()
            if not pid or pprio not in ("P0", "P1"):
                continue
            if pid in blockers_by_id:
                if pprio == "P0" and str(blockers_by_id[pid].get("priority") or "").upper() != "P0":
                    blockers_by_id[pid]["priority"] = "P0"
                    blockers_by_id[pid]["severity"] = "critical"
                    carried_open_ids.append(pid)
                continue
            if pprio == "P0":
                pending_prior_p0.append(p_item)
                continue
            was_downgraded = pid in cur_deferred_ids
            closed_ok = False
            if structured:
                closed_ok = pid in verified_p1 and not was_downgraded and not has_missing
            elif not was_downgraded:
                closed_ok, _ = verify_blocker_closure_evidence(
                    p_item,
                    current_bundle=current_bundle,
                    response_md=response_md,
                    reviewer_notes=notes_blob,
                    dispute_decisions=dispute_decisions,
                    version_changed=version_changed,
                    known_issue_ids=known_ids,
                )
            if not closed_ok:
                carried_open_ids.append(pid)
                carried_copy = dict(p_item)
                carried_copy["round"] = int(round_num)
                blockers.append(carried_copy)
                blockers_by_id[pid] = carried_copy
                if was_downgraded:
                    deferred = [f for f in deferred if str(f.get("id") or "") != pid]

        # Finalize prior P0 closures atomically ONLY if EVERY pending prior P0 can close and verdict is PASS
        can_discharge_p0 = (raw_verdict == "PASS") and (not has_missing) and (not blockers)
        all_p0_can_close = can_discharge_p0 and all(
            (str(p.get("id") or "").strip() in valid_p0) and (str(p.get("id") or "").strip() not in cur_deferred_ids)
            for p in pending_prior_p0
        )
        if not all_p0_can_close:
            for p_item in pending_prior_p0:
                pid = str(p_item.get("id") or "").strip()
                was_downgraded = pid in cur_deferred_ids
                carried_open_ids.append(pid)
                carried_copy = dict(p_item)
                carried_copy["round"] = int(round_num)
                blockers.append(carried_copy)
                blockers_by_id[pid] = carried_copy
                if was_downgraded:
                    deferred = [f for f in deferred if str(f.get("id") or "") != pid]

    eff_verdict = raw_verdict
    auto_deferred = False
    if raw_verdict == "PASS" and has_missing:
        eff_verdict = "BLOCKED"
    elif raw_verdict == "REVISE" and not blockers and not has_missing:
        eff_verdict = "PASS"
        auto_deferred = True
    elif raw_verdict == "PASS" and blockers:
        eff_verdict = "REVISE"
    if eff_verdict != "PASS":
        out["confirmed_p0"] = []
    out["raw_verdict"] = raw_verdict
    out["verdict"] = eff_verdict
    out["blockers"] = blockers
    out["findings"] = deferred
    out["missing_evidence"] = raw_missing
    out["security_promoted_ids"] = promoted
    out["carried_open_ids"] = carried_open_ids
    out["auto_deferred_p2_p3"] = auto_deferred
    return out


def record_arbitration(
    task_dir: Path,
    runs_dir: Path,
    *,
    issue_id: str,
    decision: str,
    rationale: str,
    verification_evidence: str = "",
) -> dict[str, Any]:
    require(decision in ("accept", "rebut", "defer"), f"Invalid arbitration decision: {decision}")
    require(bool(rationale.strip()), "Arbitration rationale cannot be empty")
    state_obj = read_json(task_dir / "state.json")
    open_issues = dict(state_obj.get("open_blocking_issues") or {})
    target = open_issues.get(issue_id)
    if target is not None:
        prio = str(target.get("priority", "P1"))
        if decision == "defer" and prio in ("P0", "P1"):
            raise ValueError(f"Blocking {prio} issue '{issue_id}' cannot be unilaterally deferred")
        if decision == "rebut" and not verification_evidence.strip():
            raise ValueError(f"Rebutting blocking issue '{issue_id}' requires concrete verification_evidence")
    record = {
        "ts": utc_now_iso(),
        "issue_id": issue_id,
        "decision": decision,
        "rationale": rationale.strip(),
        "evidence": verification_evidence.strip(),
    }
    task_obj = read_json(task_dir / "task.json")
    lt_id = resolve_task_logical_id(runs_dir, task_obj["task_id"], task_obj)
    if lt_id:
        _, lock_path = _logical_paths(runs_dir)
        with file_lock(lock_path):
            reg = load_logical_registry(runs_dir)
            lt = reg["logical_tasks"].get(lt_id)
            if isinstance(lt, dict):
                lt.setdefault("dispute_decisions", []).append(record)
                _save_logical_registry(runs_dir, reg)
    return record


def collect_outbound_files(ws_root: Path, scope: Iterable[str], security_cfg: Any = None,
                           *, path_check: Callable[[str], None] | None = None) -> list[str]:
    """Check every path before reading file contents, including absent and nested files."""
    files: dict[str, None] = {}

    def visit(path: Path, rel: str) -> None:
        require_outbound_path(rel, security_cfg)
        if path_check:
            path_check(rel)
        if is_symlink_or_reparse(path):
            raise SecurityViolationError("Refusing symlink or reparse point inside review scope")
        if path.is_dir():
            for child in sorted(path.iterdir()):
                visit(child, rel + "/" + child.name)
        else:
            files[rel] = None

    for entry in scope:
        require_outbound_path(entry, security_cfg)
        if path_check:
            path_check(entry)
        path, rel = canonicalize_physical_scope_path(ws_root, entry, security_cfg=security_cfg)
        visit(path, rel)
    return list(files)


def capture_initial_baseline(task_dir: Path, ws_root: Path, write_scope: Iterable[str],
                             *, security_cfg: Any = None) -> dict[str, Any]:
    bdir = task_dir / "_baseline"
    safe_mkdir_anchored(bdir, trusted_root=task_dir)
    safe_mkdir_anchored(bdir / "files", trusted_root=bdir)
    ws_resolved = ws_root.resolve()
    entries: dict[str, Any] = {}

    def _capture_file(rel: str, p: Path) -> None:
        if security_cfg is not None:
            require_outbound_path(rel, security_cfg)
        if is_symlink_or_reparse(p):
            raise SecurityViolationError(f"Refusing symlink in baseline: {rel}")
        data = safe_read_bytes_anchored(p, trusted_root=ws_resolved)
        if data is None:
            raise SecurityViolationError(f"Unreadable baseline source file: {rel}")
        dst = bdir / "files" / rel
        atomic_write_bytes(dst, data, mode=0o600, trusted_root=bdir)
        entries[rel] = {"exists": True, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}

    for raw in sorted({normalize_rel_path(s) for s in write_scope if str(s).strip()}):
        p = ws_resolved / raw
        if is_symlink_or_reparse(p):
            raise SecurityViolationError(f"Refusing symlink in baseline: {raw}")
        if p.is_dir():
            for child in sorted(p.rglob("*")):
                if is_symlink_or_reparse(child):
                    raise SecurityViolationError(f"Refusing symlink in baseline dir: {child.relative_to(ws_resolved).as_posix()}")
                if child.is_file():
                    _capture_file(child.relative_to(ws_resolved).as_posix(), child)
        elif p.is_file():
            _capture_file(raw, p)
        else:
            entries[raw] = {"exists": False, "sha256": "", "bytes": 0}
    manifest = {"captured_at": utc_now_iso(), "files": entries, "manifest_sha256": sha256_text(canonical_json(entries))}
    write_json(bdir / "manifest.json", manifest)
    return manifest


def _compute_frozen_contract_sha256(contract: dict[str, Any]) -> str:
    return sha256_text(
        canonical_json({k: v for k, v in contract.items() if k not in ("frozen_at", "contract_sha256")})
    )


def _load_verified_baseline(
    task_dir: Path,
    frozen_contract: dict[str, Any] | None = None,
    *,
    expected_contract_sha256: str = "",
) -> tuple[dict[str, Any], dict[str, bytes]]:
    """Verify frozen contract + baseline manifest + every captured baseline file via handle-anchored reads."""
    if expected_contract_sha256 and frozen_contract is None:
        raise SecurityViolationError(
            "Missing frozen_contract.json while state retains frozen_contract_sha256 approval binding"
        )
    if frozen_contract is not None:
        if not isinstance(frozen_contract, dict):
            raise SecurityViolationError("Corrupted frozen_contract.json: must be a JSON object")
        stored_csha = str(frozen_contract.get("contract_sha256") or "")
        computed_csha = _compute_frozen_contract_sha256(frozen_contract)
        if not stored_csha or stored_csha != computed_csha:
            raise SecurityViolationError("frozen_contract.json contract_sha256 mismatch (tampered contract)")
        if expected_contract_sha256 and computed_csha != expected_contract_sha256:
            raise SecurityViolationError("frozen_contract.json digest drifted from retained approval binding")
    bdir = task_dir / "_baseline"
    man_p = bdir / "manifest.json"
    expected_man_sha = str((frozen_contract or {}).get("baseline_manifest_sha256") or "")
    raw_man = safe_read_bytes_anchored(man_p, trusted_root=task_dir, missing_ok=True)
    if raw_man is None:
        if expected_man_sha:
            raise SecurityViolationError("Missing _baseline/manifest.json required by frozen_contract")
        return {"files": {}, "manifest_sha256": ""}, {}
    try:
        bman = json.loads(raw_man.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SecurityViolationError(f"Corrupted _baseline/manifest.json: {exc}") from exc
    if not isinstance(bman, dict):
        raise SecurityViolationError("Corrupted _baseline/manifest.json: root must be an object")
    files = bman.get("files")
    if not isinstance(files, dict):
        raise SecurityViolationError("Corrupted _baseline/manifest.json: files must be an object")
    actual_sha = sha256_text(canonical_json(files))
    if bman.get("manifest_sha256") != actual_sha:
        raise SecurityViolationError("Baseline manifest digest mismatch (tampered _baseline/manifest.json)")
    if expected_man_sha and actual_sha != expected_man_sha:
        raise SecurityViolationError("Baseline manifest drifted from frozen_contract.baseline_manifest_sha256")
    verified_bytes: dict[str, bytes] = {}
    for rel, info in files.items():
        if not isinstance(info, dict) or not info.get("exists"):
            continue
        norm_rel = normalize_rel_path(rel)
        bf = bdir / "files" / norm_rel
        raw = safe_read_bytes_anchored(bf, trusted_root=bdir, missing_ok=True)
        if raw is None:
            raise SecurityViolationError(f"Missing or invalid baseline copy for {norm_rel}")
        if hashlib.sha256(raw).hexdigest() != str(info.get("sha256") or "") or len(raw) != int(info.get("bytes", -1)):
            raise SecurityViolationError(f"Baseline file digest mismatch for {norm_rel}")
        verified_bytes[norm_rel] = raw
    return bman, verified_bytes


def verify_baseline_integrity(task_dir: Path, frozen_contract: dict[str, Any] | None = None) -> dict[str, Any]:
    """Verify baseline manifest digest against frozen_contract and verify every captured baseline file's SHA-256."""
    bman, _ = _load_verified_baseline(task_dir, frozen_contract)
    return bman


def build_frozen_contract(
    task_dir: Path, task_obj: dict[str, Any], state_obj: dict[str, Any], ac_obj: list[dict[str, Any]]
) -> dict[str, Any]:
    bman_p = task_dir / "_baseline" / "manifest.json"
    bman_raw = safe_read_bytes_anchored(bman_p, trusted_root=task_dir, missing_ok=True)
    bman_sha = json.loads(bman_raw.decode("utf-8-sig")).get("manifest_sha256", "") if bman_raw is not None else ""
    contract = {
        "frozen_at": utc_now_iso(),
        "task_id": task_obj["task_id"],
        "logical_task_id": task_obj.get("logical_task_id", ""),
        "original_objective": task_obj.get("original_objective") or task_obj["sanitized_goal"],
        "approved_plan_sha256": state_obj["plan_binding_sha256"],
        "frozen_write_scope": sorted(task_obj.get("write_scope", [])),
        "frozen_non_goals": list(task_obj.get("non_goals", [])),
        "confirmed_risk_boundaries": sorted(task_obj.get("risk_flags", [])),
        "frozen_acceptance_criteria": ac_obj,
        "baseline_manifest_sha256": bman_sha,
    }
    contract["contract_sha256"] = _compute_frozen_contract_sha256(contract)
    write_json(task_dir / "frozen_contract.json", contract)
    state_obj["frozen_contract_sha256"] = contract["contract_sha256"]
    st_p = task_dir / "state.json"
    if st_p.is_file():
        disk_st = read_json(st_p)
        if isinstance(disk_st, dict):
            disk_st["frozen_contract_sha256"] = contract["contract_sha256"]
            write_json(st_p, disk_st)
    return contract


def verify_frozen_contract(
    task_dir: Path, task_obj: dict[str, Any], state_obj: dict[str, Any], ac_obj: list[dict[str, Any]]
) -> tuple[bool, str, dict[str, Any] | None]:
    fc_p = task_dir / "frozen_contract.json"
    try:
        raw_fc = safe_read_bytes_anchored(fc_p, trusted_root=task_dir, missing_ok=True)
    except SecurityViolationError as exc:
        return False, str(exc), None
    if raw_fc is None:
        return False, "Missing frozen_contract.json (plan not approved)", None
    try:
        fc = json.loads(raw_fc.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return False, f"Corrupted frozen_contract.json: {exc}", None
    if not isinstance(fc, dict):
        return False, "Corrupted frozen_contract.json: root must be an object", None
    stored_sha = str(fc.get("contract_sha256") or "")
    computed_sha = _compute_frozen_contract_sha256(fc)
    if not stored_sha or stored_sha != computed_sha:
        return False, "frozen_contract.json contract_sha256 mismatch (tampered contract); REPLAN required", fc
    bound_sha = str(state_obj.get("frozen_contract_sha256") or "")
    if not bound_sha:
        return False, "Missing retained frozen_contract_sha256 approval binding in state; REPLAN required", fc
    if computed_sha != bound_sha:
        return False, "frozen_contract.json digest drifted from retained approval binding; REPLAN required", fc
    if fc.get("task_id") != task_obj.get("task_id") or str(fc.get("logical_task_id") or "") != str(task_obj.get("logical_task_id") or ""):
        return False, "Task identity drifted from frozen_contract.json; REPLAN required", fc
    if fc.get("approved_plan_sha256") != state_obj.get("plan_binding_sha256"):
        return False, "Plan binding drifted from frozen_contract.json; REPLAN required", fc
    if sorted(task_obj.get("write_scope", [])) != fc.get("frozen_write_scope"):
        return False, "write_scope drifted from frozen_contract.json; REPLAN required", fc
    if list(task_obj.get("non_goals", [])) != fc.get("frozen_non_goals"):
        return False, "non_goals drifted from frozen_contract.json; REPLAN required", fc
    if sorted(task_obj.get("risk_flags", [])) != fc.get("confirmed_risk_boundaries"):
        return False, "risk_flags drifted from frozen_contract.json; REPLAN required", fc
    if ac_obj != fc.get("frozen_acceptance_criteria"):
        return False, "acceptance_criteria drifted from frozen_contract.json; REPLAN required", fc
    try:
        _load_verified_baseline(task_dir, fc, expected_contract_sha256=bound_sha)
    except SecurityViolationError as exc:
        return False, str(exc), fc
    return True, "ok", fc


def _split_lf_keepends(text: str) -> list[str]:
    """Split strictly on LF (\\n) so CRLF, bare CR, and UTF-8 BOM remain 100% lossless in diffs."""
    if not text:
        return []
    parts = text.split("\n")
    out = [seg + "\n" for seg in parts[:-1]]
    if parts[-1]:
        out.append(parts[-1])
    return out


def _read_exact_workspace_text(path: Path, ws_root: Path) -> str:
    rel = normalize_rel_path(path.resolve().relative_to(ws_root.resolve()).as_posix())
    if is_hard_forbidden_path(rel):
        raise SecurityViolationError(f"Forbidden path: {rel}")
    raw = safe_read_bytes_anchored(path, trusted_root=ws_root)
    if raw is None:
        raise FileNotFoundError(str(path))
    return raw.decode("utf-8")


def format_unified_diff_lossless(rel: str, old_text: str, new_text: str, n: int = 5) -> str:
    """Lossless unified diff using SequenceMatcher(autojunk=False), LF-only splitting, and explicit EOF markers."""
    old_lines = _split_lf_keepends(old_text)
    new_lines = _split_lf_keepends(new_text)
    matcher = difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False)
    groups = list(matcher.get_grouped_opcodes(n))
    if not groups:
        return ""
    out: list[str] = [f"--- a/{rel}\n", f"+++ b/{rel}\n"]
    for grp in groups:
        first, last = grp[0], grp[-1]
        a1, a2, b1, b2 = first[1], last[2], first[3], last[4]
        a_cnt, b_cnt = a2 - a1, b2 - b1
        a_start = a1 + 1 if a_cnt else a1
        b_start = b1 + 1 if b_cnt else b1
        out.append(f"@@ -{a_start},{a_cnt} +{b_start},{b_cnt} @@\n")
        for tag, i1, i2, j1, j2 in grp:
            if tag == "equal":
                for ln in old_lines[i1:i2]:
                    out.append(" " + ln if ln.endswith("\n") else " " + ln + "\n\\ No newline at end of file\n")
            elif tag in ("replace", "delete"):
                for ln in old_lines[i1:i2]:
                    out.append("-" + ln if ln.endswith("\n") else "-" + ln + "\n\\ No newline at end of file\n")
                if tag == "replace":
                    for ln in new_lines[j1:j2]:
                        out.append("+" + ln if ln.endswith("\n") else "+" + ln + "\n\\ No newline at end of file\n")
            elif tag == "insert":
                for ln in new_lines[j1:j2]:
                    out.append("+" + ln if ln.endswith("\n") else "+" + ln + "\n\\ No newline at end of file\n")
    return "".join(out)


def reconstruct_from_unified_diff(old_text: str, diff_text: str) -> str:
    """Reconstruct exact new_text (preserving BOM, CRLF, bare CR, EOF newline) from old_text + lossless diff."""
    if not diff_text.strip():
        return old_text
    old_lines = _split_lf_keepends(old_text)
    dlines = _split_lf_keepends(diff_text)
    out: list[str] = []
    old_idx = 0
    i = 0
    while i < len(dlines):
        ln = dlines[i]
        m = _HUNK_HDR_RE.match(ln)
        if not m:
            i += 1
            continue
        a_start, a_cnt = int(m.group(1)), int(m.group(2) or "1")
        target_old = a_start - 1 if a_cnt > 0 else a_start
        out.extend(old_lines[old_idx:target_old])
        old_idx = target_old
        i += 1
        last_op = ""
        while i < len(dlines) and not _HUNK_HDR_RE.match(dlines[i]):
            h = dlines[i]
            if h.startswith("\\ No newline"):
                if last_op in (" ", "+") and out and out[-1].endswith("\n"):
                    out[-1] = out[-1][:-1]
            elif h.startswith(" "):
                out.append(old_lines[old_idx])
                old_idx += 1
                last_op = " "
            elif h.startswith("-"):
                old_idx += 1
                last_op = "-"
            elif h.startswith("+"):
                out.append(h[1:])
                last_op = "+"
            i += 1
    out.extend(old_lines[old_idx:])
    return "".join(out)


def _expand_rel_files(task_dir: Path, task_obj: dict[str, Any], *, verified_bman: dict[str, Any] | None = None,
                      security_cfg: Any = None) -> tuple[Path, list[str]]:
    ws_root = Path(task_obj["workspace_root"]).resolve()
    state_obj = read_json(task_dir / "state.json")
    scope = list(task_obj.get("write_scope", [])) + list(state_obj.get("affected_files", []))
    rel_files = collect_outbound_files(ws_root, scope, security_cfg)
    bfiles = (verified_bman or {}).get("files") if verified_bman is not None else None
    if bfiles is None:
        man_p = task_dir / "_baseline" / "manifest.json"
        bfiles = read_json(man_p).get("files") if man_p.is_file() else {}
    for brel, binfo in sorted((bfiles or {}).items()):
        if isinstance(binfo, dict) and binfo.get("exists"):
            nb = normalize_rel_path(brel)
            if nb not in rel_files:
                rel_files.append(nb)
    # Check the complete set before reading any body, computing diffs, or exporting symbols.
    for rel in rel_files:
        require_outbound_path(rel, security_cfg)
    return ws_root, rel_files


def _extract_module_symbols(rel: str, text: str) -> list[str]:
    low = rel.lower()
    if low.endswith(".py"):
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return []
        syms: list[str] = []
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                syms.append(f"class {node.name}")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                args = [a.arg for a in node.args.args[:5]]
                suffix = ", ..." if len(node.args.args) > 5 else ""
                syms.append(f"def {node.name}({', '.join(args)}{suffix})")
            if len(syms) >= 20:
                break
        return syms
    if low.endswith((".md", ".tex", ".rst")):
        return [m.group(0).strip()[:80] for m in _DOC_HEADING_RE.finditer(text)][:12]
    return []


def build_global_architecture_map(
    rel_files: list[str],
    item_records: list[dict[str, Any]],
    *,
    bundle_basis: str,
) -> dict[str, Any]:
    """Build deterministic compact architecture & symbol manifest shared across review shards."""
    manifest: list[dict[str, Any]] = []
    interfaces: list[dict[str, Any]] = []
    for rec in item_records:
        manifest.append({
            "path": rec["rel"],
            "status": rec["status"],
            "sha256_16": rec["sha256_16"],
            "lines": int(rec["lines"]),
            "tokens_est": int(rec["tokens_est"]),
            "shard_id": str(rec.get("shard_id") or "S1"),
        })
        if rec.get("symbols"):
            interfaces.append({"path": rec["rel"], "symbols": list(rec["symbols"])})
    return {
        "total_files": len(rel_files),
        "bundle_basis": bundle_basis,
        "file_manifest": manifest,
        "module_interfaces": interfaces,
    }


def split_oversized_item_lossless(
    rel: str,
    header_tag: str,
    body_text: str,
    *,
    max_tokens: int,
    max_chars: int,
    json_payload: bool = False,
) -> list[tuple[str, str]]:
    """Losslessly split an oversized file or diff on clean code/heading/hunk line boundaries."""
    def wire(s: str) -> str:
        # Measure escaped quotes, backslashes, tabs and line endings. Keep verbatim content in the parts.
        return json.dumps(s, ensure_ascii=False)[1:-1] if json_payload else s
    whole = f"### {header_tag}: {rel}\n{body_text}" if body_text else f"### {header_tag}: {rel}"
    encoded = wire(whole)
    if estimate_packet_tokens(encoded) <= max_tokens and len(encoded) <= max_chars:
        return [(rel, whole)]

    lines = _split_lf_keepends(body_text)
    if not lines:
        return [(rel, whole)]

    parts: list[tuple[int, int, str]] = []
    idx, total = 0, len(lines)
    worst_hdr = f"### {header_tag}_PART {total}/{total}: {rel} [lines {total}-{total} of {total}]\n"
    encoded_hdr = wire(worst_hdr)
    hdr_reserve_tok = estimate_packet_tokens(encoded_hdr) + 2
    hdr_reserve_chr = len(encoded_hdr) + 4
    if hdr_reserve_tok >= max_tokens or hdr_reserve_chr >= max_chars:
        raise PacketBudgetExceededError(
            f"Generated part header for {rel} exceeds lossless shard budget (tok={hdr_reserve_tok}/{max_tokens}, chars={hdr_reserve_chr}/{max_chars})"
        )
    lim_tok = max_tokens - hdr_reserve_tok
    lim_chr = max_chars - hdr_reserve_chr

    while idx < total:
        end = idx
        cur_tok = 0
        cur_chr = 0
        last_boundary = -1
        while end < total:
            ln = lines[end]
            encoded_line = wire(ln)
            ltok = estimate_packet_tokens(encoded_line)
            lchr = len(encoded_line)
            if ltok > lim_tok or lchr > lim_chr:
                raise PacketBudgetExceededError(
                    f"Indivisible line {end + 1} in {rel} exceeds lossless shard budget (tok={ltok}/{lim_tok}, chars={lchr}/{lim_chr})"
                )
            if end > idx and (cur_tok + ltok > lim_tok or cur_chr + lchr > lim_chr):
                break
            if end > idx and _SPLIT_BOUNDARY_RE.match(ln):
                last_boundary = end
            cur_tok += ltok
            cur_chr += lchr
            end += 1
        if end < total and last_boundary > idx + max(1, (end - idx) // 3):
            end = last_boundary
        if end == idx:
            end = idx + 1
        parts.append((idx + 1, end, "".join(lines[idx:end])))
        idx = end

    count = len(parts)
    out: list[tuple[str, str]] = []
    for p_idx, (s_ln, e_ln, chunk) in enumerate(parts, start=1):
        formatted = f"### {header_tag}_PART {p_idx}/{count}: {rel} [lines {s_ln}-{e_ln} of {total}]\n{chunk}"
        encoded = wire(formatted)
        if estimate_packet_tokens(encoded) > max_tokens or len(encoded) > max_chars:
            raise PacketBudgetExceededError(
                f"Split part {p_idx}/{count} of {rel} exceeds lossless shard budget"
            )
        out.append((rel, formatted))
    return out


def _read_optional_task_json_anchored(task_dir: Path, filename: str) -> dict[str, Any] | None:
    raw = safe_read_bytes_anchored(task_dir / filename, trusted_root=task_dir, missing_ok=True)
    if raw is None:
        return None
    try:
        obj = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SecurityViolationError(f"Corrupted {filename}: {exc}") from exc
    if not isinstance(obj, dict):
        raise SecurityViolationError(f"Corrupted {filename}: root must be an object")
    return obj


def build_smart_deliverable_bundle(
    task_dir: Path,
    task_obj: dict[str, Any],
    *,
    measure_fn: Any,
    budget_cfg: BudgetConfig | None = None,
    security_cfg: Any = None,
) -> tuple[list[str], str, str, int]:
    """Legacy-compatible single-packet full -> lossless diff bundle builder."""
    lim = _budget_dict(budget_cfg)
    full_thresh = int(lim["full_threshold_chars"])
    hard_max = int(lim["max_packet_chars"])
    fc_obj = _read_optional_task_json_anchored(task_dir, "frozen_contract.json")
    st_obj = _read_optional_task_json_anchored(task_dir, "state.json")
    exp_csha = str((st_obj or {}).get("frozen_contract_sha256") or "")
    bman, verified_baseline_bytes = _load_verified_baseline(task_dir, fc_obj, expected_contract_sha256=exp_csha)
    ws_root, rel_files = _expand_rel_files(task_dir, task_obj, verified_bman=bman, security_cfg=security_cfg)

    full_chunks = []
    for rel in rel_files:
        p = ws_root / rel
        if p.is_file():
            full_chunks.append(f"### FILE: {rel}\n{_read_exact_workspace_text(p, ws_root)}")
        else:
            full_chunks.append(f"### ABSENT: {rel}")
    full_bundle = "\n\n".join(full_chunks) if full_chunks else "(No workspace files in write_scope)"
    full_pkt, full_len = measure_fn(rel_files, full_bundle)
    if full_len <= full_thresh:
        safe_outbound_text(full_pkt, label="final_review_packet", max_chars=hard_max, security_cfg=security_cfg)
        return rel_files, full_bundle, "full", full_len

    diff_chunks = []
    for rel in rel_files:
        p = ws_root / rel
        binfo = bman.get("files", {}).get(rel)
        if binfo and binfo.get("exists"):
            if rel not in verified_baseline_bytes:
                raise SecurityViolationError(f"Missing verified baseline bytes for {rel}")
            old_t = verified_baseline_bytes[rel].decode("utf-8")
            if not p.is_file():
                diff_chunks.append(f"### DELETED: {rel}")
            else:
                new_t = _read_exact_workspace_text(p, ws_root)
                if new_t == old_t:
                    diff_chunks.append(f"### UNCHANGED: {rel}")
                else:
                    diff_chunks.append(f"### DIFF: {rel}\n{format_unified_diff_lossless(rel, old_t, new_t)}")
        elif p.is_file():
            diff_chunks.append(f"### NEW: {rel}\n{_read_exact_workspace_text(p, ws_root)}")
        else:
            diff_chunks.append(f"### ABSENT: {rel}")
    diff_bundle = "\n\n".join(diff_chunks) if diff_chunks else "(No workspace files in write_scope)"
    diff_pkt, diff_len = measure_fn(rel_files, diff_bundle)
    if diff_len > hard_max:
        raise PacketBudgetExceededError(
            f"Lossless diff packet exceeds max_packet_chars ({diff_len} > {hard_max}, full={full_len}); refusing silent truncation"
        )
    safe_outbound_text(diff_pkt, label="final_review_packet", max_chars=hard_max, security_cfg=security_cfg)
    return rel_files, diff_bundle, "diff", diff_len


def build_final_deliverable_plan(
    task_dir: Path,
    task_obj: dict[str, Any],
    *,
    build_packet_fn: Callable[[list[str], str, dict[str, Any] | None, dict[str, Any] | None], str],
    profile: ProfileConfig | None = None,
    budget_cfg: BudgetConfig | None = None,
    security_cfg: Any = None,
) -> dict[str, Any]:
    """Build final review deliverable plan: single full -> single lossless diff -> two-tier hierarchical lossless shards."""
    eff = compute_effective_token_budget(profile, str(task_obj.get("task_type") or "code"), budget_cfg=budget_cfg)
    fc_obj = _read_optional_task_json_anchored(task_dir, "frozen_contract.json")
    st_obj = _read_optional_task_json_anchored(task_dir, "state.json")
    exp_csha = str((st_obj or {}).get("frozen_contract_sha256") or "")
    bman, verified_baseline_bytes = _load_verified_baseline(task_dir, fc_obj, expected_contract_sha256=exp_csha)
    ws_root, rel_files = _expand_rel_files(task_dir, task_obj, verified_bman=bman, security_cfg=security_cfg)

    full_records: list[dict[str, Any]] = []
    full_chunks: list[str] = []
    for rel in rel_files:
        p = ws_root / rel
        if p.is_file():
            txt = _read_exact_workspace_text(p, ws_root)
            chunk = f"### FILE: {rel}\n{txt}"
            full_chunks.append(chunk)
            full_records.append({
                "rel": rel, "status": "FILE", "body": txt, "chunk": chunk,
                "sha256_16": sha256_text(txt)[:16], "lines": txt.count("\n") + (1 if txt else 0),
                "tokens_est": estimate_packet_tokens(chunk), "symbols": _extract_module_symbols(rel, txt),
            })
        else:
            chunk = f"### ABSENT: {rel}"
            full_chunks.append(chunk)
            full_records.append({
                "rel": rel, "status": "ABSENT", "body": "", "chunk": chunk,
                "sha256_16": "", "lines": 0, "tokens_est": estimate_packet_tokens(chunk), "symbols": [],
            })

    full_bundle = "\n\n".join(full_chunks) if full_chunks else "(No workspace files in write_scope)"
    full_pkt = build_packet_fn(rel_files, full_bundle, None, None)
    full_chars = len(full_pkt)
    full_toks = estimate_packet_tokens(full_pkt)
    if full_toks <= eff["sweet_spot_tokens"] and full_chars <= min(eff["full_threshold_chars"], eff["max_packet_chars"]):
        safe_outbound_text(full_pkt, label="final_review_packet", max_chars=eff["max_packet_chars"], security_cfg=security_cfg)
        return {
            "bundle_mode": "full",
            "rel_files": rel_files,
            "full_bundle_text": full_bundle,
            "global_architecture_map": None,
            "effective_budget": eff,
            "shards": [{
                "shard_id": "S1", "shard_index": 1, "total_shards": 1,
                "files": rel_files, "bundle": full_bundle, "packet": full_pkt,
                "chars": full_chars, "tokens_est": full_toks,
            }],
        }

    diff_records: list[dict[str, Any]] = []
    diff_chunks: list[str] = []
    has_baseline_diff = False
    for rec in full_records:
        rel = rec["rel"]
        p = ws_root / rel
        binfo = bman.get("files", {}).get(rel)
        if binfo and binfo.get("exists"):
            has_baseline_diff = True
            if rel not in verified_baseline_bytes:
                raise SecurityViolationError(f"Missing verified baseline bytes for {rel}")
            old_t = verified_baseline_bytes[rel].decode("utf-8")
            if not p.is_file():
                d_chunk, status, d_body = f"### DELETED: {rel}", "DELETED", ""
            elif rec["body"] == old_t:
                d_chunk, status, d_body = f"### UNCHANGED: {rel}", "UNCHANGED", ""
            else:
                d_body = format_unified_diff_lossless(rel, old_t, rec["body"], n=30)
                d_chunk, status = f"### DIFF: {rel}\n{d_body}", "DIFF"
        elif p.is_file():
            d_body = rec["body"]
            d_chunk, status = f"### NEW: {rel}\n{d_body}", "NEW"
        else:
            d_chunk, status, d_body = f"### ABSENT: {rel}", "ABSENT", ""
        diff_chunks.append(d_chunk)
        diff_records.append({
            **rec,
            "status": status,
            "body": d_body,
            "chunk": d_chunk,
            "tokens_est": estimate_packet_tokens(d_chunk),
        })

    diff_bundle = "\n\n".join(diff_chunks) if diff_chunks else "(No workspace files in write_scope)"
    diff_pkt = build_packet_fn(rel_files, diff_bundle, None, None)
    diff_chars = len(diff_pkt)
    diff_toks = estimate_packet_tokens(diff_pkt)
    if diff_toks <= eff["hard_max_shard_tokens"] and diff_chars <= eff["max_packet_chars"]:
        safe_outbound_text(diff_pkt, label="final_review_packet", max_chars=eff["max_packet_chars"], security_cfg=security_cfg)
        return {
            "bundle_mode": "diff",
            "rel_files": rel_files,
            "full_bundle_text": diff_bundle,
            "global_architecture_map": None,
            "effective_budget": eff,
            "shards": [{
                "shard_id": "S1", "shard_index": 1, "total_shards": 1,
                "files": rel_files, "bundle": diff_bundle, "packet": diff_pkt,
                "chars": diff_chars, "tokens_est": diff_toks,
            }],
        }

    # Automatic Two-Tier Hierarchical Sharded Mode (100% lossless verbatim segments + global architecture map)
    arch_map = build_global_architecture_map(rel_files, diff_records, bundle_basis=("diff" if has_baseline_diff else "full"))
    dummy_sinfo = {
        "shard_index": 1, "total_shards": 2, "shard_id": "S1",
        "shard_files": rel_files[:1], "full_task_scope": rel_files, "shard_tokens_est": 0,
    }
    env_pkt = build_packet_fn(rel_files[:1], "X", dummy_sinfo, arch_map)
    env_toks = estimate_packet_tokens(env_pkt) + 120
    env_chars = len(env_pkt) + 600
    avail_hard_tok = max(300, eff["hard_max_shard_tokens"] - env_toks)
    raw_sweet_tok = eff["sweet_spot_tokens"] - env_toks
    min_code_band = max(400, int(eff["sweet_spot_tokens"] * 0.55))
    avail_sweet_tok = raw_sweet_tok if raw_sweet_tok >= min_code_band else min(avail_hard_tok, min_code_band)
    avail_chars = max(500, eff["max_packet_chars"] - env_chars)
    seg_tok_cap = min(avail_sweet_tok, avail_hard_tok)

    expanded_segs: list[tuple[str, str]] = []
    for rec in diff_records:
        if rec["status"] in ("NEW", "DIFF", "FILE") and rec["body"]:
            expanded_segs.extend(
                split_oversized_item_lossless(
                    rec["rel"], rec["status"], rec["body"],
                    max_tokens=seg_tok_cap, max_chars=avail_chars, json_payload=True,
                )
            )
        else:
            expanded_segs.append((rec["rel"], rec["chunk"]))

    bins: list[list[tuple[str, str]]] = []
    cur_bin: list[tuple[str, str]] = []
    cur_tok, cur_chr = 0, 0
    for rel, seg_text in expanded_segs:
        encoded = json.dumps(seg_text, ensure_ascii=False)[1:-1]
        st = estimate_packet_tokens(encoded)
        sc = len(encoded) + 4
        if cur_bin and (cur_tok + st > avail_sweet_tok or cur_chr + sc > avail_chars):
            bins.append(cur_bin)
            cur_bin, cur_tok, cur_chr = [], 0, 0
        cur_bin.append((rel, seg_text))
        cur_tok += st
        cur_chr += sc
    if cur_bin:
        bins.append(cur_bin)

    if len(bins) > eff["max_shards_per_round"]:
        raise PacketBudgetExceededError(
            f"Task requires {len(bins)} lossless shards, exceeding max_shards_per_round={eff['max_shards_per_round']}"
        )

    file_to_shards: dict[str, list[str]] = {}
    for idx, b in enumerate(bins, start=1):
        sid = f"S{idx}"
        for rel, _ in b:
            lst = file_to_shards.setdefault(rel, [])
            if sid not in lst:
                lst.append(sid)
    for m_entry in arch_map["file_manifest"]:
        m_entry["shard_id"] = ",".join(file_to_shards.get(m_entry["path"], ["S1"]))

    total_shards = len(bins)
    built_shards: list[dict[str, Any]] = []
    for idx, b in enumerate(bins, start=1):
        sid = f"S{idx}"
        s_files = list(dict.fromkeys(rel for rel, _ in b))
        s_bundle = "\n\n".join(seg for _, seg in b) if b else "(No workspace files in shard)"
        s_info = {
            "shard_index": idx,
            "total_shards": total_shards,
            "shard_id": sid,
            "shard_files": s_files,
            "full_task_scope": rel_files,
            "shard_tokens_est": estimate_packet_tokens(s_bundle),
        }
        s_pkt = build_packet_fn(s_files, s_bundle, s_info, arch_map)
        s_chars = len(s_pkt)
        s_toks = estimate_packet_tokens(s_pkt)
        s_info["shard_tokens_est"] = s_toks
        s_pkt = build_packet_fn(s_files, s_bundle, s_info, arch_map)
        s_chars = len(s_pkt)
        s_toks = estimate_packet_tokens(s_pkt)
        if s_chars > eff["max_packet_chars"]:
            raise PacketBudgetExceededError(
                f"Shard {sid} exceeds max_packet_chars ({s_chars} > {eff['max_packet_chars']})"
            )
        if s_toks > eff["hard_max_shard_tokens"]:
            raise PacketBudgetExceededError(
                f"Shard {sid} exceeds hard_max_shard_tokens ({s_toks} > {eff['hard_max_shard_tokens']})"
            )
        safe_outbound_text(s_pkt, label=f"final_review_packet_{sid}", max_chars=eff["max_packet_chars"], security_cfg=security_cfg)
        built_shards.append({
            "shard_id": sid,
            "shard_index": idx,
            "total_shards": total_shards,
            "files": s_files,
            "bundle": s_bundle,
            "packet": s_pkt,
            "chars": s_chars,
            "tokens_est": s_toks,
        })

    return {
        "bundle_mode": "sharded",
        "rel_files": rel_files,
        "full_bundle_text": diff_bundle,
        "global_architecture_map": arch_map,
        "effective_budget": eff,
        "shards": built_shards,
    }


def aggregate_shard_verdicts(
    shard_results: list[tuple[dict[str, Any], dict[str, Any]]],
    *,
    stage: str,
    round_num: int,
    prior_open_issues: dict[str, dict[str, Any]] | None = None,
    current_bundle: str = "",
    response_md: str = "",
    dispute_decisions: list[dict[str, Any]] | None = None,
    confirmed_p0_valid: set[str] | None = None,
    version_changed: bool = True,
    expected_shards: list[dict[str, Any]] | None = None,
    protocol_version: str = LEGACY_PROTOCOL,
    version_sha256: str = "",
) -> dict[str, Any]:
    """Deterministically merge 1..k stateless shard verdicts and enforce 100% shard + reviewed_files coverage."""
    if not shard_results:
        raise ValueError("aggregate_shard_verdicts requires a non-empty shard_results list")

    def _valid_pos_int(val: Any) -> int | None:
        if isinstance(val, bool) or not isinstance(val, int) or val < 1:
            return None
        return val

    seen_sids: set[str] = set()
    seen_indices: list[int] = []
    has_any_index = False
    missing_any_index = False
    declared_totals: list[int] = []
    has_any_total = False
    missing_any_total = False
    supplied_manifest: list[tuple[str, int | None, int | None, tuple[str, ...]]] = []

    for smeta, rv in shard_results:
        if not isinstance(smeta, dict) or not isinstance(rv, dict):
            raise ValueError("Each shard result must be a (metadata_dict, verdict_dict) pair")
        sid = str(smeta.get("shard_id") or "").strip()
        if not sid:
            raise ValueError("Every shard metadata entry must provide a non-empty shard_id")
        if sid in seen_sids:
            raise ValueError(f"Duplicate shard_id in shard_results: {sid}")
        seen_sids.add(sid)

        raw_tot = smeta.get("total_shards")
        tot_val: int | None = None
        if raw_tot is not None:
            has_any_total = True
            tot_val = _valid_pos_int(raw_tot)
            if tot_val is None:
                raise ValueError(f"Invalid total_shards for {sid}: {raw_tot!r}")
            declared_totals.append(tot_val)
        else:
            missing_any_total = True

        raw_idx = smeta.get("shard_index")
        idx_val: int | None = None
        if raw_idx is not None:
            has_any_index = True
            idx_val = _valid_pos_int(raw_idx)
            if idx_val is None:
                raise ValueError(f"Invalid shard_index for {sid}: {raw_idx!r}")
            seen_indices.append(idx_val)
        else:
            missing_any_index = True

        norm_files = tuple(sorted(normalize_rel_path(f) for f in (smeta.get("files") or []) if str(f).strip()))
        supplied_manifest.append((sid, idx_val, tot_val, norm_files))

    if has_any_total and missing_any_total:
        raise ValueError("Inconsistent total_shards metadata across shard_results")
    if has_any_total:
        if len(set(declared_totals)) != 1:
            raise ValueError(f"Inconsistent total_shards values across shard_results: {sorted(set(declared_totals))}")
        expected_total = declared_totals[0]
        if len(shard_results) != expected_total:
            raise ValueError(f"Incomplete shard_results: received {len(shard_results)} of {expected_total} expected shards")
    else:
        expected_total = len(shard_results)

    if has_any_index and missing_any_index:
        raise ValueError("Inconsistent shard_index metadata across shard_results")
    if has_any_index:
        if len(set(seen_indices)) != len(seen_indices) or set(seen_indices) != set(range(1, expected_total + 1)):
            raise ValueError(f"Shard indices {seen_indices} do not match complete unique range 1..{expected_total}")
    elif all(re.fullmatch(r"S(\d+)", sid) for sid in seen_sids):
        sid_nums = [int(sid[1:]) for sid in seen_sids]
        if set(sid_nums) != set(range(1, expected_total + 1)):
            raise ValueError(f"Shard IDs {sorted(seen_sids)} do not match complete range S1..S{expected_total}")

    if expected_shards is not None:
        if not expected_shards:
            raise ValueError("expected_shards must be non-empty when supplied")
        exp_total = len(expected_shards)
        if len(shard_results) != exp_total:
            raise ValueError(f"Shard count mismatch against planned manifest: got {len(shard_results)}, expected {exp_total}")
        exp_set: set[tuple[str, int, int, tuple[str, ...]]] = set()
        for es in expected_shards:
            es_sid = str(es.get("shard_id") or "").strip()
            es_idx = _valid_pos_int(es.get("shard_index"))
            es_tot = _valid_pos_int(es.get("total_shards"))
            if not es_sid or es_idx is None or es_tot != exp_total:
                raise ValueError(f"Malformed expected_shards entry: {es!r}")
            es_files = tuple(sorted(normalize_rel_path(f) for f in (es.get("files") or []) if str(f).strip()))
            exp_set.add((es_sid, es_idx, es_tot, es_files))
        sup_set = {(sid, idx if idx is not None else -1, tot if tot is not None else -1, files) for sid, idx, tot, files in supplied_manifest}
        if sup_set != exp_set:
            raise ValueError("Supplied shard_results do not match planned expected_shards manifest")

    known_open_ids = set((prior_open_issues or {}).keys())
    all_blockers: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []
    all_missing: list[str] = []
    all_checks: list[str] = []
    all_p0_conf: dict[str, dict[str, Any]] = {}
    all_reviewed: dict[str, dict[str, str]] = {}
    seen_issue_ids: set[str] = set()
    summaries: list[str] = []
    any_blocked = False
    any_revise = False
    multi = len(shard_results) > 1

    def _dedup_issue(item: dict[str, Any], sid: str) -> dict[str, Any]:
        c = dict(item)
        base_id = str(c.get("id") or "").strip()
        if base_id in seen_issue_ids:
            if base_id in known_open_ids:
                return c
            cand = f"{sid}-{base_id}"
            suffix = 2
            while cand in seen_issue_ids or cand in known_open_ids:
                cand = f"{sid}-{base_id}-{suffix}"
                suffix += 1
            c["id"] = cand
            seen_issue_ids.add(cand)
            return c
        seen_issue_ids.add(base_id)
        return c

    def _merge_or_append_issue(target_list: list[dict[str, Any]], peer_list: list[dict[str, Any]], issue: dict[str, Any]) -> None:
        iid = str(issue.get("id") or "")
        for existing in target_list:
            if existing.get("id") == iid:
                p_old, _ = effective_issue_priority(existing)
                p_new, _ = effective_issue_priority(issue)
                if PRIORITY_RANK.get(p_new, 3) < PRIORITY_RANK.get(p_old, 3):
                    existing["priority"] = p_new
                    existing["severity"] = "critical" if p_new == "P0" else issue.get("severity", existing.get("severity", "high"))
                new_ev = str(issue.get("evidence") or "").strip()
                if new_ev and new_ev not in str(existing.get("evidence") or ""):
                    existing["evidence"] = f"{existing['evidence']} | {new_ev}" if existing.get("evidence") else new_ev
                return
        for idx_p, peer in enumerate(peer_list):
            if peer.get("id") == iid:
                p_old, _ = effective_issue_priority(peer)
                p_new, _ = effective_issue_priority(issue)
                if PRIORITY_RANK.get(p_new, 3) < PRIORITY_RANK.get(p_old, 3):
                    merged_item = dict(issue)
                    merged_item["priority"] = p_new
                    old_ev = str(peer.get("evidence") or "").strip()
                    if old_ev and old_ev not in str(merged_item.get("evidence") or ""):
                        merged_item["evidence"] = f"{old_ev} | {merged_item['evidence']}" if merged_item.get("evidence") else old_ev
                    peer_list.pop(idx_p)
                    target_list.append(merged_item)
                else:
                    new_ev = str(issue.get("evidence") or "").strip()
                    if new_ev and new_ev not in str(peer.get("evidence") or ""):
                        peer["evidence"] = f"{peer['evidence']} | {new_ev}" if peer.get("evidence") else new_ev
                return
        target_list.append(issue)

    for smeta, rv in shard_results:
        sid = str(smeta.get("shard_id") or "S1")
        v = str(rv.get("verdict") or "BLOCKED")
        if v == "BLOCKED":
            any_blocked = True
        elif v == "REVISE":
            any_revise = True
        s_txt = str(rv.get("summary") or "").strip()
        if s_txt:
            summaries.append(f"[{sid}] {s_txt}" if multi else s_txt)

        for rf in rv.get("reviewed_files") or []:
            if isinstance(rf, dict) and str(rf.get("path") or "").strip():
                raw_p = str(rf["path"]).strip()
                try:
                    norm_p = normalize_rel_path(raw_p)
                except SecurityViolationError:
                    norm_p = raw_p
                note_txt = str(rf.get("note") or "").strip()
                tagged_note = f"[{sid}] {note_txt}" if (multi and note_txt) else note_txt
                if norm_p in all_reviewed:
                    prev_note = all_reviewed[norm_p]["note"]
                    if tagged_note and tagged_note not in prev_note:
                        all_reviewed[norm_p]["note"] = f"{prev_note} | {tagged_note}" if prev_note else tagged_note
                else:
                    all_reviewed[norm_p] = {
                        "path": norm_p,
                        "status": str(rf.get("status") or "checked"),
                        "note": tagged_note,
                    }

        if stage == "final" or protocol_version == STRUCTURED_PROTOCOL:
            expected_files = [normalize_rel_path(f) for f in (smeta.get("files") or []) if str(f).strip()]
            checked_in_shard = set()
            for rf in rv.get("reviewed_files") or []:
                raw_rf_path = str(rf.get("path") or "").strip() if isinstance(rf, dict) else ""
                if raw_rf_path and str(rf.get("status") or "") == "checked" and len(str(rf.get("note") or "").strip()) >= 3:
                    try:
                        checked_in_shard.add(normalize_rel_path(raw_rf_path))
                    except SecurityViolationError:
                        pass
            missing_cov = [f for f in expected_files if f not in checked_in_shard]
            if missing_cov:
                any_revise = True
                cov_id = f"MISSING-FILE-AUDIT-{sid}" if multi else "MISSING-FILE-AUDIT"
                _merge_or_append_issue(all_blockers, all_findings, _dedup_issue({
                    "id": cov_id,
                    "priority": "P1",
                    "severity": "high",
                    "requirement_ref": f"Protocol-{protocol_version}-Coverage",
                    "evidence": f"Reviewer omitted mandatory reviewed_files check-off for: {', '.join(missing_cov)}",
                    "impact": "Unchecked files inside the review packet risk middle-of-context blind spots.",
                    "suggestion": "Inspect every file listed in MANDATORY_CLOSING_CHECKLIST and record a specific note in reviewed_files.",
                    "required_check": "All scoped files checked off in reviewed_files",
                }, sid))

        for blk in rv.get("blockers") or []:
            _merge_or_append_issue(all_blockers, all_findings, _dedup_issue(blk, sid))
        for fnd in rv.get("findings") or []:
            _merge_or_append_issue(all_findings, all_blockers, _dedup_issue(fnd, sid))
        for me in rv.get("missing_evidence") or []:
            if isinstance(me, str) and me not in all_missing:
                all_missing.append(me)
        for rc in rv.get("required_checks") or []:
            if isinstance(rc, str) and rc not in all_checks:
                all_checks.append(rc)
        for p0c in rv.get("confirmed_p0") or []:
            if isinstance(p0c, dict) and p0c.get("id"):
                all_p0_conf[str(p0c["id"])] = dict(p0c)

    agg_verdict = "BLOCKED" if any_blocked else ("REVISE" if (any_revise or all_blockers) else "PASS")
    merged = {
        "verdict": agg_verdict,
        "summary": " | ".join(summaries) or f"Aggregated {len(shard_results)} review shard(s)",
        "blockers": all_blockers,
        "findings": all_findings,
        "missing_evidence": all_missing,
        "required_checks": all_checks,
        "confirmed_p0": list(all_p0_conf.values()) if agg_verdict == "PASS" else [],
        "reviewed_files": list(all_reviewed.values()),
    }
    p1_sources = None
    if protocol_version == STRUCTURED_PROTOCOL:
        p1_sources = [(meta["shard_id"], result.get("p1_resolutions")) for meta, result in shard_results]
    else:
        require(all("p1_resolutions" not in rv for _, rv in shard_results), "Unexpected structured P1 evidence")
    norm = classify_and_normalize_verdict(
        merged,
        stage=stage,
        round_num=round_num,
        prior_open_issues=prior_open_issues,
        current_bundle=current_bundle,
        response_md=response_md,
        dispute_decisions=dispute_decisions,
        confirmed_p0_valid=confirmed_p0_valid,
        version_changed=version_changed,
        protocol_version=protocol_version,
        version_sha256=version_sha256,
        p1_sources=p1_sources,
    )
    norm["shard_count"] = len(shard_results)
    return norm


def estimate_final_packet_budget(
    task_dir: Path,
    task_obj: dict[str, Any],
    *,
    plan_md: str,
    ac_obj: list[dict[str, Any]],
    profile: ProfileConfig | None = None,
    budget_cfg: BudgetConfig | None = None,
    estimated_diff_chars: int = 0,
    planned_new_chars: int = 0,
    security_cfg: Any = None,
) -> dict[str, Any]:
    eff = compute_effective_token_budget(profile, str(task_obj.get("task_type") or "code"), budget_cfg=budget_cfg)
    overhead = 3500 + len(plan_md) + len(canonical_json(ac_obj)) + 2500
    overhead_tokens = estimate_packet_tokens(plan_md) + estimate_packet_tokens(canonical_json(ac_obj)) + 1600
    ws_root = Path(task_obj["workspace_root"]).resolve()
    existing_chars = existing_tokens = 0
    for rel in collect_outbound_files(ws_root, task_obj.get("write_scope", []), security_cfg):
        if (ws_root / rel).is_file():
            text = safe_read_text(ws_root / rel, ws_root)
            existing_chars += len(text)
            existing_tokens += estimate_packet_tokens(text)
    proj_full = overhead + int((existing_chars + max(0, planned_new_chars)) * 1.1)
    proj_diff = overhead + int((max(0, estimated_diff_chars) + max(0, planned_new_chars)) * 1.1)
    proj_full_tok = overhead_tokens + existing_tokens + int(math.ceil(max(0, planned_new_chars) / 3.4))
    proj_diff_tok = overhead_tokens + int(math.ceil((max(0, estimated_diff_chars) + max(0, planned_new_chars)) / 3.4))

    if proj_full <= eff["full_threshold_chars"] and proj_full_tok <= eff["sweet_spot_tokens"]:
        mode, proj_total, proj_tok, est_shards, fits = "full", proj_full, proj_full_tok, 1, True
    elif proj_diff <= eff["max_packet_chars"] and proj_diff_tok <= eff["hard_max_shard_tokens"]:
        mode, proj_total, proj_tok, est_shards, fits = "diff", proj_diff, proj_diff_tok, 1, True
    else:
        avail_tok = eff["sweet_spot_tokens"] - overhead_tokens
        avail_chr = eff["max_packet_chars"] - overhead
        if avail_tok <= 0 or avail_chr <= 0 or overhead_tokens >= eff["hard_max_shard_tokens"] or overhead >= eff["max_packet_chars"]:
            mode, proj_total, proj_tok, est_shards, fits = "sharded", proj_diff, proj_diff_tok, eff["max_shards_per_round"] + 1, False
        else:
            est_by_tok = int(math.ceil(max(1, proj_diff_tok - overhead_tokens) / avail_tok))
            est_by_chr = int(math.ceil(max(1, proj_diff - overhead) / avail_chr))
            est_shards = max(2, est_by_tok, est_by_chr)
            mode, proj_total, proj_tok = "sharded", proj_diff, proj_diff_tok
            fits = est_shards <= eff["max_shards_per_round"]
    return {
        "fits": fits,
        "mode": mode,
        "known_overhead_chars": overhead,
        "projected_full_chars": proj_full,
        "projected_total_chars": proj_total,
        "projected_full_tokens": proj_full_tok,
        "projected_total_tokens": proj_tok,
        "sweet_spot_tokens": eff["sweet_spot_tokens"],
        "hard_max_shard_tokens": eff["hard_max_shard_tokens"],
        "estimated_shards": est_shards,
        "full_threshold_chars": eff["full_threshold_chars"],
        "hard_limit_chars": eff["max_packet_chars"],
        "remaining_chars": eff["max_packet_chars"] - proj_total,
    }
