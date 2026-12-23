"""High-level DualGate orchestrator coordinating profiles, backends, DAG leases, and sign-off."""
from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import time
from typing import Any, Callable

from .adapters import get_adapter
from .admission import Admission, admitted
from .extensions import DomainPolicy, check_material, describe, require_policy
from .backends import ReviewerBackend, get_backend
from .config import DualGateConfig, ProfileConfig, active_profile_config, load_config, recipient_id
from .contracts import evaluate_acceptance_gate, format_acceptance_markdown, normalize_acceptance_criteria, require_formal_validation
from .governance import (
    aggregate_shard_verdicts,
    build_final_deliverable_plan,
    build_frozen_contract,
    capture_initial_baseline,
    check_review_slot,
    classify_and_normalize_verdict,
    collect_outbound_files,
    estimate_final_packet_budget,
    get_logical_task,
    load_logical_registry,
    record_arbitration as _record_arbitration,
    record_material_progress,
    reserve_review_slot,
    resolve_or_create_logical_task,
    resolve_task_logical_id,
    settle_review_slot,
    verify_frozen_contract,
)
from .policy import (
    STAGE_OUTBOUND_PURPOSES,
    SecurityViolationError,
    atomic_write,
    canonical_json,
    normalize_rel_path,
    path_matches_scope,
    require,
    safe_mkdir_anchored,
    safe_outbound_text,
    safe_read_bytes_anchored,
    sanitize_minimal_outbound_payload,
    sha256_text,
    validate_outbound_grant,
    verify_trusted_workspace_root,
)
from .report import format_progress_board, format_recovery_report, task_guidance
from .review_protocol import STRUCTURED_PROTOCOL, task_protocol, validate_protocol
from .reviewer import (
    REVIEW_INSTRUCTIONS,
    SHARD_BOUNDARY_MARKER,
    ReviewNotSentError,
    ReviewerExecutionError,
    SandboxEnvironmentError,
    assemble_sandwich_packet,
    build_final_review_packet,
    build_plan_review_packet,
    extract_packet_payloads,
    p0_confirmations,
    parse_review_verdict,
    require_complete_plan,
)
from .review_commit import digest, require_committed, usage
from .router import route_prompt
from .scheduler import (
    MAX_LOGICAL_REWORKS,
    StaleEpochError,
    acquire_final_review_guard,
    acquire_lease,
    complete_node,
    dispatch_node,
    init_schedule as _init_schedule,
    list_active_leases,
    load_schedule_if_exists,
    read_outbound_auth_grants,
    reconcile_schedule as _reconcile_schedule,
    release_final_review_guard,
    release_lease,
    rework_node as _rework_node,
    verify_active_lease,
    verify_node as _verify_node,
    write_outbound_auth_grant,
)
from .state import (
    append_audit,
    bind_conversation_task,
    compute_effective_state,
    default_runs_dir,
    ensure_runs_root,
    file_lock,
    generate_task_id,
    init_task_files,
    list_tasks,
    load_sessions,
    read_json,
    read_text_if_exists,
    save_sessions,
    task_dir_for,
    utc_now_iso,
    write_json,
)
from .validation import _parse_direct_test_runner, domain_review_evidence, run_validation_suite

SCHEMA_PATH = Path(__file__).resolve().parent / "schemas" / "review_verdict.schema.json"
STRUCTURED_SCHEMA_PATH = SCHEMA_PATH.with_name("review_verdict_2_3.schema.json")


def resolve_runs_dir(workspace: Path, cfg: DualGateConfig, override: Path | str | None = None) -> Path:
    return Path(override or cfg.runs_dir or default_runs_dir(workspace)).resolve()


def _pid_alive(pid: int) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    if pid == os.getpid():
        return True
    if os.name == "nt":
        import ctypes
        k32 = ctypes.windll.kernel32
        h = k32.OpenProcess(0x1000, False, int(pid))
        if not h:
            return k32.GetLastError() == 5
        try:
            code = ctypes.c_uint32(0)
            return bool(k32.GetExitCodeProcess(h, ctypes.byref(code))) and code.value == 259
        finally:
            k32.CloseHandle(h)
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


class Orchestrator:
    def __init__(
        self,
        *,
        workspace_root: Path | str | None = None,
        runs_dir: Path | str | None = None,
        profile_name: str | None = None,
        backend: ReviewerBackend | None = None,
        reviewer_fn: Callable[..., dict[str, Any]] | None = None,
        clock_fn: Callable[[], float] | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        strict_outbound_auth: bool = True,
        domain_policy: DomainPolicy | None = None,
        trusted_config: DualGateConfig | None = None,
    ) -> None:
        self.domain_policy = domain_policy
        self.workspace_root = Path(workspace_root).resolve() if workspace_root is not None else Path.cwd().resolve()
        self.config: DualGateConfig = trusted_config or load_config(self.workspace_root)
        self.profile: ProfileConfig = active_profile_config(self.config, profile_name)
        eff_runs = resolve_runs_dir(self.workspace_root, self.config, runs_dir)
        self.runs_dir = ensure_runs_root(eff_runs)
        self.admission = Admission(self.runs_dir)
        self._custom_reviewer_fn = reviewer_fn
        self._backend = backend
        self.clock_fn = clock_fn or time.time
        self.sleep_fn = sleep_fn
        if not strict_outbound_auth and (reviewer_fn is None or backend is not None):
            raise SecurityViolationError("Strict 6-field outbound authorization cannot be disabled on live backends")
        self.strict_outbound_auth = strict_outbound_auth

    def _task_lock(self, task_id: str) -> Path:
        directory = task_dir_for(task_id, self.runs_dir)
        require(read_json(directory / "state.json")["phase"] not in ("SUPERSEDED", "RETIRED"),
                "Historical task is closed")
        return directory / ".lock"

    def _profile_for_task(self, task_obj: dict[str, Any]) -> ProfileConfig:
        pname = str(task_obj.get("profile_name") or "").strip()
        prof = active_profile_config(self.config, pname) if pname else self.profile
        prof = replace(prof, review_protocol=task_protocol(task_obj))
        if self._custom_reviewer_fn is None:
            prof = self._backend_for(prof).resolve_profile(prof)
        policy = require_policy(task_obj, self.domain_policy)
        if policy:
            kind = task_obj["domain"]["kind"]
            require(policy.allow_reviewer(kind, prof) is True, "Reviewer rejected by domain policy")
            collect_outbound_files(Path(task_obj["workspace_root"]), task_obj["write_scope"], self.config.security,
                                   path_check=lambda path: check_material(policy, kind, path))
        return prof

    def _backend_for(self, profile: ProfileConfig) -> ReviewerBackend:
        return self._backend if self._backend is not None else get_backend(profile.backend)

    def health(self, *, probe: bool = False) -> dict[str, Any]:
        backend = self._backend_for(self.profile)
        profile = backend.resolve_profile(self.profile)
        info = backend.health(profile)
        info["profile"] = profile.name
        info["recipient"] = recipient_id(profile) if info.get("available") else None
        if probe:
            backend.probe_startup(profile, self.workspace_root)
            info["startup_verified"] = True
        return info

    def _set_session_pause(self, conversation_id: str, paused: bool) -> None:
        if not conversation_id:
            return
        with file_lock(self.runs_dir / "_runtime" / "sessions.lock"):
            sessions = load_sessions(self.runs_dir)
            sessions.setdefault(conversation_id, {}).update({"user_paused": bool(paused), "updated_at": utc_now_iso()})
            save_sessions(sessions, self.runs_dir)

    @admitted
    def begin_task(
        self,
        *,
        goal: str,
        write_scope: list[str],
        task_type: str | None = None,
        level: int | None = None,
        non_goals: list[str] | None = None,
        workspace_root: Path | str | None = None,
        conversation_id: str = "",
        task_id: str | None = None,
        logical_task_id: str = "",
        parent_task_id: str = "",
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        ws_root = verify_trusted_workspace_root(workspace_root or self.workspace_root)
        prof = active_profile_config(self.config, profile_name or self.profile.name)
        validate_protocol(prof.review_protocol)
        clean_goal = safe_outbound_text(goal.strip(), label="task_goal", max_chars=4000, security_cfg=self.config.security)
        norm_scope = [normalize_rel_path(s) for s in write_scope if s.strip()]
        require(bool(norm_scope), "write_scope cannot be empty")
        route = route_prompt(clean_goal, target_paths=norm_scope, explicit_level=level, explicit_type=task_type, security_cfg=self.config.security)
        require(bool(route.get("should_create_task")) and int(route["level"]) in (1, 2, 3), "Level 0 Q&A does not require a formal task")
        eff_level, eff_type = int(route["level"]), str(route["task_type"])
        domain = None
        if self.domain_policy:
            domain = describe(self.domain_policy, clean_goal, norm_scope)
            eff_level = max(eff_level, domain["minimum_level"])
            route["risk_flags"] = sorted(set(route["risk_flags"]) | set(domain["risks"]))
            collect_outbound_files(ws_root, norm_scope, self.config.security,
                                   path_check=lambda path: check_material(self.domain_policy, domain["kind"], path))
        elif eff_level >= 2:
            collect_outbound_files(ws_root, norm_scope, self.config.security)
        adapter = get_adapter(eff_type)

        with file_lock(self.runs_dir / "_runtime" / "orchestrator.lock"):
            tid = task_id or generate_task_id(adapter.id_prefix, self.runs_dir)
            prior = self.domain_policy.prior_work(clean_goal, tuple(norm_scope)) if self.domain_policy else None
            lt_meta = resolve_or_create_logical_task(
                self.runs_dir,
                task_id=tid,
                goal=clean_goal,
                write_scope=norm_scope,
                level=eff_level,
                workspace_root=ws_root,
                budget_cfg=prof.budget,
                explicit_logical_task_id=logical_task_id,
                parent_task_id=parent_task_id,
                now_epoch=self.clock_fn(),
                prior=prior,
            )
            d = init_task_files(
                task_id=tid,
                task_type=eff_type,
                level=eff_level,
                sanitized_goal=clean_goal,
                write_scope=norm_scope,
                non_goals=non_goals or [],
                risk_flags=list(route["risk_flags"]),
                adapter_name=adapter.task_type,
                workspace_root=ws_root,
                conversation_id=conversation_id,
                default_ac=adapter.default_ac,
                runs_dir=self.runs_dir,
                logical_task_id=lt_meta["logical_task_id"],
                parent_task_id=lt_meta["parent_task_id"],
                attempt_id=lt_meta["attempt_id"],
                profile_name=prof.name,
                review_protocol=prof.review_protocol,
                domain=domain,
            )
            if lt_meta["open_blocking_issues"]:
                inherited = read_json(d / "state.json")
                inherited["open_blocking_issues"] = lt_meta["open_blocking_issues"]
                write_json(d / "state.json", inherited)
            capture_initial_baseline(d, ws_root, norm_scope,
                                     security_cfg=self.config.security if eff_level >= 2 else None)
        if conversation_id:
            bind_conversation_task(conversation_id, tid, runs_dir=self.runs_dir)
            self._set_session_pause(conversation_id, False)
        return self.get_status(tid)

    @admitted
    def write_plan(self, task_id: str, plan_md: str) -> dict[str, Any]:
        d = task_dir_for(task_id, self.runs_dir)
        safe_outbound_text(plan_md, label="plan_md", security_cfg=self.config.security)
        require_complete_plan(plan_md)
        with file_lock(self._task_lock(task_id)):
            atomic_write(d / "plan.md", plan_md.strip() + "\n", mode=0o600)
            eff, t, s = compute_effective_state(d)
            if eff in ("CREATED", "PLANNING", "REPLAN"):
                s["phase"] = "PLANNING" if eff == "CREATED" else eff
            s["updated_at"] = utc_now_iso()
            write_json(d / "state.json", s)
            append_audit(d, "plan_written", {"plan_binding_sha256": s["plan_binding_sha256"][:16]})
            record_material_progress(self.runs_dir, resolve_task_logical_id(self.runs_dir, task_id, t), now_epoch=self.clock_fn())
        return self.get_status(task_id)

    @admitted
    def set_acceptance_criteria(self, task_id: str, ac_list: list[dict[str, Any]]) -> dict[str, Any]:
        d = task_dir_for(task_id, self.runs_dir)
        norm = normalize_acceptance_criteria(ac_list)
        safe_outbound_text(canonical_json(norm), label="acceptance_criteria", security_cfg=self.config.security)
        with file_lock(self._task_lock(task_id)):
            write_json(d / "acceptance_criteria.json", norm)
            _, _, s = compute_effective_state(d)
            s["updated_at"] = utc_now_iso()
            write_json(d / "state.json", s)
            append_audit(d, "ac_updated", {"count": len(norm)})
        return self.get_status(task_id)

    @admitted
    def write_response(self, task_id: str, response_md: str) -> dict[str, Any]:
        d = task_dir_for(task_id, self.runs_dir)
        if response_md.strip():
            safe_outbound_text(response_md, label="response_md", security_cfg=self.config.security)
        with file_lock(self._task_lock(task_id)):
            atomic_write(d / "response.md", response_md.strip() + ("\n" if response_md.strip() else ""), mode=0o600)
            append_audit(d, "response_updated", {"length": len(response_md.strip())})
        return self.get_status(task_id)

    def estimate_packet_size(self, task_id: str, *, estimated_diff_chars: int = 0, planned_new_chars: int = 0) -> dict[str, Any]:
        d = task_dir_for(task_id, self.runs_dir)
        t = read_json(d / "task.json")
        prof = self._profile_for_task(t)
        return estimate_final_packet_budget(
            d, t, plan_md=read_text_if_exists(d / "plan.md"), ac_obj=read_json(d / "acceptance_criteria.json"),
            profile=prof, budget_cfg=prof.budget, estimated_diff_chars=estimated_diff_chars, planned_new_chars=planned_new_chars,
            security_cfg=self.config.security,
        )

    @admitted
    def authorize_outbound(
        self,
        task_id: str,
        fingerprint: str,
        *,
        stage: str = "",
        recipient: str = "",
        purpose: str = "",
        scope: list[str] | None = None,
        fields: list[str] | None = None,
        user_source: str = "",
        confirm: Callable[[dict[str, Any]], bool] | None = None,
    ) -> dict[str, Any]:
        d = task_dir_for(task_id, self.runs_dir)
        with file_lock(self._task_lock(task_id)):
            _, t, s = compute_effective_state(d)
            prof = self._profile_for_task(t)
            exp_recipient = recipient_id(prof)
            fp_clean = fingerprint.strip()
            require(bool(s.get("preview_fingerprint")) and fp_clean == s["preview_fingerprint"], "Preview fingerprint missing or mismatched")
            eff_stage = stage.strip() or str(s.get("pending_review_stage") or "plan")
            require(eff_stage in STAGE_OUTBOUND_PURPOSES, f"Invalid stage: {eff_stage}")
            require(eff_stage == s.get("pending_review_stage"), "Stage changed. Preview again.")
            require(exp_recipient == s.get("preview_recipient"), "Recipient changed. Preview again.")
            preview_p = d / f"preview_{eff_stage}_packet.md"
            require(preview_p.is_file(), f"Missing preview file for stage '{eff_stage}'")
            preview_txt = read_text_if_exists(preview_p)
            require(sha256_text(preview_txt) == fp_clean, "Preview file drifted; re-run preview")
            payloads = extract_packet_payloads(preview_txt)
            req_fields = sorted({k for p_obj in payloads for k in p_obj.keys()})
            if eff_stage == "final":
                scope_union: list[str] = []
                for p_obj in payloads:
                    s_info = p_obj.get("shard_info")
                    items = list(s_info.get("full_task_scope") or []) if isinstance(s_info, dict) else list(p_obj.get("actual_modified_scope") or t["write_scope"])
                    for item in items:
                        if item not in scope_union:
                            scope_union.append(item)
                req_scope = scope_union or list(t["write_scope"])
            else:
                req_scope = list(t["write_scope"])
            ver_sha = s["plan_binding_sha256"] if eff_stage == "plan" else s["deliverable_sha256"]
            require(ver_sha == s.get("preview_version"), "Content changed. Preview again.")
            safe_outbound_text(user_source, label="approval source", max_chars=512, security_cfg=self.config.security)
            grant = {
                "task_id": task_id,
                "recipient": (recipient.strip() or exp_recipient),
                "purpose": (purpose.strip() or STAGE_OUTBOUND_PURPOSES[eff_stage]),
                "scope": list(scope) if scope is not None else [],
                "fields": list(fields) if fields is not None else [],
                "stage_version": {"stage": eff_stage, "version_sha256": ver_sha, "preview_sha256": fp_clean},
                "user_source": user_source.strip(),
                "granted_at": utc_now_iso(),
            }
            ok, reason = validate_outbound_grant(
                grant, stage=eff_stage, version_sha256=ver_sha, preview_sha256=fp_clean,
                requested_scope=req_scope, requested_fields=req_fields, expected_recipient=exp_recipient,
            )
            require(ok, f"Outbound 6-field authorization failed: {reason}")
            if self._custom_reviewer_fn is None:
                require(confirm is not None and confirm(json.loads(canonical_json(grant))) is True,
                        "Live dispatch requires interactive approval via the local authorize command")
                grant["confirmation"] = "explicit"
            write_outbound_auth_grant(d, eff_stage, grant)
            if s["phase"] == "WAITING_AUTHORIZATION":
                s["phase"] = "PLANNING" if eff_stage == "plan" else "VALIDATING"
            s["waiting_auth_reason"] = ""
            s["updated_at"] = utc_now_iso()
            write_json(d / "state.json", s)
            append_audit(d, "outbound_authorized", {"stage": eff_stage, "recipient": grant["recipient"], "fingerprint": fp_clean[:16]})
        return self.get_status(task_id)

    @admitted
    def run_review(
        self, task_id: str, stage: str, *, send_token: str | None = None, preview_only: bool = False
    ) -> dict[str, Any]:
        require(stage in ("plan", "final"), f"Invalid review stage: {stage}")
        d = task_dir_for(task_id, self.runs_dir)
        final_guard: dict[str, Any] | None = None
        try:
            raw_t = read_json(d / "task.json")
            prof = self._profile_for_task(raw_t)
            if stage == "final" and not preview_only:
                final_guard = acquire_final_review_guard(
                    self.runs_dir, task_id=task_id, workspace_root=Path(raw_t["workspace_root"]),
                    protected_scopes=raw_t["write_scope"], now_epoch=self.clock_fn(),
                )
            return self._run_review_impl(d, task_id, stage, prof, send_token=send_token, preview_only=preview_only)
        finally:
            if final_guard is not None:
                release_final_review_guard(self.runs_dir, lease_id=final_guard["lease_id"], owner_id=final_guard["owner_id"])

    def _run_review_impl(
        self, d: Path, task_id: str, stage: str, prof: ProfileConfig, *, send_token: str | None, preview_only: bool
    ) -> dict[str, Any]:
        raw_t = read_json(d / "task.json")
        lt_id = resolve_task_logical_id(self.runs_dir, task_id, raw_t)
        with file_lock(self._task_lock(task_id)):
            eff, t, s = compute_effective_state(d)
            require(not s.get("user_paused"), f"Task {task_id} is paused; resume before review")
            protocol = task_protocol(t)
            require(prof.review_protocol == protocol, "Review protocol changed before preview")
            schema_path = STRUCTURED_SCHEMA_PATH if protocol == STRUCTURED_PROTOCOL else SCHEMA_PATH
            require(schema_path.is_file(), "Review schema missing for selected protocol")
            require(int(t["level"]) >= 2, "Level 1 tasks do not invoke independent review")
            require(eff not in ("DONE", "BLOCKED"), f"Cannot run review in phase {eff}")
            plan_md = read_text_if_exists(d / "plan.md")
            ac_obj = read_json(d / "acceptance_criteria.json")
            resp_md = read_text_if_exists(d / "response.md")
            rev_file = d / ("plan_review.json" if stage == "plan" else "final_review.json")
            rev_log = read_json(rev_file)
            prev_rev = rev_log.get("latest")
            open_blockers = [v for v in (s.get("open_blocking_issues") or {}).values() if v.get("stage") == stage]
            adapter = get_adapter(t["task_type"])
            dom_ctx = adapter.collect_domain_context(Path(t["workspace_root"]), t["write_scope"], stage=stage)
            if policy := require_policy(t, self.domain_policy):
                dom_ctx["checklist"].extend(policy.checklist(t["domain"]["kind"], stage))

            if stage == "plan":
                require(eff in ("CREATED", "PLANNING", "REPLAN", "WAITING_AUTHORIZATION"), f"Cannot run plan-review in phase {eff}")
                est = estimate_final_packet_budget(d, t, plan_md=plan_md, ac_obj=ac_obj, profile=prof,
                                                   budget_cfg=prof.budget, security_cfg=self.config.security)
                raw_pkt = build_plan_review_packet(
                    task_obj=t, plan_md=plan_md, acceptance_criteria=ac_obj, plan_binding_sha256=s["plan_binding_sha256"],
                    domain_context=dom_ctx, previous_review=prev_rev, response_md=resp_md,
                    open_blocking_issues=open_blockers,
                    budget_context={
                        "projected_final_chars": est["projected_total_chars"],
                        "projected_final_tokens": est["projected_total_tokens"],
                        "sweet_spot_tokens": est["sweet_spot_tokens"],
                        "estimated_shards": est["estimated_shards"],
                        "final_bundle_mode": est["mode"],
                        "cumulative_review_count": s["plan_rounds"] + s["final_rounds"],
                    },
                    max_chars=prof.budget.max_packet_chars, security_cfg=self.config.security,
                )
                ver_sha = s["plan_binding_sha256"]
                bundle_mode = "plan"
                clean_p = sanitize_minimal_outbound_payload("plan", extract_packet_payloads(raw_pkt)[0])
                clean_pkt = assemble_sandwich_packet("plan", clean_p, checklist_files=["plan.md"], version_sha256=ver_sha)
                shards_to_send = [{"shard_id": "S1", "shard_index": 1, "total_shards": 1, "files": ["plan.md"], "packet": clean_pkt, "payload": clean_p, "chars": len(clean_pkt), "tokens_est": 0}]
                full_bundle_text = plan_md
                req_scope = list(t["write_scope"])
            else:
                require(eff in ("READY", "EXECUTING", "VALIDATING", "FIX", "STALE", "WAITING_AUTHORIZATION"), f"Cannot run final-review in phase {eff}")
                fc_ok, fc_reason, fc_obj = verify_frozen_contract(d, t, s, ac_obj)
                require(fc_ok, fc_reason)
                active_w = [w for w, info in (s.get("workers") or {}).items() if info.get("status") != "completed"]
                require(not active_w, f"Active workers block final-review: {', '.join(active_w)}")
                val_obj = read_json(d / "validation.json")
                require_formal_validation(t, val_obj, s["deliverable_sha256"],
                                          plan_binding_sha256=s["plan_binding_sha256"])
                if policy := require_policy(t, self.domain_policy):
                    specs = policy.validators_for(t["domain"]["kind"], tuple(t["write_scope"]))
                    require(sha256_text(canonical_json(specs)) == t["domain"]["validators_sha256"],
                            "Validator changed before review")
                    val_obj = domain_review_evidence(val_obj, specs, Path(t["workspace_root"]))
                exec_md = read_text_if_exists(d / "execution_report.md")
                ver_sha = s["deliverable_sha256"]

                def _build_unbounded(rel_files: list[str], bundle: str, shard_info: dict[str, Any] | None, arch_map: dict[str, Any] | None) -> str:
                    return build_final_review_packet(
                        max_chars=prof.budget.max_packet_chars, security_cfg=self.config.security, enforce_outbound=False,
                        task_obj=t, plan_md=plan_md, approved_plan_sha256=s["approved_plan_sha256"],
                        acceptance_criteria=ac_obj, actual_modified_scope=rel_files, approved_deliverable_or_diff=bundle,
                        validation_obj=val_obj, unverified_items=[k for k, v in val_obj.get("tiers", {}).items() if v != "PASS"],
                        previous_review=prev_rev, response_md=resp_md, deliverable_sha256=ver_sha,
                        execution_report_md=exec_md, domain_context=dom_ctx, frozen_contract=fc_obj,
                        open_blocking_issues=open_blockers, shard_info=shard_info, global_architecture_map=arch_map,
                    )

                plan_res = build_final_deliverable_plan(
                    d, t, build_packet_fn=_build_unbounded, profile=prof, budget_cfg=prof.budget, security_cfg=self.config.security
                )
                bundle_mode = plan_res["bundle_mode"]
                full_bundle_text = plan_res["full_bundle_text"]
                req_scope = list(plan_res["rel_files"])
                shards_to_send = []
                for sh in plan_res["shards"]:
                    clean_p = sanitize_minimal_outbound_payload("final", extract_packet_payloads(sh["packet"])[0])
                    clean_pkt = safe_outbound_text(
                        assemble_sandwich_packet("final", clean_p, checklist_files=list(sh["files"]), version_sha256=ver_sha),
                        label=f"final_review_packet_{sh['shard_id']}", max_chars=prof.budget.max_packet_chars, security_cfg=self.config.security,
                    )
                    shards_to_send.append({**sh, "packet": clean_pkt, "payload": clean_p, "chars": len(clean_pkt)})

            if len(shards_to_send) > 1:
                for sh in shards_to_send:
                    atomic_write(d / f"preview_{stage}_shard_{sh['shard_index']:02d}.md", sh["packet"], mode=0o600)
                preview_txt = f"\n\n{SHARD_BOUNDARY_MARKER}\n\n".join(sh["packet"] for sh in shards_to_send)
            else:
                preview_txt = shards_to_send[0]["packet"]
            pkt_sha = sha256_text(preview_txt)
            recipient = recipient_id(prof)
            preview_path = d / f"preview_{stage}_packet.md"
            atomic_write(preview_path, preview_txt, mode=0o600)
            s["preview_fingerprint"] = pkt_sha
            s["preview_recipient"] = recipient
            s["preview_version"] = ver_sha
            s["pending_review_stage"] = stage
            submitted_approved_plan_sha = str(s.get("approved_plan_sha256") or "")
            t_plan_digest = s["plan_binding_sha256"]
            grants = read_outbound_auth_grants(d).get("grants", {})
            req_fields = sorted({k for sh in shards_to_send for k in sh["payload"].keys()})
            can_bypass_auth = (
                (not self.strict_outbound_auth)
                and (self._custom_reviewer_fn is not None)
                and (self._backend is None)
            )
            auth_ok, auth_reason = (True, "mock_bypass") if can_bypass_auth else validate_outbound_grant(
                grants.get(stage), stage=stage, version_sha256=ver_sha, preview_sha256=pkt_sha,
                requested_scope=req_scope, requested_fields=req_fields, expected_recipient=recipient,
            )
            if auth_ok and self._custom_reviewer_fn is None and grants[stage].get("confirmation") != "explicit":
                auth_ok, auth_reason = False, "Grant requires fresh human confirmation"
            if preview_only or not send_token:
                if not auth_ok:
                    s["phase"] = "WAITING_AUTHORIZATION"
                    s["waiting_auth_reason"] = auth_reason
                write_json(d / "state.json", s)
                return {
                    "task_id": task_id, "stage": stage, "mode": "preview", "phase": s["phase"],
                    "authorized": auth_ok, "auth_reason": auth_reason, "preview_sha256": pkt_sha,
                    "preview_path": str(preview_path), "packet_chars": len(preview_txt), "bundle_mode": bundle_mode,
                    "shard_count": len(shards_to_send), "shard_tokens": [sh["tokens_est"] for sh in shards_to_send],
                    "recipient": recipient, "scope": req_scope, "fields": req_fields,
                }

            require(send_token.strip() == pkt_sha, "send_token does not match latest preview_sha256; re-run preview")
            if not auth_ok:
                s["phase"] = "WAITING_AUTHORIZATION"
                s["waiting_auth_reason"] = auth_reason
                write_json(d / "state.json", s)
                raise SecurityViolationError(f"Outbound review blocked until authorized: {auth_reason}")

        ev_fp = sha256_text(f"{stage}:{ver_sha}:{sha256_text(resp_md)}")
        lt_snap = get_logical_task(self.runs_dir, lt_id) if lt_id else None
        if lt_id:
            check_review_slot(lt_snap, lt_id, stage=stage, packet_sha256=pkt_sha, evidence_fp=ev_fp)
            require(lt_snap["open_blocking_issues"] == s["open_blocking_issues"], "Logical issues changed")

        if self._custom_reviewer_fn is None:
            require(auth_ok and auth_reason != "mock_bypass", "Live backend dispatch requires verified 6-field outbound authorization")
            self._backend_for(prof).probe_startup(prof, Path(raw_t["workspace_root"]))

        slot = reserve_review_slot(
            self.runs_dir, lt_id, task_id=task_id, stage=stage, packet_sha256=pkt_sha, evidence_fp=ev_fp, now_epoch=self.clock_fn()
        ) if lt_id else {"call_id": "local", "effective_timeout_s": int(prof.budget.max_review_duration_s)}

        t0 = self.clock_fn()
        shard_results: list[tuple[dict[str, Any], dict[str, Any]]] = []
        dispatched_any = False
        dispatched_live_in_call = False
        use_shard_cache = len(shards_to_send) > 1
        cache_dir = d / "_shard_cache"
        try:
            if use_shard_cache:
                safe_mkdir_anchored(cache_dir, trusted_root=d, exist_ok=True, mode=0o700)
            for sh in shards_to_send:
                self.admission.recheck()
                sh_pkt_sha = sha256_text(sh["packet"])
                cache_p = cache_dir / f"{stage}_{pkt_sha[:24]}_{sha256_text(recipient)[:16]}_{sh['shard_id']}.json"
                rv: dict[str, Any] | None = None
                if use_shard_cache:
                    raw_cached = safe_read_bytes_anchored(cache_p, trusted_root=d, missing_ok=True)
                    if raw_cached is not None:
                        try:
                            cached = json.loads(raw_cached.decode("utf-8-sig"))
                            if (
                                isinstance(cached, dict)
                                and cached.get("recipient") == recipient
                                and cached.get("preview_sha256") == pkt_sha
                                and cached.get("shard_packet_sha256") == sh_pkt_sha
                                and cached.get("stage") == stage
                                and cached.get("shard_id") == sh["shard_id"]
                                and isinstance(cached.get("verdict"), dict)
                            ):
                                rv = parse_review_verdict(canonical_json(cached["verdict"]), security_cfg=self.config.security,
                                                          protocol_version=protocol)
                        except SecurityViolationError:
                            raise
                        except Exception:
                            rv = None
                if rv is None:
                    elapsed_so_far = max(0.0, self.clock_fn() - t0)
                    rem_timeout = max(1, int(slot["effective_timeout_s"] - elapsed_so_far))
                    if dispatched_live_in_call and self._custom_reviewer_fn is None and rem_timeout > 4:
                        self.sleep_fn(2.0)
                        elapsed_so_far = max(0.0, self.clock_fn() - t0)
                        rem_timeout = max(1, int(slot["effective_timeout_s"] - elapsed_so_far))
                    if self._custom_reviewer_fn is not None:
                        rv = self._custom_reviewer_fn(sh["packet"], profile=prof, stage=stage)
                        if protocol == STRUCTURED_PROTOCOL:
                            rv = parse_review_verdict(canonical_json(rv), security_cfg=self.config.security,
                                                      protocol_version=protocol)
                        else:
                            require("p1_resolutions" not in rv, "Unexpected structured P1 evidence")
                    else:
                        require(auth_ok and auth_reason != "mock_bypass", "Live backend dispatch requires verified 6-field outbound authorization")
                        self.admission.dispatching(slot["call_id"], stage, pkt_sha, sh["shard_id"])
                        rv = self._backend_for(prof).invoke(
                            sh["packet"], profile=prof, schema_path=schema_path, workspace_root=Path(raw_t["workspace_root"]),
                            timeout_s=rem_timeout, security_cfg=self.config.security,
                            expected_recipient=recipient,
                        )
                        dispatched_live_in_call = True
                    dispatched_any = True
                    if use_shard_cache:
                        atomic_write(
                            cache_p,
                            json.dumps(
                                {
                                    "preview_sha256": pkt_sha,
                                    "shard_packet_sha256": sh_pkt_sha,
                                    "recipient": recipient,
                                    "stage": stage,
                                    "shard_id": sh["shard_id"],
                                    "verdict": rv,
                                },
                                ensure_ascii=False,
                                sort_keys=True,
                            ) + "\n",
                            mode=0o600,
                            trusted_root=d,
                        )
                shard_results.append((sh, rv))
            self.admission.recheck()
        except (SandboxEnvironmentError, ReviewNotSentError):
            if lt_id:
                settle_review_slot(
                    self.runs_dir, lt_id, slot["call_id"], stage=stage,
                    elapsed_s=(max(0.0, self.clock_fn() - t0) if dispatched_any else 0.0),
                    # A known-unsent shard leaves a resumable round. Charge elapsed
                    # time now and charge the round once when all shards complete.
                    release_unconsumed=True,
                )
            # Only this explicitly known-unsent branch may remove the dispatch marker.
            if self._custom_reviewer_fn is None:
                self.admission.dispatching(slot["call_id"], stage, pkt_sha, "", released=True)
            append_audit(d, "review_not_sent", {"stage": stage, "profile": prof.name, "dispatched_shards": len(shard_results)})
            raise
        except Exception as exc:
            elapsed = max(0.0, self.clock_fn() - t0)
            if self._custom_reviewer_fn is None:
                self.admission.recheck(uncertain=True, packet=pkt_sha)
            if lt_id:
                settle_review_slot(self.runs_dir, lt_id, slot["call_id"], stage=stage, elapsed_s=elapsed)
            with file_lock(self._task_lock(task_id)):
                st_err = read_json(d / "state.json")
                st_err["phase"] = "BLOCKED"
                st_err["block_reason"] = f"Independent review error: {exc}"
                write_json(d / "state.json", st_err)
            raise

        elapsed = max(0.0, self.clock_fn() - t0)
        lt_latest = get_logical_task(self.runs_dir, lt_id) if lt_id else None
        dispute_decisions = list((lt_latest or {}).get("dispute_decisions") or [])
        with file_lock(self._task_lock(task_id)):
            _, t, s = compute_effective_state(d)
            round_key = "plan_rounds" if stage == "plan" else "final_rounds"
            s[round_key] = int(s.get(round_key, 0)) + 1
            existing_open = dict(s.get("open_blocking_issues") or {})
            prior_for_replay = dict(existing_open)
            if lt_id:
                require(lt_latest["open_blocking_issues"] == prior_for_replay, "Logical issues changed")
            stage_p0_ids = {iid for iid, obj in existing_open.items() if obj.get("stage") == stage and obj.get("priority") == "P0"}

            valid_p0_confirmed: set[str] = set()
            for _, rv in shard_results:
                if rv.get("verdict") == "PASS":
                    confs = p0_confirmations(rv)
                    for iid, c_obj in confs.items():
                        if c_obj["stage"] == stage and c_obj["version_sha256"] == ver_sha:
                            valid_p0_confirmed.add(iid)

            prev_ver_key = "last_plan_reviewed_sha256" if stage == "plan" else "last_final_reviewed_sha256"
            prev_ver_sha = str(s.get(prev_ver_key) or "")
            ver_changed = (not prev_ver_sha) or (prev_ver_sha != ver_sha)
            norm_v = aggregate_shard_verdicts(
                shard_results,
                stage=stage,
                round_num=s[round_key],
                prior_open_issues=existing_open,
                current_bundle=full_bundle_text,
                response_md=resp_md,
                dispute_decisions=dispute_decisions,
                confirmed_p0_valid=valid_p0_confirmed,
                version_changed=ver_changed,
                expected_shards=shards_to_send,
                protocol_version=protocol,
                version_sha256=ver_sha,
            )
            s[prev_ver_key] = ver_sha

            cur_ver_sha = str(s["plan_binding_sha256"] if stage == "plan" else s["deliverable_sha256"])
            plan_drifted_on_final = (
                stage == "final"
                and (
                    str(s.get("approved_plan_sha256") or "") != submitted_approved_plan_sha
                    or str(s["plan_binding_sha256"]) != submitted_approved_plan_sha
                )
            )
            binding_drifted = (cur_ver_sha != ver_sha) or plan_drifted_on_final

            if norm_v["verdict"] == "PASS" and stage_p0_ids:
                unconfirmed = [iid for iid in sorted(stage_p0_ids) if iid not in valid_p0_confirmed]
                if unconfirmed:
                    norm_v["verdict"] = "REVISE"
                    norm_v["summary"] = f"Unconfirmed P0 blocker(s) remain open: {', '.join(unconfirmed)}"

            if binding_drifted:
                for blk in norm_v["blockers"]:
                    existing_open[blk["id"]] = blk
                if norm_v["verdict"] == "PASS":
                    norm_v["verdict"] = "REVISE"
                norm_v["summary"] = (
                    f"[STALE_SNAPSHOT_REJECTED] {stage} version binding drifted during review "
                    f"(reviewed {ver_sha[:16]}, current {cur_ver_sha[:16]}). {norm_v['summary']}"
                )
                if norm_v["verdict"] == "BLOCKED":
                    s["phase"] = "BLOCKED"
                    s["block_reason"] = norm_v["summary"]
                else:
                    s["phase"] = "REPLAN" if (stage == "plan" or plan_drifted_on_final) else "STALE"
                append_audit(
                    d,
                    "review_result_rejected_stale",
                    {"stage": stage, "reviewed_sha256": ver_sha[:16], "current_sha256": cur_ver_sha[:16]},
                )
            elif norm_v["verdict"] == "PASS":
                for iid in [k for k, v in existing_open.items() if v.get("stage") == stage]:
                    existing_open.pop(iid, None)
                if stage == "plan":
                    s["phase"] = "READY"
                    s["approved_plan_sha256"] = ver_sha
                    build_frozen_contract(d, t, s, read_json(d / "acceptance_criteria.json"))
                else:
                    s["phase"] = "AWAIT_SIGNOFF"
                    s["final_reviewed_sha256"] = ver_sha
            elif norm_v["verdict"] == "REVISE":
                for iid in [k for k, v in existing_open.items() if v.get("stage") == stage]:
                    existing_open.pop(iid, None)
                for blk in norm_v["blockers"]:
                    existing_open[blk["id"]] = blk
                s["phase"] = "REPLAN" if stage == "plan" else "FIX"
            else:
                for blk in norm_v["blockers"]:
                    existing_open[blk["id"]] = blk
                s["phase"] = "BLOCKED"
                s["block_reason"] = " | ".join(norm_v.get("p1_validation_errors", [])) or norm_v["summary"]

            s["open_blocking_issues"] = existing_open
            s["updated_at"] = utc_now_iso()
            rev_file = d / ("plan_review.json" if stage == "plan" else "final_review.json")
            rev_log = read_json(rev_file)
            record = {
                "recipient": recipient,
                "round": s[round_key], "ts": utc_now_iso(), "bundle_mode": bundle_mode,
                "shard_count": len(shards_to_send), "verdict": norm_v,
            }
            record.update(call_id=slot["call_id"], protocol_version=protocol,
                          reviewed_version_sha256=ver_sha, preview_sha256=pkt_sha,
                          stage=stage, task_id=task_id, response_sha256=sha256_text(resp_md),
                          previous_version_sha256=prev_ver_sha, prior_issues=prior_for_replay,
                          reviewed_plan_sha256=t_plan_digest, shards=[
                              {"meta": {k: meta[k] for k in ("shard_id", "shard_index", "total_shards", "files")},
                               "result": result} for meta, result in shard_results])
            prior_log_sha = digest(rev_log)
            rev_log.setdefault("rounds", []).append(record)
            rev_log["latest"] = norm_v
            if (lt_id and stage == "final" and len(shards_to_send) > 1 and s["phase"] == "AWAIT_SIGNOFF"
                    and norm_v["verdict"] == "PASS" and not norm_v["findings"] and not existing_open):
                self.admission.remember_completed(dict(
                    call_id=slot["call_id"], state=digest(s), seconds=elapsed, evidence=ev_fp, record=record,
                    prior=prior_log_sha, after=digest(rev_log), seal=digest(record), usage=usage(lt_latest),
                ))
            write_json(d / "state.json", s)
            write_json(rev_file, rev_log)
            if norm_v.get("findings"):
                def_p = d / "deferred_suggestions.json"
                def_data = read_json(def_p) if def_p.is_file() else {"items": []}
                def_data.setdefault("items", []).extend(norm_v["findings"])
                write_json(def_p, def_data)
            append_audit(d, f"{stage}_reviewed", {
                "recipient": recipient,
                "round": s[round_key], "verdict": norm_v["verdict"], "bundle_mode": bundle_mode,
                "shard_count": len(shards_to_send), "elapsed_s": round(elapsed, 3),
            })

        if lt_id:
            settle_review_slot(
                self.runs_dir, lt_id, slot["call_id"], stage=stage, elapsed_s=elapsed,
                verdict=norm_v["verdict"], packet_sha256=pkt_sha, evidence_fp=ev_fp,
                open_blockers=existing_open, deferred_items=norm_v.get("findings") or [],
                record_sha256=sha256_text(canonical_json(record)),
            )
            record_material_progress(self.runs_dir, lt_id, now_epoch=self.clock_fn())

        return {
            "task_id": task_id, "logical_task_id": lt_id, "stage": stage, "mode": "reviewed",
            "round": s[round_key], "phase": s["phase"], "elapsed_s": round(elapsed, 3),
            "bundle_mode": bundle_mode, "shard_count": len(shards_to_send),
            "recipient": recipient, "verdict": norm_v,
        }

    @admitted
    def init_schedule(self, task_id: str, nodes: list[dict[str, Any]]) -> dict[str, Any]:
        d = task_dir_for(task_id, self.runs_dir)
        with file_lock(self._task_lock(task_id)):
            eff, t, _ = compute_effective_state(d)
            require(eff in ("READY", "EXECUTING", "FIX", "PLANNING"), f"Cannot init schedule in phase {eff}")
            sched = _init_schedule(d, nodes, task_id=task_id, task_write_scope=t["write_scope"], workspace_root=Path(t["workspace_root"]))
            t["has_schedule"] = True
            write_json(d / "task.json", t)
            return sched

    @admitted
    def register_worker(
        self, task_id: str, *, worker_id: str, role: str, write_scope: list[str] | None = None,
        read_scope: list[str] | None = None, worker_mode: str = "writer",
    ) -> dict[str, Any]:
        d = task_dir_for(task_id, self.runs_dir)
        with file_lock(self._task_lock(task_id)):
            eff, t, s = compute_effective_state(d)
            require(eff in ("READY", "EXECUTING", "FIX"), f"Cannot dispatch worker in phase {eff}")
            schedule = load_schedule_if_exists(d)
            if policy := require_policy(t, self.domain_policy):
                require(not s.get("user_paused"), "Resume task before dispatch")
                node = schedule["nodes"].get(worker_id, {}) if schedule is not None else {}
                writes = node.get("write_scopes", write_scope or [])
                reads = node.get("read_scopes", read_scope or [])
                for path in writes:
                    require(path_matches_scope(normalize_rel_path(path), t["write_scope"]),
                            "Worker write outside approved scope")
                for path in [*writes, *reads]:
                    check_material(policy, t["domain"]["kind"], normalize_rel_path(path))
            if schedule is not None:
                res = dispatch_node(d, self.runs_dir, task_id=task_id, node_id=worker_id, workspace_root=Path(t["workspace_root"]), now_epoch=self.clock_fn())
                lease = res["lease"]
                epoch = int(res["node"]["epoch"])
                w_sc = list(res["node"]["write_scopes"])
            else:
                require(
                    (s.get("workers", {}).get(worker_id) or {}).get("status") != "running",
                    f"Worker {worker_id} is already running",
                )
                w_sc = [normalize_rel_path(x) for x in (write_scope or []) if x.strip()]
                r_sc = [normalize_rel_path(x) for x in (read_scope or []) if x.strip()]
                epoch = int((s.get("workers", {}).get(worker_id) or {}).get("epoch", 0)) + 1
                lease = acquire_lease(
                    self.runs_dir, task_id=task_id, worker_id=worker_id, role=worker_mode,
                    workspace_root=Path(t["workspace_root"]), write_scopes=w_sc, read_scopes=r_sc,
                    epoch=epoch, now_epoch=self.clock_fn(), expected_real_root=t["trusted_workspace_real_root"],
                )
            s.setdefault("workers", {})[worker_id] = {
                "worker_id": worker_id, "role": role, "mode": worker_mode, "write_scope": w_sc,
                "status": "running", "epoch": epoch, "lease_id": lease["lease_id"],
            }
            s["phase"] = "EXECUTING"
            s["updated_at"] = utc_now_iso()
            write_json(d / "state.json", s)
            header = f'[DUALGATE_WORKER task_id={task_id} worker_id={worker_id} role="{role}" epoch={epoch} lease_id={lease["lease_id"]} write_scope="{",".join(w_sc)}"]'
            return {"worker_id": worker_id, "epoch": epoch, "lease_id": lease["lease_id"], "prompt_header": header}

    @admitted
    def complete_worker(self, task_id: str, worker_id: str, summary: str, *, epoch: int | None = None, lease_id: str = "") -> dict[str, Any]:
        d = task_dir_for(task_id, self.runs_dir)
        with file_lock(self._task_lock(task_id)):
            _, t, s = compute_effective_state(d)
            w = s.get("workers", {}).get(worker_id)
            require(isinstance(w, dict), f"Unknown worker: {worker_id}")
            if load_schedule_if_exists(d) is not None:
                complete_node(d, self.runs_dir, task_id=task_id, node_id=worker_id, summary=summary, epoch=epoch, lease_id=lease_id, now_epoch=self.clock_fn())
            else:
                if epoch is None or not str(lease_id or "").strip():
                    raise StaleEpochError(f"Cannot complete worker {worker_id}: explicit epoch and lease_id are required")
                require(w.get("status") == "running", f"Worker {worker_id} is not running (current: {w.get('status')})")
                if int(epoch) != int(w.get("epoch", 0)):
                    raise StaleEpochError(f"Stale epoch for worker {worker_id}: {epoch} != {w.get('epoch')}")
                eff_lease = str(lease_id).strip()
                if eff_lease != str(w.get("lease_id") or ""):
                    raise StaleEpochError(f"Stale lease_id for worker {worker_id}: {eff_lease!r} != {w.get('lease_id')!r}")
                ok, reason, _ = verify_active_lease(
                    self.runs_dir, task_id=task_id, worker_id=worker_id, lease_id=eff_lease, epoch=int(epoch), now_epoch=self.clock_fn()
                )
                if not ok:
                    raise StaleEpochError(f"Cannot complete worker {worker_id}: {reason}")
                release_lease(self.runs_dir, lease_id=eff_lease, owner_id=f"{task_id}:{worker_id}")
            w["status"] = "completed"
            w["summary"] = summary.strip()
            w["lease_id"] = ""
            s["updated_at"] = utc_now_iso()
            write_json(d / "state.json", s)
            prev_exec = read_text_if_exists(d / "execution_report.md").strip()
            entry = f"### Worker {worker_id} ({w.get('role', worker_id)})\n{summary.strip()}"
            atomic_write(d / "execution_report.md", (prev_exec + "\n\n" + entry if prev_exec else entry) + "\n", mode=0o600)
            record_material_progress(self.runs_dir, resolve_task_logical_id(self.runs_dir, task_id, t), now_epoch=self.clock_fn())
        return self.get_status(task_id)

    @admitted
    def verify_node(self, task_id: str, node_id: str, *, command: str = "") -> dict[str, Any]:
        return _verify_node(task_dir_for(task_id, self.runs_dir), node_id=node_id, command=command, runs_dir=self.runs_dir)

    @admitted
    def rework_node(self, task_id: str, node_id: str, *, reason: str = "upstream_rework") -> dict[str, Any]:
        d = task_dir_for(task_id, self.runs_dir)
        res = _rework_node(d, self.runs_dir, task_id=task_id, node_id=node_id, reason=reason)
        if res["exceeded"]:
            with file_lock(self._task_lock(task_id)):
                st = read_json(d / "state.json")
                st["phase"] = "BLOCKED"
                st["block_reason"] = f"DAG rework limit exceeded ({res['rework_count']}/{MAX_LOGICAL_REWORKS})"
                write_json(d / "state.json", st)
        return res

    def list_leases(self, task_id: str | None = None) -> list[dict[str, Any]]:
        return list_active_leases(self.runs_dir, task_id=task_id)

    @admitted
    def validate_task(self, task_id: str, *, commands: list[dict[str, Any]] | None = None,
                      precheck_only: bool = False, runners_only: bool = False) -> dict[str, Any]:
        d = task_dir_for(task_id, self.runs_dir)
        require(read_json(d / "state.json")["phase"] not in ("SUPERSEDED", "RETIRED"), "Historical task is closed")
        t = read_json(d / "task.json")
        adapter = get_adapter(t["task_type"])
        defaults = adapter.default_validation_commands(self.config.adapters)
        eff_cmds = defaults + list(commands or [])
        for spec in (eff_cmds if runners_only else defaults):
            require(_parse_direct_test_runner(str(spec.get("cmd", "")))[0] is not None,
                    "MCP and configured validation require a recognized direct test runner")
        if policy := require_policy(t, self.domain_policy):
            checks = policy.validators_for(t["domain"]["kind"], tuple(t["write_scope"]))
            require(sha256_text(canonical_json(checks)) == t["domain"]["validators_sha256"],
                    "Domain validator definitions changed")
            require(not any(spec.get("name") in t["domain"]["required_checks"] for spec in eff_cmds),
                    "Domain validation names are reserved")
            eff_cmds += [dict(spec, is_mandatory=True) for spec in checks]
        return run_validation_suite(
            d, commands=eff_cmds, precheck_only=precheck_only, require_nonzero_tests=adapter.require_nonzero_tests
        )

    @admitted
    def record_arbitration(self, task_id: str, *, issue_id: str, decision: str, rationale: str, verification_evidence: str = "") -> dict[str, Any]:
        return _record_arbitration(
            task_dir_for(task_id, self.runs_dir), self.runs_dir,
            issue_id=issue_id, decision=decision, rationale=rationale, verification_evidence=verification_evidence,
        )

    @admitted
    def accept_task(self, task_id: str, snapshot_prefix: str, ledger_text: str = "", *, ac_results: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        d = task_dir_for(task_id, self.runs_dir)
        with file_lock(self._task_lock(task_id)):
            eff, t, s = compute_effective_state(d)
            s["phase"] = eff
            require_committed(d, t, s)
            results = evaluate_acceptance_gate(
                d, t, s, read_json(d / "acceptance_criteria.json"), read_json(d / "validation.json"),
                snapshot_prefix=snapshot_prefix, ledger_text=ledger_text, ac_rows=ac_results,
            )
            if policy := require_policy(t, self.domain_policy):
                require(policy.allow_acceptance(t["domain"]["kind"], read_json(d / "validation.json"), results) is True,
                        "Domain acceptance evidence incomplete")
            s["phase"] = "DONE"
            s["accepted_sha256"] = s["deliverable_sha256"]
            s["ac_results"] = results
            s["updated_at"] = utc_now_iso()
            write_json(d / "state.json", s)
            atomic_write(d / "acceptance.md", format_acceptance_markdown(task_id, s["deliverable_sha256"][:16], results), mode=0o600)
            append_audit(d, "task_accepted", {"snapshot": s["deliverable_sha256"][:16], "ac_count": len(results)})
        return self.get_status(task_id)

    @admitted
    def pause_task(self, task_id: str, *, reason: str = "User paused", conversation_id: str = "") -> dict[str, Any]:
        d = task_dir_for(task_id, self.runs_dir)
        with file_lock(self._task_lock(task_id)):
            st = read_json(d / "state.json")
            st["user_paused"] = True
            st["pause_reason"] = reason.strip()
            st["updated_at"] = utc_now_iso()
            write_json(d / "state.json", st)
            append_audit(d, "task_paused", {"reason": reason.strip()})
        if conversation_id:
            self._set_session_pause(conversation_id, True)
        return self.get_status(task_id)

    @admitted
    def resume_task(self, task_id: str, *, conversation_id: str = "") -> dict[str, Any]:
        d = task_dir_for(task_id, self.runs_dir)
        with file_lock(self._task_lock(task_id)):
            st = read_json(d / "state.json")
            st["user_paused"] = False
            st["pause_reason"] = ""
            st["updated_at"] = utc_now_iso()
            write_json(d / "state.json", st)
            append_audit(d, "task_resumed", {})
        if conversation_id:
            bind_conversation_task(conversation_id, task_id, runs_dir=self.runs_dir)
            self._set_session_pause(conversation_id, False)
        return self.get_status(task_id)

    @admitted
    def reconcile_interrupted_task(self, task_id: str, *, action: str = "pause", reason: str = "") -> dict[str, Any]:
        d = task_dir_for(task_id, self.runs_dir)
        lt_id = resolve_task_logical_id(self.runs_dir, task_id)
        if lt_id:
            lt = get_logical_task(self.runs_dir, lt_id) or {}
            for cid, pinfo in list((lt.get("pending_calls") or {}).items()):
                if pinfo.get("task_id") == task_id and not _pid_alive(int(pinfo.get("pid", 0))):
                    self.admission.require_reconciled(task_id, cid, pinfo)
                    settle_review_slot(self.runs_dir, lt_id, cid, stage=str(pinfo.get("stage") or "plan"), elapsed_s=0.0)
        rec = _reconcile_schedule(d, self.runs_dir, task_id=task_id, pid_alive_fn=_pid_alive, now_epoch=self.clock_fn())
        if action == "pause":
            self.pause_task(task_id, reason=reason or "Reconciled interrupted task")
        return {"task_id": task_id, "reconciled": rec, "status": self.get_status(task_id)}

    def get_status(self, task_id: str) -> dict[str, Any]:
        d = task_dir_for(task_id, self.runs_dir)
        eff, t, s = compute_effective_state(d)
        val = read_json(d / "validation.json") if (d / "validation.json").is_file() else {}
        pr = read_json(d / "plan_review.json").get("latest") if (d / "plan_review.json").is_file() else None
        fr = read_json(d / "final_review.json").get("latest") if (d / "final_review.json").is_file() else None
        return {
            "task_id": task_id, "task_type": t["task_type"], "level": t["level"],
            "review_protocol": task_protocol(t),
            "profile_name": t.get("profile_name", self.profile.name), "phase": eff, "stored_phase": s["phase"],
            "write_scope": t["write_scope"], "plan_rounds": s["plan_rounds"], "final_rounds": s["final_rounds"],
            "validation_status": ("STALE" if val.get("status") == "PASS" and s["validation_stale"]
                                  else val.get("status", "NOT_RUN")), "validation_stale": s["validation_stale"],
            "snapshot": s["deliverable_sha256"][:16], "preview_fingerprint": s.get("preview_fingerprint", ""),
            "user_paused": bool(s.get("user_paused", False)),
            "last_plan_verdict": pr, "last_final_verdict": fr, "workers": s.get("workers", {}),
            "ac_results": s.get("ac_results", []),
            **task_guidance(self.runs_dir, eff, t, s),
        }

    def progress_board(self, task_id: str) -> str:
        return format_progress_board(task_dir_for(task_id, self.runs_dir), self.config)

    def recovery_summary(self) -> str:
        return format_recovery_report(self.runs_dir)

    def logical_status(self) -> dict[str, Any]:
        return load_logical_registry(self.runs_dir)
