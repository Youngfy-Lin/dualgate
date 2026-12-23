"""Persistent, concurrency-protected 14-state dual-review state machine."""
from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time
from typing import Any, Callable, Iterable, Iterator

from . import policy as _policy
from .contracts import require_formal_validation
from .review_protocol import LEGACY_PROTOCOL, task_protocol, validate_protocol
from .policy import (
    SecurityViolationError, _emit_hook, _posix_pinned_parent, _use_posix, atomic_write, canonical_json,
    is_symlink_or_reparse, normalize_rel_path, require, safe_append_line, safe_hash_scope_anchored,
    safe_mkdir_anchored, safe_read_anchored, sha256_text, verify_trusted_workspace_root,
)

_Hk = Callable[..., None] | None

ALL_STATES = (
    "CREATED", "PLANNING", "PLAN_REVIEW", "REPLAN", "READY", "EXECUTING", "VALIDATING",
    "FINAL_REVIEW", "FIX", "AWAIT_SIGNOFF", "DONE", "BLOCKED", "STALE", "WAITING_AUTHORIZATION",
    "RETIRED", "SUPERSEDED",
)
MAX_REVIEW_ROUNDS = 2
MAX_NO_NEW_EVIDENCE_ROUNDS = 2
MAX_STOP_CONTINUES = 3
TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{2,47}$")


def normalize_phase(phase: str) -> str:
    raw = str(phase or "").strip()
    require(raw in ALL_STATES, "Unknown phase in saved task state")
    return raw


def utc_now_iso() -> str: return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
def local_date_compact() -> str: return dt.datetime.now().strftime("%Y%m%d")
def default_runs_dir(workspace_root: Path | str | None = None) -> Path: return (Path(workspace_root) if workspace_root is not None else Path.cwd()) / ".dualgate" / "runs"


def _try_acquire_msvcrt(fd: int) -> bool:
    import msvcrt
    try:
        if os.fstat(fd).st_size == 0:
            os.lseek(fd, 0, os.SEEK_SET)
            os.write(fd, b"\0")
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        return True
    except OSError:
        return False


def _release_msvcrt(fd: int) -> None:
    try:
        import msvcrt
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    except Exception:
        pass


def _spin_lock(try_fn: Callable[[], bool], leaf: str, timeout_s: float) -> None:
    deadline = time.monotonic() + timeout_s
    while not try_fn():
        if time.monotonic() >= deadline:
            raise RuntimeError(f"Lock contention timeout: {leaf}")
        time.sleep(0.02)


@contextlib.contextmanager
def file_lock(lock_path: Path | str, timeout_s: float = 5.0, *, trusted_root: Path | str | None = None, _hook: _Hk = None, _posix_ops: Any = None) -> Iterator[None]:
    """Filesystem-root handle-anchored cross-process exclusive lock refusing symlink/reparse redirection."""
    if _use_posix(_posix_ops):
        with _posix_pinned_parent(lock_path, trusted_root=trusted_root, create_dirs=True, _hook=_hook, _posix_ops=_posix_ops) as (pfd, leaf, ops):
            _emit_hook(_hook, "before_lock_open", leaf=leaf, parent_fd=pfd)
            flags = ops.O_RDWR | ops.O_NOFOLLOW
            try:
                try:
                    fd = ops.open(leaf, flags | ops.O_CREAT, 0o600, dir_fd=pfd)
                except FileNotFoundError:
                    # Concurrent first opens on macOS can report ENOENT. Only join
                    # an existing lock under the same pinned parent on retry.
                    fd = ops.open(leaf, flags, dir_fd=pfd)
            except OSError as exc:
                raise SecurityViolationError(f"Unsafe POSIX lock {leaf!r}: {exc}") from exc
            locked = False
            try:
                if not stat.S_ISREG(ops.fstat(fd).st_mode):
                    raise SecurityViolationError(f"Non-regular lock: {leaf!r}")
                _spin_lock(lambda: ops.try_flock(fd), leaf, timeout_s)
                locked = True
                yield
            finally:
                if locked:
                    try:
                        ops.unflock(fd)
                    except Exception:
                        pass
                ops.close(fd)
        return
    import msvcrt

    with _policy._nt_pinned_parent(lock_path, trusted_root=trusted_root, create_dirs=True, write_parent=True, _hook=_hook) as (ph, cur_p, leaf):
        _emit_hook(_hook, "before_lock_open", leaf=leaf, parent_path=cur_p)
        _policy._nt_probe_leaf_safe(ph, leaf)
        with _policy._nt_private_sd(0o600) as lk_sd:
            st, lk_h = _policy._nt_open_rel(ph, leaf, 0xC0100000, _policy._NT_SHARE_ALL, _policy._NT_FILE_OPEN_IF, _policy._NT_OPT_FILE_REPARSE, sd=lk_sd)
        if st != 0:
            raise SecurityViolationError(f"Unsafe NT lock {leaf!r} (0x{st:08x})")
        try:
            _policy._nt_verify_handle(lk_h, expect_dir=False, expected_path=cur_p / leaf)
            fd = msvcrt.open_osfhandle(lk_h, os.O_RDWR | os.O_BINARY)
        except BaseException:
            _policy._nt_close(lk_h)
            raise
        locked = False
        try:
            _spin_lock(lambda: _try_acquire_msvcrt(fd), leaf, timeout_s)
            locked = True
            yield
        finally:
            if locked:
                _release_msvcrt(fd)
            os.close(fd)


def ensure_runs_root(runs_dir: Path | str | None = None, *, _hook: _Hk = None, _posix_ops: Any = None) -> Path:
    root = safe_mkdir_anchored(runs_dir if runs_dir is not None else default_runs_dir(), exist_ok=True, mode=0o700, _hook=_hook, _posix_ops=_posix_ops)
    safe_mkdir_anchored(f"{str(root).rstrip('/')}/_runtime" if _posix_ops is not None else (root / "_runtime"), trusted_root=root, exist_ok=True, mode=0o700, _hook=_hook, _posix_ops=_posix_ops)
    return root


def ensure_control_token(runs_dir: Path | str | None = None, *, _hook: _Hk = None, _posix_ops: Any = None) -> str:
    root = ensure_runs_root(runs_dir, _hook=_hook, _posix_ops=_posix_ops)
    rt = f"{str(root).rstrip('/')}/_runtime" if _posix_ops is not None else (root / "_runtime")
    tp: Path | str = f"{rt}/orchestrator_control.token" if _posix_ops is not None else (rt / "orchestrator_control.token")
    lp: Path | str = f"{rt}/orchestrator_control.token.lock" if _posix_ops is not None else (rt / "orchestrator_control.token.lock")
    with file_lock(lp, timeout_s=10.0, trusted_root=root, _hook=_hook, _posix_ops=_posix_ops):
        existing = safe_read_anchored(tp, trusted_root=root, missing_ok=True, require_private=True, _hook=_hook, _posix_ops=_posix_ops).strip()
        if len(existing) >= 32:
            return existing
        tok = secrets.token_hex(24)
        atomic_write(tp, tok + "\n", mode=0o600, trusted_root=root, _hook=_hook, _posix_ops=_posix_ops)
        return tok


def generate_task_id(prefix: str, runs_dir: Path | None = None) -> str:
    root = ensure_runs_root(runs_dir)
    pfx = re.sub(r"[^A-Z0-9]", "", prefix.upper()) or "TASK"
    tag = local_date_compact()
    pat = re.compile(rf"^{re.escape(pfx)}-{tag}-(\d{{3,}})$")
    existing = {c.name for c in root.iterdir() if c.is_dir() and not c.name.startswith("_")}
    hi = max((int(m.group(1)) for name in existing if (m := pat.match(name))), default=0)
    seq = hi + 1
    while f"{pfx}-{tag}-{seq:03d}" in existing:
        seq += 1
    return f"{pfx}-{tag}-{seq:03d}"


def task_dir_for(task_id: str, runs_dir: Path | None = None) -> Path:
    require(bool(TASK_ID_RE.fullmatch(task_id or "")), f"Invalid task_id: {task_id!r}")
    d = ensure_runs_root(runs_dir) / task_id
    if is_symlink_or_reparse(d):
        raise SecurityViolationError(f"Refusing symlink task dir: {d}")
    return d


def leases_path_for(runs_dir: Path | None = None) -> Path: return ensure_runs_root(runs_dir) / "_runtime" / "leases.json"
def schedule_path_for(task_dir: Path) -> Path: return task_dir / "schedule.json"
def outbound_auth_path_for(task_dir: Path) -> Path: return task_dir / "outbound_auth.json"
def read_json(path: Path) -> Any: return json.loads(safe_read_anchored(path))
def write_json(path: Path, obj: Any) -> None: atomic_write(path, json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n", mode=0o600)
def read_text_if_exists(path: Path) -> str: return safe_read_anchored(path, missing_ok=True)


def append_audit(task_dir: Path, event: str, details: dict[str, Any] | None = None) -> None:
    safe_append_line(task_dir / "audit.jsonl", canonical_json({"ts": utc_now_iso(), "event": event, "details": details or {}}) + "\n", mode=0o600, trusted_root=task_dir)


def compute_plan_binding(task_dir: Path) -> str:
    ac = read_json(task_dir / "acceptance_criteria.json") if (task_dir / "acceptance_criteria.json").is_file() else []
    binding = {"plan_md": read_text_if_exists(task_dir / "plan.md"), "acceptance_criteria": ac}
    task_path = task_dir / "task.json"
    task = read_json(task_path) if task_path.is_file() else {}
    protocol = task_protocol(task)
    if task.get("domain"):
        binding["domain"] = task["domain"]
    if protocol != LEGACY_PROTOCOL:
        binding["review_protocol"] = protocol
    return sha256_text(canonical_json(binding))


def compute_scope_fingerprint(ws_root: Path | str, scopes: Iterable[str], expected_real_root: str = "", *, _hook: _Hk = None, _posix_ops: Any = None) -> str:
    return sha256_text(canonical_json(safe_hash_scope_anchored(ws_root, scopes, expected_real_root=expected_real_root, _hook=_hook, _posix_ops=_posix_ops)))


def compute_deliverable_fingerprint(ws_root: Path | str, write_scope: Iterable[str], affected_files: Iterable[str] = (), expected_real_root: str = "") -> str:
    return compute_scope_fingerprint(ws_root, [*write_scope, *affected_files], expected_real_root=expected_real_root)


def init_task_files(
    *, task_id: str, task_type: str, level: int, sanitized_goal: str, write_scope: list[str],
    non_goals: list[str], risk_flags: list[str], adapter_name: str, workspace_root: Path,
    conversation_id: str = "", default_ac: list[dict[str, Any]] | None = None, runs_dir: Path | None = None,
    logical_task_id: str = "", parent_task_id: str = "", attempt_id: str = "attempt-1", profile_name: str = "standard",
    review_protocol: str = LEGACY_PROTOCOL,
    domain: dict[str, Any] | None = None,
    _hook: Callable[..., None] | None = None,
) -> Path:
    validate_protocol(review_protocol)
    require(bool(TASK_ID_RE.fullmatch(task_id or "")), f"Invalid task_id: {task_id!r}")
    root = ensure_runs_root(runs_dir, _hook=_hook)
    d = root / task_id
    require(not d.exists(), f"Task already exists: {task_id}")
    safe_mkdir_anchored(d, trusted_root=root, exist_ok=False, mode=0o700, _hook=_hook)
    ws_real, now = verify_trusted_workspace_root(workspace_root), utc_now_iso()
    norm_scope = [normalize_rel_path(s) for s in write_scope if s.strip()]
    write_json(d / "task.json", {
        "task_id": task_id, "logical_task_id": logical_task_id, "parent_task_id": parent_task_id,
        "attempt_id": attempt_id, "task_type": task_type, "level": int(level), "profile_name": profile_name,
        "review_protocol": review_protocol,
        **({"domain": domain} if domain else {}),
        "sanitized_goal": sanitized_goal, "original_objective": sanitized_goal, "write_scope": norm_scope,
        "non_goals": list(non_goals), "risk_flags": sorted(set(risk_flags)), "adapter_name": adapter_name,
        "workspace_root": str(ws_real), "trusted_workspace_real_root": str(ws_real),
        "conversation_id": conversation_id, "has_schedule": False, "created_at": now,
    })
    for fn in ("plan.md", "execution_report.md", "response.md", "acceptance.md"):
        atomic_write(d / fn, "", mode=0o600, trusted_root=d)
    write_json(d / "acceptance_criteria.json", list(default_ac or []))
    write_json(d / "plan_review.json", {"rounds": [], "latest": None})
    write_json(d / "final_review.json", {"rounds": [], "latest": None})
    write_json(d / "validation.json", {"status": "NOT_RUN", "mode": "formal", "checks": []})
    write_json(d / "deferred_suggestions.json", {"items": []})
    plan_sha = compute_plan_binding(d)
    deliv_sha = compute_deliverable_fingerprint(ws_real, norm_scope, expected_real_root=str(ws_real))
    write_json(d / "state.json", {
        "phase": "READY" if int(level) == 1 else "PLANNING", "plan_rounds": 0, "final_rounds": 0,
        "plan_binding_sha256": plan_sha, "approved_plan_sha256": plan_sha if int(level) == 1 else "",
        "frozen_contract_sha256": "",
        "deliverable_sha256": deliv_sha, "final_reviewed_sha256": "", "accepted_sha256": "",
        "validation_stale": True, "affected_files": [], "workers": {}, "open_blocking_issues": {},
        "preview_fingerprint": "", "pending_review_stage": "", "waiting_auth_reason": "", "block_reason": "",
        "user_paused": False, "pause_reason": "", "stop_continue_count": 0, "ac_results": [], "updated_at": now,
    })
    append_audit(d, "task_created", {"level": int(level), "profile": profile_name, "scope": norm_scope})
    return d


def compute_effective_state(task_dir: Path) -> tuple[str, dict[str, Any], dict[str, Any]]:
    t, s = read_json(task_dir / "task.json"), read_json(task_dir / "state.json")
    phase = s["phase"] = normalize_phase(s.get("phase", "CREATED"))
    ws, exp = Path(t["workspace_root"]), str(t.get("trusted_workspace_real_root") or "")
    cur_plan, cur_deliv = compute_plan_binding(task_dir), compute_deliverable_fingerprint(ws, t.get("write_scope", []), s.get("affected_files", []), expected_real_root=exp)
    s["plan_binding_sha256"], s["deliverable_sha256"] = cur_plan, cur_deliv
    val = read_json(task_dir / "validation.json") if (task_dir / "validation.json").is_file() else {}
    try:
        require_formal_validation(t, val, cur_deliv, plan_binding_sha256=cur_plan)
    except ValueError:
        s["validation_stale"] = True
    else:
        s["validation_stale"] = False
    approved = str(s.get("approved_plan_sha256") or "")
    if phase in ("RETIRED", "SUPERSEDED"):
        return phase, t, s
    if int(t.get("level", 2)) >= 2 and approved and approved != cur_plan and phase not in ("DONE", "BLOCKED"): return "REPLAN", t, s
    if phase == "AWAIT_SIGNOFF" and s.get("final_reviewed_sha256") and s["final_reviewed_sha256"] != cur_deliv: return "STALE", t, s
    if phase == "DONE" and s.get("accepted_sha256") and s["accepted_sha256"] != cur_deliv: return "STALE", t, s
    return phase, t, s


def list_tasks(runs_dir: Path | None = None, *, include_done: bool = True) -> list[dict[str, Any]]:
    rows = []
    for c in sorted(ensure_runs_root(runs_dir).iterdir()):
        if c.is_dir() and not c.name.startswith("_") and (c / "task.json").is_file():
            eff, t, s = compute_effective_state(c)
            if include_done or eff not in ("DONE", "RETIRED", "SUPERSEDED"):
                rows.append({
                    "task_id": t["task_id"], "logical_task_id": t.get("logical_task_id", ""),
                    "task_type": t["task_type"], "level": t["level"], "profile_name": t.get("profile_name", "standard"),
                    "phase": eff, "stored_phase": s["phase"], "sanitized_goal": t["sanitized_goal"],
                    "pending_review_stage": s.get("pending_review_stage", ""), "validation_stale": s["validation_stale"],
                    "user_paused": bool(s.get("user_paused", False)), "updated_at": s.get("updated_at", ""),
                })
    return rows


def load_sessions(runs_dir: Path | None = None) -> dict[str, Any]:
    p = (runs_dir or default_runs_dir()) / "_runtime" / "sessions.json"
    return read_json(p) if p.is_file() else {}


def save_sessions(sessions: dict[str, Any], runs_dir: Path | None = None) -> None:
    write_json(ensure_runs_root(runs_dir) / "_runtime" / "sessions.json", sessions)


def bind_conversation_task(conversation_id: str, task_id: str, *, is_subagent: bool = False, worker_id: str = "", runs_dir: Path | None = None) -> None:
    if not conversation_id:
        return
    root = ensure_runs_root(runs_dir)
    with file_lock(root / "_runtime" / "sessions.lock", trusted_root=root):
        sessions = load_sessions(root)
        sessions.setdefault(conversation_id, {}).update({"task_id": task_id, "is_subagent": bool(is_subagent), "worker_id": worker_id, "updated_at": utc_now_iso()})
        save_sessions(sessions, root)
