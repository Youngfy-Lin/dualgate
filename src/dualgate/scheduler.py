"""JSON + cross-platform file-locked DAG scheduler, physical read/write leases, and outbound auth store."""
from __future__ import annotations

from collections import deque
import os
from pathlib import Path
import re
import signal
import subprocess
import time
from typing import Any, Callable, Iterable
import uuid

from .policy import (
    SecurityViolationError,
    canonicalize_physical_scope_path,
    normalize_rel_path,
    path_matches_scope,
    physical_paths_overlap,
    require,
    verify_trusted_workspace_root,
)
from .validation import verification_argv, verification_env
from .state import (
    append_audit,
    compute_scope_fingerprint,
    ensure_runs_root,
    file_lock,
    leases_path_for,
    outbound_auth_path_for,
    read_json,
    schedule_path_for,
    utc_now_iso,
    write_json,
)

NODE_STATES = ("PENDING", "READY", "RUNNING", "AWAIT_VERIFY", "VERIFIED", "STALE", "BLOCKED")
NODE_ROLES = ("writer", "readonly_verifier")
NODE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$")
MAX_PARALLEL_WORKERS = 4
MAX_LOGICAL_REWORKS = 2
DEFAULT_LEASE_TTL_S = 1800.0


class LeaseConflictError(ValueError):
    """Raised when a requested lease conflicts with an active lease or concurrency cap."""


class StaleEpochError(ValueError):
    """Raised when a worker callback or action uses an invalidated or stale epoch."""


def _leases_lock(runs_dir: Path) -> Path:
    return ensure_runs_root(runs_dir) / "_runtime" / "leases.lock"


def _schedule_lock(task_dir: Path) -> Path:
    return task_dir / ".schedule.lock"


def _load_leases_unlocked(runs_dir: Path) -> dict[str, Any]:
    p = leases_path_for(runs_dir)
    if not p.is_file():
        return {"schema_version": 1, "updated_at": utc_now_iso(), "leases": {}}
    data = read_json(p)
    if not isinstance(data, dict) or not isinstance(data.get("leases"), dict):
        raise ValueError("Corrupted leases.json")
    return data


def _save_leases_unlocked(runs_dir: Path, data: dict[str, Any]) -> None:
    data["updated_at"] = utc_now_iso()
    write_json(leases_path_for(runs_dir), data)


def _canonical_physical_list(ws_root: Path, scopes: Iterable[str], expected_real_root: str = "") -> list[str]:
    return sorted({
        str(canonicalize_physical_scope_path(ws_root, str(s), expected_real_root=expected_real_root)[0])
        for s in scopes
        if str(s).strip()
    })


def list_active_leases(
    runs_dir: Path, *, task_id: str | None = None, include_invalidated: bool = False, include_guards: bool = False
) -> list[dict[str, Any]]:
    with file_lock(_leases_lock(runs_dir)):
        data = _load_leases_unlocked(runs_dir)
    rows = [
        dict(rec)
        for rec in data["leases"].values()
        if (include_invalidated or not rec.get("invalidated"))
        and (include_guards or not rec.get("is_review_guard"))
        and (not task_id or rec.get("task_id") == task_id)
    ]
    return sorted(rows, key=lambda r: (str(r.get("task_id", "")), str(r.get("worker_id", "")), str(r.get("lease_id", ""))))


def acquire_lease(
    runs_dir: Path,
    *,
    task_id: str,
    worker_id: str,
    role: str,
    workspace_root: Path,
    write_scopes: Iterable[str],
    read_scopes: Iterable[str],
    epoch: int,
    pid: int | None = None,
    ttl_s: float = DEFAULT_LEASE_TTL_S,
    now_epoch: float | None = None,
    expected_real_root: str = "",
) -> dict[str, Any]:
    require(role in NODE_ROLES and epoch >= 1 and ttl_s > 0, f"Invalid lease params: role={role} epoch={epoch}")
    ws_real = verify_trusted_workspace_root(workspace_root, expected_real_root=expected_real_root)
    w_phys = _canonical_physical_list(ws_real, write_scopes, expected_real_root=str(ws_real))
    r_phys = _canonical_physical_list(ws_real, read_scopes, expected_real_root=str(ws_real))
    if role == "readonly_verifier":
        require(not w_phys and bool(r_phys), "readonly_verifier requires empty write_scopes and non-empty read_scopes")
    else:
        require(bool(w_phys), "writer requires non-empty write_scopes")
    now = time.time() if now_epoch is None else float(now_epoch)
    owner_id, lease_id = f"{task_id}:{worker_id}", f"L-{uuid.uuid4().hex[:12]}"
    rec = {
        "lease_id": lease_id,
        "task_id": task_id,
        "worker_id": worker_id,
        "owner_id": owner_id,
        "role": role,
        "workspace_root": str(ws_real),
        "write_scopes": w_phys,
        "read_scopes": r_phys,
        "pid": int(os.getpid() if pid is None else pid),
        "epoch": int(epoch),
        "acquired_epoch": now,
        "expires_epoch": now + float(ttl_s),
        "invalidated": False,
        "revoked": False,
        "is_review_guard": False,
    }
    with file_lock(_leases_lock(runs_dir)):
        data = _load_leases_unlocked(runs_dir)
        active = [lv for lv in data["leases"].values() if not lv.get("invalidated")]
        worker_active = [lv for lv in active if not lv.get("is_review_guard")]
        for lv in worker_active:
            if lv.get("owner_id") == owner_id:
                raise LeaseConflictError(f"Worker {owner_id} already holds active lease {lv.get('lease_id')}")
        if len(worker_active) >= MAX_PARALLEL_WORKERS:
            raise LeaseConflictError(f"Parallel worker lease limit reached ({len(worker_active)}/{MAX_PARALLEL_WORKERS})")
        for lv in active:
            ow, or_ = lv.get("write_scopes") or [], lv.get("read_scopes") or []
            for label, ov in (
                ("write-write", physical_paths_overlap(w_phys, ow)),
                ("write-read", physical_paths_overlap(w_phys, or_)),
                ("read-write", physical_paths_overlap(r_phys, ow)),
            ):
                if ov:
                    raise LeaseConflictError(f"Physical {label} lease conflict with {lv['owner_id']}: {', '.join(ov)}")
        data["leases"][lease_id] = rec
        _save_leases_unlocked(runs_dir, data)
    return rec


def release_lease(runs_dir: Path, *, lease_id: str, owner_id: str = "") -> bool:
    with file_lock(_leases_lock(runs_dir)):
        data = _load_leases_unlocked(runs_dir)
        rec = data["leases"].get(lease_id)
        if not rec or (owner_id and rec.get("owner_id") != owner_id):
            return False
        rec["invalidated"] = True
        rec["released_at"] = utc_now_iso()
        _save_leases_unlocked(runs_dir, data)
        return True


def revoke_lease(runs_dir: Path, *, lease_id: str, owner_id: str = "") -> bool:
    """Revoke a worker lease immediately for callbacks while keeping its physical conflict barrier until quiescence."""
    with file_lock(_leases_lock(runs_dir)):
        data = _load_leases_unlocked(runs_dir)
        rec = data["leases"].get(lease_id)
        if not rec or rec.get("invalidated") or (owner_id and rec.get("owner_id") != owner_id):
            return False
        rec["revoked"] = True
        rec["revoked_at"] = utc_now_iso()
        _save_leases_unlocked(runs_dir, data)
        return True


def acknowledge_lease_stopped(runs_dir: Path, *, lease_id: str, owner_id: str = "") -> bool:
    """Release a revoked (or active) worker's physical reservation once the worker has confirmed quiescence."""
    with file_lock(_leases_lock(runs_dir)):
        data = _load_leases_unlocked(runs_dir)
        rec = data["leases"].get(lease_id)
        if not rec or (owner_id and rec.get("owner_id") != owner_id):
            return False
        now_ts = utc_now_iso()
        rec["invalidated"] = True
        rec["stopped_at"] = now_ts
        rec["released_at"] = now_ts
        _save_leases_unlocked(runs_dir, data)
        return True


def verify_active_lease(
    runs_dir: Path,
    *,
    task_id: str,
    worker_id: str,
    lease_id: str,
    epoch: int | None,
    now_epoch: float | None = None,
) -> tuple[bool, str, dict[str, Any] | None]:
    now = time.time() if now_epoch is None else float(now_epoch)
    with file_lock(_leases_lock(runs_dir)):
        rec = _load_leases_unlocked(runs_dir)["leases"].get(lease_id)
    if not rec or rec.get("invalidated") or rec.get("revoked"):
        return False, "Lease missing, revoked, or invalidated", None
    if rec.get("task_id") != task_id or rec.get("worker_id") != worker_id:
        return False, "Lease owner mismatch", None
    if epoch is not None and int(rec.get("epoch", -1)) != int(epoch):
        return False, "Lease epoch mismatch", None
    if now > float(rec.get("expires_epoch", 0.0)):
        return False, "Lease TTL expired", None
    return True, "ok", dict(rec)


def acquire_final_review_guard(
    runs_dir: Path, *, task_id: str, workspace_root: Path, protected_scopes: Iterable[str], ttl_s: float = 600.0, now_epoch: float | None = None
) -> dict[str, Any]:
    ws_real = verify_trusted_workspace_root(workspace_root)
    r_phys = _canonical_physical_list(ws_real, protected_scopes, expected_real_root=str(ws_real))
    now = time.time() if now_epoch is None else float(now_epoch)
    owner_id, lease_id = f"{task_id}:final_guard", f"G-{uuid.uuid4().hex[:12]}"
    rec = {
        "lease_id": lease_id, "task_id": task_id, "worker_id": "final_guard", "owner_id": owner_id,
        "role": "readonly_verifier", "workspace_root": str(ws_real), "write_scopes": [], "read_scopes": r_phys,
        "pid": os.getpid(), "epoch": 1, "acquired_epoch": now, "expires_epoch": now + ttl_s,
        "invalidated": False, "is_review_guard": True,
    }
    with file_lock(_leases_lock(runs_dir)):
        data = _load_leases_unlocked(runs_dir)
        for lv in data["leases"].values():
            if not lv.get("invalidated") and lv.get("write_scopes"):
                ov = physical_paths_overlap(r_phys, lv["write_scopes"])
                if ov:
                    raise LeaseConflictError(f"Active writer conflicts with final review guard ({lv['owner_id']}): {', '.join(ov)}")
        data["leases"][lease_id] = rec
        _save_leases_unlocked(runs_dir, data)
    return rec


def release_final_review_guard(runs_dir: Path, *, lease_id: str, owner_id: str) -> bool:
    return release_lease(runs_dir, lease_id=lease_id, owner_id=owner_id)


def acquire_verification_guard(
    runs_dir: Path,
    *,
    task_id: str,
    node_id: str,
    workspace_root: Path,
    protected_scopes: Iterable[str],
    ttl_s: float = 300.0,
    now_epoch: float | None = None,
    expected_real_root: str = "",
) -> dict[str, Any]:
    """Acquire a physical read guard blocking overlapping writers while allowing disjoint writes."""
    ws_real = verify_trusted_workspace_root(workspace_root, expected_real_root=expected_real_root)
    r_phys = _canonical_physical_list(ws_real, protected_scopes, expected_real_root=str(ws_real))
    now = time.time() if now_epoch is None else float(now_epoch)
    owner_id, lease_id = f"{task_id}:verify_guard:{node_id}", f"V-{uuid.uuid4().hex[:12]}"
    rec = {
        "lease_id": lease_id, "task_id": task_id, "worker_id": f"verify_guard:{node_id}", "owner_id": owner_id,
        "role": "readonly_verifier", "workspace_root": str(ws_real), "write_scopes": [], "read_scopes": r_phys,
        "pid": os.getpid(), "epoch": 1, "acquired_epoch": now, "expires_epoch": now + float(ttl_s),
        "invalidated": False, "is_review_guard": True,
    }
    with file_lock(_leases_lock(runs_dir)):
        data = _load_leases_unlocked(runs_dir)
        for lv in data["leases"].values():
            if not lv.get("invalidated") and lv.get("write_scopes"):
                ov = physical_paths_overlap(r_phys, lv["write_scopes"])
                if ov:
                    raise LeaseConflictError(f"Active writer conflicts with verify guard ({lv['owner_id']}): {', '.join(ov)}")
        data["leases"][lease_id] = rec
        _save_leases_unlocked(runs_dir, data)
    return rec


def load_schedule_if_exists(task_dir: Path) -> dict[str, Any] | None:
    p = schedule_path_for(task_dir)
    return read_json(p) if p.is_file() else None


def init_schedule(
    task_dir: Path,
    nodes_spec: list[dict[str, Any]],
    *,
    task_id: str,
    task_write_scope: Iterable[str],
    workspace_root: Path,
) -> dict[str, Any]:
    require(isinstance(nodes_spec, list) and bool(nodes_spec), "DAG schedule requires a non-empty nodes list")
    ws_real = verify_trusted_workspace_root(workspace_root)
    parent_scope = [normalize_rel_path(s) for s in task_write_scope if str(s).strip()]
    nodes: dict[str, dict[str, Any]] = {}
    for item in nodes_spec:
        nid = str(item.get("node_id") or "").strip()
        require(bool(NODE_ID_RE.fullmatch(nid)) and nid not in nodes, f"Invalid or duplicate node_id: {nid!r}")
        role = str(item.get("role") or "writer").strip()
        require(role in NODE_ROLES, f"Invalid node role: {role!r}")
        w_sc = [normalize_rel_path(s) for s in (item.get("write_scopes") or []) if str(s).strip()]
        r_sc = [normalize_rel_path(s) for s in (item.get("read_scopes") or []) if str(s).strip()]
        deps = [str(d).strip() for d in (item.get("depends_on") or []) if str(d).strip()]
        if role == "writer":
            require(bool(w_sc), f"Writer node {nid} requires write_scopes")
            for wp in w_sc:
                require(path_matches_scope(wp, parent_scope), f"Node {nid} write path outside task write_scope: {wp}")
        else:
            require(not w_sc and bool(r_sc), f"Verifier node {nid} requires empty write_scopes and non-empty read_scopes")
        nodes[nid] = {
            "node_id": nid, "role": role, "write_scopes": w_sc, "read_scopes": r_sc, "depends_on": deps,
            "state": "PENDING", "epoch": 0, "lease_id": "", "verified_fingerprint": "", "summary": "", "rework_count": 0,
        }

    # Kahn topological sort to reject cycles and missing dependencies
    indeg = {nid: 0 for nid in nodes}
    children: dict[str, list[str]] = {nid: [] for nid in nodes}
    for nid, node in nodes.items():
        for dep in node["depends_on"]:
            require(dep in nodes and dep != nid, f"Node {nid} has invalid dependency: {dep!r}")
            indeg[nid] += 1
            children[dep].append(nid)
    q = deque([nid for nid, deg in indeg.items() if deg == 0])
    visited = 0
    while q:
        cur = q.popleft()
        visited += 1
        for nxt in children[cur]:
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                q.append(nxt)
    require(visited == len(nodes), "Cycle detected in DAG schedule")

    for node in nodes.values():
        if not node["depends_on"]:
            node["state"] = "READY"

    sched = {
        "schema_version": 1,
        "schedule_generation": uuid.uuid4().hex,
        "task_id": task_id,
        "trusted_workspace_real_root": str(ws_real),
        "rework_count": 0,
        "updated_at": utc_now_iso(),
        "nodes": nodes,
    }
    with file_lock(_schedule_lock(task_dir)):
        sched_p = schedule_path_for(task_dir)
        if sched_p.is_file():
            raise ValueError(f"Schedule already initialized for task {task_id}; refusing overwrite")
        write_json(sched_p, sched)
        append_audit(task_dir, "schedule_initialized", {"nodes": sorted(nodes), "generation": sched["schedule_generation"][:12]})
    return sched


def dispatch_node(
    task_dir: Path, runs_dir: Path, *, task_id: str, node_id: str, workspace_root: Path, now_epoch: float | None = None
) -> dict[str, Any]:
    with file_lock(_schedule_lock(task_dir)):
        sched = read_json(schedule_path_for(task_dir))
        node = sched["nodes"].get(node_id)
        require(isinstance(node, dict), f"Unknown DAG node: {node_id}")
        require(node["state"] in ("READY", "STALE"), f"Node {node_id} not dispatchable from state {node['state']}")
        unverified_deps = [dep for dep in node.get("depends_on", []) if sched["nodes"][dep]["state"] != "VERIFIED"]
        require(not unverified_deps, f"Node {node_id} cannot dispatch before dependencies are VERIFIED: {', '.join(unverified_deps)}")
        next_epoch = int(node.get("epoch", 0)) + 1
        lease = acquire_lease(
            runs_dir,
            task_id=task_id,
            worker_id=node_id,
            role=node["role"],
            workspace_root=workspace_root,
            write_scopes=node["write_scopes"],
            read_scopes=node["read_scopes"],
            epoch=next_epoch,
            now_epoch=now_epoch,
            expected_real_root=sched["trusted_workspace_real_root"],
        )
        try:
            node["state"] = "RUNNING"
            node["epoch"] = next_epoch
            node["lease_id"] = lease["lease_id"]
            sched["updated_at"] = utc_now_iso()
            write_json(schedule_path_for(task_dir), sched)
        except BaseException:
            release_lease(runs_dir, lease_id=lease["lease_id"], owner_id=lease["owner_id"])
            raise
        append_audit(task_dir, "node_dispatched", {"node_id": node_id, "epoch": next_epoch, "lease_id": lease["lease_id"]})
        return {"node": dict(node), "lease": lease}


def complete_node(
    task_dir: Path, runs_dir: Path, *, task_id: str, node_id: str, summary: str, epoch: int | None = None, lease_id: str = "", now_epoch: float | None = None
) -> dict[str, Any]:
    if epoch is None or not str(lease_id or "").strip():
        raise StaleEpochError(f"Cannot complete {node_id}: explicit epoch and lease_id are required")
    with file_lock(_schedule_lock(task_dir)):
        sched = read_json(schedule_path_for(task_dir))
        node = sched["nodes"].get(node_id)
        require(isinstance(node, dict), f"Unknown DAG node: {node_id}")
        require(node["state"] == "RUNNING", f"Node {node_id} is not RUNNING (current: {node['state']})")
        if int(epoch) != int(node["epoch"]):
            raise StaleEpochError(f"Stale epoch for {node_id}: {epoch} != {node['epoch']}")
        eff_lease = str(lease_id).strip()
        if eff_lease != str(node.get("lease_id") or ""):
            raise StaleEpochError(f"Stale lease_id for {node_id}: {eff_lease!r} != {node.get('lease_id')!r}")
        ok, reason, _ = verify_active_lease(runs_dir, task_id=task_id, worker_id=node_id, lease_id=eff_lease, epoch=int(epoch), now_epoch=now_epoch)
        if not ok:
            raise StaleEpochError(f"Cannot complete {node_id}: {reason}")
        ws_real = Path(sched["trusted_workspace_real_root"])
        scopes = list(dict.fromkeys([*(node.get("write_scopes") or []), *(node.get("read_scopes") or [])]))
        fp = compute_scope_fingerprint(ws_real, scopes, expected_real_root=str(ws_real))
        release_lease(runs_dir, lease_id=eff_lease, owner_id=f"{task_id}:{node_id}")
        node["state"] = "AWAIT_VERIFY"
        node["lease_id"] = ""
        node["pending_fingerprint"] = fp
        node["summary"] = summary.strip()
        sched["updated_at"] = utc_now_iso()
        write_json(schedule_path_for(task_dir), sched)
        append_audit(task_dir, "node_completed", {"node_id": node_id, "epoch": node["epoch"], "fingerprint": fp[:16]})
        return dict(node)


def _run_command_process_tree(
    command: str,
    *,
    cwd: Path,
    env: dict[str, str],
    timeout_s: int,
    quiescence_out: dict[str, bool],
) -> tuple[int, str, str]:
    """Execute a direct verification command and await full descendant shutdown."""
    quiescence_out["confirmed"] = True
    argv = verification_argv(command)
    quiescence_out["confirmed"] = False
    if os.name == "nt":
        import ctypes
        import ctypes.wintypes as wt

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)

        class _IO_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_ulonglong),
                ("WriteOperationCount", ctypes.c_ulonglong),
                ("OtherOperationCount", ctypes.c_ulonglong),
                ("ReadTransferCount", ctypes.c_ulonglong),
                ("WriteTransferCount", ctypes.c_ulonglong),
                ("OtherTransferCount", ctypes.c_ulonglong),
            ]

        class _BASIC_LIMIT(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", wt.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wt.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wt.DWORD),
                ("SchedulingClass", wt.DWORD),
            ]

        class _EXT_LIMIT(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", _BASIC_LIMIT),
                ("IoInfo", _IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        class _ACCT_INFO(ctypes.Structure):
            _fields_ = [
                ("TotalUserTime", ctypes.c_longlong),
                ("TotalKernelTime", ctypes.c_longlong),
                ("ThisPeriodTotalUserTime", ctypes.c_longlong),
                ("ThisPeriodTotalKernelTime", ctypes.c_longlong),
                ("TotalPageFaultCount", wt.DWORD),
                ("TotalProcesses", wt.DWORD),
                ("ActiveProcesses", wt.DWORD),
                ("TotalTerminatedProcesses", wt.DWORD),
            ]

        class _THREADENTRY32(ctypes.Structure):
            _fields_ = [
                ("dwSize", wt.DWORD),
                ("cntUsage", wt.DWORD),
                ("th32ThreadID", wt.DWORD),
                ("th32OwnerProcessID", wt.DWORD),
                ("tpBasePri", ctypes.c_long),
                ("tpDeltaPri", ctypes.c_long),
                ("dwFlags", wt.DWORD),
            ]

        k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wt.LPCWSTR]
        k32.CreateJobObjectW.restype = wt.HANDLE
        k32.SetInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD]
        k32.SetInformationJobObject.restype = wt.BOOL
        k32.QueryInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD)]
        k32.QueryInformationJobObject.restype = wt.BOOL
        k32.AssignProcessToJobObject.argtypes = [wt.HANDLE, wt.HANDLE]
        k32.AssignProcessToJobObject.restype = wt.BOOL
        k32.TerminateJobObject.argtypes = [wt.HANDLE, wt.UINT]
        k32.TerminateJobObject.restype = wt.BOOL
        k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
        k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
        k32.Thread32First.argtypes = [wt.HANDLE, ctypes.POINTER(_THREADENTRY32)]
        k32.Thread32First.restype = wt.BOOL
        k32.Thread32Next.argtypes = [wt.HANDLE, ctypes.POINTER(_THREADENTRY32)]
        k32.Thread32Next.restype = wt.BOOL
        k32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
        k32.OpenThread.restype = wt.HANDLE
        k32.ResumeThread.argtypes = [wt.HANDLE]
        k32.ResumeThread.restype = wt.DWORD
        k32.CloseHandle.argtypes = [wt.HANDLE]
        k32.CloseHandle.restype = wt.BOOL

        invalid_handle = wt.HANDLE(-1).value
        h_job = k32.CreateJobObjectW(None, None)
        if not h_job:
            quiescence_out["confirmed"] = True
            raise OSError(ctypes.get_last_error(), "CreateJobObjectW failed")

        def _job_active_processes(handle: Any) -> int | None:
            acct = _ACCT_INFO()
            if not k32.QueryInformationJobObject(handle, 1, ctypes.byref(acct), ctypes.sizeof(acct), None):
                return None
            return int(acct.ActiveProcesses)

        proc: subprocess.Popen[str] | None = None
        job_attached = False
        try:
            ext = _EXT_LIMIT()
            ext.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            if not k32.SetInformationJobObject(h_job, 9, ctypes.byref(ext), ctypes.sizeof(ext)):
                quiescence_out["confirmed"] = True
                raise OSError(ctypes.get_last_error(), "SetInformationJobObject failed")

            create_flags = 0x00000004 | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)  # CREATE_SUSPENDED
            try:
                proc = subprocess.Popen(
                    argv,
                    cwd=cwd,
                    env=env,
                    shell=False,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    creationflags=create_flags,
                )
            except BaseException:
                quiescence_out["confirmed"] = True
                raise

            job_attached = bool(k32.AssignProcessToJobObject(h_job, wt.HANDLE(int(proc._handle))))
            snap = k32.CreateToolhelp32Snapshot(0x4, 0)
            resumed = 0
            if snap and snap != invalid_handle:
                try:
                    te = _THREADENTRY32()
                    te.dwSize = ctypes.sizeof(_THREADENTRY32)
                    if k32.Thread32First(snap, ctypes.byref(te)):
                        while True:
                            if te.th32OwnerProcessID == proc.pid:
                                ht = k32.OpenThread(0x2, False, te.th32ThreadID)
                                if ht:
                                    try:
                                        if k32.ResumeThread(ht) != 0xFFFFFFFF:
                                            resumed += 1
                                    finally:
                                        k32.CloseHandle(ht)
                            if not k32.Thread32Next(snap, ctypes.byref(te)):
                                break
                finally:
                    k32.CloseHandle(snap)
            if resumed == 0:
                raise OSError("Failed to resume suspended verification process")

            out_txt, err_txt = proc.communicate(timeout=timeout_s)
            return int(proc.returncode or 0), out_txt or "", err_txt or ""
        finally:
            try:
                if proc is not None:
                    taskkill_ok = False
                    active_cnt = _job_active_processes(h_job) if job_attached else None
                    need_kill = (proc.poll() is None) or (job_attached and (active_cnt is None or active_cnt > 0))
                    if need_kill:
                        if job_attached:
                            k32.TerminateJobObject(h_job, 1)
                        try:
                            proc.kill()
                        except OSError:
                            pass
                        if not job_attached:
                            try:
                                tk = subprocess.run(
                                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                                    capture_output=True,
                                    timeout=5,
                                )
                                taskkill_ok = tk.returncode in (0, 128)
                            except BaseException:
                                taskkill_ok = False
                        try:
                            proc.communicate(timeout=5.0)
                        except BaseException:
                            try:
                                proc.wait(timeout=1.0)
                            except BaseException:
                                pass
                    deadline = time.monotonic() + 5.0
                    while time.monotonic() < deadline:
                        if proc.poll() is None:
                            try:
                                proc.wait(timeout=0.05)
                            except subprocess.TimeoutExpired:
                                pass
                        if job_attached:
                            active_cnt = _job_active_processes(h_job)
                            if proc.poll() is not None and active_cnt == 0:
                                break
                        elif proc.poll() is not None:
                            break
                        time.sleep(0.02)
                    for stream in (proc.stdout, proc.stderr):
                        if stream is not None:
                            try:
                                stream.close()
                            except OSError:
                                pass
                    if job_attached:
                        quiescence_out["confirmed"] = (proc.poll() is not None) and (_job_active_processes(h_job) == 0)
                    else:
                        quiescence_out["confirmed"] = (proc.poll() is not None) and (not need_kill or taskkill_ok)
            finally:
                k32.CloseHandle(h_job)

    # POSIX process-group isolation
    try:
        proc = subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            shell=False,
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except BaseException:
        quiescence_out["confirmed"] = True
        raise

    pgid = proc.pid

    def _pgid_alive() -> bool:
        try:
            os.killpg(pgid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True

    try:
        out_txt, err_txt = proc.communicate(timeout=timeout_s)
        return int(proc.returncode or 0), out_txt or "", err_txt or ""
    finally:
        if proc.poll() is None or _pgid_alive():
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.communicate(timeout=5.0)
            except BaseException:
                try:
                    proc.wait(timeout=1.0)
                except BaseException:
                    pass
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if proc.poll() is None:
                try:
                    proc.wait(timeout=0.05)
                except subprocess.TimeoutExpired:
                    pass
            if proc.poll() is not None and not _pgid_alive():
                break
            time.sleep(0.02)
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        quiescence_out["confirmed"] = (proc.poll() is not None) and (not _pgid_alive())


def verify_node(
    task_dir: Path,
    *,
    node_id: str,
    command: str = "",
    timeout_s: int = 120,
    runs_dir: Path | None = None,
    _after_guard_hook: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    eff_runs = runs_dir if runs_dir is not None else task_dir.parent
    with file_lock(_schedule_lock(task_dir)):
        sched = read_json(schedule_path_for(task_dir))
        node = sched["nodes"].get(node_id)
        require(isinstance(node, dict), f"Unknown DAG node: {node_id}")
        require(node["state"] == "AWAIT_VERIFY", f"Node {node_id} must be AWAIT_VERIFY (current: {node['state']})")
        unverified_deps = [dep for dep in node.get("depends_on", []) if sched["nodes"][dep]["state"] != "VERIFIED"]
        require(not unverified_deps, f"Node {node_id} cannot verify before dependencies are VERIFIED: {', '.join(unverified_deps)}")
        ws_real = verify_trusted_workspace_root(sched["trusted_workspace_real_root"])
        scopes = list(dict.fromkeys([*(node.get("write_scopes") or []), *(node.get("read_scopes") or [])]))
        expected_epoch = int(node["epoch"])
        expected_rework = int(sched.get("rework_count", 0))
        expected_gen = str(sched.get("schedule_generation") or "")
        pending_fp = str(node.get("pending_fingerprint") or "")
        task_id = str(sched.get("task_id") or task_dir.name)
        guard = acquire_verification_guard(
            eff_runs,
            task_id=task_id,
            node_id=node_id,
            workspace_root=ws_real,
            protected_scopes=scopes,
            ttl_s=max(60.0, float(timeout_s) + 60.0),
            expected_real_root=str(ws_real),
        )

    guard_can_release = True
    try:
        if _after_guard_hook is not None:
            _after_guard_hook(guard)
        fp_before = compute_scope_fingerprint(ws_real, scopes, expected_real_root=str(ws_real))
        if pending_fp and fp_before != pending_fp:
            with file_lock(_schedule_lock(task_dir)):
                cur_s = read_json(schedule_path_for(task_dir))
                cur_n = cur_s["nodes"].get(node_id)
                if cur_n and cur_n["state"] == "AWAIT_VERIFY" and int(cur_n["epoch"]) == expected_epoch:
                    cur_n["state"] = "STALE"
                    cur_s["updated_at"] = utc_now_iso()
                    write_json(schedule_path_for(task_dir), cur_s)
            raise SecurityViolationError(f"Scope drifted before verify-node on {node_id}; marked STALE")

        cmd_rc = 0
        if command.strip():
            child_env = verification_env()
            quiescence = {"confirmed": False}
            guard_can_release = False
            try:
                cmd_rc, out_txt, err_txt = _run_command_process_tree(
                    command, cwd=ws_real, env=child_env, timeout_s=timeout_s, quiescence_out=quiescence,
                )
            finally:
                guard_can_release = bool(quiescence.get("confirmed", False))
            if not guard_can_release:
                raise SecurityViolationError(
                    f"verify-node could not confirm process-tree shutdown on {node_id}; verification guard retained"
                )
            require(cmd_rc == 0, f"verify-node command failed (rc={cmd_rc})")

        fp_after = compute_scope_fingerprint(ws_real, scopes, expected_real_root=str(ws_real))
        with file_lock(_schedule_lock(task_dir)):
            cur_s = read_json(schedule_path_for(task_dir))
            cur_n = cur_s["nodes"].get(node_id)
            require(isinstance(cur_n, dict), f"Unknown DAG node: {node_id}")
            if (
                cur_n["state"] != "AWAIT_VERIFY"
                or int(cur_n["epoch"]) != expected_epoch
                or int(cur_s.get("rework_count", 0)) != expected_rework
                or str(cur_s.get("schedule_generation") or "") != expected_gen
            ):
                raise StaleEpochError(f"Schedule changed during verify-node on {node_id}; refusing obsolete verification commit")
            still_unverified = [dep for dep in cur_n.get("depends_on", []) if cur_s["nodes"][dep]["state"] != "VERIFIED"]
            require(not still_unverified, f"Dependencies invalidated during verify-node on {node_id}: {', '.join(still_unverified)}")
            if fp_after != fp_before:
                cur_n["state"] = "STALE"
                cur_s["updated_at"] = utc_now_iso()
                write_json(schedule_path_for(task_dir), cur_s)
                raise SecurityViolationError(f"Scope drifted during verify-node on {node_id}; marked STALE")
            cur_n["state"] = "VERIFIED"
            cur_n["verified_fingerprint"] = fp_after
            unlocked: list[str] = []
            for other_id, other in cur_s["nodes"].items():
                if other["state"] == "PENDING" and all(cur_s["nodes"][d]["state"] == "VERIFIED" for d in other["depends_on"]):
                    other["state"] = "READY"
                    unlocked.append(other_id)
            cur_s["updated_at"] = utc_now_iso()
            write_json(schedule_path_for(task_dir), cur_s)
            append_audit(task_dir, "node_verified", {"node_id": node_id, "unlocked": unlocked})
            return {"node": dict(cur_n), "unlocked": unlocked, "returncode": cmd_rc}
    finally:
        if guard_can_release:
            release_lease(eff_runs, lease_id=guard["lease_id"], owner_id=guard["owner_id"])
        else:
            append_audit(task_dir, "verify_guard_retained", {"node_id": node_id, "lease_id": guard["lease_id"]})


def rework_node(task_dir: Path, runs_dir: Path, *, task_id: str, node_id: str, reason: str = "upstream_rework") -> dict[str, Any]:
    with file_lock(_schedule_lock(task_dir)):
        sched = read_json(schedule_path_for(task_dir))
        node = sched["nodes"].get(node_id)
        require(isinstance(node, dict), f"Unknown DAG node: {node_id}")
        revoked_leases: list[str] = []
        if node.get("lease_id"):
            if revoke_lease(runs_dir, lease_id=node["lease_id"], owner_id=f"{task_id}:{node_id}"):
                revoked_leases.append(node["lease_id"])
            node["lease_id"] = ""
        sched["rework_count"] = int(sched.get("rework_count", 0)) + 1
        node["rework_count"] = int(node.get("rework_count", 0)) + 1
        exceeded = sched["rework_count"] > MAX_LOGICAL_REWORKS
        node["state"] = "BLOCKED" if exceeded else "STALE"
        stale_downstream: list[str] = []
        q = deque([node_id])
        while q:
            cur = q.popleft()
            for oid, other in sched["nodes"].items():
                if cur in other["depends_on"] and oid not in stale_downstream:
                    stale_downstream.append(oid)
                    if other.get("lease_id"):
                        if revoke_lease(runs_dir, lease_id=other["lease_id"], owner_id=f"{task_id}:{oid}"):
                            revoked_leases.append(other["lease_id"])
                        other["lease_id"] = ""
                    other["state"] = "BLOCKED" if exceeded else "STALE"
                    q.append(oid)
        sched["updated_at"] = utc_now_iso()
        write_json(schedule_path_for(task_dir), sched)
        append_audit(
            task_dir, "node_rework",
            {"node_id": node_id, "reason": reason, "rework_count": sched["rework_count"], "downstream": stale_downstream, "revoked_leases": revoked_leases},
        )
        return {"node_id": node_id, "rework_count": sched["rework_count"], "exceeded": exceeded, "downstream": stale_downstream, "revoked_leases": revoked_leases}


def reconcile_schedule(
    task_dir: Path, runs_dir: Path, *, task_id: str, pid_alive_fn: Callable[[int], bool], now_epoch: float | None = None
) -> dict[str, Any]:
    now = time.time() if now_epoch is None else float(now_epoch)
    recovered: list[str] = []
    recovered_guards: list[str] = []
    recovered_orphan_leases: list[str] = []
    with file_lock(_schedule_lock(task_dir)):
        sched = load_schedule_if_exists(task_dir)
        with file_lock(_leases_lock(runs_dir)):
            leases_data = _load_leases_unlocked(runs_dir)
            referenced_running: set[str] = set()
            if sched:
                for nid, node in sched["nodes"].items():
                    if node["state"] != "RUNNING":
                        continue
                    lid = str(node.get("lease_id") or "")
                    if lid:
                        referenced_running.add(lid)
                    rec = leases_data["leases"].get(lid) if lid else None
                    expired = (rec is None) or bool(rec.get("invalidated")) or (now > float(rec.get("expires_epoch", 0.0)))
                    dead = (rec is None) or (not pid_alive_fn(int(rec.get("pid", 0))))
                    if expired and dead:
                        if rec is not None:
                            rec["invalidated"] = True
                            rec["released_at"] = utc_now_iso()
                        node["state"] = "READY"
                        node["lease_id"] = ""
                        node["epoch"] = int(node.get("epoch", 0)) + 1
                        recovered.append(nid)
            for gid, rec in leases_data["leases"].items():
                if rec.get("invalidated") or rec.get("task_id") != task_id:
                    continue
                is_dead = not pid_alive_fn(int(rec.get("pid", 0)))
                is_expired = now > float(rec.get("expires_epoch", 0.0))
                if rec.get("is_review_guard"):
                    if is_expired and is_dead:
                        rec["invalidated"] = True
                        rec["released_at"] = utc_now_iso()
                        recovered_guards.append(gid)
                elif rec.get("revoked"):
                    if is_dead:
                        rec["invalidated"] = True
                        rec["released_at"] = utc_now_iso()
                        recovered_orphan_leases.append(gid)
                elif gid not in referenced_running:
                    if is_expired and is_dead:
                        rec["invalidated"] = True
                        rec["released_at"] = utc_now_iso()
                        recovered_orphan_leases.append(gid)
            if recovered or recovered_guards or recovered_orphan_leases:
                _save_leases_unlocked(runs_dir, leases_data)
        if sched and recovered:
            sched["updated_at"] = utc_now_iso()
            write_json(schedule_path_for(task_dir), sched)
        if recovered or recovered_guards or recovered_orphan_leases:
            append_audit(
                task_dir, "schedule_reconciled",
                {"recovered_nodes": recovered, "recovered_guards": recovered_guards, "recovered_orphan_leases": recovered_orphan_leases},
            )
    return {
        "recovered_nodes": recovered,
        "recovered_guards": recovered_guards,
        "recovered_orphan_leases": recovered_orphan_leases,
    }


def read_outbound_auth_grants(task_dir: Path) -> dict[str, Any]:
    p = outbound_auth_path_for(task_dir)
    return read_json(p) if p.is_file() else {"schema_version": 1, "grants": {}}


def write_outbound_auth_grant(task_dir: Path, stage: str, grant: dict[str, Any]) -> dict[str, Any]:
    data = read_outbound_auth_grants(task_dir)
    data.setdefault("grants", {})[stage] = dict(grant)
    write_json(outbound_auth_path_for(task_dir), data)
    return data
