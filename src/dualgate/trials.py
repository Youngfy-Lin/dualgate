"""Bounded local experiment records. No shell execution, dispatch, official validation or deployment."""
from __future__ import annotations

import difflib
import json
from pathlib import Path
import re
import time
import uuid

from .extensions import check_material, require_policy
from .policy import (
    atomic_write, canonical_json, is_symlink_or_reparse, normalize_rel_path, require,
    require_outbound_path, safe_mkdir_anchored, safe_outbound_text, safe_read_anchored, sha256_text,
)
from .state import compute_effective_state, file_lock, task_dir_for

MAX_BYTES, MAX_EVENTS, MAX_SECONDS = 1_048_576, 64, 14_400


class TrialStore:
    """Keep trials outside both the workspace and the official runs directory."""

    def __init__(self, orchestrator, area, clock=time.time):
        self.orch, self.clock = orchestrator, clock
        self.area = Path(area).absolute()
        require(self.area == self.area.resolve() and not is_symlink_or_reparse(self.area),
                "Trial area must be a real local directory")
        for reserved in (orchestrator.workspace_root, orchestrator.runs_dir):
            require(not self.area.is_relative_to(reserved) and not Path(reserved).is_relative_to(self.area),
                    "Trial area overlaps the workspace or ledger")

    def _task(self, tid):
        self.orch.admission.require_open()
        phase, task, state = compute_effective_state(task_dir_for(tid, self.orch.runs_dir))
        require(task["task_id"] == tid and Path(task["workspace_root"]).resolve() == self.orch.workspace_root,
                "Trial ownership mismatch")
        require_policy(task, self.orch.domain_policy)
        return phase, task, state

    def create(self, tid, purpose, *, max_bytes=65536, max_events=12, seconds=3600, confirm=None):
        phase, task, state = self._task(tid)
        require(phase in ("REPLAN", "PLANNING") and purpose.strip(), "Expected an unapproved plan and a purpose")
        safe_outbound_text(purpose, label="trial purpose", max_chars=1000)
        for value, cap in ((max_bytes, MAX_BYTES), (max_events, MAX_EVENTS), (seconds, MAX_SECONDS)):
            require(type(value) is int and 0 < value <= cap, "Invalid trial limits")
        trial = uuid.uuid4().hex
        approval = dict(trial_id=trial, task_id=tid, logical_task_id=task["logical_task_id"],
                        area=str(self.area), workspace=task["workspace_root"], purpose=purpose,
                        plan=state["plan_binding_sha256"], scope=task["write_scope"],
                        max_bytes=max_bytes, max_events=max_events, seconds=seconds)
        require(confirm is not None and confirm(json.loads(canonical_json(approval))) is True,
                "Explicit human approval required for this trial")
        phase2, task2, state2 = self._task(tid)
        require(phase2 == phase and task == task2 and state == state2, "Trial approval expired")
        require(self.area == self.area.resolve(), "Trial area changed")
        safe_mkdir_anchored(self.area)
        directory = safe_mkdir_anchored(self.area / trial, trusted_root=self.area, exist_ok=False)
        record = dict(approval=approval, created=self.clock(), events=[], bytes=0)
        atomic_write(directory / "trial.json", canonical_json(record), trusted_root=self.area)
        return approval

    def _read(self, trial):
        require(bool(re.fullmatch("[0-9a-f]{32}", trial)), "Invalid trial ID")
        directory = self.area / trial
        require(directory.resolve() == directory and not is_symlink_or_reparse(directory), "Unsafe trial directory")
        record = json.loads(safe_read_anchored(directory / "trial.json", trusted_root=self.area))
        approval = record["approval"]
        require(approval["trial_id"] == trial and Path(approval["area"]) == self.area
                and Path(approval["workspace"]) == self.orch.workspace_root, "Wrong trial owner")
        require(record["bytes"] == sum(len(e["text"].encode()) for e in record["events"])
                and all(sha256_text(e["text"]) == e["sha256"] for e in record["events"]), "Trial artifact changed")
        return directory, approval, record

    def record(self, trial, name, text, *, kind="draft"):
        directory, _, _ = self._read(trial)
        with file_lock(directory / ".lock", trusted_root=self.area):
            _, approval, data = self._read(trial)
            phase, task, state = self._task(approval["task_id"])
            require(phase in ("REPLAN", "PLANNING") and state["plan_binding_sha256"] == approval["plan"]
                    and task["logical_task_id"] == approval["logical_task_id"], "Trial no longer current")
            require(0 <= self.clock() - data["created"] < approval["seconds"], "Trial expired")
            require(kind in ("draft", "observation", "comparison") and name == normalize_rel_path(name),
                    "Unsupported trial artifact")
            require_outbound_path(name, self.orch.config.security)
            if task.get("domain"):
                check_material(self.orch.domain_policy, task["domain"]["kind"], name)
            size = len(text.encode())
            require(0 < size <= approval["max_bytes"] - data["bytes"]
                    and len(data["events"]) < approval["max_events"], "Trial limit reached")
            safe_outbound_text(text, label="trial artifact", max_chars=MAX_BYTES, security_cfg=self.orch.config.security)
            event = dict(name=name, kind=kind, sha256=sha256_text(text), at=self.clock(), text=text)
            data["events"].append(event)
            data["bytes"] += size
            atomic_write(directory / "trial.json", canonical_json(data), trusted_root=self.area)
            return {k: v for k, v in event.items() if k != "text"}

    def compare(self, trial, name, observed, expected):
        """Record a deterministic comparison of supplied results, never a formal PASS."""
        result = {"observed": observed, "expected": expected, "equal": observed == expected}
        self.record(trial, name, canonical_json(result), kind="comparison")
        return result

    def inspect(self, trial):
        return self._read(trial)[2]

    def propose(self, trial, name, *, confirm=None):
        """Return a human-approved diff for a normal scoped worker. Never apply it here."""
        _, approval, record = self._read(trial)
        phase, task, state = self._task(approval["task_id"])
        require(phase == "READY" and state["approved_plan_sha256"] == state["plan_binding_sha256"]
                and task["logical_task_id"] == approval["logical_task_id"], "A current approved plan is required")
        require(name == normalize_rel_path(name) and name in task["write_scope"] and name in approval["scope"],
                "Proposal must be an explicitly scoped file")
        require_outbound_path(name, self.orch.config.security)
        if task.get("domain"):
            check_material(self.orch.domain_policy, task["domain"]["kind"], name)
        draft = next((e for e in reversed(record["events"]) if e["name"] == name and e["kind"] == "draft"), None)
        require(draft is not None, "No draft for this path")
        ws = self.orch.workspace_root
        before = safe_read_anchored(ws / name, trusted_root=ws, missing_ok=True)
        diff = "".join(difflib.unified_diff(before.splitlines(True), draft["text"].splitlines(True), name, name))
        proposal = dict(trial_id=trial, target=name, approved_plan=state["approved_plan_sha256"],
                        before=sha256_text(before), after=draft["sha256"], diff=diff)
        require(diff and confirm is not None and confirm(dict(proposal)) is True, "Explicit adoption approval required")
        require(self._task(approval["task_id"])[2] == state
                and self._read(trial)[2] == record and not state.get("user_paused"), "Stale adoption approval")
        return proposal
