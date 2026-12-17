"""Deterministic Git pre-commit gate for Codex CLI and generic CLI hosts."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from ..state import default_runs_dir, list_tasks


def check_git_pre_commit(workspace_root: Path, runs_dir: Path | None = None) -> tuple[bool, list[dict[str, Any]], str]:
    eff_runs = runs_dir or default_runs_dir(workspace_root)
    if not eff_runs.is_dir():
        return True, [], "No DualGate runs directory; commit allowed."
    blocking = [
        t for t in list_tasks(eff_runs, include_done=False)
        if int(t.get("level", 1)) >= 2 and not t.get("user_paused")
    ]
    if blocking:
        summary = ", ".join(f"{t['task_id']} ({t['phase']})" for t in blocking)
        return False, blocking, f"Commit blocked by unfinished/stale DualGate Level 2+ task(s): {summary}"
    return True, [], "All active DualGate tasks are DONE or paused; commit allowed."
