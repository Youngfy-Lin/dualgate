"""Multi-host hook dispatcher registry."""
from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any

from ..i18n import ensure_utf8_stdio
from .antigravity import handle_antigravity_event
from .claude_code import handle_claude_code_event
from .codex_git import check_git_pre_commit
from .core import HookCore


def dispatch_host_hook(
    host: str,
    event: str,
    *,
    workspace_root: Path,
    runs_dir: Path | None = None,
    payload: dict[str, Any] | None = None,
) -> int:
    ensure_utf8_stdio()
    if host == "git-pre-commit":
        ok, _, msg = check_git_pre_commit(workspace_root, runs_dir)
        if not ok:
            print(msg, file=sys.stderr)
            return 1
        return 0

    if payload is None:
        raw = sys.stdin.read().strip()
        payload = json.loads(raw) if raw else {}

    core = HookCore(workspace_root, runs_dir=runs_dir)
    if host == "antigravity":
        out = handle_antigravity_event(core, event, payload)
    elif host == "claude-code":
        out = handle_claude_code_event(core, event, payload)
    else:
        raise ValueError(f"Unsupported hook host: {host!r}")
    print(json.dumps(out, ensure_ascii=False))
    return 0


__all__ = ["HookCore", "check_git_pre_commit", "dispatch_host_hook", "handle_antigravity_event", "handle_claude_code_event"]
