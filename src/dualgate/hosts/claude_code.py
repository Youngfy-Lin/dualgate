"""Claude Code lifecycle hook protocol adapter (.claude/settings.json)."""
from __future__ import annotations

from typing import Any

from .core import HookCore, HookEvent

WRITE_TOOLS = frozenset({"Write", "Edit", "MultiEdit", "NotebookEdit"})
READ_TOOLS = frozenset({"Read", "Glob", "Grep", "LS"})
SPAWN_TOOLS = frozenset({"Task", "Agent"})


def _extract_paths(tool_name: str, raw_input: Any, cwd: str) -> tuple[list[str], bool]:
    """Extract all effective filesystem target paths without stripping meaningful filename whitespace."""
    if not isinstance(raw_input, dict):
        return [], tool_name in WRITE_TOOLS or tool_name in READ_TOOLS
    out: list[str] = []
    incomplete = False
    for k in ("file_path", "notebook_path", "path"):
        v = raw_input.get(k)
        if isinstance(v, str) and v != "":
            out.append(v)
        elif v is not None and not isinstance(v, str):
            incomplete = True
    if not out and tool_name in ("Glob", "Grep", "LS"):
        out.append(cwd if cwd else ".")
    if tool_name in (WRITE_TOOLS | READ_TOOLS) and not out:
        incomplete = True
    return out, incomplete


def _tool_kind(name: str) -> str:
    if name in WRITE_TOOLS:
        return "WRITE_FS"
    if name in READ_TOOLS:
        return "READ_FS"
    if name == "Bash":
        return "EXEC_CMD"
    if name in SPAWN_TOOLS:
        return "SPAWN_AGENT"
    return "OTHER"


def handle_claude_code_event(core: HookCore, event: str, payload: dict[str, Any]) -> dict[str, Any]:
    eff_event = event or str(payload.get("hook_event_name") or "")
    tool_name = str(payload.get("tool_name") or "")
    raw_input = payload.get("tool_input")
    tool_input = raw_input if isinstance(raw_input, dict) else {}
    cwd = str(payload.get("cwd") or "")
    targets, incomplete = _extract_paths(tool_name, raw_input, cwd)
    ev = HookEvent(
        session_id=str(payload.get("session_id") or ""),
        prompt_text=str(payload.get("prompt") or ""),
        invocation_num=0,
        tool_kind=_tool_kind(tool_name),
        tool_name=tool_name,
        target_paths=targets,
        target_extraction_incomplete=incomplete,
        command=str(tool_input.get("command") or ""),
        stop_hook_active=bool(payload.get("stop_hook_active", False)),
        cwd=cwd,
    )

    if eff_event == "SessionStart":
        dec = core.on_session_start(ev)
        if dec.system_message:
            return {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": dec.system_message}}
        return {}
    if eff_event == "UserPromptSubmit":
        dec = core.on_prompt_submit(ev)
        if dec.system_message:
            return {"hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": dec.system_message}}
        return {}
    if eff_event == "PreToolUse":
        dec = core.on_pre_tool_use(ev)
        if dec.action == "deny":
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": dec.reason,
                }
            }
        # Do not emit affirmative permissionDecision="allow"; let Claude Code apply its own permission prompts.
        return {}
    if eff_event == "PostToolUse":
        core.on_post_tool_use(ev)
        return {}
    if eff_event == "Stop":
        dec = core.on_stop(ev)
        if dec.action == "continue":
            return {"decision": "block", "reason": dec.reason}
        return {}
    return {}
