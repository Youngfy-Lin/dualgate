"""Google Antigravity lifecycle hook protocol adapter (.agents/hooks.json)."""
from __future__ import annotations

import re
from typing import Any

from .core import HookCore, HookEvent

WRITE_TOOLS = frozenset({"write_file", "edit_file", "replace_file_content", "multi_replace_file_content", "write_to_file", "apply_patch"})
READ_TOOLS = frozenset({"read_file", "view_file", "view_file_outline", "view_code_item", "list_dir", "grep_search", "find_by_name"})
SPAWN_TOOLS = frozenset({"invoke_subagent", "define_subagent", "swarm", "manage_subagents"})
_PATCH_DIRECTIVE_RE = re.compile(r"^\*\*\*\s+(?:Add File|Update File|Delete File|Move to): ?(.+)$")
_UNIFIED_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _strip_diff_path(raw_header_val: str) -> str:
    raw_p = raw_header_val.split("\t", 1)[0]
    if raw_p in ("/dev/null", "dev/null"):
        return ""
    if raw_p.startswith(("a/", "b/")):
        raw_p = raw_p[2:]
    return raw_p


def _extract_patch_targets(patch_text: str) -> list[str]:
    """Parse structured patch targets without confusing hunk content lines with file headers."""
    lines = [raw_line.rstrip("\r") for raw_line in patch_text.splitlines()]
    # Format 1: Custom '*** Begin Patch' / '*** (Add|Update|Delete) File:' directives
    if any(_PATCH_DIRECTIVE_RE.match(ln) for ln in lines):
        paths: list[str] = []
        for ln in lines:
            if m := _PATCH_DIRECTIVE_RE.match(ln):
                p = m.group(1)
                if p and p not in paths:
                    paths.append(p)
        return paths

    # Format 2: Standard unified diff — only accept paired '--- ' / '+++ ' headers outside hunks
    paths = []
    rem_old = 0
    rem_new = 0
    i = 0
    n = len(lines)
    while i < n:
        ln = lines[i]
        if rem_old > 0 or rem_new > 0:
            if ln.startswith(" "):
                rem_old = max(0, rem_old - 1)
                rem_new = max(0, rem_new - 1)
            elif ln.startswith("-"):
                rem_old = max(0, rem_old - 1)
            elif ln.startswith("+"):
                rem_new = max(0, rem_new - 1)
            elif ln.startswith("\\"):
                pass
            else:
                rem_old = 0
                rem_new = 0
                continue
            i += 1
            continue
        if hm := _UNIFIED_HUNK_RE.match(ln):
            rem_old = int(hm.group(2)) if hm.group(2) is not None else 1
            rem_new = int(hm.group(4)) if hm.group(4) is not None else 1
            i += 1
            continue
        if ln.startswith("--- ") and i + 1 < n and lines[i + 1].startswith("+++ "):
            old_p = _strip_diff_path(ln[4:])
            new_p = _strip_diff_path(lines[i + 1][4:])
            for p in (old_p, new_p):
                if p and p not in paths:
                    paths.append(p)
            i += 2
            continue
        i += 1
    return paths


def _extract_paths(tool_name: str, raw_args: Any, cwd: str) -> tuple[list[str], bool]:
    """Extract all effective filesystem target paths without stripping meaningful whitespace."""
    paths: list[str] = []
    incomplete = False
    if tool_name == "apply_patch":
        if isinstance(raw_args, str):
            paths.extend(_extract_patch_targets(raw_args))
            return paths, not bool(paths)
        if isinstance(raw_args, dict):
            for key in ("patch", "input", "diff", "content", "Patch", "PatchText"):
                v = raw_args.get(key)
                if isinstance(v, str) and v:
                    paths.extend(_extract_patch_targets(v))
            for key in ("Path", "path", "TargetFile", "AbsolutePath", "file_path"):
                v = raw_args.get(key)
                if isinstance(v, str) and v != "":
                    paths.append(v)
            return paths, not bool(paths)
        return [], True

    if not isinstance(raw_args, dict):
        return [], tool_name in WRITE_TOOLS or tool_name in READ_TOOLS

    for key in (
        "Path", "path", "TargetFile", "AbsolutePath", "DirectoryPath",
        "SearchPath", "SearchDirectory", "search_directory", "RootPath", "DirPath", "file_path",
    ):
        v = raw_args.get(key)
        if isinstance(v, str) and v != "":
            paths.append(v)
        elif v is not None and not isinstance(v, str):
            incomplete = True
    for key in ("Paths", "paths", "TargetFiles", "files"):
        v = raw_args.get(key)
        if isinstance(v, list):
            for item in v:
                if isinstance(item, str) and item != "":
                    paths.append(item)
                else:
                    incomplete = True
        elif v is not None:
            incomplete = True

    if tool_name in (WRITE_TOOLS | READ_TOOLS) and not paths:
        incomplete = True
    return paths, incomplete


def _tool_kind(name: str) -> str:
    if name in WRITE_TOOLS:
        return "WRITE_FS"
    if name in READ_TOOLS:
        return "READ_FS"
    if name == "run_command":
        return "EXEC_CMD"
    if name in SPAWN_TOOLS:
        return "SPAWN_AGENT"
    return "OTHER"


def handle_antigravity_event(core: HookCore, event: str, payload: dict[str, Any]) -> dict[str, Any]:
    tool_call = payload.get("toolCall")
    if "toolCall" in payload and event in ("PreToolUse", "PostToolUse"):
        if (
            not isinstance(tool_call, dict)
            or not isinstance(tool_call.get("name"), str)
            or not tool_call["name"].strip()
            or tool_call["name"] != tool_call["name"].strip()
            or not isinstance(tool_call.get("args"), dict)
        ):
            if event == "PreToolUse":
                return {"decision": "deny", "reason": "Malformed Antigravity toolCall payload"}
            return {}
        call_name = tool_call["name"]
        call_args = tool_call["args"]
        if any(payload.get(k) not in (None, call_name) for k in ("toolName", "tool_name")) or any(
            payload.get(k) not in (None, call_args) for k in ("toolArgs", "parameters", "toolInput")
        ):
            if event == "PreToolUse":
                return {"decision": "deny", "reason": "Ambiguous Antigravity toolCall fields"}
            return {}
        tool_name = call_name
        raw_args: Any = call_args
    else:
        tool_name = str(payload.get("toolName") or payload.get("tool_name") or "")
        raw_args = payload.get("toolArgs")
        if raw_args is None:
            raw_args = payload.get("parameters")
        if raw_args is None:
            raw_args = payload.get("toolInput")
    tool_args = raw_args if isinstance(raw_args, dict) else {}
    cwd = str(payload.get("cwd") or "")
    targets, incomplete = _extract_paths(tool_name, raw_args, cwd)
    ev = HookEvent(
        session_id=str(payload.get("conversationId") or ""),
        prompt_text=str(payload.get("lastUserInput") or ""),
        invocation_num=int(payload.get("invocationNum") or 0),
        tool_kind=_tool_kind(tool_name),
        tool_name=tool_name,
        target_paths=targets,
        target_extraction_incomplete=incomplete,
        command=str(tool_args.get("CommandLine") or tool_args.get("command") or ""),
        termination_reason=str(payload.get("terminationReason") or ""),
        stop_hook_active=bool(payload.get("continuationActive", False)),
        cwd=cwd,
    )

    if event == "SessionStart":
        dec = core.on_session_start(ev)
        return {"injectSteps": [{"systemMessage": {"systemMessage": dec.system_message}}]} if dec.system_message else {}
    if event == "PreInvocation":
        dec = core.on_prompt_submit(ev)
        return {"injectSteps": [{"systemMessage": {"systemMessage": dec.system_message}}]} if dec.system_message else {}
    if event == "PreToolUse":
        dec = core.on_pre_tool_use(ev)
        return {"decision": "deny", "reason": dec.reason} if dec.action == "deny" else {"decision": "allow"}
    if event == "PostToolUse":
        core.on_post_tool_use(ev)
        return {}
    if event == "Stop":
        dec = core.on_stop(ev)
        return {"decision": "continue", "reason": dec.reason} if dec.action == "continue" else {"decision": "allow"}
    return {}
