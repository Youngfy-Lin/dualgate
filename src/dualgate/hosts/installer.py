"""Multi-host scaffolding installer (`dualgate init --host antigravity|claude-code|codex|all`)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
from typing import Any

from ..policy import atomic_write

_RULE_MD = """---
trigger: always_on
---

# DualGate Dual-Agent Review Workflow

Use **DualGate** for independent plan and final reviews.

- **Level 0** answers questions without a formal task.
- **Level 1** uses local validation and sign-off for small documentation edits. Protected paths can raise the level.
- **Levels 2 and 3** require an approved plan before edits, formal validation, final review and acceptance.
- Select the reviewer profile before starting a task. Have a maintainer inspect each packet and authorize it in a terminal.
- Never commit or push without explicit human confirmation.
"""

_SKILL_MD = """---
name: dualgate
description: >-
  Runbook for the DualGate dual-agent review orchestrator (switchable profiles,
  Codex CLI / Claude CLI / HTTP backends, DAG worker leases, and structured sign-off).
---

# DualGate Runbook

1. Use `python -B -m dualgate profile list` and choose a profile for the new task.
2. Supply the goal on stdin to `begin --type code --level 2 --scope "src/app.py"`.
   Save the returned task ID. Pass it as the first argument to the following task commands.
3. Supply the nine-section Markdown plan to `write-plan` and acceptance criteria JSON to `set-ac` on stdin.
4. Run `plan-review` with `--preview-only`. Ask a maintainer to inspect the full preview and run `authorize` in a terminal.
   Use the preview's exact scope, fields and fingerprint. Never automate confirmation.
5. After approval, use `plan-review` with `--send` and the same fingerprint. Wait for `READY` before editing.
6. Complete any registered workers. For a Python project with a tests directory, use
   `validate` with `--cmd "python -B -m unittest discover -s tests -v"`.
7. After formal validation passes, repeat the preview, human authorization and send steps for `final-review`.
8. At `AWAIT_SIGNOFF`, check the evidence for each criterion. Supply the ledger to `accept` on stdin
   with `--snapshot` set to the value returned by `status`.
"""

_AGENTS_MD = """# DualGate Agent Instructions (Codex CLI / MCP)

Use the registered `dualgate` MCP server or `python -B -m dualgate` for substantive changes.

1. Use `dualgate_route` to classify the task.
2. For levels 2 and 3, use `dualgate_begin`, `dualgate_write_plan` and `dualgate_set_ac` before editing.
3. Request a preview with `dualgate_plan_review`. Ask a maintainer to inspect it and run `dualgate authorize` in a terminal.
4. Send the approved fingerprint as `send_token` and wait for `READY` before editing.
5. Run `dualgate_validate` after editing. Repeat the preview, approval and send steps with `dualgate_final_review`.
6. Use `dualgate_accept` only after checking the final snapshot and evidence.
7. Never run `git commit` or `git push` without explicit human confirmation.
"""

_PRE_COMMIT_SH = """#!/usr/bin/env sh
python -B -m dualgate hook --host git-pre-commit PreCommit
"""


def _write_or_plan(
    target: Path,
    content: str,
    *,
    dry_run: bool,
    force: bool,
    records: list[dict[str, str]],
    mode: int = 0o644,
) -> None:
    rel = str(target)
    if target.exists() and not force:
        records.append({"path": rel, "action": "skipped_exists"})
        return
    if not dry_run:
        atomic_write(target, content, mode=mode)
    records.append({"path": rel, "action": "would_write" if dry_run else "written"})


def _antigravity_hooks_json() -> str:
    cfg = {
        "dualgate": {
            "enabled": True,
            "SessionStart": [{"type": "command", "command": "python -B -m dualgate hook --host antigravity SessionStart", "timeout": 10}],
            "PreInvocation": [{"type": "command", "command": "python -B -m dualgate hook --host antigravity PreInvocation", "timeout": 10}],
            "PreToolUse": [{"matcher": "", "hooks": [{"type": "command", "command": "python -B -m dualgate hook --host antigravity PreToolUse", "timeout": 10}]}],
            "PostToolUse": [{"matcher": "", "hooks": [{"type": "command", "command": "python -B -m dualgate hook --host antigravity PostToolUse", "timeout": 10}]}],
            "Stop": [{"type": "command", "command": "python -B -m dualgate hook --host antigravity Stop", "timeout": 10}],
        }
    }
    return json.dumps(cfg, indent=2) + "\n"


_CLAUDE_HOOK_SPECS: tuple[tuple[str, dict[str, Any]], ...] = (
    ("SessionStart", {"hooks": [{"type": "command", "command": "python -B -m dualgate hook --host claude-code SessionStart"}]}),
    ("UserPromptSubmit", {"hooks": [{"type": "command", "command": "python -B -m dualgate hook --host claude-code UserPromptSubmit"}]}),
    ("PreToolUse", {"matcher": "", "hooks": [{"type": "command", "command": "python -B -m dualgate hook --host claude-code PreToolUse"}]}),
    ("PostToolUse", {"matcher": "", "hooks": [{"type": "command", "command": "python -B -m dualgate hook --host claude-code PostToolUse"}]}),
    ("Stop", {"hooks": [{"type": "command", "command": "python -B -m dualgate hook --host claude-code Stop"}]}),
)
_OWNED_CLAUDE_COMMANDS: frozenset[str] = frozenset(spec["hooks"][0]["command"] for _, spec in _CLAUDE_HOOK_SPECS)


def _is_owned_claude_command(cmd: Any) -> bool:
    return isinstance(cmd, str) and cmd.strip() in _OWNED_CLAUDE_COMMANDS


def _strip_dualgate_claude_hooks(entries: list[Any]) -> list[Any]:
    """Preserve all unrelated and compound Claude Code hook entries while stripping exact installer-owned entries."""
    preserved: list[Any] = []
    for entry in entries:
        if not isinstance(entry, dict):
            preserved.append(entry)
            continue
        sub_hooks = entry.get("hooks")
        if not isinstance(sub_hooks, list):
            if not _is_owned_claude_command(entry.get("command")):
                preserved.append(entry)
            continue
        kept_sub = [
            h for h in sub_hooks
            if not (isinstance(h, dict) and h.get("type") == "command" and _is_owned_claude_command(h.get("command")))
        ]
        if kept_sub:
            updated = dict(entry)
            updated["hooks"] = kept_sub
            preserved.append(updated)
    return preserved


def _claude_settings_json(existing_path: Path, *, force: bool = False) -> str:
    base: dict[str, Any] = {}
    if existing_path.is_file():
        raw = existing_path.read_text(encoding="utf-8")
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            if not force:
                raise ValueError(
                    f"Refusing to overwrite malformed Claude settings JSON at {existing_path}; fix syntax or pass --force"
                ) from exc
            parsed = {}
        if not isinstance(parsed, dict):
            if not force:
                raise ValueError(
                    f"Refusing to overwrite non-object Claude settings JSON at {existing_path}; fix structure or pass --force"
                )
            parsed = {}
        base = parsed
    raw_hooks = base.get("hooks")
    if raw_hooks is None:
        hooks: dict[str, Any] = {}
        base["hooks"] = hooks
    elif isinstance(raw_hooks, dict):
        hooks = raw_hooks
    else:
        if not force:
            raise ValueError(
                f"Refusing to overwrite non-object 'hooks' field in {existing_path}; fix structure or pass --force"
            )
        hooks = {}
        base["hooks"] = hooks

    for ev_name, spec in _CLAUDE_HOOK_SPECS:
        cur = hooks.get(ev_name)
        if cur is None:
            preserved: list[Any] = []
        elif isinstance(cur, list):
            preserved = _strip_dualgate_claude_hooks(cur)
        else:
            if not force:
                raise ValueError(
                    f"Refusing to overwrite non-list hooks['{ev_name}'] in {existing_path}; fix structure or pass --force"
                )
            preserved = []
        hooks[ev_name] = [*preserved, spec]
    return json.dumps(base, indent=2) + "\n"


def _mcp_json() -> str:
    return json.dumps(
        {"mcpServers": {"dualgate": {"command": "python", "args": ["-B", "-m", "dualgate", "mcp-serve"]}}},
        indent=2,
    ) + "\n"


def _codex_config_toml() -> str:
    return (
        "# DualGate MCP server registration for Codex CLI\n"
        "[mcp_servers.dualgate]\n"
        'command = "python"\n'
        'args = ["-B", "-m", "dualgate", "mcp-serve"]\n'
    )


def _privacy_warnings(root: Path) -> list[str]:
    """Check effective rules without overwriting project or user ignore files."""
    targets = {".dualgate.local.toml": ".dualgate.local.toml", ".dualgate/runs/check": ".dualgate/"}
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    try:
        result = subprocess.run(
            ["git", "--no-optional-locks", "-c", "core.fsmonitor=false", "-C", str(root),
             "check-ignore", "--", *targets],
            capture_output=True, timeout=5, env=env,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ["Unable to check Git ignores. Protect .dualgate/ and .dualgate.local.toml before use."]
    if result.returncode not in (0, 1):
        return ["Git ignores unverified. Protect .dualgate/ and .dualgate.local.toml before use."]
    ignored = set(result.stdout.decode("utf-8", errors="replace").splitlines())
    return [f"Check tracking and add {rule} to .gitignore before use." for name, rule in targets.items()
            if name not in ignored]


def install_host_integrations(
    target_root: Path, *, host: str = "all", dry_run: bool = False, force: bool = False
) -> dict[str, Any]:
    root = target_root.resolve()
    hosts = ["antigravity", "claude-code", "codex"] if host == "all" else [host]
    records: list[dict[str, str]] = []
    warnings = _privacy_warnings(root)

    if "antigravity" in hosts:
        _write_or_plan(root / ".agents" / "hooks.json", _antigravity_hooks_json(), dry_run=dry_run, force=force, records=records)
        _write_or_plan(root / ".agents" / "rules" / "dualgate.md", _RULE_MD, dry_run=dry_run, force=force, records=records)
        _write_or_plan(root / ".agents" / "skills" / "dualgate" / "SKILL.md", _SKILL_MD, dry_run=dry_run, force=force, records=records)

    if "claude-code" in hosts:
        settings_p = root / ".claude" / "settings.json"
        merged = _claude_settings_json(settings_p, force=force)
        _write_or_plan(settings_p, merged, dry_run=dry_run, force=True if settings_p.is_file() else force, records=records, mode=0o644)
        _write_or_plan(root / ".mcp.json", _mcp_json(), dry_run=dry_run, force=force, records=records, mode=0o644)
        _write_or_plan(root / "CLAUDE.md", _AGENTS_MD.replace("Codex CLI", "Claude Code"), dry_run=dry_run, force=force, records=records, mode=0o644)
        _write_or_plan(root / ".claude" / "skills" / "dualgate" / "SKILL.md", _SKILL_MD, dry_run=dry_run, force=force, records=records, mode=0o644)

    if "codex" in hosts:
        _write_or_plan(root / "AGENTS.md", _AGENTS_MD, dry_run=dry_run, force=force, records=records, mode=0o644)
        _write_or_plan(root / ".codex" / "config.toml", _codex_config_toml(), dry_run=dry_run, force=force, records=records, mode=0o644)
        _write_or_plan(root / ".githooks" / "pre-commit", _PRE_COMMIT_SH, dry_run=dry_run, force=force, records=records, mode=0o755)

    return {"target_root": str(root), "hosts": hosts, "dry_run": dry_run, "files": records, "warnings": warnings}
