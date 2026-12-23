"""Claude Code CLI isolated read-only reviewer backend."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess as sp
from typing import Any, Callable

from ..config import ProfileConfig, SecurityConfig
from ..policy import canonical_json, safe_outbound_text
from ..reviewer import (
    ReviewNotSentError,
    ReviewerExecutionError,
    SandboxEnvironmentError,
    parse_review_verdict,
    sanitize_diagnostic_tail,
)
from .base import ReviewerBackend, isolated_review_dir, run_cli_process, sanitized_subprocess_env


def _is_exec_file(p: Path) -> bool:
    return p.is_file() and (os.name == "nt" or os.access(p, os.X_OK))


def find_claude_bin() -> str:
    env_bin = (os.environ.get("CLAUDE_BIN") or "").strip()
    if env_bin and _is_exec_file(Path(env_bin)):
        return env_bin
    for name in ("claude", "claude.cmd", "claude.exe"):
        found = shutil.which(name)
        if found:
            return found
    home = Path.home()
    for cand in (
        home / ".claude" / "local" / "claude",
        home / ".claude" / "local" / "claude.exe",
        home / "AppData" / "Roaming" / "npm" / "claude.cmd",
    ):
        if _is_exec_file(cand):
            return str(cand)
    raise FileNotFoundError("Could not locate 'claude' CLI binary; install Claude Code CLI or set CLAUDE_BIN.")


def _extract_claude_verdict_text(stdout_text: str) -> str:
    raw = (stdout_text or "").strip()
    if not raw:
        raise ValueError("Empty stdout from Claude CLI")
    try:
        envelope = json.loads(raw)
    except json.JSONDecodeError:
        return raw
    if isinstance(envelope, dict):
        if isinstance(envelope.get("structured_output"), dict):
            return canonical_json(envelope["structured_output"])
        if isinstance(envelope.get("result"), dict):
            return canonical_json(envelope["result"])
        if isinstance(envelope.get("result"), str) and envelope["result"].strip():
            return envelope["result"].strip()
        if "verdict" in envelope:
            return canonical_json(envelope)
    return raw


class ClaudeCliBackend(ReviewerBackend):
    name = "claude-cli"

    def __init__(
        self,
        *,
        bin_fn: Callable[[], str] = find_claude_bin,
        run_fn: Callable[..., sp.CompletedProcess[str]] = run_cli_process,
    ) -> None:
        self._bin_fn = bin_fn
        self._run_fn = run_fn

    def health(self, profile: ProfileConfig) -> dict[str, Any]:
        info: dict[str, Any] = {
            "backend": self.name, "model": profile.model, "effort": profile.effort,
            "binary": "", "available": False, "sandbox_restricted": False, "model_verified": False, "error": "",
        }
        try:
            info["binary"] = self._bin_fn()
        except Exception as exc:
            info["error"] = str(exc)
            return info
        claude_home = Path.home() / ".claude"
        try:
            if claude_home.exists():
                os.listdir(claude_home)
        except PermissionError:
            info["sandbox_restricted"] = True
            info["available"] = True
            info["error"] = "Local sandbox blocks reading ~/.claude; run live review command outside sandbox"
            return info
        info["available"] = True
        return info

    def probe_startup(self, profile: ProfileConfig, workspace_root: Path) -> None:
        try:
            binary = self._bin_fn()
        except Exception as exc:
            raise ReviewNotSentError(f"Claude CLI not found: {exc}") from exc
        claude_home = Path.home() / ".claude"
        try:
            if claude_home.exists():
                os.listdir(claude_home)
        except PermissionError as exc:
            raise SandboxEnvironmentError("Local sandbox blocks reading ~/.claude credentials (0 rounds consumed)") from exc
        env = sanitized_subprocess_env(("ANTHROPIC_API_KEY",))
        with isolated_review_dir(workspace_root, prefix="dualgate-claude-probe-") as folder:
            proc = sp.run(
                [binary, "--version"], cwd=folder, env=env, timeout=10,
                stdin=sp.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace",
            )
            if proc.returncode != 0:
                safe_diag = sanitize_diagnostic_tail(proc.stderr or proc.stdout, max_chars=200)
                raise ReviewNotSentError(f"Claude CLI startup check failed: {safe_diag}")

    def invoke(
        self,
        packet: str,
        *,
        profile: ProfileConfig,
        schema_path: Path,
        workspace_root: Path,
        timeout_s: int = 900,
        security_cfg: SecurityConfig | None = None,
        expected_recipient: str | None = None,
    ) -> dict[str, Any]:
        clean_packet = safe_outbound_text(packet, label="review_packet", max_chars=profile.budget.max_packet_chars, security_cfg=security_cfg)
        try:
            binary = self._bin_fn()
            schema_str = canonical_json(json.loads(schema_path.read_text(encoding="utf-8"))) if schema_path.is_file() else ""
        except PermissionError as exc:
            raise SandboxEnvironmentError("Local sandbox blocks reading ~/.claude (0 rounds consumed)") from exc
        except (FileNotFoundError, OSError, json.JSONDecodeError) as exc:
            raise ReviewNotSentError(f"Claude reviewer preparation failed: {exc}") from exc

        env = sanitized_subprocess_env(("ANTHROPIC_API_KEY",))
        self.check_cli_recipient(profile, expected_recipient)

        with isolated_review_dir(workspace_root, prefix="dualgate-claude-") as folder:
            (folder / ".relay_handoff.md").write_text(clean_packet, encoding="utf-8")

            def _exec(model_slug: str) -> sp.CompletedProcess[str]:
                args = [
                    binary, "-p", "--no-session-persistence", "--output-format", "json",
                    "--tools", "", "--setting-sources", "", "--model", model_slug,
                ]
                if profile.effort:
                    args.extend(["--effort", profile.effort])
                if schema_str:
                    args.extend(["--json-schema", schema_str])
                try:
                    return self._run_fn(args, input_text=clean_packet, cwd=folder, env=env, timeout_s=timeout_s)
                except sp.TimeoutExpired as exc:
                    raise ReviewerExecutionError(f"Claude reviewer timed out after {timeout_s}s") from exc

            proc = _exec(profile.model)
            if proc.returncode != 0:
                err = (proc.stderr or "").strip()
                err_low = err.lower()
                safe_300 = sanitize_diagnostic_tail(err, max_chars=300, security_cfg=security_cfg)
                safe_400 = sanitize_diagnostic_tail(err, max_chars=400, security_cfg=security_cfg)
                if not (proc.stdout or "").strip() and any(
                    tok in err_low for tok in ("setting-sources", "unknown option")
                ):
                    raise ReviewNotSentError(
                        f"Claude CLI lacks required --setting-sources isolation support (fail-closed, 0 rounds consumed): {safe_300}"
                    )
                if not (proc.stdout or "").strip() and any(
                    tok in err_low for tok in ("not logged in", "authentication", "permission denied", "model_not_found")
                ):
                    raise ReviewNotSentError(f"Claude review not dispatched (0 rounds consumed): {safe_300}")
                raise ReviewerExecutionError(f"Claude CLI failed (rc={proc.returncode}): {safe_400}")

            try:
                verdict_text = _extract_claude_verdict_text(proc.stdout)
                return parse_review_verdict(verdict_text, security_cfg=security_cfg, protocol_version=profile.review_protocol)
            except Exception as exc:
                raise ReviewerExecutionError(f"Claude CLI returned invalid verdict JSON: {exc}") from exc
