"""Codex CLI isolated read-only reviewer backend."""
from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import tempfile
import threading
import time
from typing import Any, Callable

from .. import __version__
from ..config import ProfileConfig, SecurityConfig
from ..policy import safe_outbound_text
from ..reviewer import (
    ReviewNotSentError,
    ReviewerExecutionError,
    ReviewerUnavailableError,
    SandboxEnvironmentError,
    parse_review_verdict,
    sanitize_diagnostic_tail,
)
from .base import ReviewerBackend, isolated_review_dir, run_cli_process, sanitized_subprocess_env

DISABLED_CODEX_FEATURES = (
    "shell_tool", "unified_exec", "apps", "hooks", "plugins",
    "multi_agent", "multi_agent_v2", "memories", "shell_snapshot",
)
_EFFORT_ORDER = ("max", "xhigh", "high", "medium", "low")
_RATE_LIMIT_BACKOFF_S = (20.0, 45.0, 75.0, 120.0)


def _is_exec_file(p: Path) -> bool:
    return p.is_file() and (os.name == "nt" or os.access(p, os.X_OK))


def find_codex_bin() -> str:
    env_bin = (os.environ.get("CODEX_BIN") or "").strip()
    if env_bin and _is_exec_file(Path(env_bin)):
        return env_bin
    found = shutil.which("codex")
    if found:
        return found
    home = Path.home()
    for cand in (
        Path("/Applications/ChatGPT.app/Contents/Resources/codex-cli/bin/codex"),
        home / ".codex" / "plugins" / ".plugin-appserver" / "codex.exe",
        home / ".codex" / ".sandbox-bin" / "codex.EXE",
    ):
        if _is_exec_file(cand):
            return str(cand)
    raise FileNotFoundError("Could not locate 'codex' CLI binary; install Codex CLI or set CODEX_BIN.")


def load_codex_models_cache() -> dict[str, list[str]]:
    cache_path = Path.home() / ".codex" / "models_cache.json"
    if not cache_path.is_file():
        return {}
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
        out: dict[str, list[str]] = {}
        for item in data.get("models", []):
            slug = item.get("slug")
            if slug:
                out[str(slug)] = [
                    str(e["effort"])
                    for e in item.get("supported_reasoning_levels", [])
                    if isinstance(e, dict) and e.get("effort")
                ]
        return out
    except PermissionError:
        raise
    except Exception:
        return {}


def _select_effort(preferred: str, supported: list[str]) -> str:
    if not supported or preferred in supported:
        return preferred
    for cand_eff in _EFFORT_ORDER:
        if cand_eff in supported:
            return cand_eff
    return supported[-1]


def resolve_codex_model(profile: ProfileConfig, cached: dict[str, list[str]] | None = None) -> tuple[str, str]:
    models = load_codex_models_cache() if cached is None else cached
    if not models:
        return profile.model, profile.effort
    candidates = [profile.model]
    if not profile.strict_model_lock:
        candidates.extend(profile.fallback_models)
    chosen: str | None = None
    for slug in candidates:
        if slug in models:
            chosen = slug
            break
    if chosen is None:
        if profile.strict_model_lock:
            raise ReviewerUnavailableError(
                f"[codex-cli] Locked model '{profile.model}' (fallbacks: {list(profile.fallback_models)}) "
                f"not in local Codex model cache. Silent fallback disabled. Available: {', '.join(sorted(models))}"
            )
        return profile.model, profile.effort
    return chosen, _select_effort(profile.effort, models.get(chosen) or [])


def _initialize_app_server_probe(binary: str, cwd: Path, env: dict[str, str], timeout_s: float = 12.0) -> None:
    args = [binary, "-a", "never", "app-server", "--listen", "stdio://"]
    for flag in DISABLED_CODEX_FEATURES:
        args.extend(["--disable", flag])
    hello = {"id": 1, "method": "initialize", "params": {"clientInfo": {"name": "dualgate_probe", "title": "DualGate startup check", "version": __version__}}}
    with tempfile.TemporaryFile(dir=cwd) as log, sp.Popen(args, cwd=cwd, env=env, stdin=sp.PIPE, stdout=sp.PIPE, stderr=log) as proc:
        timer = threading.Timer(timeout_s, proc.kill)
        timer.start()
        try:
            assert proc.stdin is not None and proc.stdout is not None
            proc.stdin.write((json.dumps(hello) + "\n").encode("utf-8"))
            proc.stdin.flush()
            for _ in range(32):
                line = proc.stdout.readline(65537)
                if not line:
                    log.seek(0)
                    diag = log.read(65536)
                    if b"Operation not permitted" in diag or b"Permission denied" in diag:
                        raise SandboxEnvironmentError("Local sandbox blocks Codex CLI startup (0 rounds consumed)")
                    raise ReviewNotSentError("Codex CLI initialize handshake closed prematurely")
                reply = json.loads(line)
                if isinstance(reply, dict) and reply.get("id") == 1:
                    if reply.get("error") is not None or not isinstance(reply.get("result"), dict):
                        raise ReviewNotSentError("Codex CLI initialize handshake returned error")
                    break
            else:
                raise ReviewNotSentError("Codex CLI did not return initialize reply")
            proc.stdin.close()
            proc.wait(timeout=5)
        finally:
            timer.cancel()
            if proc.poll() is None:
                proc.kill()
            timer.join()


class CodexCliBackend(ReviewerBackend):
    name = "codex-cli"

    def __init__(
        self,
        *,
        bin_fn: Callable[[], str] = find_codex_bin,
        run_fn: Callable[..., sp.CompletedProcess[str]] = run_cli_process,
        cache_fn: Callable[[], dict[str, list[str]]] = load_codex_models_cache,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self._bin_fn = bin_fn
        self._run_fn = run_fn
        self._cache_fn = cache_fn
        self._sleep_fn = sleep_fn

    def resolve_profile(self, profile: ProfileConfig) -> ProfileConfig:
        profile = super().resolve_profile(profile)
        if profile.strict_model_lock or not profile.fallback_models:
            return profile
        model, effort = resolve_codex_model(profile, self._cache_fn())
        return replace(profile, model=model, effort=effort, fallback_models=())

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
        codex_home = Path.home() / ".codex"
        try:
            if codex_home.exists():
                os.listdir(codex_home)
            cached = self._cache_fn()
        except PermissionError:
            info["sandbox_restricted"] = True
            info["available"] = True
            info["error"] = "Local sandbox blocks reading ~/.codex; run live review command outside sandbox"
            return info
        if cached:
            try:
                rm, reff = resolve_codex_model(profile, cached)
                info["model"], info["effort"], info["model_verified"] = rm, reff, True
            except Exception as exc:
                info["error"] = str(exc)
                return info
        info["available"] = True
        return info

    def probe_startup(self, profile: ProfileConfig, workspace_root: Path) -> None:
        try:
            binary = self._bin_fn()
        except Exception as exc:
            raise ReviewNotSentError(f"Codex CLI not found: {exc}") from exc
        codex_home = Path.home() / ".codex"
        try:
            if codex_home.exists():
                os.listdir(codex_home)
                auth_p = codex_home / "auth.json"
                if auth_p.exists():
                    with auth_p.open("rb") as fh:
                        fh.read(1)
            cached = self._cache_fn()
        except PermissionError as exc:
            raise SandboxEnvironmentError("Local sandbox blocks reading ~/.codex credentials (0 rounds consumed)") from exc
        if cached:
            try:
                resolve_codex_model(profile, cached)
            except ReviewerUnavailableError as exc:
                raise ReviewNotSentError(str(exc)) from exc
        env = sanitized_subprocess_env()
        with isolated_review_dir(workspace_root, prefix="dualgate-probe-") as folder:
            login = sp.run([binary, "login", "status"], cwd=folder, env=env, timeout=8, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
            if login.returncode != 0:
                raise ReviewNotSentError("Codex CLI login status check failed")
            _initialize_app_server_probe(binary, folder, env)
            if os.environ.get("CODEX_SANDBOX_NETWORK_DISABLED") == "1":
                raise SandboxEnvironmentError("Network disabled inside sandbox before dispatch")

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
            cached = self._cache_fn()
            resolved_model, resolved_effort = resolve_codex_model(profile, cached)
            self.check_cli_recipient(replace(profile, model=resolved_model), expected_recipient)
        except PermissionError as exc:
            raise SandboxEnvironmentError("Local sandbox blocks reading ~/.codex (0 rounds consumed)") from exc
        except (ReviewerUnavailableError, FileNotFoundError, OSError) as exc:
            raise ReviewNotSentError(f"Codex reviewer preparation failed: {exc}") from exc

        env = sanitized_subprocess_env()
        with isolated_review_dir(workspace_root, prefix="dualgate-codex-") as folder, isolated_review_dir(workspace_root, prefix="dualgate-schema-") as sdir:
            (folder / ".relay_handoff.md").write_text(clean_packet, encoding="utf-8")
            ext_schema = sdir / "review_verdict.schema.json"
            if schema_path.is_file():
                ext_schema.write_text(schema_path.read_text(encoding="utf-8"), encoding="utf-8")

            deadline = time.monotonic() + max(1, int(timeout_s))

            def _exec(model_slug: str, effort_lvl: str) -> sp.CompletedProcess[str]:
                args = [
                    binary, "-a", "never", "exec", "--skip-git-repo-check", "--ephemeral",
                    "--ignore-user-config", "--strict-config", "--model", model_slug,
                    "-c", f'model_reasoning_effort="{effort_lvl}"', "-c", 'web_search="disabled"',
                    "-s", "read-only",
                ]
                if ext_schema.is_file():
                    args.extend(["--output-schema", str(ext_schema)])
                for flag in DISABLED_CODEX_FEATURES:
                    args.extend(["--disable", flag])
                args.append("-")
                proc_res: sp.CompletedProcess[str] | None = None
                for attempt in range(len(_RATE_LIMIT_BACKOFF_S) + 1):
                    rem_s = max(1, int(deadline - time.monotonic()))
                    try:
                        proc_res = self._run_fn(args, input_text=clean_packet, cwd=folder, env=env, timeout_s=rem_s)
                    except sp.TimeoutExpired as exc:
                        raise ReviewerExecutionError(f"Codex reviewer timed out after {timeout_s}s") from exc
                    if proc_res.returncode == 0:
                        return proc_res
                    err_low = (proc_res.stderr or "").lower()
                    is_rate_limited = (
                        not (proc_res.stdout or "").strip()
                        and ("429" in err_low or "too many requests" in err_low or "rate limit" in err_low)
                    )
                    if not is_rate_limited or attempt >= len(_RATE_LIMIT_BACKOFF_S):
                        return proc_res
                    delay = _RATE_LIMIT_BACKOFF_S[attempt]
                    if time.monotonic() + delay >= deadline:
                        return proc_res
                    self._sleep_fn(delay)
                assert proc_res is not None
                return proc_res

            proc = _exec(resolved_model, resolved_effort)
            if proc.returncode != 0:
                err = (proc.stderr or "").strip()
                err_low = err.lower()
                safe_300 = sanitize_diagnostic_tail(err, max_chars=300, security_cfg=security_cfg)
                safe_400 = sanitize_diagnostic_tail(err, max_chars=400, security_cfg=security_cfg)
                if not (proc.stdout or "").strip() and (
                    "429" in err_low
                    or "too many requests" in err_low
                    or "rate limit" in err_low
                ):
                    raise ReviewNotSentError(f"Codex review rate-limited after bounded backoff: {safe_300}")
                if not (proc.stdout or "").strip() and (
                    "failed to prepare windows sandbox wrapper" in err_low
                    or "model_not_in_accessible_catalog" in err_low
                    or "code -32603" in err_low
                    or re.search(r"file exists \(os error 17\)", err_low)
                ):
                    raise ReviewNotSentError(f"Codex review not dispatched (0 rounds consumed): {safe_300}")
                raise ReviewerExecutionError(f"Codex CLI failed (rc={proc.returncode}): {safe_400}")

            try:
                return parse_review_verdict(proc.stdout, security_cfg=security_cfg, protocol_version=profile.review_protocol)
            except Exception as exc:
                raise ReviewerExecutionError(f"Codex CLI returned invalid verdict JSON: {exc}") from exc
