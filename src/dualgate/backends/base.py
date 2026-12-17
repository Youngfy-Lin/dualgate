"""Abstract ReviewerBackend interface and subprocess isolation helpers."""
from __future__ import annotations

from abc import ABC, abstractmethod
import contextlib
from dataclasses import replace
import os
from pathlib import Path
import subprocess as sp
import tempfile
from typing import Any, Iterator

from ..config import ProfileConfig, SecurityConfig, recipient_id
from ..policy import require
from ..reviewer import ReviewNotSentError


def sanitized_subprocess_env(extra_keys: tuple[str, ...] = ()) -> dict[str, str]:
    keys = ["HOME", "PATH", "USER", "LANG", "TMPDIR", "TERM", *extra_keys]
    if os.name == "nt":
        keys.extend([
            "SYSTEMROOT", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
            "TEMP", "TMP", "PATHEXT", "COMSPEC", "USERNAME", "HOMEDRIVE", "HOMEPATH",
        ])
    return {k: os.environ[k] for k in keys if k in os.environ}


@contextlib.contextmanager
def isolated_review_dir(workspace_root: Path, prefix: str = "dualgate-review-") -> Iterator[Path]:
    ws_resolved = workspace_root.resolve()
    with tempfile.TemporaryDirectory(prefix=prefix) as tmp:
        folder = Path(tmp).resolve()
        require(not folder.is_relative_to(ws_resolved), "Isolated review temp directory must lie outside workspace_root")
        yield folder


def run_cli_process(
    args: list[str], *, input_text: str, cwd: Path, env: dict[str, str], timeout_s: int
) -> sp.CompletedProcess[str]:
    try:
        proc = sp.Popen(args, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE, cwd=cwd, env=env, text=True, encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ReviewNotSentError(f"Unable to spawn reviewer process (errno={exc.errno})") from exc
    with proc:
        try:
            stdout, stderr = proc.communicate(input_text, timeout=timeout_s)
        except BaseException:
            proc.kill()
            raise
        return sp.CompletedProcess(args, proc.returncode, stdout, stderr)


class ReviewerBackend(ABC):
    name: str = ""

    def resolve_profile(self, profile: ProfileConfig) -> ProfileConfig:
        """Select a candidate before preview. A grant cannot authorize a later switch."""
        selected = os.environ.get("DUALGATE_FALLBACK_MODEL", "").strip()
        if selected:
            if profile.strict_model_lock or selected not in profile.fallback_models:
                raise ReviewNotSentError("Fallback model is locked or not in this profile's list")
            return replace(profile, model=selected, fallback_models=())
        return profile

    def check_cli_recipient(self, profile: ProfileConfig, expected: str | None) -> None:
        if expected is not None and recipient_id(profile) != expected:
            raise ReviewNotSentError("CLI model changed. Preview and authorize again.")
        if profile.extra_args:
            raise ReviewNotSentError("Free-form CLI extra_args are not supported for isolated reviews")

    @abstractmethod
    def health(self, profile: ProfileConfig) -> dict[str, Any]:
        """Non-charging read-only health check for this reviewer backend."""

    @abstractmethod
    def probe_startup(self, profile: ProfileConfig, workspace_root: Path) -> None:
        """Verify local binary/auth startup without sending review materials or consuming budget."""

    @abstractmethod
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
        """Dispatch sanitized packet to the independent reviewer and return validated verdict JSON."""
