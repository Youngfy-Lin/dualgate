"""Pluggable independent reviewer backend registry."""
from __future__ import annotations

from .base import ReviewerBackend
from .claude_cli import ClaudeCliBackend
from .codex_cli import CodexCliBackend
from .http_api import HttpApiBackend

BACKEND_CLASSES: dict[str, type[ReviewerBackend]] = {
    "codex-cli": CodexCliBackend,
    "claude-cli": ClaudeCliBackend,
    "openai-http": HttpApiBackend,
}


def get_backend(name: str) -> ReviewerBackend:
    key = (name or "").strip().lower()
    cls = BACKEND_CLASSES.get(key)
    if cls is None:
        raise KeyError(f"Unknown reviewer backend '{name}'. Available: {', '.join(sorted(BACKEND_CLASSES))}")
    return cls()


__all__ = ["BACKEND_CLASSES", "ClaudeCliBackend", "CodexCliBackend", "HttpApiBackend", "ReviewerBackend", "get_backend"]
