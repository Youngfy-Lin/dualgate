"""Deterministic Level 0-3 task router with quote/negation isolation and resume detection."""
from __future__ import annotations

import re
from typing import Any, Iterable

from .i18n import (
    ACTION_VERB_RE,
    ARCH_HINT_RE,
    DATA_HINT_RE,
    DOCS_HINT_RE,
    EXPLAIN_ONLY_RE,
    LEVEL3_RISK_RE,
    NEGATED_ACTION_RE,
    QUOTED_MULTILINGUAL_RE as QUOTED_RE,
    RESUME_RE,
)
from .policy import is_hard_forbidden_path, is_protected_level2_path, should_auto_upgrade_level1

FENCED_RE = re.compile(r"```[\s\S]*?```")


def _strip_non_exec_spans(text: str) -> str:
    cleaned = FENCED_RE.sub(" ", text or "")
    cleaned = QUOTED_RE.sub(" ", cleaned)
    cleaned = NEGATED_ACTION_RE.sub(" ", cleaned)
    return cleaned


def detect_level3_risks(text: str, target_paths: Iterable[str] = (), security_cfg: Any = None) -> list[str]:
    flags: list[str] = []
    cleaned = _strip_non_exec_spans(text)
    if LEVEL3_RISK_RE.search(cleaned):
        flags.append("high_risk_domain")
    for p in target_paths:
        low = str(p).replace("\\", "/").lower()
        if is_hard_forbidden_path(low, security_cfg):
            flags.append("hard_forbidden_path")
        if any(seg in low for seg in (".agents/", ".claude/", ".codex/", "security", "policy", "auth")):
            flags.append("security_or_hook_boundary")
    return sorted(set(flags))


def route_prompt(
    text: str,
    *,
    target_paths: Iterable[str] | None = None,
    explicit_level: int | None = None,
    explicit_type: str | None = None,
    security_cfg: Any = None,
) -> dict[str, Any]:
    paths = [str(p).strip() for p in (target_paths or []) if str(p).strip()]
    cleaned = _strip_non_exec_spans(text)
    risk_flags = detect_level3_risks(text, paths, security_cfg=security_cfg)

    if explicit_level is None and RESUME_RE.search(cleaned) and not ACTION_VERB_RE.search(cleaned):
        return {
            "route_intent": "resume",
            "should_create_task": False,
            "level": 0,
            "task_type": "qa",
            "risk_flags": risk_flags,
            "confidence": "high",
            "reason": "Resume intent detected; recover existing unfinished task instead of creating a duplicate",
        }

    is_explain_only = bool(EXPLAIN_ONLY_RE.search(cleaned)) and not bool(ACTION_VERB_RE.search(cleaned))
    has_action = bool(ACTION_VERB_RE.search(cleaned)) or bool(paths) or explicit_level is not None

    if explicit_level is None and (is_explain_only or not has_action):
        return {
            "route_intent": "qa",
            "should_create_task": False,
            "level": 0,
            "task_type": "qa",
            "risk_flags": risk_flags,
            "confidence": "high",
            "reason": "Read-only Q&A or explanation request; answer directly without launching dual review",
        }

    if explicit_type:
        task_type = explicit_type.strip().lower()
    elif ARCH_HINT_RE.search(cleaned) or any(".agents/" in p or ".claude/" in p for p in paths):
        task_type = "architecture"
    elif DATA_HINT_RE.search(cleaned):
        task_type = "data"
    elif DOCS_HINT_RE.search(cleaned) and not any(is_protected_level2_path(p, security_cfg) for p in paths):
        task_type = "docs"
    else:
        task_type = "code"

    if explicit_level is not None:
        level = int(explicit_level)
    elif risk_flags:
        level = 3
    elif task_type == "docs" and not any(is_protected_level2_path(p, security_cfg) for p in paths):
        level = 1
    else:
        level = 2

    if level == 1:
        upgrade, reason = should_auto_upgrade_level1(cleaned, paths, security_cfg=security_cfg)
        if upgrade:
            level = 3 if risk_flags else 2
            risk_flags = sorted(set(risk_flags) | {"auto_upgraded_from_l1"})
    elif level < 3 and risk_flags:
        level = 3

    return {
        "route_intent": "task",
        "should_create_task": level >= 1,
        "level": level,
        "task_type": task_type,
        "risk_flags": risk_flags,
        "confidence": "high" if (explicit_level is not None or has_action) else "medium",
        "reason": f"Classified as Level {level} ({task_type})",
    }
