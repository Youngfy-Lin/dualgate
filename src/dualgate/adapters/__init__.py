"""Domain-agnostic task adapters configurable via dualgate.toml."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class TaskAdapter:
    task_type: str
    id_prefix: str
    display_name: str
    default_ac: list[dict[str, Any]] = field(default_factory=list)
    plan_checklist: list[str] = field(default_factory=list)
    final_checklist: list[str] = field(default_factory=list)
    require_nonzero_tests: bool = False

    def collect_domain_context(self, workspace_root: Path, write_scope: list[str], *, stage: str) -> dict[str, Any]:
        if stage not in ("plan", "final"):
            raise ValueError("Expected an explicit plan or final review stage")
        checklist = self.plan_checklist if stage == "plan" else self.final_checklist
        return {"adapter": self.task_type, "checklist": list(checklist)}

    def default_validation_commands(self, adapters_cfg: dict[str, dict[str, Any]] | None = None) -> list[dict[str, Any]]:
        cfg_entry = (adapters_cfg or {}).get(self.task_type) or {}
        cmds = cfg_entry.get("validation_commands") or []
        out: list[dict[str, Any]] = []
        for idx, item in enumerate(cmds, start=1):
            if isinstance(item, str) and item.strip():
                out.append({"name": f"{self.task_type}_cmd_{idx}", "tier": "unit_tests", "cmd": item.strip(), "is_mandatory": True})
            elif isinstance(item, dict) and str(item.get("cmd") or "").strip():
                out.append(dict(item))
        return out


ADAPTER_REGISTRY: dict[str, TaskAdapter] = {
    "code": TaskAdapter(
        task_type="code",
        id_prefix="CODE",
        display_name="Software Engineering & Code Changes",
        default_ac=[
            {"id": "AC1", "description": "Implementation satisfies functional requirements within approved write_scope.", "verification": "Automated unit tests pass with exit code 0", "required": True},
            {"id": "AC2", "description": "Static checks and error handling cover boundary cases with zero regressions.", "verification": "Static analysis and regression test suite pass", "required": True},
        ],
        plan_checklist=[
            "Verify interfaces, error handling, concurrency/locking safety, and scope boundaries.",
            "Specify concrete automated tests and rollback steps.",
        ],
        final_checklist=[
            "Confirm implementation matches approved plan and frozen acceptance criteria.",
            "Verify runner-executed test counts and absence of out-of-scope edits.",
        ],
        require_nonzero_tests=True,
    ),
    "docs": TaskAdapter(
        task_type="docs",
        id_prefix="DOC",
        display_name="Documentation & Specifications",
        default_ac=[
            {"id": "AC1", "description": "Documentation is accurate, complete, and consistent with the codebase.", "verification": "Deliverable content audit and manual/link review pass", "required": True},
        ],
        plan_checklist=["Confirm documentation scope and avoid leaking secrets or host-local paths."],
        final_checklist=["Confirm zero broken references or placeholder stubs."],
        require_nonzero_tests=False,
    ),
    "data": TaskAdapter(
        task_type="data",
        id_prefix="DATA",
        display_name="Data Processing & Analysis Pipelines",
        default_ac=[
            {"id": "AC1", "description": "Data transformations are reproducible and preserve raw input immutability.", "verification": "Automated pipeline tests and output integrity checks pass", "required": True},
            {"id": "AC2", "description": "No raw datasets or credentials leak into outbound review packets.", "verification": "Outbound security policy checks pass", "required": True},
        ],
        plan_checklist=["Verify raw data immutability, NaN/edge-case handling, and schema checks."],
        final_checklist=["Confirm reproducible results and zero edits to raw input directories."],
        require_nonzero_tests=True,
    ),
    "architecture": TaskAdapter(
        task_type="architecture",
        id_prefix="ARCH",
        display_name="Architecture, Security & Toolchain Design",
        default_ac=[
            {"id": "AC1", "description": "Architecture preserves state-machine invariants, minimal coupling, and clear module boundaries.", "verification": "Static syntax checks and automated test suite pass", "required": True},
            {"id": "AC2", "description": "Security, path-isolation, and authorization guarantees remain intact without silent fallback.", "verification": "Security boundary and failure-mode unit tests pass", "required": True},
        ],
        plan_checklist=[
            "Verify state invariants, lock safety, failure modes, and rollback boundaries.",
            "Confirm packet size budget stays within lossless review limits.",
        ],
        final_checklist=[
            "Separate static checks, offline unit tests, live integration checks, and hook tests clearly.",
        ],
        require_nonzero_tests=True,
    ),
}


def get_adapter(task_type: str) -> TaskAdapter:
    return ADAPTER_REGISTRY.get((task_type or "code").strip().lower(), ADAPTER_REGISTRY["code"])
