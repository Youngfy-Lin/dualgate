"""Structured AC1..ACn acceptance contracts and deterministic sign-off gate."""
from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

from .adapters import get_adapter
from .i18n import CONTRADICTORY_PASSED_RE, PLACEHOLDER_EVIDENCE_RE
from .policy import require

ACCEPTANCE_SCHEMA_VERSION = "2.0"
VALID_AC_ID_RE = re.compile(r"^AC[1-9][0-9]*$")
VALID_AC_STATUSES = ("PASSED", "FAILED", "PENDING", "SKIPPED")
STRUCTURED_AC_LINE_RE = re.compile(
    r"^\s*(?:[-*]\s*)?(AC[1-9][0-9]*)\s*[:|]\s*(PASSED|FAILED|PENDING|SKIPPED)\s*(?:[:|\-]\s*(.+?))?\s*$"
)


def normalize_acceptance_criteria(ac_list: Any) -> list[dict[str, Any]]:
    require(isinstance(ac_list, list) and bool(ac_list), "acceptance_criteria must be a non-empty list")
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for item in ac_list:
        require(isinstance(item, dict), "Each AC entry must be an object")
        ac_id = str(item.get("id") or "").strip()
        require(bool(VALID_AC_ID_RE.fullmatch(ac_id)), f"Invalid AC id: {ac_id!r}")
        require(ac_id not in seen, f"Duplicate AC id: {ac_id}")
        seen.add(ac_id)
        desc = str(item.get("description") or "").strip()
        ver = str(item.get("verification") or "").strip()
        require(bool(desc) and bool(ver), f"AC {ac_id} requires non-empty description and verification")
        norm = dict(item)
        norm["id"] = ac_id
        norm["description"] = desc
        norm["verification"] = ver
        norm["required"] = bool(item.get("required", True))
        out.append(norm)
    return out


def parse_acceptance_ledger(raw_text: str, ac_rows: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    if ac_rows is not None:
        require(isinstance(ac_rows, list) and bool(ac_rows), "ac_results JSON must be a non-empty list")
        parsed = []
        for row in ac_rows:
            require(isinstance(row, dict), "Each ac_results item must be an object")
            parsed.append({
                "id": str(row.get("id") or "").strip(),
                "status": str(row.get("status") or "").strip().upper(),
                "evidence": str(row.get("evidence") or "").strip(),
            })
        return parsed

    stripped = (raw_text or "").strip()
    require(bool(stripped), "Acceptance ledger cannot be empty")
    if stripped.startswith("["):
        return parse_acceptance_ledger("", ac_rows=json.loads(stripped))

    parsed_lines: list[dict[str, Any]] = []
    for line in stripped.splitlines():
        if not line.strip():
            continue
        m = STRUCTURED_AC_LINE_RE.match(line)
        require(m is not None, f"Malformed AC ledger line (expected 'AC1: PASSED | <evidence>'): {line!r}")
        parsed_lines.append({"id": m.group(1), "status": m.group(2), "evidence": (m.group(3) or "").strip()})
    require(bool(parsed_lines), "No AC ledger entries parsed")
    return parsed_lines


def require_formal_validation(task: dict[str, Any], validation: dict[str, Any], snapshot: str,
                              *, plan_binding_sha256: str) -> None:
    """Recheck saved evidence before either final review or sign-off, including older runs."""
    require(
        validation.get("mode") == "formal" and validation.get("status") == "PASS"
        and bool(snapshot) and validation.get("validated_sha256") == snapshot
        and validation.get("skipped_mandatory_checks") == [],
        "Formal validation must PASS on the exact current deliverable version",
    )
    require(bool(plan_binding_sha256) and validation.get("plan_binding_sha256") == plan_binding_sha256,
            "Repeat validation on the current plan and acceptance criteria")
    names, checks = validation.get("mandatory_check_names"), validation.get("checks")
    require(isinstance(names, list) and "deliverable_content_audit" in names
            and all(isinstance(n, str) and n.strip() for n in names)
            and isinstance(checks, list)
            and all(isinstance(c, dict) and isinstance(c.get("name"), str) for c in checks),
            "Missing mandatory validation evidence")
    # The runner records PASS only when every command succeeded, including optional ones.
    mandatory = {c["name"] for c in checks if c.get("is_mandatory") is True}
    require(set(task.get("domain", {}).get("required_checks", [])) <= mandatory,
            "Missing domain validation evidence")
    require(mandatory == set(names)
            and all(c.get("status") == "PASS" and type(c.get("returncode")) is int
                    and c["returncode"] == 0 for c in checks),
            "Incomplete or failed mandatory validation check")
    if get_adapter(task["task_type"]).require_nonzero_tests:
        count = validation.get("total_test_cases")
        internal = {"deliverable_content_audit", "nonzero_test_cases_gate", "snapshot_immutability_gate"}
        observed = [c.get("test_count") for c in checks
                    if c.get("runner_verified") is True and c["name"] not in internal]
        require("nonzero_test_cases_gate" in mandatory and type(count) is int and count > 0
                and all(type(n) is int and n > 0 for n in observed) and count == sum(observed),
                "Repeat validation with at least one verified test")


def evaluate_acceptance_gate(
    task_dir: Path,
    task_obj: dict[str, Any],
    state_obj: dict[str, Any],
    ac_list: list[dict[str, Any]],
    val_obj: dict[str, Any],
    *,
    snapshot_prefix: str,
    ledger_text: str = "",
    ac_rows: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    level = int(task_obj.get("level", 2))
    phase = str(state_obj.get("phase") or "")
    cur_sha = str(state_obj.get("deliverable_sha256") or "")
    snap = (snapshot_prefix or "").strip().lower()
    require(len(snap) >= 8 and cur_sha.startswith(snap), f"Snapshot prefix {snap!r} does not match current deliverable {cur_sha[:16]}")

    if level >= 2:
        require(phase == "AWAIT_SIGNOFF", f"Level {level} task must be in AWAIT_SIGNOFF before sign-off (current: {phase})")
        require(state_obj.get("final_reviewed_sha256") == cur_sha, "Deliverable changed after final review; re-review required")
    else:
        require(phase in ("READY", "EXECUTING", "VALIDATING", "AWAIT_SIGNOFF"), f"Phase {phase} cannot be accepted")

    from .state import compute_plan_binding
    require_formal_validation(task_obj, val_obj, cur_sha, plan_binding_sha256=compute_plan_binding(task_dir))

    active_workers = [wid for wid, w in (state_obj.get("workers") or {}).items() if w.get("status") != "completed"]
    require(not active_workers, f"Active unfinished workers block sign-off: {', '.join(sorted(active_workers))}")

    open_blockers = [
        iid for iid, issue in (state_obj.get("open_blocking_issues") or {}).items() if issue.get("priority") in ("P0", "P1")
    ]
    require(not open_blockers, f"Unresolved P0/P1 blockers prevent sign-off: {', '.join(sorted(open_blockers))}")

    norm_ac = normalize_acceptance_criteria(ac_list)
    parsed = parse_acceptance_ledger(ledger_text, ac_rows=ac_rows)
    by_id: dict[str, dict[str, Any]] = {}
    for row in parsed:
        ac_id = row["id"]
        require(bool(VALID_AC_ID_RE.fullmatch(ac_id)), f"Invalid AC id in ledger: {ac_id!r}")
        require(ac_id not in by_id, f"Duplicate AC entry in ledger: {ac_id}")
        require(row["status"] in VALID_AC_STATUSES, f"Invalid status for {ac_id}: {row['status']!r}")
        by_id[ac_id] = row

    expected_ids = {item["id"] for item in norm_ac}
    require(set(by_id) == expected_ids, f"AC ledger mismatch: expected {sorted(expected_ids)}, got {sorted(by_id)}")

    results: list[dict[str, Any]] = []
    for item in norm_ac:
        ac_id = item["id"]
        row = by_id[ac_id]
        if item.get("required", True):
            require(row["status"] == "PASSED", f"Required {ac_id} must be PASSED (got {row['status']})")
        ev = row["evidence"]
        require(len(ev) >= 12 and not PLACEHOLDER_EVIDENCE_RE.match(ev), f"{ac_id} requires concrete non-placeholder evidence")
        if row["status"] == "PASSED":
            require(not CONTRADICTORY_PASSED_RE.search(ev), f"{ac_id} marked PASSED but evidence contains failure/unverified wording")
        results.append({"id": ac_id, "status": row["status"], "evidence": ev, "snapshot": cur_sha[:16]})
    return results


def format_acceptance_markdown(task_id: str, snapshot: str, results: list[dict[str, Any]]) -> str:
    lines = [f"# Sign-Off Ledger: {task_id}", f"- Snapshot: `{snapshot}`", ""]
    for row in results:
        lines.append(f"- **{row['id']}** (`{row['status']}`): {row['evidence']}")
    return "\n".join(lines) + "\n"
