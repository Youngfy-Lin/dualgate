"""Review formats and deterministic checks for version-bound P1 dispositions."""
from __future__ import annotations

from typing import Any

from .i18n import CONTRADICTORY_PASSED_RE, PLACEHOLDER_EVIDENCE_RE, UNRESOLVED_OR_NO_EVIDENCE_RE
from .policy import HEX64_RE, require

LEGACY_PROTOCOL = "2.2"
STRUCTURED_PROTOCOL = "2.3"
P1_FIELDS = frozenset({"issue_id", "priority", "stage", "resolution", "version_sha256", "evidence", "verification"})
RESOLUTIONS = ("resolved", "unresolved", "insufficient_evidence")


def validate_protocol(version: str) -> str:
    require(version in (LEGACY_PROTOCOL, STRUCTURED_PROTOCOL), "Unsupported review protocol")
    return version


def task_protocol(task: dict[str, Any]) -> str:
    return validate_protocol(task.get("review_protocol", LEGACY_PROTOCOL))


def validate_p1_rows(rows: Any) -> list[dict[str, str]]:
    """Check one response. The same issue may be reviewed independently on another shard."""
    require(isinstance(rows, list), "A structured response requires p1_resolutions")
    seen: set[str] = set()
    for row in rows:
        require(isinstance(row, dict) and set(row) == P1_FIELDS
                and all(isinstance(v, str) and v.strip() for v in row.values())
                and row["priority"] == "P1" and row["stage"] in ("plan", "final")
                and row["resolution"] in RESOLUTIONS
                and HEX64_RE.fullmatch(row["version_sha256"]) is not None,
                "Invalid P1 resolution fields")
        iid = row["issue_id"]
        require(iid == iid.strip() and iid not in seen, "Duplicate or invalid P1 resolution ID")
        seen.add(iid)
        for key in ("evidence", "verification"):
            text = row[key].strip()
            require(not PLACEHOLDER_EVIDENCE_RE.fullmatch(text)
                    and text.casefold() not in {"resolved", "verified", "fixed", "已解决", "已闭环", "解決済み", iid.casefold()},
                    "A P1 disposition needs concrete evidence and verification")
        if row["resolution"] == "resolved":
            verification = row["verification"].strip()
            require(not CONTRADICTORY_PASSED_RE.fullmatch(verification)
                    and not UNRESOLVED_OR_NO_EVIDENCE_RE.fullmatch(verification),
                    "A negative verification status cannot confirm a P1 resolution")
    return rows


def assess_p1_resolutions(
    sources: list[tuple[str, list[dict[str, str]]]],
    *,
    prior: list[dict[str, Any]],
    stage: str,
    version_sha256: str,
    version_changed: bool,
    reported_ids: set[str],
) -> tuple[set[str], list[str]]:
    """Return only unambiguous resolved IDs. No prose or model-selected version can grant closure."""
    prior_ids = {p["id"] for p in prior if p.get("priority") == "P1" and p.get("stage") == stage and p.get("id")}
    decisions: dict[str, set[str]] = {}
    errors: list[str] = []
    for sid, rows in sources:
        for row in validate_p1_rows(rows):
            iid = row["issue_id"]
            if iid not in prior_ids or row["stage"] != stage or row["version_sha256"] != version_sha256:
                errors.append(f"{sid}: P1 disposition does not match the open issue, stage or reviewed version")
                continue
            decisions.setdefault(iid, set()).add(row["resolution"])
    resolved = set()
    for iid, outcomes in decisions.items():
        if len(outcomes) > 1 or ("resolved" in outcomes and iid in reported_ids):
            errors.append(f"Conflicting P1 dispositions for {iid}")
        elif outcomes == {"resolved"} and version_changed:
            resolved.add(iid)
    return (set() if errors else resolved), list(dict.fromkeys(errors))
