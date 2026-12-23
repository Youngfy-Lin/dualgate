"""Versioned, opt-in domain policies supplied by the trusted embedding application."""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any

from .config import ProfileConfig
from .policy import canonical_json, require, SecurityViolationError, sha256_text

API_VERSION = 1


@dataclass(frozen=True)
class Classification:
    kind: str
    minimum_level: int = 2
    risks: tuple[str, ...] = ()


@dataclass(frozen=True)
class PriorWork:
    """Trusted, already authorized continuation. Never carries leases or grants."""
    logical_id: str
    provenance: dict
    usage: dict
    limits: dict
    blockers: dict
    held: bool


class DomainPolicy:
    """A domain can add obligations. Core checks and approvals are always required."""
    api_version = API_VERSION
    identity = ""

    def classify(self, goal: str, paths: tuple[str, ...]) -> Classification:
        raise NotImplementedError

    def allow_material(self, kind: str, path: str) -> bool:
        return False

    def prior_work(self, goal: str, paths: tuple[str, ...]) -> PriorWork | None:
        return None

    def checklist(self, kind: str, stage: str) -> tuple[str, ...]:
        return ()

    def validators(self, kind: str) -> list[dict[str, Any]]:
        return []

    def validators_for(self, kind: str, paths: tuple[str, ...]) -> list[dict[str, Any]]:
        """Bind the exact approved input names without mutable per-task policy state."""
        return self.validators(kind)

    def allow_reviewer(self, kind: str, profile: ProfileConfig) -> bool:
        return False

    def allow_acceptance(self, kind: str, validation: dict, results: list[dict]) -> bool:
        return False


def describe(policy: DomainPolicy, goal: str, paths: list[str]) -> dict:
    result = policy.classify(goal, tuple(paths))
    require(policy.api_version == API_VERSION and isinstance(result, Classification)
            and type(result.minimum_level) is int and result.minimum_level in (1, 2, 3)
            and all(re.fullmatch(r"[\w.@+-]{1,100}", v) for v in (result.kind, policy.identity, *result.risks)),
            "Invalid domain profile or version")
    checks = policy.validators_for(result.kind, tuple(paths))
    names = [c["name"] for c in checks]
    require(len(set(names)) == len(names) and all(isinstance(n, str) and n.strip() for n in names),
            "Invalid or duplicate domain validation names")
    return {"identity": policy.identity, "api": API_VERSION, "kind": result.kind,
            "minimum_level": result.minimum_level, "risks": sorted(result.risks), "required_checks": names,
            "validators_sha256": sha256_text(canonical_json(checks))}


def require_policy(task: dict, policy: DomainPolicy | None):
    meta = task.get("domain")
    if not meta:
        return None
    require(policy is not None and meta == describe(policy, task["sanitized_goal"], task["write_scope"]),
            "Missing or changed domain policy. Revalidate compatibility.")
    return policy


def check_material(policy: DomainPolicy, kind: str, path: str) -> None:
    if policy.allow_material(kind, path) is not True:
        raise SecurityViolationError("Domain policy excluded a review path")
