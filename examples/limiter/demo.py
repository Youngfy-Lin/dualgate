"""Run the full lifecycle with a fixed reviewer fixture and real local tests."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "src"))

from dualgate.orchestrator import Orchestrator

SCOPE = ["limiter.py", "test_limiter.py"]


def fixture_review(packet: str, *, stage: str, profile) -> dict:
    """Simulate approval for this exercise only. No reviewer service is contacted."""
    paths = ["plan.md"] if stage == "plan" else SCOPE
    return {
        "verdict": "PASS",
        "summary": "Offline fixture verdict for the limiter example.",
        "blockers": [], "findings": [], "missing_evidence": [],
        "required_checks": [], "confirmed_p0": [],
        "reviewed_files": [
            {"path": path, "status": "checked", "note": "Simulated review."}
            for path in paths
        ],
    }


def run_example(root: Path) -> None:
    workspace = root / "workspace"
    workspace.mkdir()
    gate = Orchestrator(workspace_root=workspace, runs_dir=root / "runs",
                        profile_name="standard", reviewer_fn=fixture_review)
    task = gate.begin_task(goal="Implement a token bucket", write_scope=SCOPE,
                           task_type="code", level=2)["task_id"]
    gate.write_plan(task, (HERE / "plan.md").read_text(encoding="utf-8"))
    gate.set_acceptance_criteria(task, json.loads((HERE / "ac.json").read_text(encoding="utf-8")))

    def simulate_review(stage: str) -> None:
        preview = gate.run_review(task, stage, preview_only=True)
        fingerprint = preview["preview_sha256"]
        gate.authorize_outbound(task, fingerprint, stage=stage, scope=preview["scope"],
                                fields=preview["fields"], user_source="Offline example fixture")
        result = gate.run_review(task, stage, send_token=fingerprint)
        print(f"{stage} review (simulated) -> {result['phase']}")

    simulate_review("plan")
    for name in SCOPE:
        shutil.copyfile(HERE / name, workspace / name)
    result = gate.validate_task(task, commands=[{
        "name": "limiter", "tier": "unit_tests",
        "cmd": f'"{sys.executable}" -B -m unittest discover -s . -v',
    }])
    print(f"local unit tests -> {result['status']}")
    if result["status"] != "PASS":
        raise RuntimeError("Example tests failed. Refusing to sign off.")
    simulate_review("final")
    snapshot = gate.get_status(task)["snapshot"]
    ledger = (HERE / "signoff.txt").read_text(encoding="utf-8")
    print("example sign-off ->", gate.accept_task(task, snapshot, ledger)["phase"])


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="dualgate-example-") as temp:
        run_example(Path(temp).resolve())
