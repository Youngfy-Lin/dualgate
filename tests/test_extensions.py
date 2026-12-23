import sys
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from dualgate.extensions import Classification, DomainPolicy
from dualgate.orchestrator import Orchestrator
from dualgate.policy import SecurityViolationError
from dualgate.state import read_json
from dualgate.validation import domain_review_evidence


class Example(DomainPolicy):
    identity = "example@1"
    allow_signoff = False
    minimum = 1
    reviewer = True

    def classify(self, goal, paths):
        return Classification("guide", self.minimum)

    def allow_material(self, kind, path):
        return "excluded" not in path

    def checklist(self, kind, stage):
        return (f"Extra {stage} check",)

    def validators(self, kind):
        return [{"name": "extra", "tier": "static_checks", "cmd": f'"{sys.executable}" -B -m unittest discover'}]

    def allow_reviewer(self, kind, profile):
        return self.reviewer

    def allow_acceptance(self, kind, validation, results):
        return self.allow_signoff


class ExtensionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.policy = Example()
        self.orch = Orchestrator(workspace_root=self.root, runs_dir=self.root / "runs",
                                 domain_policy=self.policy, reviewer_fn=lambda *_: None)
        (self.root / "guide.md").write_text("Example guide\n", encoding="utf-8")
        (self.root / "test_guide.py").write_text(
            "import unittest\nfrom pathlib import Path\nclass Guide(unittest.TestCase):\n"
            "    def test_heading(self): self.assertIn('Example', Path('guide.md').read_text())\n",
            encoding="utf-8")

    def begin(self):
        return self.orch.begin_task(goal="Fix a typo in docs", write_scope=["guide.md"], task_type="docs", level=1)

    def test_validation_projection_preserves_local_evidence_and_rejects_unbound_commands(self):
        cmd = "example-validator /opt/local/check.py local-payload"
        spec = {"name": "extra", "cmd": cmd}
        result = dict(spec, is_mandatory=True, status="PASS", output_tail="checked 4 cases")
        unaffected = {"name": "independent", "cmd": "test"}
        local = {"checks": [result, unaffected]}
        projected = domain_review_evidence(local, [spec], self.root)
        first, second = projected["checks"]
        self.assertRegex(first["cmd"], r"^domain-validator sha256=[a-f0-9]{64}$")
        self.assertEqual(first["output_tail"], "checked 4 cases")
        self.assertEqual(second, unaffected)
        self.assertEqual(local["checks"][0]["cmd"], cmd)
        for bad in ([], [result, result], [dict(result, cmd="wrong")],
                    [dict(result, is_mandatory=False)], [dict(result, command="unbound")]):
            with self.assertRaises(SecurityViolationError):
                domain_review_evidence({"checks": bad}, [spec], self.root)

    def test_level_and_review_policy_cannot_be_skipped(self):
        self.policy.minimum = 3
        task = self.begin()
        self.assertEqual(task["level"], 3)
        tid = task["task_id"]
        self.orch.write_plan(tid, (ROOT / "examples/limiter/plan.md").read_text(encoding="utf-8"))
        preview = self.orch.run_review(tid, "plan", preview_only=True)
        self.assertIn("Extra plan check", Path(preview["preview_path"]).read_text(encoding="utf-8"))
        self.policy.reviewer = False
        with self.assertRaisesRegex(ValueError, "Reviewer rejected"):
            self.orch.run_review(tid, "plan", preview_only=True)
        self.policy.identity = "example@2"
        with self.assertRaisesRegex(ValueError, "domain policy"):
            self.orch.validate_task(tid)

    def test_material_and_mandatory_checks(self):
        with self.assertRaises(SecurityViolationError):
            self.orch.begin_task(goal="Fix docs", write_scope=["excluded.md"], task_type="docs", level=1)
        tid = self.begin()["task_id"]
        self.assertEqual(read_json(self.root / "runs" / tid / "task.json")["domain"]["kind"], "guide")
        val = self.orch.validate_task(tid)
        self.assertIn("extra", val["mandatory_check_names"])
        self.assertEqual(val["status"], "PASS")
        args = dict(snapshot_prefix=val["snapshot"], ledger_text="AC1: PASSED | Reviewed each paragraph")
        with self.assertRaisesRegex(ValueError, "Domain acceptance"):
            self.orch.accept_task(tid, **args)
        self.policy.allow_signoff = True
        self.orch.accept_task(tid, **args)
        self.assertEqual(self.orch.get_status(tid)["phase"], "DONE")
