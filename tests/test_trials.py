import sys
from pathlib import Path
import tempfile
import unittest
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from dualgate.orchestrator import Orchestrator
from dualgate.trials import TrialStore
from dualgate.policy import SecurityViolationError


class TrialTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.ws, self.area = root / "workspace", root / "experiments"
        self.ws.mkdir()
        self.now = 500.0
        def reviewer(*args, **kwargs):
            return dict(verdict="PASS", summary="Reviewed.", blockers=[], findings=[], missing_evidence=[],
                        required_checks=[], confirmed_p0=[],
                        reviewed_files=[dict(path="plan.md", status="checked", note="Checked plan")])
        self.orch = Orchestrator(workspace_root=self.ws, runs_dir=root / "runs", reviewer_fn=reviewer,
                                 strict_outbound_auth=False)
        self.tid = self.orch.begin_task(goal="Update guide", write_scope=["guide.md"], task_type="docs", level=2)["task_id"]
        self.store = TrialStore(self.orch, self.area, clock=lambda: self.now)

    def test_trial_requires_human_and_does_not_modify_ledger_or_workspace(self):
        def files():
            return {p: p.read_bytes() for p in self.orch.runs_dir.rglob("*") if p.is_file()}
        before = files()
        with self.assertRaises(ValueError):
            self.store.create(self.tid, "Test edge case")
        self.assertFalse(self.area.exists())
        trial = self.store.create(self.tid, "Test edge case", confirm=lambda _: True)["trial_id"]
        self.store.record(trial, "guide.md", "Candidate change\n")
        self.assertTrue(self.store.compare(trial, "measure.json", [1, 3], [1, 3])["equal"])
        self.assertEqual(before, files())
        with self.assertRaises(ValueError):
            self.store.propose(trial, "guide.md", confirm=lambda _: True)
        self.orch.write_plan(self.tid, (ROOT / "examples/limiter/plan.md").read_text(encoding="utf-8"))
        p = self.orch.run_review(self.tid, "plan", preview_only=True)
        self.orch.run_review(self.tid, "plan", send_token=p["preview_sha256"])
        with self.assertRaises(ValueError):
            self.store.propose(trial, "guide.md")
        self.assertIn("+Candidate", self.store.propose(trial, "guide.md", confirm=lambda _: True)["diff"])
        self.assertFalse((self.ws / "guide.md").exists())

    def test_limits_and_paths(self):
        for path in [self.ws, self.ws / "trial", self.orch.runs_dir]:
            with self.assertRaises(ValueError):
                TrialStore(self.orch, path)
        trial = self.store.create(self.tid, "Check constraints", max_bytes=6, seconds=30, confirm=lambda _: True)["trial_id"]
        for path in ("../guide.md", "data/raw/input.csv"):
            with self.assertRaises((SecurityViolationError, ValueError)):
                self.store.record(trial, path, "test")
        with self.assertRaisesRegex(ValueError, "limit"):
            self.store.record(trial, "guide.md", "超出限制")
        self.now += 31
        with self.assertRaisesRegex(ValueError, "expired"):
            self.store.record(trial, "guide.md", "test")
