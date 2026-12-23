from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
import threading
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from dualgate.admission import Admission
from dualgate.orchestrator import Orchestrator


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.ws = self.root / "workspace"
        self.ws.mkdir()
        self.runs = self.root / "runs"
        self.entered, self.release = threading.Event(), threading.Event()

        def reviewer(*args, **kwargs):
            self.entered.set()
            if not self.release.wait(20):
                raise TimeoutError()
            return dict(verdict="PASS", summary="Reviewed", blockers=[], findings=[], missing_evidence=[],
                        required_checks=[], confirmed_p0=[],
                        reviewed_files=[dict(path="plan.md", status="checked", note="Reviewed plan")])

        self.orch = Orchestrator(workspace_root=self.ws, runs_dir=self.runs, reviewer_fn=reviewer,
                                 strict_outbound_auth=False)
        self.control = Admission(self.runs)

    def create(self, path):
        return self.orch.begin_task(goal="Update the example", task_type="docs", level=2, write_scope=[path])["task_id"]

    def test_long_reviewer_does_not_hold_global_lock_and_drain_fences_generation(self):
        tid = self.create("alpha.md")
        self.orch.write_plan(tid, (ROOT / "examples/limiter/plan.md").read_text(encoding="utf-8"))
        p = self.orch.run_review(tid, "plan", preview_only=True)
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(self.orch.run_review, tid, "plan", send_token=p["preview_sha256"])
            try:
                self.assertTrue(self.entered.wait(10))
                second = pool.submit(self.create, "beta.md").result(timeout=10)
                self.assertNotEqual(second, tid)
                with self.assertRaisesRegex(ValueError, "already active"):
                    self.orch.run_review(tid, "plan", send_token=p["preview_sha256"])
                barrier = self.control.stop()
                with self.assertRaises(TimeoutError):
                    self.control.drain(barrier, timeout=0)
                with self.assertRaisesRegex(ValueError, "Maintenance"):
                    self.create("gamma.md")
            finally:
                self.release.set()
            self.assertEqual(first.result()["phase"], "READY")
        self.assertEqual(self.orch.get_status(tid)["review_budget"]["total"]["used"], 1)
        self.control.drain(barrier)
        self.assertEqual(self.control.resume(barrier, advance=True), 1)
        with self.assertRaisesRegex(ValueError, "generation"):
            self.create("late.md")
        self.assertEqual(Admission(self.runs).snapshot()["inflight"], {})

    def test_uncertain_dispatch_holds_switch_and_retries(self):
        with self.control.enter("run_review", "task") as ticket:
            self.control.recheck(uncertain=True, packet="a" * 64)
        for action in ("run_review", "recover"):
            with self.assertRaisesRegex(ValueError, "Uncertain"):
                with self.control.enter(action, "task"):
                    self.fail()
        barrier = self.control.stop()
        with self.assertRaisesRegex(ValueError, "uncertain"):
            self.control.drain(barrier)
        with self.assertRaises(ValueError):
            self.control.reconcile(ticket, "Manual receipt check", confirm=lambda _: False)
        self.control.reconcile(ticket, "Manual receipt check", confirm=lambda _: True)
        self.control.drain(barrier)
        self.control.resume(barrier)


    def test_interrupted_dispatch_requires_manual_reconciliation(self):
        for error in (KeyboardInterrupt, SystemExit):
            task = error.__name__
            with self.subTest(task=task), self.assertRaises(error):
                with self.control.enter("run_review", task) as ticket:
                    self.control.dispatching("call-1", "final", "a" * 64, "S2")
                    raise error()
            held = self.control.snapshot()
            self.assertNotIn(ticket, held["inflight"])
            self.assertEqual(held["uncertain"][ticket]["dispatch"]["shard"], "S2")
            with self.assertRaisesRegex(ValueError, "Uncertain"):
                with self.control.enter("run_review", task):
                    self.fail("Dispatch resumed before reconciliation")
            self.control.reconcile(ticket, "Synthetic provider receipt verified", confirm=lambda _: True)
            self.control.require_reconciled(task, "call-1", {"packet_sha256": "a" * 64, "stage": "final"})
