"""Synthetic recovery scenarios. The reviewer and human are test doubles."""
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from dualgate.governance import get_logical_task
from dualgate.orchestrator import Orchestrator
from dualgate.recovery import recover
from dualgate.state import read_json, write_json


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.ws = Path(temp.name).resolve() / "work"
        self.ws.mkdir()
        self.runs = self.ws.parent / "runs"
        self.orch = Orchestrator(workspace_root=self.ws, runs_dir=self.runs, reviewer_fn=self.review,
                                 strict_outbound_auth=False)
        task = self.orch.begin_task(goal="Improve examples", write_scope=["guide.md"], task_type="docs", level=2)
        self.tid, self.lid = task["task_id"], task["logical_task_id"]
        self.run = self.runs / self.tid
        self.plan = (ROOT / "examples/limiter/plan.md").read_text(encoding="utf-8")
        self.issue = dict(id="P1-4", priority="P1", severity="high", requirement_ref="AC1", evidence="No example",
                          impact="Ambiguous input", suggestion="Show the empty case", required_check="Inspect guide")
        self.calls = 0

    def review(self, packet, **kwargs):
        self.calls += 1
        return dict(verdict="REVISE" if self.calls == 1 else "PASS",
                    summary="Missing an example" if self.calls == 1 else "P1-4 已闭环。无未解决的 P0/P1。",
                    blockers=[self.issue] if self.calls == 1 else [], findings=[], confirmed_p0=[],
                    missing_evidence=[], required_checks=[],
                    reviewed_files=[dict(path="plan.md", status="checked", note="Read the whole plan.")])

    def dispatch(self):
        self.orch.write_plan(self.tid, self.plan + "\n" + ("Added example." if self.calls else "First draft."))
        preview = self.orch.run_review(self.tid, "plan", preview_only=True)
        return self.orch.run_review(self.tid, "plan", send_token=preview["preview_sha256"])

    def act(self, action, **opts):
        return recover(self.runs, self.tid, action, reason="Verified example text",
                       **{"confirm": lambda _: True, **opts})

    def test_budget_bound_idempotent_confirmation_and_inheritance(self):
        req = self.act("request-extension", kind="plan")
        with self.assertRaises(ValueError):
            self.act("grant-extension", request_id=req["id"], confirm=None)
        self.act("grant-extension", request_id=req["id"])
        with self.assertRaises(ValueError):
            self.act("grant-extension", request_id=req["id"])
        with self.assertRaises(ValueError):
            self.act("request-extension", kind="plan")
        with self.assertRaises(ValueError):
            self.act("request-extension", kind="duration", amount=301)
        self.dispatch()
        child = self.orch.begin_task(goal="Continue examples", write_scope=["other.md"], task_type="docs",
                                     level=2, parent_task_id=self.tid)
        self.act("supersede", successor=child["task_id"])
        self.assertEqual(self.orch.get_status(self.tid)["phase"], "SUPERSEDED")
        self.assertEqual(child["review_budget"]["plan"]["limit"], 3)
        self.assertEqual(child["review_budget"]["plan"]["used"], 1)
        self.assertIn("P1-4", read_json(self.runs / child["task_id"] / "state.json")["open_blocking_issues"])

    def test_retirement_requires_confirmation_and_cannot_be_resumed(self):
        with self.assertRaises(ValueError):
            self.act("retire", confirm=lambda _: False)
        self.act("retire")
        self.assertEqual(self.orch.get_status(self.tid)["phase"], "RETIRED")
        with self.assertRaises(ValueError):
            self.orch.resume_task(self.tid)

    def test_replay_requires_full_receipt_and_never_resends(self):
        self.dispatch()
        with patch("dualgate.governance.verify_blocker_closure_evidence", return_value=(False, "old classifier")):
            self.assertEqual(self.dispatch()["phase"], "REPLAN")
        before = (self.run / "plan_review.json").read_bytes()
        budget = get_logical_task(self.runs, self.lid)["cumulative_review_count"]
        self.act("re-evaluate", stage="plan")
        self.assertEqual(self.orch.get_status(self.tid)["phase"], "READY")
        self.assertEqual(before, (self.run / "plan_review.json").read_bytes())
        self.assertEqual(self.calls, 2)
        self.assertEqual(get_logical_task(self.runs, self.lid)["cumulative_review_count"], budget)
        self.assertTrue((self.run / "frozen_contract.json").exists())

    def test_no_rebut_without_approval_and_no_stale_grant(self):
        self.dispatch()
        args = dict(stage="plan", issue_id="P1-4", evidence="The empty example is in section 3")
        with self.assertRaises(ValueError):
            self.act("adjudicate", confirm=lambda _: False, **args)
        self.act("adjudicate", **args)
        self.assertEqual(self.orch.get_status(self.tid)["phase"], "READY")
        with self.assertRaises(ValueError):
            self.act("adjudicate", **args)

    def test_p0_and_untrusted_records_stay_blocked(self):
        self.issue.update(priority="P0", severity="critical")
        self.dispatch()
        with self.assertRaises(ValueError):
            self.act("adjudicate", stage="plan", issue_id="P1-4", evidence="Independent evidence not supplied")
        doc = read_json(self.run / "plan_review.json")
        doc["rounds"][-1].pop("shards")
        write_json(self.run / "plan_review.json", doc)
        with self.assertRaisesRegex(ValueError, "receipt"):
            self.act("re-evaluate", stage="plan")

    def test_approval_expires_if_plan_changes(self):
        def change(_):
            self.orch.write_plan(self.tid, self.plan)
            return True
        with self.assertRaisesRegex(ValueError, "expired"):
            self.act("retire", confirm=change)
        self.act("retire")
        self.assertEqual(self.orch.get_status(self.tid)["phase"], "RETIRED")
        with self.assertRaisesRegex(ValueError, "closed"):
            self.orch.write_plan(self.tid, self.plan)
