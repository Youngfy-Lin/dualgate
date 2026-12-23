"""Stage limits must agree across review admission, CLI, board and host reminders."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dualgate.governance import BudgetExhaustedError, check_review_slot
from dualgate.hosts import HookCore, handle_antigravity_event
from dualgate.orchestrator import Orchestrator
from dualgate.state import read_json, write_json


class BudgetStatusTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        self.ws, self.runs = root / "workspace", root / "runs"
        self.ws.mkdir()
        self.orch = Orchestrator(workspace_root=self.ws, runs_dir=self.runs)
        self.tid = self.orch.begin_task(goal="Update docs", level=2, task_type="docs",
                                        write_scope=["guide.md"])["task_id"]
        self.state = self.runs / self.tid / "state.json"
        self.ledger = self.runs / "_runtime/logical_tasks.json"
        self.logical = self.orch.get_status(self.tid)["logical_task_id"]

    def set_case(self, phase, *, pending="", **usage):
        state = read_json(self.state)
        state.update(phase=phase, pending_review_stage=pending)
        write_json(self.state, state)
        ledger = read_json(self.ledger)
        lt = ledger["logical_tasks"][self.logical]
        lt.update(usage)
        write_json(self.ledger, ledger)
        return lt

    def test_exhausted_plan_with_total_remaining_stops_resubmit_loop(self):
        lt = self.set_case("REPLAN", cumulative_plan_reviews=2, cumulative_review_count=2, cumulative_rework_count=2)
        with self.assertRaises(BudgetExhaustedError) as err:
            check_review_slot(lt, self.logical, stage="plan")
        self.assertGreater(check_review_slot(lt, self.logical, stage="final"), 0)
        original = self.ledger.read_bytes()
        status = self.orch.get_status(self.tid)
        self.assertFalse(status["logical_budget_exhausted"])
        self.assertEqual(status["block_reason"], str(err.exception))
        self.assertNotIn("re-run plan-review", status["next_action"])
        self.assertIn("human", status["next_action"])
        budget = status["review_budget"]
        self.assertEqual(budget["stage"], "plan")
        self.assertTrue(budget["plan"]["at_limit"])
        self.assertFalse(budget["final"]["at_limit"])
        self.assertFalse(budget["total"]["at_limit"])
        self.assertTrue(budget["rework"]["at_limit"])
        board = self.orch.progress_board(self.tid)
        for label in ("Plan 2/2", "Final 0/2", "Total 2/4", "Rework 2/2", status["next_action"]):
            self.assertIn(label, board)
        hooks = HookCore(self.ws, self.runs)
        for event in ("SessionStart", "PreInvocation"):
            self.assertIn(status["next_action"], str(handle_antigravity_event(hooks, event, {})))
        count = read_json(self.state)["stop_continue_count"]
        self.assertEqual(handle_antigravity_event(hooks, "Stop", {}), {"decision": "allow"})
        self.assertEqual(read_json(self.state)["stop_continue_count"], count)
        self.assertEqual(original, self.ledger.read_bytes())

    def test_final_or_waiting_authorization_uses_its_own_stage(self):
        self.set_case("VALIDATING", cumulative_plan_reviews=2, cumulative_review_count=2, cumulative_rework_count=2)
        status = self.orch.get_status(self.tid)
        self.assertFalse(status["block_reason"])
        self.assertEqual(status["review_budget"]["stage"], "final")
        self.set_case("WAITING_AUTHORIZATION", pending="final", cumulative_final_reviews=2,
                      cumulative_plan_reviews=0)
        status = self.orch.get_status(self.tid)
        self.assertIn("final", status["block_reason"])
        self.assertNotIn("record explicit", status["next_action"])
        self.set_case("AWAIT_SIGNOFF", cumulative_review_count=4)
        status = self.orch.get_status(self.tid)
        self.assertTrue(status["logical_budget_exhausted"])
        self.assertFalse(status["block_reason"])
        self.assertIn("accept", status["next_action"])

    def test_pending_calls_and_overall_limits_follow_actual_slot_checks(self):
        for updates in (
            {"pending_calls": {"call-1": {"stage": "plan"}}},
            {"cumulative_review_count": 4}, {"cumulative_rework_count": 3},
            {"cumulative_review_duration": 899.5}, {"forced_exhausted": True},
        ):
            with self.subTest(updates=updates):
                usage = dict(pending_calls={}, cumulative_review_count=0, cumulative_rework_count=0,
                             cumulative_review_duration=0, forced_exhausted=False)
                lt = self.set_case("REPLAN", **{**usage, **updates})
                lt["limits"]["max_review_duration_s"] = 900
                ledger = read_json(self.ledger)
                ledger["logical_tasks"][self.logical] = lt
                write_json(self.ledger, ledger)
                with self.assertRaises(BudgetExhaustedError) as err:
                    check_review_slot(lt, self.logical, stage="plan")
                status = self.orch.get_status(self.tid)
                self.assertEqual(status["block_reason"], str(err.exception))
                self.assertNotIn("re-run plan-review", status["next_action"])
                if "pending_calls" in updates:
                    self.assertIn("reconcile", status["next_action"])
