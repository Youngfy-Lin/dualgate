"""Offline integration checks for review stages, saved validation, JSON sharding and host events."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from dualgate.adapters import get_adapter
from dualgate.config import BudgetConfig
from dualgate.contracts import require_formal_validation
from dualgate.governance import (
    PacketBudgetExceededError, build_final_deliverable_plan, split_oversized_item_lossless,
)
from dualgate.hosts import handle_antigravity_event
from dualgate.orchestrator import Orchestrator
from dualgate.review_commit import repair_completed, require_committed
from dualgate.reviewer import extract_packet_payloads
from dualgate.state import read_json, write_json


class ReviewIntegrityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        self.ws, self.runs = base / "workspace", base / "runs"
        self.ws.mkdir()
        self.orch = Orchestrator(workspace_root=self.ws, runs_dir=self.runs, reviewer_fn=self.fake_review)
        self.path = self.ws / "guide.md"
        self.tid = self.orch.begin_task(goal="Update guide", level=2, task_type="docs",
                                        write_scope=["guide.md"])["task_id"]
        self.run = self.runs / self.tid
        self.orch.write_plan(self.tid, (ROOT / "examples/limiter/plan.md").read_text(encoding="utf-8"))

    @staticmethod
    def fake_review(packet, *, profile, stage):
        return {"verdict": "PASS", "summary": "Verified example.", "blockers": [], "findings": [],
                "missing_evidence": [], "required_checks": [], "confirmed_p0": [],
                "reviewed_files": [{"path": "plan.md" if stage == "plan" else "guide.md",
                                    "status": "checked", "note": "Checked the example."}]}

    def preview(self, stage):
        preview = self.orch.run_review(self.tid, stage, preview_only=True)
        text = Path(preview["preview_path"]).read_text(encoding="utf-8")
        return preview, extract_packet_payloads(text)[0]

    def approve_plan(self):
        preview, payload = self.preview("plan")
        token = preview["preview_sha256"]
        self.orch.authorize_outbound(self.tid, token, stage="plan", scope=preview["scope"],
                                     fields=preview["fields"], user_source="Local fixture approval")
        self.assertEqual(self.orch.run_review(self.tid, "plan", send_token=token)["phase"], "READY")
        return payload

    def test_preview_checklist_tracks_stage(self):
        plan = self.approve_plan()
        self.path.write_text("A complete guide.\n", encoding="utf-8")
        self.assertEqual(self.orch.validate_task(self.tid)["status"], "PASS")
        _, final = self.preview("final")
        adapter = get_adapter("docs")
        self.assertEqual(plan["domain_context"]["checklist"], adapter.plan_checklist)
        self.assertEqual(final["domain_context"]["checklist"], adapter.final_checklist)
        with self.assertRaises(ValueError):
            adapter.collect_domain_context(self.ws, [], stage="unknown")

    def test_changed_plan_or_criteria_invalidates_formal_pass(self):
        self.approve_plan()
        self.path.write_text("A complete guide.\n", encoding="utf-8")
        validation = self.orch.validate_task(self.tid)
        self.assertEqual(validation["status"], "PASS")
        for name in ("plan.md", "acceptance_criteria.json"):
            path = self.run / name
            original = path.read_bytes()
            if name == "plan.md":
                path.write_bytes(original + b"\nRevised steps.\n")
            else:
                ac = read_json(path)
                ac[0]["description"] = "An updated description"
                write_json(path, ac)
            with self.subTest(name=name):
                status = self.orch.get_status(self.tid)
                self.assertEqual(status["phase"], "REPLAN")
                self.assertTrue(status["validation_stale"])
                self.assertEqual(status["validation_status"], "STALE")
                self.assertIn("STALE", self.orch.progress_board(self.tid))
            path.write_bytes(original)
        # Restoring the same deliverable alone cannot repair mismatched validation metadata.
        write_json(self.run / "validation.json", dict(validation, plan_binding_sha256="0" * 64))
        with self.assertRaisesRegex(ValueError, "plan"):
            self.preview("final")

    def test_repair_completed_review_checks_receipts_without_resending(self):
        self.approve_plan()
        self.path.write_text("A complete guide.\n" * 4000, encoding="utf-8", newline="\n")
        self.assertEqual(self.orch.validate_task(self.tid)["status"], "PASS")
        preview, _ = self.preview("final")
        self.assertGreater(preview["shard_count"], 1)
        token = preview["preview_sha256"]
        self.orch.authorize_outbound(self.tid, token, stage="final", scope=preview["scope"],
                                     fields=preview["fields"], user_source="Local fixture approval")
        gate = self.orch.admission
        reviewer = mock.Mock(side_effect=self.fake_review)

        def interrupt_log(path, data, *args, **kwargs):
            if path.name == "final_review.json":
                raise InterruptedError("Before final log")
            return write_json(path, data, *args, **kwargs)

        with mock.patch.object(self.orch, "_custom_reviewer_fn", reviewer):
            with mock.patch("dualgate.orchestrator.write_json", side_effect=interrupt_log):
                with self.assertRaisesRegex(InterruptedError, "Before final log"):
                    self.orch.run_review(self.tid, "final", send_token=token)
            ticket, = gate.snapshot()["inflight"]
            barrier = gate.stop()
            confirm = mock.Mock(return_value=True)
            with self.assertRaisesRegex(ValueError, "live"):
                repair_completed(gate, barrier, ticket, confirm=confirm)
            cache = next((self.run / "_shard_cache").glob("final_*.json"))
            original = read_json(cache)
            with mock.patch("dualgate.review_commit._definitely_gone", return_value=True):
                write_json(cache, dict(original, shard_packet_sha256="0" * 64))
                with self.assertRaisesRegex(ValueError, "Cached receipt"):
                    repair_completed(gate, barrier, ticket, confirm=confirm)
                confirm.assert_not_called()
                write_json(cache, original)
                result = repair_completed(gate, barrier, ticket, confirm=confirm)
                self.assertTrue(result["append_history"] and result["settle"])
                confirm.assert_called_once()
                with self.assertRaisesRegex(ValueError, "exclusive drain"):
                    repair_completed(gate, barrier, ticket, confirm=confirm)
            self.assertEqual(reviewer.call_count, preview["shard_count"])
        self.assertEqual(gate.snapshot()["mode"], "draining")
        self.assertEqual(read_json(self.run / "state.json")["phase"], "AWAIT_SIGNOFF")
        self.assertEqual(len(read_json(self.run / "final_review.json")["rounds"]), 1)
        task, state = read_json(self.run / "task.json"), read_json(self.run / "state.json")
        require_committed(self.run, task, state)
        registry = self.runs / "_runtime" / "logical_tasks.json"
        data = read_json(registry)
        ledger = data["logical_tasks"][task["logical_task_id"]]
        self.assertEqual(ledger["cumulative_final_reviews"], 1)
        self.assertEqual(ledger["pending_calls"], {})
        ledger["plan_evidence_history"][0]["record_sha256"] = "0" * 64
        write_json(registry, data)
        with self.assertRaisesRegex(ValueError, "settled review"):
            require_committed(self.run, task, state)

    def test_signoff_rechecks_validation_binding(self):
        self.approve_plan()
        self.path.write_text("A complete guide.\n", encoding="utf-8")
        val = self.orch.validate_task(self.tid)
        preview, _ = self.preview("final")
        token = preview["preview_sha256"]
        self.orch.authorize_outbound(self.tid, token, stage="final", scope=preview["scope"],
                                     fields=preview["fields"], user_source="Local fixture approval")
        self.assertEqual(self.orch.run_review(self.tid, "final", send_token=token)["phase"], "AWAIT_SIGNOFF")
        write_json(self.run / "validation.json", dict(val, plan_binding_sha256=""))
        with self.assertRaisesRegex(ValueError, "plan"):
            self.orch.accept_task(self.tid, val["snapshot"], ledger_text="AC1: PASSED | Checked guide contents")

    def test_json_escaped_shards_preserve_body_and_respect_caps(self):
        self.approve_plan()
        body = ('示例\t' + '"\\' * 42 + '\n') * 65
        self.path.write_bytes(body.encode("utf-8"))
        plan = build_final_deliverable_plan(
            self.run, read_json(self.run / "task.json"),
            build_packet_fn=lambda files, content, info, arch: json.dumps({"body": content}, ensure_ascii=False),
            budget_cfg=BudgetConfig(full_threshold_chars=2500, max_packet_chars=3200),
        )
        self.assertEqual(plan["bundle_mode"], "sharded")
        bodies = []
        for shard in plan["shards"]:
            self.assertLessEqual(len(shard["packet"]), 3200)
            bodies.append(json.loads(shard["packet"])["body"].split("\n", 1)[1])
        self.assertEqual("".join(bodies), body)
        with self.assertRaises(PacketBudgetExceededError):
            split_oversized_item_lossless("a.md", "FILE", '"' * 160,
                                          max_tokens=1000, max_chars=250, json_payload=True)


class SavedEvidenceTests(unittest.TestCase):
    def test_only_real_runner_counts_with_complete_mandatory_evidence(self):
        audit = dict(name="deliverable_content_audit", returncode=0, status="PASS", is_mandatory=True)
        unit = dict(name="unit", returncode=0, status="PASS", is_mandatory=True, runner_verified=True, test_count=2)
        gate = dict(name="nonzero_test_cases_gate", returncode=0, status="PASS", is_mandatory=True, test_count=2)
        checks = [audit, unit, gate]
        data = dict(mode="formal", status="PASS", validated_sha256="a" * 64, plan_binding_sha256="b" * 64,
                    skipped_mandatory_checks=[], total_test_cases=2, checks=checks,
                    mandatory_check_names=[c["name"] for c in checks])

        def verify(**changes):
            require_formal_validation({"task_type": "code"}, {**data, **changes}, "a" * 64,
                                      plan_binding_sha256="b" * 64)

        verify()
        for override in (
            dict(mode="precheck"), dict(plan_binding_sha256=""), dict(validated_sha256=""),
            dict(mandatory_check_names=[]), dict(skipped_mandatory_checks=None), dict(checks=checks[1:]),
            dict(checks=[audit, dict(unit, status="FAIL"), gate]), dict(checks=[dict(audit, returncode=1), unit, gate]),
            dict(checks=[audit, dict(unit, runner_verified=False), gate]), dict(total_test_cases=4),
            dict(checks=[audit, dict(unit, returncode=False), gate]), dict(checks=[audit, unit]),
        ):
            with self.subTest(override=override), self.assertRaises(ValueError):
                verify(**override)


class HostEventTests(unittest.TestCase):
    def test_nested_and_flat_tool_events_use_same_policy(self):
        core = mock.Mock()
        core.on_pre_tool_use.return_value.action = "allow"
        call = {"name": "write_file", "args": {"TargetFile": "guide.md"}}
        flat = {"toolName": call["name"], "toolArgs": call["args"]}
        for data in (flat, {"toolCall": call}, {**flat, "toolCall": call}):
            self.assertEqual(handle_antigravity_event(core, "PreToolUse", data), {"decision": "allow"})
            event = core.on_pre_tool_use.call_args.args[0]
            self.assertEqual((event.tool_kind, event.target_paths), ("WRITE_FS", ["guide.md"]))
        handle_antigravity_event(core, "PostToolUse", {"toolCall": call})
        self.assertEqual(core.on_post_tool_use.call_args.args[0].target_paths, ["guide.md"])
        handle_antigravity_event(core, "Stop", {"continuationActive": True})
        self.assertTrue(core.on_stop.call_args.args[0].stop_hook_active)

    def test_ambiguous_and_malformed_tool_calls_are_denied(self):
        core = mock.Mock()
        call = {"name": "write_file", "args": {"TargetFile": "guide.md"}}
        for payload in ({"toolCall": None}, {"toolCall": []}, {"toolCall": {}},
                        {"toolCall": dict(call, args="guide.md")}, {"toolCall": dict(call, name=" ")},
                        {"toolCall": call, "toolName": "read_file"},
                        {"toolCall": call, "parameters": {"TargetFile": "different.md"}}):
            with self.subTest(payload=payload):
                self.assertEqual(handle_antigravity_event(core, "PreToolUse", payload)["decision"], "deny")
                self.assertEqual(handle_antigravity_event(core, "PostToolUse", payload), {})
        core.on_pre_tool_use.assert_not_called()
        core.on_post_tool_use.assert_not_called()
