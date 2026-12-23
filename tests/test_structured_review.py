"""Offline protocol negotiation, independent review and P1 evidence regressions."""
from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from dualgate.backends.claude_cli import ClaudeCliBackend
from dualgate.backends.codex_cli import CodexCliBackend
from dualgate.backends.http_api import HttpApiBackend
from dualgate.config import SecurityConfig, default_profiles, load_config
from dualgate.governance import aggregate_shard_verdicts, classify_and_normalize_verdict
from dualgate.orchestrator import Orchestrator, SCHEMA_PATH, STRUCTURED_SCHEMA_PATH
from dualgate.policy import SecurityViolationError, canonical_json, sha256_text
from dualgate.review_protocol import P1_FIELDS, RESOLUTIONS
from dualgate.reviewer import extract_packet_payloads, parse_review_verdict
from dualgate.state import compute_plan_binding, read_json, write_json

VERSION = "a" * 64
ISSUE = {"id": "P1-7", "priority": "P1", "severity": "high", "requirement_ref": "AC1",
         "evidence": "No example of an empty input", "impact": "Empty rows are ambiguous",
         "suggestion": "Describe the empty case", "required_check": "Inspect the empty example"}


def disposition(**updates):
    row = dict(issue_id="P1-7", priority="P1", stage="plan", resolution="resolved", version_sha256=VERSION,
               evidence="Section 3 describes the empty input", verification="Compared the example with AC1")
    return {**row, **updates}


def reply(rows, *, name="plan.md", **updates):
    return {**dict(verdict="PASS", summary="Reviewed the supplied changes.", blockers=[], findings=[],
                   confirmed_p0=[], missing_evidence=[], required_checks=[], p1_resolutions=rows,
                   reviewed_files=[dict(path=name, status="checked", note="Checked the specified changes.")]), **updates}


def normalize(rows, *, changed=True, previous=None, **updates):
    prior = [dict(ISSUE, stage="plan")] if previous is None else previous
    return classify_and_normalize_verdict(
        reply(rows, **updates), stage="plan", round_num=2, prior_open_issues=prior,
        protocol_version="2.3", version_sha256=VERSION, version_changed=changed,
    )


class StructuredReviewTests(unittest.TestCase):
    def test_schema_is_versioned_and_strict(self):
        prior, new = read_json(SCHEMA_PATH), read_json(STRUCTURED_SCHEMA_PATH)
        field = new["properties"].pop("p1_resolutions")["items"]
        new["required"].remove("p1_resolutions")
        self.assertEqual(prior, new)
        self.assertEqual(set(field["required"]), P1_FIELDS)
        self.assertEqual(tuple(field["properties"]["resolution"]["enum"]), RESOLUTIONS)
        self.assertFalse(field["additionalProperties"])
        legacy = reply([])
        legacy.pop("p1_resolutions")
        self.assertEqual(parse_review_verdict(json.dumps(legacy)), legacy)
        with self.assertRaises(ValueError):
            parse_review_verdict(json.dumps(legacy), protocol_version="2.3")
        with self.assertRaises(ValueError):
            parse_review_verdict(json.dumps(reply([])))
        with self.assertRaises(ValueError):
            parse_review_verdict(json.dumps(legacy), protocol_version="unknown")

    def test_malformed_duplicate_and_placeholder_rows(self):
        invalid = [
            [disposition(), disposition()], [disposition(priority="P0")], [disposition(stage="other")],
            [disposition(resolution="passed")], [disposition(issue_id="")], [disposition(extra=True)],
            [disposition(evidence="TODO")], [disposition(verification="已闭环")],
            [disposition(verification="未验证")], [disposition(verification="not verified")],
            [disposition(verification="")], [disposition(version_sha256="abc")],
            [disposition(verification=42)], [None], None,
        ]
        for rows in invalid:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                parse_review_verdict(json.dumps(reply(rows)), protocol_version="2.3")
        with self.assertRaises(SecurityViolationError):
            parse_review_verdict(json.dumps(reply([disposition(evidence="fixture-do-not-share")])),
                                 protocol_version="2.3",
                                 security_cfg=SecurityConfig(extra_secret_patterns=("fixture-do-not-share",)))

    def test_duplicate_json_fields_and_missing_plan_checkoff(self):
        raw = json.dumps(reply([disposition()])).replace('"resolution":', '"resolution": "unresolved", "resolution":')
        with self.assertRaisesRegex(ValueError, "Duplicate JSON"):
            parse_review_verdict(raw, protocol_version="2.3")
        result = aggregate_shard_verdicts(
            [({"shard_id": "S1", "files": ["plan.md"]}, reply([], reviewed_files=[]))],
            stage="plan", round_num=1, protocol_version="2.3", version_sha256=VERSION,
        )
        self.assertEqual(result["verdict"], "REVISE")
        self.assertEqual(result["blockers"][0]["requirement_ref"], "Protocol-2.3-Coverage")

    def test_only_current_explicit_evidence_can_close(self):
        self.assertEqual(normalize([disposition()])["verdict"], "PASS")
        for rows in ([], [disposition(resolution="unresolved")], [disposition(resolution="insufficient_evidence")],
                     [disposition(stage="final")], [disposition(issue_id="P1-8")],
                     [disposition(version_sha256="b" * 64)]):
            with self.subTest(rows=rows):
                result = normalize(rows, summary="P1-7 已闭环。无未解决的 P0/P1。")
                self.assertNotEqual(result["verdict"], "PASS")
                self.assertEqual(result["carried_open_ids"], ["P1-7"])
        self.assertEqual(normalize([disposition()], changed=False)["verdict"], "REVISE")
        self.assertEqual(normalize([disposition()], previous=[])["verdict"], "BLOCKED")

    def test_missing_evidence_and_conflicting_findings(self):
        for updates in (dict(missing_evidence=["Need the revised example"]),
                        dict(blockers=[ISSUE]), dict(findings=[dict(ISSUE, priority="P2")])):
            with self.subTest(updates=updates):
                result = normalize([disposition()], **updates)
                self.assertNotEqual(result["verdict"], "PASS")
                self.assertIn("P1-7", [b["id"] for b in result["blockers"]])
        self.assertNotEqual(normalize([disposition(issue_id="P0-1")],
                                      previous=[dict(ISSUE, id="P0-1", priority="P0", stage="plan")])["verdict"], "PASS")

    def test_shard_evidence_is_combined_without_overwriting_conflicts(self):
        def merge(second):
            shards = [({"shard_id": f"S{i}", "shard_index": i, "total_shards": 2, "files": [path]},
                       reply(rows, name=path)) for i, (path, rows) in enumerate(
                [("a.md", [disposition(stage="final")]), ("b.md", second)], start=1)]
            return aggregate_shard_verdicts(
                shards, stage="final", round_num=2, version_sha256=VERSION, protocol_version="2.3",
                prior_open_issues={"P1-7": dict(ISSUE, stage="final")}, expected_shards=[s[0] for s in shards],
            )

        self.assertEqual(merge([])["verdict"], "PASS")
        self.assertEqual(merge([disposition(stage="final")])["verdict"], "PASS")
        result = merge([disposition(stage="final", resolution="unresolved")])
        self.assertEqual(result["verdict"], "BLOCKED")
        self.assertEqual(result["p1_resolution_shards"], ["S1", "S2"])
        self.assertEqual(result["carried_open_ids"], ["P1-7"])
        self.assertTrue(result["missing_evidence"])


class StructuredBackendTests(unittest.TestCase):
    def test_cli_backends_send_expected_schema_and_parse_structured_results(self):
        expected = read_json(STRUCTURED_SCHEMA_PATH)
        result = reply([disposition()])

        def codex(args, **kwargs):
            self.assertEqual(read_json(Path(args[args.index("--output-schema") + 1])), expected)
            return subprocess.CompletedProcess(args, 0, json.dumps(result), "")

        def claude(args, **kwargs):
            self.assertEqual(json.loads(args[args.index("--json-schema") + 1]), expected)
            envelope = {"type": "result", "structured_output": result}
            return subprocess.CompletedProcess(args, 0, json.dumps(envelope), "")

        backends = {
            "standard": CodexCliBackend(bin_fn=lambda: "/fake/codex", run_fn=codex, cache_fn=lambda: {"o3": ["high"]}),
            "claude-opus": ClaudeCliBackend(bin_fn=lambda: "/fake/claude", run_fn=claude),
        }
        for name, backend in backends.items():
            profile = replace(default_profiles()[name], review_protocol="2.3")
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                parsed = backend.invoke("Local fixture.", profile=profile, schema_path=STRUCTURED_SCHEMA_PATH,
                                        workspace_root=Path(tmp))
                self.assertEqual(parsed, result)

    def test_http_request_schema_and_reply_without_network(self):
        profile = replace(default_profiles()["http-ci"], review_protocol="2.3")
        result = reply([disposition()])
        envelope = {"choices": [{"message": {"content": json.dumps(result)}}]}
        env = {"DUALGATE_API_BASE": "https://review.example.org/v1", "DUALGATE_API_KEY": "test-only"}
        with mock.patch.dict(os.environ, env), mock.patch("urllib.request.build_opener") as opener:
            call = opener.return_value.open
            call.return_value.__enter__.return_value.read.return_value = json.dumps(envelope).encode()
            parsed = HttpApiBackend().invoke("Local fixture.", profile=profile, schema_path=STRUCTURED_SCHEMA_PATH,
                                            workspace_root=ROOT)
            self.assertEqual(parsed, result)
            sent = json.loads(call.call_args.args[0].data)
            self.assertEqual(sent["response_format"]["json_schema"]["schema"], read_json(STRUCTURED_SCHEMA_PATH))


class ProtocolFlowTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        self.ws, self.runs = root / "workspace", root / "runs"
        self.ws.mkdir()
        self.config = self.ws / "dualgate.toml"
        self.config.write_text('[profiles.standard]\nreview_protocol = "2.3"\n', encoding="utf-8")
        self.orch = Orchestrator(workspace_root=self.ws, runs_dir=self.runs, reviewer_fn=self.reviewer)
        self.tid = self.orch.begin_task(goal="Document the example", task_type="docs", level=2,
                                        write_scope=["guide.md"], profile_name="standard")["task_id"]
        self.run = self.runs / self.tid
        self.plan = (ROOT / "examples/limiter/plan.md").read_text(encoding="utf-8")
        self.orch.write_plan(self.tid, self.plan)
        self.calls = 0

    def reviewer(self, packet, *, profile, stage):
        self.calls += 1
        self.assertEqual(profile.review_protocol, "2.3")
        self.assertIn("DualGate Protocol 2.3", packet)
        self.assertIn("p1_resolutions", packet)
        self.assertNotIn("cite its exact ID in", packet)
        payload, = extract_packet_payloads(packet)
        self.assertEqual(payload["protocol_version"], "2.3")
        if self.calls == 1:
            return reply([], verdict="REVISE", blockers=[ISSUE])
        if stage == "plan":
            self.assertEqual(payload["open_blocking_issues"][0]["id"], "P1-7")
            return reply([disposition(version_sha256=payload["plan_binding_sha256"])])
        return reply([], name="guide.md")

    def dispatch(self, stage):
        p = self.orch.run_review(self.tid, stage, preview_only=True)
        token = p["preview_sha256"]
        self.orch.authorize_outbound(self.tid, token, stage=stage, scope=p["scope"],
                                     fields=p["fields"], user_source="Local test approval")
        return self.orch.run_review(self.tid, stage, send_token=token)

    def test_new_plan_revision_and_final_review_use_the_pinned_protocol(self):
        self.assertEqual(self.dispatch("plan")["phase"], "REPLAN")
        self.config.write_text('[profiles.standard]\nreview_protocol = "2.2"\n', encoding="utf-8")
        self.orch = Orchestrator(workspace_root=self.ws, runs_dir=self.runs, reviewer_fn=self.reviewer)
        self.orch.write_plan(self.tid, self.plan + "\nEmpty rows produce an empty list.\n")
        self.orch.write_response(self.tid, "Added the empty example.")
        self.assertEqual(self.dispatch("plan")["phase"], "READY")
        retained = read_json(self.run / "plan_review.json")
        self.assertEqual(retained["rounds"][0]["verdict"]["verdict"], "REVISE")
        self.assertEqual(retained["rounds"][1]["protocol_version"], "2.3")
        self.assertEqual(retained["rounds"][1]["reviewed_version_sha256"], compute_plan_binding(self.run))
        self.assertEqual(len(retained["rounds"][1]["preview_sha256"]), 64)
        self.assertEqual(retained["latest"]["p1_resolutions"][0]["version_sha256"], compute_plan_binding(self.run))
        (self.ws / "guide.md").write_text("Empty rows produce an empty list.\n", encoding="utf-8")
        self.assertEqual(self.orch.validate_task(self.tid)["status"], "PASS")
        self.assertEqual(self.dispatch("final")["phase"], "AWAIT_SIGNOFF")
        status = self.orch.get_status(self.tid)
        self.assertEqual(status["review_protocol"], "2.3")
        self.assertEqual(status["review_budget"]["total"]["used"], 3)
        self.assertEqual(self.calls, 3)

    def test_legacy_task_without_protocol_keeps_original_binding(self):
        task = read_json(self.run / "task.json")
        self.assertEqual(task.pop("review_protocol"), "2.3")
        structured_hash = compute_plan_binding(self.run)
        write_json(self.run / "task.json", task)
        expected = sha256_text(canonical_json({"plan_md": self.plan,
                                               "acceptance_criteria": read_json(self.run / "acceptance_criteria.json")}))
        self.assertEqual(compute_plan_binding(self.run), expected)
        self.assertNotEqual(expected, structured_hash)
        preview = self.orch.run_review(self.tid, "plan", preview_only=True)
        packet = Path(preview["preview_path"]).read_text(encoding="utf-8")
        self.assertIn("DualGate Protocol 2.2", packet)
        self.assertNotIn("p1_resolutions", packet)

    def test_wrong_format_cannot_fall_back_or_lose_a_reserved_slot(self):
        def old_reviewer(*args, **kwargs):
            result = reply([])
            del result["p1_resolutions"]
            return result

        self.orch = Orchestrator(workspace_root=self.ws, runs_dir=self.runs, reviewer_fn=old_reviewer)
        with self.assertRaises(ValueError):
            self.dispatch("plan")
        status = self.orch.get_status(self.tid)
        self.assertEqual(status["phase"], "BLOCKED")
        self.assertEqual(status["review_budget"]["plan"]["used"], 1)
        self.assertFalse(self.orch.logical_status()["logical_tasks"][status["logical_task_id"]]["pending_calls"])

    def test_invalid_protocol_configuration_fails_closed(self):
        self.config.write_text('[profiles.standard]\nreview_protocol = "unknown"\n', encoding="utf-8")
        with self.assertRaises(ValueError):
            load_config(self.ws)
