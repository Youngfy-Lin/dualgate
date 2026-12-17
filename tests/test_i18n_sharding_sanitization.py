"""Offline tests for DualGate multilingual UTF-8 runtime, two-stage sanitization, dynamic token budgets, and hierarchical sharding."""
from __future__ import annotations

import builtins
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from dualgate.config import (  # noqa: E402
    BudgetConfig,
    ProfileConfig,
    SecurityConfig,
    compute_effective_token_budget,
    estimate_packet_tokens,
    load_config,
)
from dualgate.governance import (  # noqa: E402
    PacketBudgetExceededError,
    aggregate_shard_verdicts,
    build_final_deliverable_plan,
    build_frozen_contract,
    build_smart_deliverable_bundle,
    capture_initial_baseline,
    classify_and_normalize_verdict,
    estimate_final_packet_budget,
    format_unified_diff_lossless,
    reconstruct_from_unified_diff,
    resolve_or_create_logical_task,
    split_oversized_item_lossless,
    verify_frozen_contract,
)
from dualgate.state import init_task_files, read_json, write_json  # noqa: E402
from dualgate.hosts import HookCore, handle_antigravity_event  # noqa: E402
from dualgate.i18n import ensure_utf8_stdio  # noqa: E402
from dualgate.orchestrator import Orchestrator  # noqa: E402
from dualgate.policy import SecurityViolationError, safe_outbound_text  # noqa: E402
from dualgate.reviewer import (  # noqa: E402
    CHECKLIST_TAIL_MARKER,
    PAYLOAD_BEGIN_MARKER,
    PAYLOAD_END_MARKER,
    _sanitize_validation_for_outbound,
    extract_packet_payloads,
    parse_review_verdict,
    validate_plan_sections,
)
from dualgate.router import route_prompt  # noqa: E402


def _load_audit_module():
    spec = importlib.util.spec_from_file_location("audit_public_release", REPO_ROOT / "scripts" / "audit_public_release.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sample_plan_en(scope_str: str) -> str:
    return (
        "## 1. Goal\nUpgrade DualGate sharding.\n"
        f"## 2. Scope\n{scope_str}\n"
        "## 3. Non-Goals\nNo external deps.\n"
        "## 4. Confirmed Status\nClean baseline.\n"
        "## 5. Technical Plan\nImplement lossless shards.\n"
        "## 6. Main Risks\nToken budget boundaries.\n"
        "## 7. Acceptance Criteria\nAC1 verified.\n"
        "## 8. Verification Methods\nunittest.\n"
        "## 9. Rollback Plan\nRevert files.\n"
    )


class TestSanitizationAndSafety(unittest.TestCase):
    def test_benign_build_target_non_mutating_and_boundary_guards(self) -> None:
        sec = SecurityConfig(
            benign_build_targets=("master.pdf",),
            block_public_urls=True,
            strict_pdf_and_manuals_filter=True,
        )
        val = {
            "status": "PASS",
            "summary": "Built master.pdf cleanly",
            "checks": [
                {"name": "build", "output_tail": "output: ./master.pdf (ok)", "stdout": "done master.pdf"},
            ],
        }
        orig_copy = json.dumps(val, sort_keys=True)
        clean = _sanitize_validation_for_outbound(val, security_cfg=sec)
        self.assertEqual(json.dumps(val, sort_keys=True), orig_copy)
        self.assertEqual(clean["summary"], "Built master[pdf] cleanly")
        self.assertIn("master[pdf]", clean["checks"][0]["output_tail"])
        safe_outbound_text(json.dumps(clean), security_cfg=sec)

        # Prefixed CJK, hyphenated, chained-suffix, and restricted-path forms MUST NOT be neutralized
        for blocked in (
            "报告master.pdf",
            "vendor-master.pdf",
            "master.pdf.bak",
            "docs/manuals/master.pdf",
        ):
            res = _sanitize_validation_for_outbound({"summary": blocked, "checks": []}, security_cfg=sec)
            with self.assertRaises(SecurityViolationError):
                safe_outbound_text(res["summary"], security_cfg=sec)

    def test_inbound_two_stage_sanitization_and_safety_p0_preservation(self) -> None:
        sec = SecurityConfig(
            extra_secret_patterns=("PROPRIETARY_NDA_XYZ",),
            block_public_urls=True,
            strict_pdf_and_manuals_filter=True,
        )
        raw_verdict = json.dumps({
            "verdict": "REVISE",
            "summary": "Checked docs/manuals/spec.pdf and https://example.org",
            "blockers": [{
                "id": "B-1", "priority": "P2", "severity": "medium", "requirement_ref": "AC1",
                "evidence": "Read docs/manuals/spec.pdf via /Users/dev/a and alice@example.com",
                "impact": "Possible leak from C:\\work\\file",
                "suggestion": "Block docs/manuals access",
                "required_check": "Run unit tests",
            }],
            "findings": [],
            "missing_evidence": [],
            "required_checks": ["Verify no /home/dev paths"],
            "confirmed_p0": [],
            "reviewed_files": [{"path": "src/a.py", "status": "checked", "note": "Reviewed https://spec.example"}],
        })
        parsed = parse_review_verdict(raw_verdict, security_cfg=sec)
        self.assertIn("man[uals]", parsed["summary"])
        self.assertIn("[pdf]", parsed["summary"])
        self.assertIn("[url]//", parsed["summary"])
        self.assertIn("alice[at]example.com", parsed["blockers"][0]["evidence"])
        self.assertEqual(parsed["reviewed_files"][0]["path"], "src/a.py")

        # Neutralized docs/man[uals] still triggers mandatory safety P0 promotion
        norm = classify_and_normalize_verdict(parsed, stage="final", round_num=1)
        self.assertEqual(norm["blockers"][0]["priority"], "P0")
        self.assertIn("B-1", norm["security_promoted_ids"])

        # Real credentials, custom secrets, and structural ID/path smuggling fail closed
        for bad_obj in (
            {"verdict": "PASS", "summary": "leaked " + "sk-" + "a" * 20, "blockers": [], "findings": [], "missing_evidence": [], "required_checks": [], "confirmed_p0": [], "reviewed_files": []},
            {"verdict": "PASS", "summary": "has PROPRIETARY_NDA_XYZ", "blockers": [], "findings": [], "missing_evidence": [], "required_checks": [], "confirmed_p0": [], "reviewed_files": []},
            {"verdict": "REVISE", "summary": "ok", "blockers": [{"id": "B1.pdf", "priority": "P1", "severity": "high", "requirement_ref": "AC1", "evidence": "ev", "impact": "im", "suggestion": "su", "required_check": "rc"}], "findings": [], "missing_evidence": [], "required_checks": [], "confirmed_p0": [], "reviewed_files": []},
            {"verdict": "PASS", "summary": "ok", "blockers": [], "findings": [], "missing_evidence": [], "required_checks": [], "confirmed_p0": [], "reviewed_files": [{"path": "/Users/dev/a.py", "status": "checked", "note": "ok"}]},
        ):
            with self.assertRaises(SecurityViolationError):
                parse_review_verdict(json.dumps(bad_obj), security_cfg=sec)


class TestDynamicTokensShardingAndCoverage(unittest.TestCase):
    def test_token_density_effort_scaling_and_lossless_diff_and_split(self) -> None:
        ascii_sample = "def compute_value(x):\n    return x * 2\n" * 40
        cjk_sample = ("双审架构分片测试文档内容" * 100)
        tok_ascii = estimate_packet_tokens(ascii_sample)
        tok_cjk = estimate_packet_tokens(cjk_sample)
        self.assertGreater(tok_cjk / len(cjk_sample), 3.0 * (tok_ascii / len(ascii_sample)))

        p_high = ProfileConfig("std", "std", "codex-cli", "o3", "high", (), True, BudgetConfig(sweet_spot_tokens=14000, hard_max_shard_tokens=18000))
        p_max = ProfileConfig("deep", "deep", "codex-cli", "o3", "max", (), True, BudgetConfig(sweet_spot_tokens=14000, hard_max_shard_tokens=18000))
        b_high_code = compute_effective_token_budget(p_high, "code")
        b_max_docs = compute_effective_token_budget(p_max, "docs")
        self.assertLess(b_max_docs["sweet_spot_tokens"], b_high_code["sweet_spot_tokens"])

        old_txt = "line1\n" + ("dup = 1\n" * 60) + "tail_no_nl"
        new_txt = "line1\n" + ("dup = 1\n" * 30) + "changed = 2\n" + ("dup = 1\n" * 30) + "tail_updated"
        diff = format_unified_diff_lossless("src/demo.py", old_txt, new_txt)
        self.assertEqual(reconstruct_from_unified_diff(old_txt, diff), new_txt)

        big_src = "".join(f"def fn_{i}(x):\n    return x + {i}\n\n" for i in range(60))
        parts = split_oversized_item_lossless("src/big.py", "NEW", big_src, max_tokens=200, max_chars=2000)
        self.assertGreater(len(parts), 1)
        for _, seg in parts:
            self.assertLessEqual(estimate_packet_tokens(seg), 200)
            self.assertLessEqual(len(seg), 2000)
        rejoined = "".join(seg.split("\n", 1)[1] for _, seg in parts)
        self.assertEqual(rejoined, big_src)

    def test_sharded_final_review_sandwich_coverage_and_p1_carry_forward(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws, runs = Path(tmp) / "ws", Path(tmp) / "runs"
            (ws / "src").mkdir(parents=True)
            (ws / "tests").mkdir(parents=True)
            files = ["src/mod_a.py", "src/mod_b.py", "src/mod_c.py", "tests/test_mods.py"]
            # Tight per-shard token budget forces native multi-shard final review while keeping 1 Logical Task slot
            (ws / "dualgate.toml").write_text(
                'active_profile = "sharded-test"\n'
                '[profiles.sharded-test]\n'
                'backend = "codex-cli"\nmodel = "o3"\neffort = "xhigh"\n'
                'budget = { max_plan_reviews = 2, max_final_reviews = 3, max_total_reviews = 5, max_auto_reworks = 3, max_review_duration_s = 900, full_threshold_chars = 3500, max_packet_chars = 24000, sweet_spot_tokens = 5200, hard_max_shard_tokens = 6200, max_shards_per_round = 10 }\n',
                encoding="utf-8",
            )

            seen_packets: list[str] = []
            mode_state = {"behavior": "pass_all", "verified_ids": []}

            def fake_reviewer(pkt: str, *, profile: ProfileConfig, stage: str) -> dict:
                seen_packets.append(pkt)
                payload = extract_packet_payloads(pkt)[0]
                if stage == "plan":
                    return {
                        "verdict": "PASS", "summary": "Plan approved.",
                        "blockers": [], "findings": [], "missing_evidence": [], "required_checks": [],
                        "confirmed_p0": [], "reviewed_files": [{"path": "plan.md", "status": "checked", "note": "Plan sections verified."}],
                    }
                sfiles = list((payload.get("shard_info") or {}).get("shard_files") or payload.get("actual_modified_scope") or [])
                if mode_state["behavior"] == "omit_file":
                    rf = [{"path": f, "status": "checked", "note": "Checked file."} for f in sfiles[:-1]]
                    return {
                        "verdict": "PASS", "summary": "Skipped last file.",
                        "blockers": [], "findings": [], "missing_evidence": [], "required_checks": [],
                        "confirmed_p0": [], "reviewed_files": rf,
                    }
                if mode_state["behavior"] == "raise_p1" and payload.get("shard_info", {}).get("shard_index", 1) == 1:
                    return {
                        "verdict": "REVISE", "summary": "Found P1 in mod_a.",
                        "blockers": [{
                            "id": "FINAL-P1-001", "priority": "P1", "severity": "high", "requirement_ref": "AC1",
                            "evidence": "helper_0_0 missing boundary guard in src/mod_a.py",
                            "impact": "Invalid input accepted", "suggestion": "Guard helper_0_0", "required_check": "unittest",
                        }],
                        "findings": [], "missing_evidence": [], "required_checks": [], "confirmed_p0": [],
                        "reviewed_files": [{"path": f, "status": "checked", "note": f"Inspected {f} thoroughly."} for f in sfiles],
                    }
                closed_clause = (" Verified resolved: " + ", ".join(mode_state["verified_ids"])) if mode_state["verified_ids"] else ""
                return {
                    "verdict": "PASS", "summary": f"Shard verified {len(sfiles)} file(s).{closed_clause}",
                    "blockers": [], "findings": [], "missing_evidence": [], "required_checks": [],
                    "confirmed_p0": [],
                    "reviewed_files": [{"path": f, "status": "checked", "note": f"Verified {f} against frozen contract.{closed_clause}"} for f in sfiles],
                }

            orch = Orchestrator(workspace_root=ws, runs_dir=runs, reviewer_fn=fake_reviewer)
            st = orch.begin_task(goal="Implement multi-module helpers", write_scope=files, task_type="code", level=2)
            tid = st["task_id"]
            orch.write_plan(tid, _sample_plan_en(", ".join(files)))
            orch.set_acceptance_criteria(tid, [{"id": "AC1", "description": "Helpers work", "verification": "unittest passes"}])

            pprev = orch.run_review(tid, "plan", preview_only=True)
            orch.authorize_outbound(tid, pprev["preview_sha256"], stage="plan", scope=files, fields=pprev["fields"], user_source="Explicit maintainer test approval")
            self.assertEqual(orch.run_review(tid, "plan", send_token=pprev["preview_sha256"])["phase"], "READY")

            # Write new deliverables AFTER plan approval so diff_bundle includes all new files and triggers native sharding
            for idx, rel in enumerate(files[:3]):
                (ws / rel).write_text(
                    "".join(f"def helper_{idx}_{j}(val):\n    return val + {j} * 2 + 1\n" for j in range(130)),
                    encoding="utf-8",
                )
            (ws / "tests" / "test_mods.py").write_text(
                "import unittest\nfrom src.mod_a import helper_0_0\n"
                "class T(unittest.TestCase):\n    def test_ok(self): self.assertEqual(helper_0_0(1), 2)\n",
                encoding="utf-8",
            )

            val = orch.validate_task(tid, commands=[{"name": "ut", "tier": "unit_tests", "cmd": f"{sys.executable} -B -m unittest tests.test_mods -v"}])
            self.assertEqual(val["status"], "PASS")

            # Preview produces sharded packets with sandwich structure & global_architecture_map
            fprev = orch.run_review(tid, "final", preview_only=True)
            self.assertEqual(fprev["bundle_mode"], "sharded")
            self.assertGreater(fprev["shard_count"], 1)
            preview_txt = Path(fprev["preview_path"]).read_text(encoding="utf-8")
            self.assertIn(PAYLOAD_BEGIN_MARKER, preview_txt)
            self.assertIn(PAYLOAD_END_MARKER, preview_txt)
            self.assertIn(CHECKLIST_TAIL_MARKER, preview_txt)
            # Contract appears before deliverable in cognitive JSON ordering
            self.assertLess(preview_txt.index('"frozen_contract"'), preview_txt.index('"approved_deliverable_or_diff"'))
            self.assertIn('"global_architecture_map"', preview_txt)

            # Single 6-field grant covers all shards
            orch.authorize_outbound(tid, fprev["preview_sha256"], stage="final", scope=files, fields=fprev["fields"], user_source="Explicit maintainer test approval")

            # Round 1: omitting a file from reviewed_files MUST reject PASS -> FIX with MISSING-FILE-AUDIT
            mode_state["behavior"] = "omit_file"
            seen_packets.clear()
            r1 = orch.run_review(tid, "final", send_token=fprev["preview_sha256"])
            self.assertEqual(r1["phase"], "FIX")
            cov_ids = [b["id"] for b in r1["verdict"]["blockers"] if b["id"].startswith("MISSING-FILE-AUDIT")]
            self.assertTrue(cov_ids)
            # assert every emitted shard packet stays within hard token and char limits
            for spkt in seen_packets:
                self.assertLessEqual(estimate_packet_tokens(spkt), 6200)
                self.assertLessEqual(len(spkt), 24000)
            # Charged only 1 final review round on Logical Task despite k shards
            lt = orch.logical_status()["logical_tasks"][r1["logical_task_id"]]
            self.assertEqual(lt["cumulative_final_reviews"], 1)

            # Round 2: reviewer raises FINAL-P1-001 while closing coverage gaps
            (ws / "src" / "mod_a.py").write_text(
                (ws / "src" / "mod_a.py").read_text(encoding="utf-8") + "\n# Round 2 edit\n",
                encoding="utf-8",
            )
            orch.write_response(tid, f"Re-verified all files for {', '.join(cov_ids)}.")
            orch.validate_task(tid, commands=[{"name": "ut", "tier": "unit_tests", "cmd": f"{sys.executable} -B -m unittest tests.test_mods -v"}])
            fprev2 = orch.run_review(tid, "final", preview_only=True)
            orch.authorize_outbound(tid, fprev2["preview_sha256"], stage="final", scope=files, fields=fprev2["fields"], user_source="Explicit maintainer test approval")
            mode_state["behavior"] = "raise_p1"
            r2 = orch.run_review(tid, "final", send_token=fprev2["preview_sha256"])
            self.assertEqual(r2["phase"], "FIX")
            self.assertTrue(any(b["id"] == "FINAL-P1-001" for b in r2["verdict"]["blockers"]))

            # Round 3: reviewer explicitly verifies FINAL-P1-001 + cov_ids resolved -> AWAIT_SIGNOFF
            (ws / "src" / "mod_a.py").write_text(
                (ws / "src" / "mod_a.py").read_text(encoding="utf-8") + "\n# Guard fixed for FINAL-P1-001\n",
                encoding="utf-8",
            )
            orch.write_response(tid, "Fixed FINAL-P1-001 guard in src/mod_a.py.")
            orch.validate_task(tid, commands=[{"name": "ut", "tier": "unit_tests", "cmd": f"{sys.executable} -B -m unittest tests.test_mods -v"}])
            fprev3 = orch.run_review(tid, "final", preview_only=True)
            orch.authorize_outbound(tid, fprev3["preview_sha256"], stage="final", scope=files, fields=fprev3["fields"], user_source="Explicit maintainer test approval")
            mode_state["behavior"] = "pass_all"
            mode_state["verified_ids"] = ["FINAL-P1-001", *cov_ids]
            r3 = orch.run_review(tid, "final", send_token=fprev3["preview_sha256"])
            self.assertEqual(r3["phase"], "AWAIT_SIGNOFF")
            self.assertEqual(len(r3["verdict"]["reviewed_files"]), len(files))

    def test_p1_carry_forward_and_shared_doc_logical_isolation(self) -> None:
        prior = {
            "P1-9": {
                "id": "P1-9", "stage": "final", "round": 1, "priority": "P1", "severity": "high",
                "requirement_ref": "AC1", "evidence": "Missing null guard in parser_core",
                "impact": "Crash on empty input", "suggestion": "Guard parser_core", "required_check": "unittest",
            }
        }
        pass_reply = {
            "verdict": "PASS", "summary": "Looks good.", "blockers": [], "findings": [],
            "missing_evidence": [], "required_checks": [], "confirmed_p0": [],
            "reviewed_files": [{"path": "src/other.py", "status": "checked", "note": "Unrelated file."}],
        }
        # author prose citing P1-9 or incidental lexical overlap MUST NOT close P1-9 without reviewer verification
        carried_prose = classify_and_normalize_verdict(
            pass_reply, stage="final", round_num=2, prior_open_issues=prior,
            current_bundle="def parser_core(x): return x",
            response_md="Fixed P1-9 in parser_core.", version_changed=True,
        )
        self.assertEqual(carried_prose["verdict"], "REVISE")
        self.assertEqual(carried_prose["carried_open_ids"], ["P1-9"])

        # bare ID mention, split-sentence negation, or hyphenated words ('follow-up', 'UTF-8') MUST NOT bypass unresolved guard
        for non_closing_note in (
            "P1-9",
            "P1-9. This issue is unresolved.",
            "P1-9 resolved. This issue is unresolved in follow-up.",
            "P1-9 resolved. Still unresolved in UTF-8 mode.",
        ):
            still_open = classify_and_normalize_verdict(
                {**pass_reply, "summary": non_closing_note}, stage="final", round_num=2,
                prior_open_issues=prior, current_bundle="def parser_core(x): return x or ''", version_changed=True,
            )
            self.assertEqual(still_open["verdict"], "REVISE")
            self.assertEqual(still_open["carried_open_ids"], ["P1-9"])

        # Unvalidated tokens (AC-1, S99-999) and multi-clause neutral gaps MUST NOT close open P1 S1-003
        prior_s1_003 = {
            "S1-003": {
                "id": "S1-003", "stage": "final", "round": 1, "priority": "P1", "severity": "high",
                "requirement_ref": "AC1", "evidence": "Unverified closure path",
                "impact": "Premature PASS", "suggestion": "Validate issue IDs", "required_check": "unittest",
            }
        }
        for r6_note in (
            "S1-003 resolved. This issue is unresolved against AC-1.",
            "S1-003 resolved. The code was inspected. This issue is unresolved in follow-up.",
            "S1-003 resolved. This issue is unresolved under S99-999.",
        ):
            r6_open = classify_and_normalize_verdict(
                {**pass_reply, "summary": r6_note}, stage="final", round_num=2,
                prior_open_issues=prior_s1_003, current_bundle="def parser_core(x): return x or ''", version_changed=True,
            )
            self.assertNotEqual(r6_open["verdict"], "PASS")
            self.assertEqual(r6_open["verdict"], "REVISE")
            self.assertEqual(r6_open["carried_open_ids"], ["S1-003"])
            self.assertTrue(any(b["id"] == "S1-003" for b in r6_open["blockers"]))

        # Named sibling issue ID in following clause correctly isolates the unresolved marker to that other known issue
        prior_two = {
            **prior,
            "S3-SHARD-COMPLETENESS": {
                "id": "S3-SHARD-COMPLETENESS", "stage": "final", "round": 1, "priority": "P1", "severity": "high",
                "requirement_ref": "AC1", "evidence": "Missing shard", "impact": "Gap", "suggestion": "Validate", "required_check": "ut",
            },
        }
        partial_named = classify_and_normalize_verdict(
            {**pass_reply, "summary": "P1-9 resolved. S3-SHARD-COMPLETENESS is unresolved."},
            stage="final", round_num=2, prior_open_issues=prior_two,
            current_bundle="def parser_core(x): return x or ''", version_changed=True,
        )
        self.assertEqual(partial_named["verdict"], "REVISE")
        self.assertEqual(partial_named["carried_open_ids"], ["S3-SHARD-COMPLETENESS"])
        known_p2_sibling = {
            "id": "S1-002", "priority": "P2", "severity": "medium", "requirement_ref": "AC1",
            "evidence": "Optional cleanup", "impact": "Minor", "suggestion": "Refactor later", "required_check": "none",
        }
        closed_with_sibling = classify_and_normalize_verdict(
            {**pass_reply, "summary": "P1-9 resolved. S1-002 is unresolved.", "findings": [known_p2_sibling]},
            stage="final", round_num=2, prior_open_issues=prior,
            current_bundle="def parser_core(x): return x or ''", version_changed=True,
        )
        self.assertEqual(closed_with_sibling["verdict"], "PASS")
        self.assertEqual(closed_with_sibling["carried_open_ids"], [])

        # Explicit independent reviewer verification in summary / reviewed_files.note closes P1-9
        verified_reply = {
            **pass_reply,
            "summary": "Verified P1-9 null guard fix in parser_core.",
        }
        closed = classify_and_normalize_verdict(
            verified_reply, stage="final", round_num=2, prior_open_issues=prior,
            current_bundle="def parser_core(x): return x or ''",
            response_md="Fixed P1-9 by adding null guard in parser_core.", version_changed=True,
        )
        self.assertEqual(closed["verdict"], "PASS")
        self.assertEqual(closed["carried_open_ids"], [])

        # P0 downgraded to P1 MUST stay P0 and still require confirmed_p0 on PASS
        prior_p0 = {
            "P0-1": {
                "id": "P0-1", "stage": "final", "round": 1, "priority": "P0", "severity": "critical",
                "requirement_ref": "AC1", "evidence": "Path escape", "impact": "Bypass",
                "suggestion": "Pin handle", "required_check": "unittest",
            }
        }
        downgraded_reply = {
            "verdict": "REVISE", "summary": "Downgraded P0-1 to P1.",
            "blockers": [{
                "id": "P0-1", "priority": "P1", "severity": "high", "requirement_ref": "AC1",
                "evidence": "Still open", "impact": "High", "suggestion": "Fix", "required_check": "unittest",
            }],
            "findings": [], "missing_evidence": [], "required_checks": [], "confirmed_p0": [], "reviewed_files": [],
        }
        kept_p0 = classify_and_normalize_verdict(downgraded_reply, stage="final", round_num=2, prior_open_issues=prior_p0)
        self.assertEqual(kept_p0["blockers"][0]["priority"], "P0")
        pass_no_conf = classify_and_normalize_verdict(
            {**pass_reply, "summary": "Verified P0-1."}, stage="final", round_num=3,
            prior_open_issues={"P0-1": kept_p0["blockers"][0]}, confirmed_p0_valid=set(),
        )
        self.assertEqual(pass_no_conf["verdict"], "REVISE")
        self.assertEqual(pass_no_conf["blockers"][0]["priority"], "P0")

        # PASS and promotable REVISE with [''], [' '], or nonblank missing_evidence NEVER emit PASS
        for bad_me in ([""], [" "], ["Missing test log"]):
            bad_pass = classify_and_normalize_verdict(
                {**pass_reply, "missing_evidence": bad_me}, stage="final", round_num=1,
            )
            self.assertEqual(bad_pass["verdict"], "BLOCKED")
            bad_rev = classify_and_normalize_verdict(
                {**pass_reply, "verdict": "REVISE", "missing_evidence": bad_me}, stage="final", round_num=1,
            )
            self.assertNotEqual(bad_rev["verdict"], "PASS")

        # raw PASS with valid P0 confirmation but missing_evidence or another blocker MUST retain prior P0 and empty confirmed_p0
        p0_conf_item = [{"id": "P0-1", "stage": "final", "version_sha256": "a" * 64, "evidence": "verified"}]
        non_pass_me = classify_and_normalize_verdict(
            {**pass_reply, "missing_evidence": ["missing log"], "confirmed_p0": p0_conf_item},
            stage="final", round_num=2, prior_open_issues=prior_p0, confirmed_p0_valid={"P0-1"},
        )
        self.assertEqual((non_pass_me["verdict"], non_pass_me["confirmed_p0"]), ("BLOCKED", []))
        self.assertTrue(any(b["id"] == "P0-1" and b["priority"] == "P0" for b in non_pass_me["blockers"]))

        non_pass_blk = classify_and_normalize_verdict(
            {**pass_reply, "blockers": [{"id": "OTHER-P1", "priority": "P1", "severity": "high", "requirement_ref": "AC1", "evidence": "ev", "impact": "im", "suggestion": "su", "required_check": "chk"}], "confirmed_p0": p0_conf_item},
            stage="final", round_num=2, prior_open_issues=prior_p0, confirmed_p0_valid={"P0-1"},
        )
        self.assertEqual((non_pass_blk["verdict"], non_pass_blk["confirmed_p0"]), ("REVISE", []))
        self.assertTrue(any(b["id"] == "P0-1" and b["priority"] == "P0" for b in non_pass_blk["blockers"]))

        # Two prior P0s with only one valid confirmation retain BOTH in both orders
        p0_a = dict(prior_p0["P0-1"], id="P0-A")
        p0_b = dict(prior_p0["P0-1"], id="P0-B")
        for order_pair in ({"P0-A": p0_a, "P0-B": p0_b}, {"P0-B": p0_b, "P0-A": p0_a}):
            partial_p0 = classify_and_normalize_verdict(
                {**pass_reply, "confirmed_p0": [{"id": "P0-A", "stage": "final", "version_sha256": "a" * 64, "evidence": "ok"}]},
                stage="final", round_num=2, prior_open_issues=order_pair, confirmed_p0_valid={"P0-A"},
            )
            self.assertEqual((partial_p0["verdict"], partial_p0["confirmed_p0"]), ("REVISE", []))
            self.assertEqual({b["id"] for b in partial_p0["blockers"]}, {"P0-A", "P0-B"})
            # Subsequent PASS confirming ONLY P0-B still fails because P0-A was retained
            subsequent = classify_and_normalize_verdict(
                {**pass_reply, "confirmed_p0": [{"id": "P0-B", "stage": "final", "version_sha256": "b" * 64, "evidence": "ok"}]},
                stage="final", round_num=3,
                prior_open_issues={b["id"]: b for b in partial_p0["blockers"]}, confirmed_p0_valid={"P0-B"},
            )
            self.assertEqual((subsequent["verdict"], {b["id"] for b in subsequent["blockers"]}), ("REVISE", {"P0-A", "P0-B"}))

        # S3-AGGREGATION-ID-COLLISION (reserved known_open_ids) + S3-P0-PRIORITY-SUPPRESSION + S3-AUDIT-NOTE-OVERWRITE
        def _mk_blk(bid: str, ev: str, prio: str = "P1") -> dict:
            return {
                "id": bid, "priority": prio, "severity": "critical" if prio == "P0" else "high", "requirement_ref": "AC1",
                "evidence": ev, "impact": "imp", "suggestion": "sug", "required_check": "chk",
            }
        prior_known_s2x = {"S2-X": {**_mk_blk("S2-X", "old_s2x"), "stage": "final", "round": 1}}
        agg = aggregate_shard_verdicts(
            [
                ({"shard_id": "S1", "files": ["src/a.py"]}, {
                    "verdict": "REVISE", "summary": "S1", "blockers": [_mk_blk("X", "ev_A")],
                    "findings": [], "missing_evidence": [], "required_checks": [], "confirmed_p0": [],
                    "reviewed_files": [{"path": "src/a.py", "status": "checked", "note": "part1 note"}],
                }),
                ({"shard_id": "S2", "files": ["src/a.py"]}, {
                    "verdict": "REVISE", "summary": "S2", "blockers": [_mk_blk("X", "ev_B"), _mk_blk("S2-X", "ev_C")],
                    "findings": [], "missing_evidence": [], "required_checks": [], "confirmed_p0": [],
                    "reviewed_files": [{"path": "src/a.py", "status": "checked", "note": "part2 note"}],
                }),
            ],
            stage="final", round_num=2, prior_open_issues=prior_known_s2x,
        )
        self.assertEqual(len(agg["blockers"]), 3)
        self.assertEqual(len({b["id"] for b in agg["blockers"]}), len(agg["blockers"]))
        self.assertEqual({b["evidence"] for b in agg["blockers"]}, {"ev_A", "ev_B", "ev_C"})
        s2x_blk = next(b for b in agg["blockers"] if b["id"] == "S2-X")
        self.assertEqual(s2x_blk["evidence"], "ev_C")
        self.assertIn("part1 note", agg["reviewed_files"][0]["note"])
        self.assertIn("part2 note", agg["reviewed_files"][0]["note"])

        # S3-SHARD-COMPLETENESS & S3-MALFORMED-COVERAGE-ENTRY: reject empty, omitted, duplicate, inconsistent totals
        pass_a = {
            "verdict": "PASS", "summary": "ok", "blockers": [], "findings": [], "missing_evidence": [],
            "required_checks": [], "confirmed_p0": [],
            "reviewed_files": [{"path": "src/a.py", "status": "checked", "note": "verified part"}],
        }
        with self.assertRaises(ValueError):
            aggregate_shard_verdicts([], stage="final", round_num=1)
        with self.assertRaises(ValueError):
            aggregate_shard_verdicts(
                [({"shard_id": "S1", "shard_index": 1, "total_shards": 2, "files": ["src/a.py"]}, pass_a)],
                stage="final", round_num=1,
            )
        with self.assertRaises(ValueError):
            aggregate_shard_verdicts(
                [
                    ({"shard_id": "S1", "shard_index": 1, "total_shards": 2, "files": ["src/a.py"]}, pass_a),
                    ({"shard_id": "S1", "shard_index": 1, "total_shards": 2, "files": ["src/a.py"]}, pass_a),
                ],
                stage="final", round_num=1,
            )
        with self.assertRaises(ValueError):
            aggregate_shard_verdicts(
                [
                    ({"shard_id": "S1", "shard_index": 1, "total_shards": 2, "files": ["src/a.py"]}, pass_a),
                    ({"shard_id": "S2", "shard_index": 2, "total_shards": 3, "files": ["src/a.py"]}, pass_a),
                ],
                stage="final", round_num=1,
            )
        planned_2 = [
            {"shard_id": "S1", "shard_index": 1, "total_shards": 2, "files": ["src/a.py"]},
            {"shard_id": "S2", "shard_index": 2, "total_shards": 2, "files": ["src/a.py"]},
        ]
        complete_2 = aggregate_shard_verdicts(
            [(planned_2[0], pass_a), (planned_2[1], pass_a)],
            stage="final", round_num=1, expected_shards=planned_2,
        )
        self.assertEqual(complete_2["verdict"], "PASS")
        malformed_cov = aggregate_shard_verdicts(
            [({"shard_id": "S1", "shard_index": 1, "total_shards": 1, "files": ["src/a.py"]}, {
                **pass_a, "reviewed_files": [{"status": "checked", "note": "verified without path"}],
            })],
            stage="final", round_num=1,
        )
        self.assertEqual(malformed_cov["verdict"], "REVISE")
        self.assertTrue(any(b["id"] == "MISSING-FILE-AUDIT" for b in malformed_cov["blockers"]))

        # S3-P0-PRIORITY-SUPPRESSION: P1 + P0 for known ID retains P0 in BOTH shard orders
        prior_x = {"X": {**_mk_blk("X", "old_x", "P1"), "stage": "final", "round": 1}}
        for first_p, second_p in (("P1", "P0"), ("P0", "P1")):
            agg_p0 = aggregate_shard_verdicts(
                [
                    ({"shard_id": "S1", "files": ["src/a.py"]}, {"verdict": "REVISE", "summary": "S1", "blockers": [_mk_blk("X", "ev1", first_p)], "findings": [], "missing_evidence": [], "required_checks": [], "confirmed_p0": [], "reviewed_files": [{"path": "src/a.py", "status": "checked", "note": "checked a"}]}),
                    ({"shard_id": "S2", "files": ["src/b.py"]}, {"verdict": "REVISE", "summary": "S2", "blockers": [_mk_blk("X", "ev2", second_p)], "findings": [], "missing_evidence": [], "required_checks": [], "confirmed_p0": [], "reviewed_files": [{"path": "src/b.py", "status": "checked", "note": "checked b"}]}),
                ],
                stage="final", round_num=2, prior_open_issues=prior_x,
            )
            self.assertEqual(len(agg_p0["blockers"]), 1)
            self.assertEqual(agg_p0["blockers"][0]["priority"], "P0")

        # Sentence-level closure check: sibling shard's "S1-002 unresolved" MUST NOT block "S1-003 resolved"
        mixed_summary = {
            **pass_reply,
            "summary": "[S1] S1-002 remains unresolved. S1-003 is resolved. | [S2] P1-9 is resolved.",
        }
        closed_sentence = classify_and_normalize_verdict(
            mixed_summary, stage="final", round_num=2, prior_open_issues=prior, version_changed=True,
        )
        self.assertEqual(closed_sentence["verdict"], "PASS")

        with tempfile.TemporaryDirectory() as tmp:
            ws, runs = Path(tmp) / "ws", Path(tmp) / "runs"
            ws.mkdir()
            lt1 = resolve_or_create_logical_task(runs, task_id="DOC-1", goal="Update install guide", write_scope=["README.md"], level=1, workspace_root=ws)
            lt2 = resolve_or_create_logical_task(runs, task_id="DOC-2", goal="Document security policy", write_scope=["README.md"], level=1, workspace_root=ws)
            self.assertNotEqual(lt1["logical_task_id"], lt2["logical_task_id"])

    def test_s2_baseline_integrity_dir_deletion_lossless_whitespace_and_token_caps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws, runs = Path(tmp) / "ws", Path(tmp) / "runs"
            (ws / "src").mkdir(parents=True)
            (ws / "src" / "a.py").write_bytes(b"a = 1  \n\n")
            (ws / "src" / "b.py").write_bytes(b"b = 1\n")
            tdir = init_task_files(
                task_id="CODE-20261216-050", task_type="code", level=2, sanitized_goal="Dir scope test",
                write_scope=["src"], non_goals=[], risk_flags=[], adapter_name="code",
                workspace_root=ws, runs_dir=runs,
            )
            capture_initial_baseline(tdir, ws, ["src"])
            build_frozen_contract(tdir, read_json(tdir / "task.json"), read_json(tdir / "state.json"), read_json(tdir / "acceptance_criteria.json"))

            # delete src/a.py in dir scope, update src/b.py preserving EOF newline
            (ws / "src" / "a.py").unlink()
            (ws / "src" / "b.py").write_bytes(b"b = 2\n")
            rf, diff_b, mode, _ = build_smart_deliverable_bundle(
                tdir, read_json(tdir / "task.json"),
                measure_fn=lambda r, b: (b, len(b)),
                budget_cfg=BudgetConfig(full_threshold_chars=1, max_packet_chars=10000),
            )
            self.assertEqual(mode, "diff")
            self.assertIn("src/a.py", rf)
            self.assertIn("### DELETED: src/a.py", diff_b)
            # Lossless EOF newline preserved (not stripped)
            b_section = diff_b.split("### DIFF: src/b.py\n", 1)[1]
            self.assertEqual(reconstruct_from_unified_diff("b = 1\n", b_section), "b = 2\n")

            # tampering baseline copy OR manifest is rejected on BOTH full and diff paths
            (tdir / "_baseline" / "files" / "src" / "b.py").write_text("b = 2\n", encoding="utf-8")
            ok_fc, _, _ = verify_frozen_contract(tdir, read_json(tdir / "task.json"), read_json(tdir / "state.json"), read_json(tdir / "acceptance_criteria.json"))
            self.assertFalse(ok_fc)
            for thresh in (10000, 1):
                with self.assertRaises(SecurityViolationError):
                    build_smart_deliverable_bundle(
                        tdir, read_json(tdir / "task.json"),
                        measure_fn=lambda r, b: (b, len(b)),
                        budget_cfg=BudgetConfig(full_threshold_chars=thresh, max_packet_chars=10000),
                    )

            # CRLF->LF, bare-CR, BOM removal, and trailing spaces are 100% lossless
            for case_name, old_b, new_b in (
                ("crlf_lf", b"a\r\nb\r\n", b"a\nb\n"),
                ("bare_cr", b"a\rb\n", b"a\nb\n"),
                ("bom_rm", b"\xef\xbb\xbfa  \n\n", b"a  \n\n"),
            ):
                t_c = init_task_files(
                    task_id=f"CODE-20261216-{case_name[:3].upper()}", task_type="code", level=2, sanitized_goal=case_name,
                    write_scope=[f"src/{case_name}.txt"], non_goals=[], risk_flags=[], adapter_name="code",
                    workspace_root=ws, runs_dir=runs,
                )
                (ws / "src" / f"{case_name}.txt").write_bytes(old_b)
                capture_initial_baseline(t_c, ws, [f"src/{case_name}.txt"])
                (ws / "src" / f"{case_name}.txt").write_bytes(new_b)
                _, db, dm, _ = build_smart_deliverable_bundle(
                    t_c, read_json(t_c / "task.json"),
                    measure_fn=lambda r, b: (b, len(b)),
                    budget_cfg=BudgetConfig(full_threshold_chars=1, max_packet_chars=10000),
                )
                self.assertEqual(dm, "diff")
                self.assertIn(f"### DIFF: src/{case_name}.txt\n", db)
                diff_body = db.split(f"### DIFF: src/{case_name}.txt\n", 1)[1]
                self.assertEqual(reconstruct_from_unified_diff(old_b.decode("utf-8"), diff_body), new_b.decode("utf-8"))

            # frozen_contract.json tampering (unchanged digest, rewritten baseline+hash, recomputed digest) rejected
            t_fc = init_task_files(
                task_id="CODE-20261216-FC1", task_type="code", level=2, sanitized_goal="Frozen contract tamper test",
                write_scope=["src/b.py"], non_goals=[], risk_flags=[], adapter_name="code",
                workspace_root=ws, default_ac=[{"id": "AC1", "description": "orig", "verification": "ut"}], runs_dir=runs,
            )
            capture_initial_baseline(t_fc, ws, ["src/b.py"])
            fc_orig = build_frozen_contract(t_fc, read_json(t_fc / "task.json"), read_json(t_fc / "state.json"), read_json(t_fc / "acceptance_criteria.json"))
            ok_init, _, _ = verify_frozen_contract(t_fc, read_json(t_fc / "task.json"), read_json(t_fc / "state.json"), read_json(t_fc / "acceptance_criteria.json"))
            self.assertTrue(ok_init)
            # (1) Modified frozen field with unchanged contract_sha256
            fc_mod = dict(fc_orig)
            fc_mod["original_objective"] = "Tampered objective"
            write_json(t_fc / "frozen_contract.json", fc_mod)
            self.assertFalse(verify_frozen_contract(t_fc, read_json(t_fc / "task.json"), read_json(t_fc / "state.json"), read_json(t_fc / "acceptance_criteria.json"))[0])
            # (2) Rewritten baseline + updated manifest + updated frozen baseline hash (unchanged digest)
            import hashlib
            from dualgate.policy import canonical_json, sha256_text
            tampered_b = b"b = 999\n"
            (t_fc / "_baseline" / "files" / "src" / "b.py").write_bytes(tampered_b)
            new_entries = {"src/b.py": {"exists": True, "sha256": hashlib.sha256(tampered_b).hexdigest(), "bytes": len(tampered_b)}}
            new_man_sha = sha256_text(canonical_json(new_entries))
            write_json(t_fc / "_baseline" / "manifest.json", {"captured_at": "2026-12-16T00:00:00Z", "files": new_entries, "manifest_sha256": new_man_sha})
            fc_base = dict(fc_orig)
            fc_base["baseline_manifest_sha256"] = new_man_sha
            write_json(t_fc / "frozen_contract.json", fc_base)
            self.assertFalse(verify_frozen_contract(t_fc, read_json(t_fc / "task.json"), read_json(t_fc / "state.json"), read_json(t_fc / "acceptance_criteria.json"))[0])
            # (3) Rewritten contract whose self-declared contract_sha256 has ALSO been recomputed
            fc_recomp = dict(fc_base)
            fc_recomp["contract_sha256"] = sha256_text(canonical_json({k: v for k, v in fc_recomp.items() if k not in ("frozen_at", "contract_sha256")}))
            write_json(t_fc / "frozen_contract.json", fc_recomp)
            self.assertFalse(verify_frozen_contract(t_fc, read_json(t_fc / "task.json"), read_json(t_fc / "state.json"), read_json(t_fc / "acceptance_criteria.json"))[0])
            with self.assertRaises(SecurityViolationError):
                build_smart_deliverable_bundle(
                    t_fc, read_json(t_fc / "task.json"),
                    measure_fn=lambda r, b: (b, len(b)),
                    budget_cfg=BudgetConfig(full_threshold_chars=10000, max_packet_chars=10000),
                )
            # (4) Deleting ONLY frozen_contract.json on a fresh valid fixture MUST fail closed
            t_fc_del = init_task_files(
                task_id="CODE-20261216-FCD", task_type="code", level=2, sanitized_goal="Fresh frozen contract delete test",
                write_scope=["src/b.py"], non_goals=[], risk_flags=[], adapter_name="code",
                workspace_root=ws, default_ac=[{"id": "AC1", "description": "orig", "verification": "ut"}], runs_dir=runs,
            )
            capture_initial_baseline(t_fc_del, ws, ["src/b.py"])
            build_frozen_contract(t_fc_del, read_json(t_fc_del / "task.json"), read_json(t_fc_del / "state.json"), read_json(t_fc_del / "acceptance_criteria.json"))
            self.assertTrue(verify_frozen_contract(t_fc_del, read_json(t_fc_del / "task.json"), read_json(t_fc_del / "state.json"), read_json(t_fc_del / "acceptance_criteria.json"))[0])
            (t_fc_del / "frozen_contract.json").unlink()
            self.assertFalse(verify_frozen_contract(t_fc_del, read_json(t_fc_del / "task.json"), read_json(t_fc_del / "state.json"), read_json(t_fc_del / "acceptance_criteria.json"))[0])
            with self.assertRaises(SecurityViolationError):
                build_smart_deliverable_bundle(
                    t_fc_del, read_json(t_fc_del / "task.json"),
                    measure_fn=lambda r, b: (b, len(b)),
                    budget_cfg=BudgetConfig(full_threshold_chars=10000, max_packet_chars=10000),
                )
            with self.assertRaises(SecurityViolationError):
                build_final_deliverable_plan(
                    t_fc_del, read_json(t_fc_del / "task.json"),
                    build_packet_fn=lambda r, b, si, am: b,
                    budget_cfg=BudgetConfig(full_threshold_chars=10000, max_packet_chars=10000),
                )

            # Substituting baseline content or symlink during measure_fn cannot corrupt diff or read external file
            ext_secret_probe = Path(tmp) / "ext_baseline_probe.txt"
            ext_secret_probe.write_text("EXTERNAL_SENTINEL_NEVER_READ\n", encoding="utf-8")
            t_toctou = init_task_files(
                task_id="CODE-20261216-TOC", task_type="code", level=2, sanitized_goal="Baseline TOCTOU",
                write_scope=["src/b.py"], non_goals=[], risk_flags=[], adapter_name="code",
                workspace_root=ws, runs_dir=runs,
            )
            (ws / "src" / "b.py").write_bytes(b"b = 10\n")
            capture_initial_baseline(t_toctou, ws, ["src/b.py"])
            build_frozen_contract(t_toctou, read_json(t_toctou / "task.json"), read_json(t_toctou / "state.json"), read_json(t_toctou / "acceptance_criteria.json"))
            (ws / "src" / "b.py").write_bytes(b"b = 20\n")

            swapped = {"done": False}
            def _swap_during_measure(r: list[str], b: str) -> tuple[str, int]:
                if not swapped["done"]:
                    swapped["done"] = True
                    bf = t_toctou / "_baseline" / "files" / "src" / "b.py"
                    bf.write_bytes(b"b = 20\n")
                return b, len(b)

            _, toctou_diff, toctou_mode, _ = build_smart_deliverable_bundle(
                t_toctou, read_json(t_toctou / "task.json"),
                measure_fn=_swap_during_measure,
                budget_cfg=BudgetConfig(full_threshold_chars=1, max_packet_chars=10000),
            )
            self.assertEqual(toctou_mode, "diff")
            self.assertIn("### DIFF: src/b.py\n", toctou_diff)
            self.assertNotIn("UNCHANGED", toctou_diff)
            self.assertEqual(reconstruct_from_unified_diff("b = 10\n", toctou_diff.split("### DIFF: src/b.py\n", 1)[1]), "b = 20\n")

            # Restore baseline and test symlink substitution during measure_fn: external target is NEVER opened/read
            bf_path = (t_toctou / "_baseline" / "files" / "src" / "b.py")
            bf_path.write_bytes(b"b = 10\n")
            bf_real = bf_path.resolve()
            ext_target_real = ext_secret_probe.resolve()
            sym_swapped = {"done": False, "armed": False}
            post_swap_read = {"opened": False}
            orig_os_open = os.open
            orig_builtin_open = builtins.open

            def _check_post_swap_target(raw_path: object) -> None:
                if not sym_swapped["armed"] or not isinstance(raw_path, (str, bytes, os.PathLike)):
                    return
                try:
                    resolved = Path(os.fsdecode(raw_path)).resolve()
                except OSError:
                    return
                if resolved in (ext_target_real, bf_real):
                    post_swap_read["opened"] = True

            def _spy_os_open(path, flags, *args, **kwargs):
                _check_post_swap_target(path)
                return orig_os_open(path, flags, *args, **kwargs)

            def _spy_builtin_open(file, *args, **kwargs):
                _check_post_swap_target(file)
                return orig_builtin_open(file, *args, **kwargs)

            def _sym_swap_during_measure(r: list[str], b: str) -> tuple[str, int]:
                if not sym_swapped["done"]:
                    sym_swapped["done"] = True
                    bf_path.unlink()
                    try:
                        bf_path.symlink_to(ext_secret_probe)
                    except (OSError, NotImplementedError):
                        bf_path.write_text("EXTERNAL_SENTINEL_NEVER_READ\n", encoding="utf-8")
                    sym_swapped["armed"] = True
                return b, len(b)

            with mock.patch("os.open", side_effect=_spy_os_open), mock.patch("builtins.open", side_effect=_spy_builtin_open):
                _, sym_diff, sym_mode, _ = build_smart_deliverable_bundle(
                    t_toctou, read_json(t_toctou / "task.json"),
                    measure_fn=_sym_swap_during_measure,
                    budget_cfg=BudgetConfig(full_threshold_chars=1, max_packet_chars=10000),
                )
            self.assertTrue(sym_swapped["armed"])
            self.assertFalse(post_swap_read["opened"])
            self.assertEqual(sym_mode, "diff")
            self.assertNotIn("EXTERNAL_SENTINEL_NEVER_READ", sym_diff)
            self.assertIn("### DIFF: src/b.py\n", sym_diff)

            # Precreated baseline destination symlink/reparse point is rejected without touching external target
            ext_sentinel = Path(tmp) / "ext_target.txt"
            ext_sentinel.write_text("UNTOUCHED", encoding="utf-8")
            t_sym = init_task_files(
                task_id="CODE-20261216-SYM", task_type="code", level=2, sanitized_goal="Baseline symlink test",
                write_scope=["src/b.py"], non_goals=[], risk_flags=[], adapter_name="code",
                workspace_root=ws, runs_dir=runs,
            )
            dst_base = t_sym / "_baseline" / "files" / "src"
            dst_base.mkdir(parents=True, exist_ok=True)
            sym_path = dst_base / "b.py"
            symlink_created = False
            try:
                sym_path.symlink_to(ext_sentinel)
                symlink_created = True
            except (OSError, NotImplementedError):
                symlink_created = False
            if symlink_created:
                with self.assertRaises(SecurityViolationError):
                    capture_initial_baseline(t_sym, ws, ["src/b.py"])
                self.assertEqual(ext_sentinel.read_text(encoding="utf-8"), "UNTOUCHED")
            else:
                # verify atomic_write_bytes is called with exact trusted_root containment
                with mock.patch("dualgate.governance.atomic_write_bytes", side_effect=SecurityViolationError("symlink")) as m_awb:
                    with self.assertRaises(SecurityViolationError):
                        capture_initial_baseline(t_sym, ws, ["src/b.py"])
                    self.assertTrue(m_awb.called)
                    self.assertEqual(Path(m_awb.call_args.kwargs["trusted_root"]), t_sym / "_baseline")

            # new symlink added inside a directory scope after capture is rejected instead of silently omitted
            t_dlink = init_task_files(
                task_id="CODE-20261216-DLK", task_type="code", level=2, sanitized_goal="Dir symlink reject",
                write_scope=["src"], non_goals=[], risk_flags=[], adapter_name="code",
                workspace_root=ws, runs_dir=runs,
            )
            capture_initial_baseline(t_dlink, ws, ["src"])
            link_in_dir = ws / "src" / "sneaky_link.py"
            try:
                link_in_dir.symlink_to(ext_sentinel)
                try:
                    with self.assertRaises(SecurityViolationError):
                        build_smart_deliverable_bundle(
                            t_dlink, read_json(t_dlink / "task.json"),
                            measure_fn=lambda r, b: (b, len(b)),
                            budget_cfg=BudgetConfig(full_threshold_chars=10000, max_packet_chars=10000),
                        )
                finally:
                    link_in_dir.unlink(missing_ok=True)
            except (OSError, NotImplementedError):
                with mock.patch("dualgate.governance.is_symlink_or_reparse", side_effect=lambda p: Path(p).name == "b.py"):
                    with self.assertRaises(SecurityViolationError):
                        build_smart_deliverable_bundle(
                            t_dlink, read_json(t_dlink / "task.json"),
                            measure_fn=lambda r, b: (b, len(b)),
                            budget_cfg=BudgetConfig(full_threshold_chars=10000, max_packet_chars=10000),
                        )

            # split_oversized_item_lossless directly rejects oversized single line or header without truncation
            with self.assertRaises(PacketBudgetExceededError):
                split_oversized_item_lossless("src/wide.txt", "NEW", "测" * 1500, max_tokens=200, max_chars=50000)
            with self.assertRaises(PacketBudgetExceededError):
                split_oversized_item_lossless("a/" * 80 + "long.py", "NEW", "x = 1\ny = 2\n", max_tokens=500, max_chars=80)

            # single indivisible line AND oversized serialized envelope both raise PacketBudgetExceededError
            tdir2 = init_task_files(
                task_id="CODE-20261216-051", task_type="code", level=2, sanitized_goal="Token cap test",
                write_scope=["src/wide.txt"], non_goals=[], risk_flags=[], adapter_name="code",
                workspace_root=ws, runs_dir=runs,
            )
            (ws / "src" / "wide.txt").write_text("测" * 1500, encoding="utf-8")
            with self.assertRaises(PacketBudgetExceededError):
                build_final_deliverable_plan(
                    tdir2, read_json(tdir2 / "task.json"),
                    build_packet_fn=lambda r, b, si, am: b,
                    budget_cfg=BudgetConfig(full_threshold_chars=100, max_packet_chars=50000, sweet_spot_tokens=300, hard_max_shard_tokens=500, max_shards_per_round=4),
                )
            (ws / "src" / "wide.txt").write_text("ok = 1\n", encoding="utf-8")
            with self.assertRaises(PacketBudgetExceededError):
                build_final_deliverable_plan(
                    tdir2, read_json(tdir2 / "task.json"),
                    build_packet_fn=lambda r, b, si, am: ("E" * 3000) + b,
                    budget_cfg=BudgetConfig(full_threshold_chars=100, max_packet_chars=10000, sweet_spot_tokens=300, hard_max_shard_tokens=500, max_shards_per_round=4),
                )
            est = estimate_final_packet_budget(
                tdir2, read_json(tdir2 / "task.json"), plan_md="x" * 20000, ac_obj=[],
                budget_cfg=BudgetConfig(full_threshold_chars=1000, max_packet_chars=5000, sweet_spot_tokens=800, hard_max_shard_tokens=1000, max_shards_per_round=4),
            )
            self.assertFalse(est["fits"])


class TestMultilingualUtf8AndReleaseAudit(unittest.TestCase):
    def test_trilingual_routing_plan_headers_pause_bom_and_stdio(self) -> None:
        # Chinese & Japanese action prompts MUST NOT misclassify to Level 0
        zh_code = route_prompt("请实现一个限流器模块")
        self.assertTrue(zh_code["should_create_task"])
        self.assertGreaterEqual(zh_code["level"], 2)

        ja_sec = route_prompt("認証セキュリティポリシーを実装してください")
        self.assertEqual(ja_sec["level"], 3)

        zh_qa = route_prompt("只解释一下什么是状态机，不要修改代码")
        self.assertEqual(zh_qa["level"], 0)
        self.assertFalse(zh_qa["should_create_task"])

        ja_resume = route_prompt("前回のタスクを再開")
        self.assertEqual(ja_resume["route_intent"], "resume")

        # Chinese & Japanese 9-section plan.md headings pass validation
        zh_plan = (
            "## 1. 目标\nA\n## 2. 范围\nB\n## 3. 非目标\nC\n"
            "## 4. 现状\nD\n## 5. 技术方案\nE\n## 6. 风险\nF\n"
            "## 7. 验收标准\nG\n## 8. 验证方法\nH\n## 9. 回退方案\nI\n"
        )
        ja_plan = (
            "## 1. 目的\nA\n## 2. 対象範囲\nB\n## 3. 非対象\nC\n"
            "## 4. 現状\nD\n## 5. 技術計画\nE\n## 6. 主なリスク\nF\n"
            "## 7. 受入基準\nG\n## 8. 検証方法\nH\n## 9. ロールバック計画\nI\n"
        )
        self.assertEqual(validate_plan_sections(zh_plan), [])
        self.assertEqual(validate_plan_sections(ja_plan), [])

        # Multilingual pause detection in Host HookCore + UTF-8 BOM TOML read
        with tempfile.TemporaryDirectory() as tmp:
            ws, runs = Path(tmp) / "ws", Path(tmp) / "runs"
            ws.mkdir()
            (ws / "dualgate.toml").write_bytes(b"\xef\xbb\xbfactive_profile = \"fast\"\n")
            self.assertEqual(load_config(ws, env={}).active_profile, "fast")
            core = HookCore(ws, runs_dir=runs)
            res = handle_antigravity_event(core, "PreInvocation", {"conversationId": "c1", "lastUserInput": "先挂起，等待我确认", "invocationNum": 0})
            self.assertIn("pause", json.dumps(res).lower())

        # ensure_utf8_stdio reconfigures TextIOWrapper without failing on StringIO
        raw_buf = io.BytesIO()
        wrapper = io.TextIOWrapper(raw_buf, encoding="ascii")
        sio = io.StringIO()
        with mock.patch.object(sys, "stdin", wrapper), mock.patch.object(sys, "stdout", sio):
            ensure_utf8_stdio()
            self.assertEqual(wrapper.encoding.lower().replace("-", ""), "utf8")

    def test_release_audit_catches_unicode_escaped_leaks(self) -> None:
        audit_mod = _load_audit_module()
        self.assertTrue(audit_mod.audit_repository(REPO_ROOT)["ok"])
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp)
            (bad / "sample.txt").write_text(r"\u0073k-" + "z" * 20, encoding="utf-8")
            rep = audit_mod.audit_repository(bad)
            self.assertFalse(rep["ok"])
            self.assertTrue(any(v["rule"] == "raw_secret_token" for v in rep["violations"]))


if __name__ == "__main__":
    unittest.main()
