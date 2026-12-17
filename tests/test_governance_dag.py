"""Offline unit tests for DualGate governance budgets, contracts, DAG leases, and validation."""
from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from dualgate.config import BudgetConfig  # noqa: E402
from dualgate.contracts import evaluate_acceptance_gate, normalize_acceptance_criteria  # noqa: E402
from dualgate.governance import (  # noqa: E402
    BudgetExhaustedError,
    PacketBudgetExceededError,
    aggregate_shard_verdicts,
    build_final_deliverable_plan,
    build_frozen_contract,
    build_smart_deliverable_bundle,
    capture_initial_baseline,
    classify_and_normalize_verdict,
    estimate_final_packet_budget,
    record_arbitration,
    reserve_review_slot,
    resolve_or_create_logical_task,
    settle_review_slot,
    verify_frozen_contract,
)
from dualgate.policy import SecurityViolationError  # noqa: E402
from dualgate.scheduler import (  # noqa: E402
    LeaseConflictError,
    StaleEpochError,
    acknowledge_lease_stopped,
    acquire_final_review_guard,
    acquire_lease,
    acquire_verification_guard,
    complete_node,
    dispatch_node,
    init_schedule,
    list_active_leases,
    reconcile_schedule,
    release_lease,
    rework_node,
    verify_active_lease,
    verify_node,
)
from dualgate.state import compute_effective_state, init_task_files, local_date_compact, read_json, write_json  # noqa: E402
from dualgate.validation import run_validation_suite  # noqa: E402
from unittest import mock  # noqa: E402


class TestGovernanceAndContracts(unittest.TestCase):
    def test_logical_budget_non_charging_rollback_and_exhaustion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws, runs = Path(tmp) / "ws", Path(tmp) / "runs"
            ws.mkdir()
            lt = resolve_or_create_logical_task(
                runs, task_id="CODE-20261216-001", goal="Test budget", write_scope=["src/a.py"],
                level=2, workspace_root=ws, budget_cfg=BudgetConfig(1, 1, 2, 1, 300.0), now_epoch=1000.0,
            )
            lid = lt["logical_task_id"]
            slot = reserve_review_slot(runs, lid, task_id="CODE-20261216-001", stage="plan", packet_sha256="p1", now_epoch=1001.0)
            after_rb = settle_review_slot(runs, lid, slot["call_id"], stage="plan", release_unconsumed=True)
            self.assertEqual((after_rb["cumulative_plan_reviews"], after_rb["cumulative_review_count"]), (0, 0))

            # duplicate refund, duplicate settle, unknown call_id, stage mismatch, and unique call_id at same timestamp
            after_dup_rb = settle_review_slot(runs, lid, slot["call_id"], stage="plan", release_unconsumed=True)
            self.assertEqual((after_dup_rb["cumulative_plan_reviews"], after_dup_rb["cumulative_review_count"]), (0, 0))
            with self.assertRaises(ValueError):
                settle_review_slot(runs, lid, "unknown-call-id", stage="plan", release_unconsumed=True)

            slot2 = reserve_review_slot(runs, lid, task_id="CODE-20261216-001", stage="plan", packet_sha256="p1", now_epoch=1001.0)
            self.assertNotEqual(slot["call_id"], slot2["call_id"])
            # Retrying first refund MUST NOT affect second reservation
            after_stale_rb = settle_review_slot(runs, lid, slot["call_id"], stage="plan", release_unconsumed=True)
            self.assertIn(slot2["call_id"], after_stale_rb["pending_calls"])
            self.assertEqual(after_stale_rb["cumulative_plan_reviews"], 1)
            with self.assertRaises(ValueError):
                settle_review_slot(runs, lid, slot2["call_id"], stage="final", elapsed_s=5.0, verdict="PASS")
            settled2 = settle_review_slot(runs, lid, slot2["call_id"], stage="plan", elapsed_s=5.0, verdict="PASS", packet_sha256="p1")
            dup_settled2 = settle_review_slot(runs, lid, slot2["call_id"], stage="plan", elapsed_s=99.0, verdict="REVISE", packet_sha256="p1")
            self.assertEqual(dup_settled2["cumulative_review_duration"], settled2["cumulative_review_duration"])
            self.assertEqual(len(dup_settled2["plan_evidence_history"]), 1)
            with self.assertRaises(BudgetExhaustedError):
                reserve_review_slot(runs, lid, task_id="CODE-20261216-001", stage="plan", packet_sha256="p2", now_epoch=1010.0)

            # fresh explicit ID, combined multi-LT scope bypass, and existing task rebind are all rejected
            with self.assertRaises(ValueError):
                resolve_or_create_logical_task(
                    runs, task_id="CODE-20261216-009", goal="Bypass budget", write_scope=["src/a.py"],
                    level=2, workspace_root=ws, explicit_logical_task_id="LT-FRESH-BYPASS",
                )
            lt_b = resolve_or_create_logical_task(
                runs, task_id="CODE-20261216-011", goal="Clean task B", write_scope=["src/b.py"],
                level=2, workspace_root=ws, budget_cfg=BudgetConfig(1, 1, 2, 1, 300.0), now_epoch=1020.0,
            )
            with self.assertRaises(ValueError):
                resolve_or_create_logical_task(
                    runs, task_id="CODE-20261216-012", goal="Combined scope bypass", write_scope=["src/a.py", "src/b.py"],
                    level=2, workspace_root=ws, explicit_logical_task_id=lt_b["logical_task_id"],
                )
            with self.assertRaises(ValueError):
                resolve_or_create_logical_task(
                    runs, task_id="CODE-20261216-001", goal="Rebind attempt", write_scope=["src/b.py"],
                    level=2, workspace_root=ws, explicit_logical_task_id=lt_b["logical_task_id"],
                )

            # Logical Task ID rollover past 999 and 1000 allocates 1001 without colliding with 1000
            tag = local_date_compact()
            reg_path = runs / "_runtime" / "logical_tasks.json"
            reg_data = read_json(reg_path)
            id_999, id_1000 = f"LT-{tag}-999", f"LT-{tag}-1000"
            reg_data["logical_tasks"][id_999] = {
                "logical_task_id": id_999, "workspace_root": str(ws.resolve()), "parent_task_id": "",
                "original_objective": "Task 999", "write_scope_union": ["src/s999.py"], "level": 2,
                "limits": reg_data["logical_tasks"][lid]["limits"], "member_task_ids": ["CODE-999"],
                "cumulative_plan_reviews": 1, "cumulative_final_reviews": 0, "cumulative_review_count": 1,
                "cumulative_rework_count": 0, "cumulative_review_duration": 10.0, "forced_exhausted": False,
                "open_blocking_issues": {"B999": {"id": "B999", "priority": "P1"}}, "deferred_suggestions": [],
                "dispute_decisions": [], "plan_evidence_history": [], "final_evidence_history": [],
                "pending_calls": {}, "settled_calls": [], "next_call_seq": 1,
            }
            reg_data["logical_tasks"][id_1000] = {
                "logical_task_id": id_1000, "workspace_root": str(ws.resolve()), "parent_task_id": "",
                "original_objective": "Task 1000", "write_scope_union": ["src/s1000.py"], "level": 2,
                "limits": reg_data["logical_tasks"][lid]["limits"], "member_task_ids": ["CODE-1000"],
                "cumulative_plan_reviews": 2, "cumulative_final_reviews": 1, "cumulative_review_count": 3,
                "cumulative_rework_count": 1, "cumulative_review_duration": 42.0, "forced_exhausted": True,
                "open_blocking_issues": {"B1000": {"id": "B1000", "priority": "P0"}}, "deferred_suggestions": [],
                "dispute_decisions": [], "plan_evidence_history": [], "final_evidence_history": [],
                "pending_calls": {}, "settled_calls": [], "next_call_seq": 1,
            }
            reg_data["task_to_logical"]["CODE-999"] = id_999
            reg_data["task_to_logical"]["CODE-1000"] = id_1000
            write_json(reg_path, reg_data)
            snap_1000_before = dict(reg_data["logical_tasks"][id_1000])

            lt_1001 = resolve_or_create_logical_task(
                runs, task_id="CODE-20261216-1001", goal="Disjoint rollover task", write_scope=["src/s1001.py"],
                level=2, workspace_root=ws, budget_cfg=BudgetConfig(1, 1, 2, 1, 300.0), now_epoch=1030.0,
            )
            self.assertEqual(lt_1001["logical_task_id"], f"LT-{tag}-1001")
            reg_after = read_json(reg_path)
            self.assertEqual(reg_after["logical_tasks"][id_1000], snap_1000_before)
            self.assertEqual(reg_after["logical_tasks"][f"LT-{tag}-1001"]["member_task_ids"], ["CODE-20261216-1001"])

    def test_p0_safety_promotion_arbitration_and_frozen_contract(self) -> None:
        verdict = {
            "verdict": "REVISE",
            "summary": "Found one security issue and one style note",
            "blockers": [],
            "findings": [
                {
                    "id": "F1", "priority": "P2", "severity": "medium", "requirement_ref": "AC1",
                    "evidence": "Potential secret leak in logs", "impact": "Credential exposure",
                    "suggestion": "Redact secret", "required_check": "Run unit test",
                },
                {
                    "id": "F2", "priority": "P3", "severity": "low", "requirement_ref": "N/A",
                    "evidence": "Variable naming preference", "impact": "Readability",
                    "suggestion": "Rename variable", "required_check": "None",
                },
            ],
            "missing_evidence": [],
            "required_checks": [],
            "confirmed_p0": [],
        }
        norm = classify_and_normalize_verdict(verdict, stage="plan", round_num=1)
        self.assertEqual(norm["verdict"], "REVISE")
        self.assertEqual([b["id"] for b in norm["blockers"]], ["F1"])
        self.assertEqual(norm["blockers"][0]["priority"], "P0")
        self.assertEqual([f["id"] for f in norm["findings"]], ["F2"])

        with tempfile.TemporaryDirectory() as tmp:
            ws, runs = Path(tmp) / "ws", Path(tmp) / "runs"
            ws.mkdir()
            (ws / "src").mkdir()
            (ws / "src" / "m.py").write_text("x = 1\n", encoding="utf-8")
            tdir = init_task_files(
                task_id="CODE-20261216-002", task_type="code", level=2, sanitized_goal="Add m",
                write_scope=["src/m.py"], non_goals=[], risk_flags=[], adapter_name="code",
                workspace_root=ws, default_ac=normalize_acceptance_criteria([{"id": "AC1", "description": "Valid module", "verification": "unittest passes"}]),
                runs_dir=runs,
            )
            st = read_json(tdir / "state.json")
            st["open_blocking_issues"] = {"F1": norm["blockers"][0]}
            write_json(tdir / "state.json", st)
            with self.assertRaises(ValueError):
                record_arbitration(tdir, runs, issue_id="F1", decision="defer", rationale="Skip later")
            rec = record_arbitration(tdir, runs, issue_id="F1", decision="accept", rationale="Will redact logs")
            self.assertEqual(rec["decision"], "accept")

            capture_initial_baseline(tdir, ws, ["src/m.py"])
            build_frozen_contract(tdir, read_json(tdir / "task.json"), read_json(tdir / "state.json"), read_json(tdir / "acceptance_criteria.json"))
            ok, _, _ = verify_frozen_contract(tdir, read_json(tdir / "task.json"), read_json(tdir / "state.json"), read_json(tdir / "acceptance_criteria.json"))
            self.assertTrue(ok)

            # Packet budget switching: full -> diff -> hard overflow error
            (ws / "src" / "m.py").write_text("x = 1\n" + ("y = 2\n" * 40), encoding="utf-8")
            _, _, mode, _ = build_smart_deliverable_bundle(
                tdir, read_json(tdir / "task.json"),
                measure_fn=lambda rf, b: (b, len(b)),
                budget_cfg=BudgetConfig(full_threshold_chars=100, max_packet_chars=2000),
            )
            self.assertEqual(mode, "diff")
            with self.assertRaises(PacketBudgetExceededError):
                build_smart_deliverable_bundle(
                    tdir, read_json(tdir / "task.json"),
                    measure_fn=lambda rf, b: (b, len(b)),
                    budget_cfg=BudgetConfig(full_threshold_chars=50, max_packet_chars=60),
                )

    def test_validation_and_structured_acceptance_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws, runs = Path(tmp) / "ws", Path(tmp) / "runs"
            (ws / "src").mkdir(parents=True)
            (ws / "tests").mkdir(parents=True)
            (ws / "src" / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
            (ws / "tests" / "test_calc.py").write_text(
                "import unittest\nfrom src.calc import add\n"
                "class T(unittest.TestCase):\n    def test_add(self): self.assertEqual(add(2, 3), 5)\n",
                encoding="utf-8",
            )
            ac = normalize_acceptance_criteria([{"id": "AC1", "description": "add works", "verification": "unittest passes"}])
            tdir = init_task_files(
                task_id="CODE-20261216-003", task_type="code", level=2, sanitized_goal="Add calc",
                write_scope=["src/calc.py", "tests/test_calc.py"], non_goals=[], risk_flags=[], adapter_name="code",
                workspace_root=ws, default_ac=ac, runs_dir=runs,
            )
            pre = run_validation_suite(tdir, commands=[{"name": "ut", "tier": "unit_tests", "cmd": f'"{sys.executable}" -B -m unittest tests.test_calc -v'}], precheck_only=True)
            self.assertEqual(pre["status"], "PRECHECK_PASS")

            formal = run_validation_suite(tdir, commands=[{"name": "ut", "tier": "unit_tests", "cmd": f'"{sys.executable}" -B -m unittest tests.test_calc -v'}], require_nonzero_tests=True)
            self.assertEqual((formal["status"], formal["total_test_cases"]), ("PASS", 1))

            _, t, s = compute_effective_state(tdir)
            s["phase"] = "AWAIT_SIGNOFF"
            s["final_reviewed_sha256"] = s["deliverable_sha256"]
            write_json(tdir / "state.json", s)
            with self.assertRaisesRegex(ValueError, "verified test"):
                evaluate_acceptance_gate(
                    tdir, t, s, ac, dict(formal, total_test_cases=0),
                    snapshot_prefix=s["deliverable_sha256"][:16],
                    ledger_text="AC1: PASSED | Verified the addition result",
                )
            with self.assertRaises(ValueError):
                evaluate_acceptance_gate(tdir, t, s, ac, formal, snapshot_prefix=s["deliverable_sha256"][:16], ledger_text="AC1: PASSED | pending")
            rows = evaluate_acceptance_gate(
                tdir, t, s, ac, formal, snapshot_prefix=s["deliverable_sha256"][:16],
                ledger_text=f"AC1: PASSED | Verified test_calc.T.test_add on snapshot {s['deliverable_sha256'][:16]}",
            )
            self.assertEqual(rows[0]["status"], "PASSED")


class TestDagAndLeases(unittest.TestCase):
    def test_dag_mutex_leases_verify_rework_and_reconcile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws, runs = Path(tmp) / "ws", Path(tmp) / "runs"
            (ws / "src").mkdir(parents=True)
            (ws / "src" / "a.py").write_text("a = 1\n", encoding="utf-8")
            (ws / "src" / "b.py").write_text("b = 1\n", encoding="utf-8")
            tdir = init_task_files(
                task_id="ARCH-20261216-010", task_type="architecture", level=2, sanitized_goal="DAG test",
                write_scope=["src/a.py", "src/b.py"], non_goals=[], risk_flags=[], adapter_name="architecture",
                workspace_root=ws, runs_dir=runs,
            )
            with self.assertRaises(ValueError):
                init_schedule(
                    tdir,
                    [
                        {"node_id": "N1", "role": "writer", "write_scopes": ["src/a.py"], "depends_on": ["N2"]},
                        {"node_id": "N2", "role": "writer", "write_scopes": ["src/b.py"], "depends_on": ["N1"]},
                    ],
                    task_id="ARCH-20261216-010", task_write_scope=["src/a.py", "src/b.py"], workspace_root=ws,
                )
            sched = init_schedule(
                tdir,
                [
                    {"node_id": "W1", "role": "writer", "write_scopes": ["src/a.py"]},
                    {"node_id": "W2", "role": "writer", "write_scopes": ["src/b.py"], "depends_on": ["W1"]},
                ],
                task_id="ARCH-20261216-010", task_write_scope=["src/a.py", "src/b.py"], workspace_root=ws,
            )
            self.assertEqual((sched["nodes"]["W1"]["state"], sched["nodes"]["W2"]["state"]), ("READY", "PENDING"))

            disp = dispatch_node(tdir, runs, task_id="ARCH-20261216-010", node_id="W1", workspace_root=ws, now_epoch=100.0)
            with self.assertRaises(LeaseConflictError):
                acquire_lease(
                    runs, task_id="ARCH-20261216-010", worker_id="W_CONFLICT", role="readonly_verifier",
                    workspace_root=ws, write_scopes=[], read_scopes=["src/a.py"], epoch=1, now_epoch=101.0,
                )
            with self.assertRaises(StaleEpochError):
                complete_node(tdir, runs, task_id="ARCH-20261216-010", node_id="W1", summary="done", epoch=99, now_epoch=105.0)
            complete_node(tdir, runs, task_id="ARCH-20261216-010", node_id="W1", summary="W1 edited a.py", epoch=disp["node"]["epoch"], lease_id=disp["lease"]["lease_id"], now_epoch=105.0)
            v_res = verify_node(tdir, node_id="W1")
            self.assertEqual(v_res["unlocked"], ["W2"])

            disp2 = dispatch_node(tdir, runs, task_id="ARCH-20261216-010", node_id="W2", workspace_root=ws, now_epoch=110.0)
            rec = reconcile_schedule(tdir, runs, task_id="ARCH-20261216-010", pid_alive_fn=lambda pid: False, now_epoch=5000.0)
            self.assertEqual(rec["recovered_nodes"], ["W2"])

            rw = rework_node(tdir, runs, task_id="ARCH-20261216-010", node_id="W1", reason="fix_bug")
            self.assertEqual(rw["downstream"], ["W2"])
            self.assertFalse(rw["exceeded"])
            # Check persisted state and stale completion fencing
            sched_after_rw = read_json(tdir / "schedule.json")
            self.assertEqual((sched_after_rw["nodes"]["W1"]["state"], sched_after_rw["nodes"]["W2"]["state"]), ("STALE", "STALE"))
            with self.assertRaises(ValueError):
                complete_node(tdir, runs, task_id="ARCH-20261216-010", node_id="W2", summary="stale", epoch=disp2["node"]["epoch"], lease_id=disp2["lease"]["lease_id"])
            release_lease(runs, lease_id=disp2["lease"]["lease_id"])

    def test_s4_concurrent_dispatch_dag_order_fencing_and_verify_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws, runs = Path(tmp) / "ws", Path(tmp) / "runs"
            (ws / "src").mkdir(parents=True)
            for name in ("a.py", "b.py", "c.py", "d.py"):
                (ws / "src" / name).write_text(f"# {name}\n", encoding="utf-8")
            tid = "ARCH-20261216-020"
            tdir = init_task_files(
                task_id=tid, task_type="architecture", level=2, sanitized_goal="S4 hardening",
                write_scope=["src/a.py", "src/b.py", "src/c.py", "src/d.py"], non_goals=[], risk_flags=[],
                adapter_name="architecture", workspace_root=ws, runs_dir=runs,
            )
            init_schedule(
                tdir,
                [
                    {"node_id": "A", "role": "writer", "write_scopes": ["src/a.py"]},
                    {"node_id": "B", "role": "writer", "write_scopes": ["src/b.py"], "depends_on": ["A"]},
                    {"node_id": "C", "role": "writer", "write_scopes": ["src/c.py"], "depends_on": ["B"]},
                    {"node_id": "D", "role": "writer", "write_scopes": ["src/d.py"]},
                ],
                task_id=tid, task_write_scope=["src/a.py", "src/b.py", "src/c.py", "src/d.py"], workspace_root=ws,
            )

            # concurrent disjoint dispatches preserve both RUNNING nodes and leases
            bar, res_map, errs = threading.Barrier(2), {}, []

            def _run_disp(nid: str) -> None:
                try:
                    bar.wait(timeout=5)
                    res_map[nid] = dispatch_node(tdir, runs, task_id=tid, node_id=nid, workspace_root=ws, now_epoch=200.0)
                except BaseException as exc:
                    errs.append(exc)

            t1 = threading.Thread(target=_run_disp, args=("A",))
            t2 = threading.Thread(target=_run_disp, args=("D",))
            t1.start(); t2.start(); t1.join(10); t2.join(10)
            self.assertEqual(errs, [])
            sched_now = read_json(tdir / "schedule.json")
            self.assertEqual((sched_now["nodes"]["A"]["state"], sched_now["nodes"]["D"]["state"]), ("RUNNING", "RUNNING"))
            self.assertEqual(len(list_active_leases(runs, task_id=tid)), 2)

            # reinitializing an existing/RUNNING schedule is rejected without losing state or leases
            with self.assertRaises(ValueError):
                init_schedule(
                    tdir,
                    [{"node_id": "A", "role": "writer", "write_scopes": ["src/d.py"]}],
                    task_id=tid, task_write_scope=["src/a.py", "src/b.py", "src/c.py", "src/d.py"], workspace_root=ws,
                )
            sched_still = read_json(tdir / "schedule.json")
            self.assertEqual((sched_still["nodes"]["A"]["state"], sched_still["nodes"]["D"]["state"]), ("RUNNING", "RUNNING"))
            self.assertEqual(len(list_active_leases(runs, task_id=tid)), 2)

            # rework retains physical barrier until old worker stops, and fences obsolete callbacks
            old_a = res_map["A"]
            rework_node(tdir, runs, task_id=tid, node_id="A", reason="reset_a")
            # B and C cannot dispatch while A is STALE
            with self.assertRaises(ValueError):
                dispatch_node(tdir, runs, task_id=tid, node_id="B", workspace_root=ws, now_epoch=205.0)
            with self.assertRaises(ValueError):
                dispatch_node(tdir, runs, task_id=tid, node_id="C", workspace_root=ws, now_epoch=205.0)
            # while old_a has not acknowledged stop, redispatch and overlapping verify guard are blocked
            with self.assertRaises(LeaseConflictError):
                dispatch_node(tdir, runs, task_id=tid, node_id="A", workspace_root=ws, now_epoch=206.0)
            with self.assertRaises(LeaseConflictError):
                acquire_verification_guard(runs, task_id=tid, node_id="A", workspace_root=ws, protected_scopes=["src/a.py"], now_epoch=206.0)
            ok_old, _, _ = verify_active_lease(runs, task_id=tid, worker_id="A", lease_id=old_a["lease"]["lease_id"], epoch=old_a["node"]["epoch"], now_epoch=206.0)
            self.assertFalse(ok_old)
            self.assertTrue(acknowledge_lease_stopped(runs, lease_id=old_a["lease"]["lease_id"], owner_id=old_a["lease"]["owner_id"]))

            new_a = dispatch_node(tdir, runs, task_id=tid, node_id="A", workspace_root=ws, now_epoch=210.0)
            for bad_ep, bad_lid in (
                (None, ""), (None, new_a["lease"]["lease_id"]), (new_a["node"]["epoch"], ""),
                (old_a["node"]["epoch"], new_a["lease"]["lease_id"]),
                (new_a["node"]["epoch"], old_a["lease"]["lease_id"]),
            ):
                with self.assertRaises(StaleEpochError):
                    complete_node(tdir, runs, task_id=tid, node_id="A", summary="bad", epoch=bad_ep, lease_id=bad_lid, now_epoch=211.0)
            # Current lease remains intact and exact credentials succeed
            complete_node(tdir, runs, task_id=tid, node_id="A", summary="ok", epoch=new_a["node"]["epoch"], lease_id=new_a["lease"]["lease_id"], now_epoch=212.0)

            # verify_node acquires physical read guard blocking overlapping writers while allowing disjoint writes
            hook_seen = {"blocked_overlap": False, "disjoint_ok": False}

            def _check_guard(g: dict) -> None:
                with self.assertRaises(LeaseConflictError):
                    acquire_lease(runs, task_id="OTHER", worker_id="W_OV", role="writer", workspace_root=ws, write_scopes=["src/a.py"], read_scopes=[], epoch=1, now_epoch=213.0)
                hook_seen["blocked_overlap"] = True
                disj = acquire_lease(runs, task_id="OTHER", worker_id="W_DISJ", role="writer", workspace_root=ws, write_scopes=["src/c.py"], read_scopes=[], epoch=1, now_epoch=213.0)
                hook_seen["disjoint_ok"] = True
                release_lease(runs, lease_id=disj["lease_id"], owner_id=disj["owner_id"])

            v_a = verify_node(tdir, node_id="A", runs_dir=runs, _after_guard_hook=_check_guard)
            self.assertEqual((hook_seen["blocked_overlap"], hook_seen["disjoint_ok"]), (True, True))
            self.assertEqual(v_a["node"]["state"], "VERIFIED")
            self.assertEqual(list_active_leases(runs, task_id=tid, include_guards=True), [res_map["D"]["lease"]])

            # Check guard release on command failure and rework during verify refuses stale commit
            complete_node(tdir, runs, task_id=tid, node_id="D", summary="d ok", epoch=res_map["D"]["node"]["epoch"], lease_id=res_map["D"]["lease"]["lease_id"], now_epoch=214.0)
            with self.assertRaises(ValueError):
                verify_node(tdir, node_id="D", command=f'"{sys.executable}" -c "import sys; sys.exit(1)"', runs_dir=runs)
            self.assertEqual(list_active_leases(runs, task_id=tid, include_guards=True), [])

            with self.assertRaises(StaleEpochError):
                verify_node(
                    tdir, node_id="D", runs_dir=runs,
                    _after_guard_hook=lambda g: rework_node(tdir, runs, task_id=tid, node_id="D", reason="intervening_rework"),
                )
            self.assertEqual(read_json(tdir / "schedule.json")["nodes"]["D"]["state"], "STALE")
            self.assertEqual(list_active_leases(runs, task_id=tid, include_guards=True), [])

            # once A is VERIFIED, B can dispatch -> complete -> verify -> unlock C
            disp_b = dispatch_node(tdir, runs, task_id=tid, node_id="B", workspace_root=ws, now_epoch=220.0)
            complete_node(tdir, runs, task_id=tid, node_id="B", summary="b ok", epoch=disp_b["node"]["epoch"], lease_id=disp_b["lease"]["lease_id"], now_epoch=221.0)
            verify_node(tdir, node_id="B", runs_dir=runs)
            disp_c = dispatch_node(tdir, runs, task_id=tid, node_id="C", workspace_root=ws, now_epoch=222.0)
            complete_node(tdir, runs, task_id=tid, node_id="C", summary="c ok", epoch=disp_c["node"]["epoch"], lease_id=disp_c["lease"]["lease_id"], now_epoch=223.0)
            self.assertEqual(verify_node(tdir, node_id="C", runs_dir=runs)["node"]["state"], "VERIFIED")

            # writer node with BOTH write_scopes and read_scopes guards BOTH inputs and outputs,
            # and releases guard on timeout and fingerprint drift too
            tdir_io = init_task_files(
                task_id="ARCH-20261216-021", task_type="architecture", level=2, sanitized_goal="Mixed RW guard",
                write_scope=["src/b.py"], non_goals=[], risk_flags=[], adapter_name="architecture",
                workspace_root=ws, runs_dir=runs,
            )
            init_schedule(
                tdir_io,
                [{"node_id": "RW1", "role": "writer", "write_scopes": ["src/b.py"], "read_scopes": ["src/a.py"]}],
                task_id="ARCH-20261216-021", task_write_scope=["src/b.py"], workspace_root=ws,
            )
            d_rw = dispatch_node(tdir_io, runs, task_id="ARCH-20261216-021", node_id="RW1", workspace_root=ws, now_epoch=300.0)
            complete_node(tdir_io, runs, task_id="ARCH-20261216-021", node_id="RW1", summary="rw", epoch=d_rw["node"]["epoch"], lease_id=d_rw["lease"]["lease_id"], now_epoch=301.0)
            rw_seen = {"in_blocked": False, "out_blocked": False, "disjoint_ok": False}

            def _check_rw_guard(g: dict) -> None:
                with self.assertRaises(LeaseConflictError):
                    acquire_lease(runs, task_id="OTHER", worker_id="W_IN", role="writer", workspace_root=ws, write_scopes=["src/a.py"], read_scopes=[], epoch=1, now_epoch=302.0)
                rw_seen["in_blocked"] = True
                with self.assertRaises(LeaseConflictError):
                    acquire_lease(runs, task_id="OTHER", worker_id="W_OUT", role="writer", workspace_root=ws, write_scopes=["src/b.py"], read_scopes=[], epoch=1, now_epoch=302.0)
                rw_seen["out_blocked"] = True
                disj = acquire_lease(runs, task_id="OTHER", worker_id="W_DJ", role="writer", workspace_root=ws, write_scopes=["src/d.py"], read_scopes=[], epoch=1, now_epoch=302.0)
                rw_seen["disjoint_ok"] = True
                release_lease(runs, lease_id=disj["lease_id"], owner_id=disj["owner_id"])

            # Timeout terminates detached descendant with redirected stdio before guard release,
            # preventing delayed writes to protected files, and retains guard when shutdown cannot be confirmed
            import subprocess
            orig_b_content = (ws / "src" / "b.py").read_text(encoding="utf-8")
            desc_started = Path(tmp) / "descendant_started.txt"
            desc_script = Path(tmp) / "detached_descendant.py"
            helper_script = Path(tmp) / "spawn_detached_verifier.py"
            desc_script.write_text(
                "from pathlib import Path\n"
                "import sys, time\n"
                "Path(sys.argv[1]).write_text('started', encoding='utf-8')\n"
                "time.sleep(1.8)\n"
                "Path(sys.argv[2]).write_text('CORRUPTED_BY_DESCENDANT\\n', encoding='utf-8')\n",
                encoding="utf-8",
            )
            helper_script.write_text(
                "from pathlib import Path\n"
                "import subprocess, sys, time\n"
                "kwargs = {'stdin': subprocess.DEVNULL, 'stdout': subprocess.DEVNULL, 'stderr': subprocess.DEVNULL}\n"
                "if hasattr(subprocess, 'CREATE_NEW_PROCESS_GROUP'):\n"
                "    kwargs['creationflags'] = subprocess.CREATE_NEW_PROCESS_GROUP\n"
                "subprocess.Popen([sys.executable, '-B', sys.argv[1], sys.argv[2], sys.argv[3]], **kwargs)\n"
                "deadline = time.monotonic() + 0.5\n"
                "while time.monotonic() < deadline and not Path(sys.argv[2]).is_file():\n"
                "    time.sleep(0.02)\n"
                "time.sleep(5.0)\n",
                encoding="utf-8",
            )
            verify_cmd = f'"{sys.executable}" -B "{helper_script}" "{desc_script}" "{desc_started}" "{ws / "src" / "b.py"}"'
            with self.assertRaises(subprocess.TimeoutExpired):
                verify_node(tdir_io, node_id="RW1", command=verify_cmd, timeout_s=1, runs_dir=runs, _after_guard_hook=_check_rw_guard)
            self.assertTrue(desc_started.is_file())
            self.assertEqual((rw_seen["in_blocked"], rw_seen["out_blocked"], rw_seen["disjoint_ok"]), (True, True, True))
            self.assertEqual(list_active_leases(runs, task_id="ARCH-20261216-021", include_guards=True), [])
            # Verify overlapping writer can now acquire cleanly and killed descendant never writes after guard release
            w_post = acquire_lease(runs, task_id="OTHER", worker_id="W_POST", role="writer", workspace_root=ws, write_scopes=["src/b.py"], read_scopes=[], epoch=1, now_epoch=304.0)
            time.sleep(1.1)
            release_lease(runs, lease_id=w_post["lease_id"], owner_id=w_post["owner_id"])
            self.assertEqual((ws / "src" / "b.py").read_text(encoding="utf-8"), orig_b_content)

            # If process-tree quiescence cannot be confirmed, guard remains retained
            def _unconfirmed_timeout(*args, **kwargs):
                kwargs["quiescence_out"]["confirmed"] = False
                raise subprocess.TimeoutExpired("stuck-verify", 1)

            with mock.patch("dualgate.scheduler._run_command_process_tree", side_effect=_unconfirmed_timeout):
                with self.assertRaises(subprocess.TimeoutExpired):
                    verify_node(tdir_io, node_id="RW1", command="echo stuck", timeout_s=1, runs_dir=runs)
            retained_guards = list_active_leases(runs, task_id="ARCH-20261216-021", include_guards=True)
            self.assertEqual(len(retained_guards), 1)
            with self.assertRaises(LeaseConflictError):
                acquire_lease(runs, task_id="OTHER", worker_id="W_BLK", role="writer", workspace_root=ws, write_scopes=["src/b.py"], read_scopes=[], epoch=1, now_epoch=305.0)
            release_lease(runs, lease_id=retained_guards[0]["lease_id"], owner_id=retained_guards[0]["owner_id"])

            # Fingerprint drift path marks STALE and releases guard
            (ws / "src" / "a.py").write_text("# drifted input\n", encoding="utf-8")
            with self.assertRaises(SecurityViolationError):
                verify_node(tdir_io, node_id="RW1", runs_dir=runs)
            self.assertEqual(read_json(tdir_io / "schedule.json")["nodes"]["RW1"]["state"], "STALE")
            self.assertEqual(list_active_leases(runs, task_id="ARCH-20261216-021", include_guards=True), [])

            # reconcile expired dead review guard while preserving live guard
            g_dead = acquire_final_review_guard(runs, task_id=tid, workspace_root=ws, protected_scopes=["src/a.py"], ttl_s=10.0, now_epoch=100.0)
            g_live = acquire_final_review_guard(runs, task_id=tid, workspace_root=ws, protected_scopes=["src/b.py"], ttl_s=10.0, now_epoch=100.0)
            # Mark g_dead with synthetic dead pid
            ldata = read_json(runs / "_runtime" / "leases.json")
            ldata["leases"][g_dead["lease_id"]]["pid"] = 999999
            ldata["leases"][g_live["lease_id"]]["pid"] = 12345
            write_json(runs / "_runtime" / "leases.json", ldata)
            rec = reconcile_schedule(tdir, runs, task_id=tid, pid_alive_fn=lambda p: p == 12345, now_epoch=500.0)
            self.assertEqual(rec["recovered_guards"], [g_dead["lease_id"]])
            remaining_g = [x["lease_id"] for x in list_active_leases(runs, task_id=tid, include_guards=True)]
            self.assertEqual(remaining_g, [g_live["lease_id"]])
            release_lease(runs, lease_id=g_live["lease_id"], owner_id=g_live["owner_id"])

    def test_s4_live_worker_rework_quiescence_and_interrupted_dispatch_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws, runs = Path(tmp) / "ws", Path(tmp) / "runs"
            (ws / "src").mkdir(parents=True)
            (ws / "src" / "w.py").write_text("w = 0\n", encoding="utf-8")
            tid = "ARCH-20261216-030"
            tdir = init_task_files(
                task_id=tid, task_type="architecture", level=2, sanitized_goal="Lease lifecycle hardening",
                write_scope=["src/w.py"], non_goals=[], risk_flags=[], adapter_name="architecture",
                workspace_root=ws, runs_dir=runs,
            )
            init_schedule(
                tdir, [{"node_id": "W", "role": "writer", "write_scopes": ["src/w.py"]}],
                task_id=tid, task_write_scope=["src/w.py"], workspace_root=ws,
            )

            # barrier-controlled writer paused after lease validation and before write
            disp = dispatch_node(tdir, runs, task_id=tid, node_id="W", workspace_root=ws, now_epoch=1000.0)
            validated_bar = threading.Barrier(2)
            allow_stop = threading.Event()
            worker_state = {"completion_rejected": False}

            def _writer_worker() -> None:
                ok, _, _ = verify_active_lease(
                    runs, task_id=tid, worker_id="W",
                    lease_id=disp["lease"]["lease_id"], epoch=disp["node"]["epoch"], now_epoch=1001.0,
                )
                assert ok
                validated_bar.wait(timeout=5)
                allow_stop.wait(timeout=5)
                # Obsolete completion must be rejected even before quiescence acknowledgement
                try:
                    complete_node(
                        tdir, runs, task_id=tid, node_id="W", summary="stale write",
                        epoch=disp["node"]["epoch"], lease_id=disp["lease"]["lease_id"], now_epoch=1005.0,
                    )
                except (ValueError, StaleEpochError):
                    worker_state["completion_rejected"] = True
                acknowledge_lease_stopped(runs, lease_id=disp["lease"]["lease_id"], owner_id=disp["lease"]["owner_id"])

            wt = threading.Thread(target=_writer_worker)
            wt.start()
            validated_bar.wait(timeout=5)
            rework_node(tdir, runs, task_id=tid, node_id="W", reason="live_rework")
            # Both overlapping writer and verification-guard acquisition MUST remain blocked while old writer is alive
            with self.assertRaises(LeaseConflictError):
                dispatch_node(tdir, runs, task_id=tid, node_id="W", workspace_root=ws, now_epoch=1002.0)
            with self.assertRaises(LeaseConflictError):
                acquire_lease(
                    runs, task_id="OTHER", worker_id="W_OV", role="writer", workspace_root=ws,
                    write_scopes=["src/w.py"], read_scopes=[], epoch=1, now_epoch=1002.0,
                )
            with self.assertRaises(LeaseConflictError):
                acquire_verification_guard(
                    runs, task_id=tid, node_id="W", workspace_root=ws, protected_scopes=["src/w.py"], now_epoch=1002.0,
                )
            allow_stop.set()
            wt.join(timeout=10)
            self.assertTrue(worker_state["completion_rejected"])

            # After old worker stopped and acknowledged quiescence, replacement dispatch succeeds
            disp2 = dispatch_node(tdir, runs, task_id=tid, node_id="W", workspace_root=ws, now_epoch=1010.0)
            complete_node(
                tdir, runs, task_id=tid, node_id="W", summary="clean write",
                epoch=disp2["node"]["epoch"], lease_id=disp2["lease"]["lease_id"], now_epoch=1011.0,
            )
            verify_node(tdir, node_id="W", runs_dir=runs)

            # Exception during schedule persistence rolls back acquired lease cleanly
            tid2 = "ARCH-20261216-031"
            tdir2 = init_task_files(
                task_id=tid2, task_type="architecture", level=2, sanitized_goal="Interrupted dispatch",
                write_scope=["src/w.py"], non_goals=[], risk_flags=[], adapter_name="architecture",
                workspace_root=ws, runs_dir=runs,
            )
            init_schedule(
                tdir2, [{"node_id": "W1", "role": "writer", "write_scopes": ["src/w.py"]}],
                task_id=tid2, task_write_scope=["src/w.py"], workspace_root=ws,
            )
            # Inject schedule.json write failure ONLY after lease persistence is confirmed
            orig_write_json = write_json
            saw_persisted_lease = {"ok": False}
            sched_target = (tdir2 / "schedule.json").resolve()

            def _fail_only_schedule_write(path: Path, data: object) -> None:
                if Path(path).resolve() == sched_target:
                    self.assertEqual(len(list_active_leases(runs, task_id=tid2)), 1)
                    saw_persisted_lease["ok"] = True
                    raise OSError("simulated schedule write error")
                orig_write_json(path, data)

            with mock.patch("dualgate.scheduler.write_json", side_effect=_fail_only_schedule_write):
                with self.assertRaises(OSError):
                    dispatch_node(tdir2, runs, task_id=tid2, node_id="W1", workspace_root=ws, now_epoch=2000.0)
            self.assertTrue(saw_persisted_lease["ok"])
            self.assertEqual(list_active_leases(runs, task_id=tid2), [])
            self.assertEqual(read_json(tdir2 / "schedule.json")["nodes"]["W1"]["state"], "READY")

            # Hard crash after lease persistence leaving an unreferenced orphan lease on READY node
            orphan = acquire_lease(
                runs, task_id=tid2, worker_id="W1", role="writer", workspace_root=ws,
                write_scopes=["src/w.py"], read_scopes=[], epoch=1, pid=777777, ttl_s=60.0, now_epoch=2100.0,
            )
            # Unexpired orphan stays protected even if pid is dead
            rec_unexp = reconcile_schedule(tdir2, runs, task_id=tid2, pid_alive_fn=lambda p: False, now_epoch=2120.0)
            self.assertEqual(rec_unexp["recovered_orphan_leases"], [])
            # Expired orphan with live pid stays protected
            rec_live = reconcile_schedule(tdir2, runs, task_id=tid2, pid_alive_fn=lambda p: p == 777777, now_epoch=2200.0)
            self.assertEqual(rec_live["recovered_orphan_leases"], [])
            # Expired orphan with confirmed dead pid is reclaimed and permits redispatch
            rec_dead = reconcile_schedule(tdir2, runs, task_id=tid2, pid_alive_fn=lambda p: False, now_epoch=2200.0)
            self.assertEqual(rec_dead["recovered_orphan_leases"], [orphan["lease_id"]])
            disp_ok = dispatch_node(tdir2, runs, task_id=tid2, node_id="W1", workspace_root=ws, now_epoch=2201.0)
            self.assertEqual(disp_ok["node"]["state"], "RUNNING")
            release_lease(runs, lease_id=disp_ok["lease"]["lease_id"], owner_id=disp_ok["lease"]["owner_id"])


if __name__ == "__main__":
    unittest.main()
