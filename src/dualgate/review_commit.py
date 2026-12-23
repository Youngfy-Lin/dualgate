"""Recover a completed, clean review after process death. Never dispatch or accept work."""
from __future__ import annotations

import math
import os

from .contracts import require_formal_validation
from .governance import aggregate_shard_verdicts, load_logical_registry, settle_review_slot, verify_frozen_contract
from .policy import canonical_json, require, sha256_text
from .review_protocol import task_protocol
from .reviewer import SHARD_BOUNDARY_MARKER, p0_confirmations, parse_review_verdict
from .state import (
    compute_effective_state, file_lock, read_json, read_text_if_exists, task_dir_for, utc_now_iso, write_json,
)


def digest(value):
    return sha256_text(canonical_json(value))


def _owner(root, task):
    db = load_logical_registry(root)
    tid, lid = task["task_id"], task["logical_task_id"]
    lt = db["logical_tasks"][lid]
    require(db["task_to_logical"].get(tid) == lid and tid in lt["member_task_ids"], "Ledger ownership changed")
    require(lt["logical_task_id"] == lid and set(lt["member_task_ids"]) ==
            {k for k, v in db["task_to_logical"].items() if v == lid}, "Inconsistent ledger membership")
    return lt


def _bound(task, state, rec, stage):
    version = state["deliverable_sha256" if stage == "final" else "plan_binding_sha256"]
    require(rec["task_id"] == task["task_id"] and rec["stage"] == stage
            and rec["reviewed_version_sha256"] == version and rec["reviewed_plan_sha256"] == state["plan_binding_sha256"]
            and rec["protocol_version"] == task_protocol(task) and rec["round"] == state[stage + "_rounds"]
            and len(rec["shards"]) == rec["shard_count"] > 0, "Incomplete or stale review record")
    for i, part in enumerate(rec["shards"], 1):
        meta = part["meta"]
        require(meta["shard_index"] == i and meta["shard_id"] == f"S{i}" and
                meta["total_shards"] == rec["shard_count"], "Incomplete shard order")


def _fingerprint(rec):
    return sha256_text(f"{rec['stage']}:{rec['reviewed_version_sha256']}:{rec['response_sha256']}")


def _decision(task, state, lt, rec):
    verdict, stage = rec["verdict"], rec["stage"]
    if verdict["verdict"] == "PASS":
        require(not verdict["blockers"] and not verdict["missing_evidence"], "Incomplete PASS")
        return
    blockers = {b["id"]: b for b in verdict["blockers"]}
    require(verdict["verdict"] == "REVISE" and blockers and len(blockers) == len(verdict["blockers"])
            and all(b["priority"] == "P1" for b in blockers.values())
            and not any(verdict.get(k) for k in ("missing_evidence", "security_promoted_ids", "p1_validation_errors")),
            "Review cannot be adjudicated")
    handled = set()
    for event in lt.get("recovery_events", []):
        if event.get("review_sha256") != digest(rec):
            continue
        proposal = {k: v for k, v in event.items() if k not in ("id", "ts", "human_confirmed")}
        require(event.get("human_confirmed") is True and event.get("id") == digest(proposal)
                and event.get("task_id") == task["task_id"] and event.get("logical_task_id") == task["logical_task_id"]
                and event.get("stage") == stage and event.get("plan") == state["plan_binding_sha256"]
                and event.get("independent_verdict") == verdict["raw_verdict"]
                and (stage != "final" or event.get("deliverable") == state["deliverable_sha256"]),
                "Invalid decision binding")
        if event["action"] == "adjudicate":
            key = event.get("issue_id")
            require(key in blockers and event.get("issue") == blockers[key] and event.get("evidence"),
                    "Decision does not identify its issue")
            keys = [key]
        else:
            keys = event.get("corrected_ids", [])
            require(event["action"] == "re-evaluate" and keys and verdict["raw_verdict"] == "PASS"
                    and set(keys) <= set(verdict["carried_open_ids"]), "Invalid correction")
        require(not handled.intersection(keys) and len(set(keys)) == len(keys), "Repeated decision")
        handled.update(keys)
    require(handled == set(blockers), "No bound human decision for this review")


def usage(lt):
    return {key: lt[key] for key in ("next_call_seq", "cumulative_review_count", "cumulative_plan_reviews",
            "cumulative_final_reviews", "cumulative_rework_count", "cumulative_review_duration")}


def _slot(cid):
    # reserve_review_slot creates owner:stage:sequence:time:nonce, with only one pending slot per ledger.
    fields = cid.rsplit(":", 4) if isinstance(cid, str) else []
    require(len(fields) == 5 and fields[1] in ("plan", "final") and fields[2].isascii()
            and fields[2].isdigit() and fields[2] == str(int(fields[2])) and int(fields[2]) > 0
            and fields[3].isdigit() and fields[4], "Malformed settlement ID")
    return fields[0], fields[1], int(fields[2])


def _account(lt):
    charges = usage(lt)
    initial = lt.get("continuation", {}).get("initial_usage", {})
    for key, value in charges.items():
        valid = (type(value) in (int, float) and math.isfinite(value) if key == "cumulative_review_duration"
                 else type(value) is int)
        require(valid and value >= initial.get(key, 0) >= 0, "Invalid ledger usage")
    require(charges["cumulative_review_count"] == charges["cumulative_plan_reviews"] +
            charges["cumulative_final_reviews"], "Review counts disagree")
    ids, pending = lt["settled_calls"], lt["pending_calls"]
    members = lt["member_task_ids"]
    end = charges["next_call_seq"] - len(pending)
    # Only the most recent 200 settlement IDs survive. Verdict receipts are retained separately.
    cutoff = max(0, end - 200)
    require(len(pending) <= 1 and len(ids) == end - cutoff and len(members) == len(set(members)),
            "Incomplete settlement window")
    slots = [_slot(cid) for cid in [*ids, *pending]]
    require(all(owner in members and seq == i for i, (owner, _, seq) in enumerate(slots, cutoff + 1)),
            "Wrong settlement sequence or member")
    for stage in ("plan", "final"):
        receipts = lt[stage + "_evidence_history"]
        reservations = [v for v in pending.values() if v["stage"] == stage]
        key = "cumulative_" + stage + "_reviews"
        used = charges[key] - initial.get(key, 0)
        # Failed calls may have consumed a round without producing a verdict. Unsent ones do not.
        require(len(receipts) + len(reservations) <= used <= cutoff + sum(s == stage for _, s, _ in slots),
                "Missing or conflicting review charge")
        for field in ("record_sha256", "packet_sha256", "evidence_fp"):
            values = [r.get(field) for r in receipts]
            if field != "record_sha256":
                values += [r.get(field) for r in reservations]
            require(all(isinstance(v, str) and v for v in values) and len(values) == len(set(values)),
                    "Competing receipt or reservation")
    return cutoff, slots


def _coverage(root, task, lt, stage, rows, pending):
    """Give each verdict receipt exactly one durable owner, including those of other members."""
    # Exclusive review admission fences sibling review/decision writers. Only read their logs.
    # Do not take another task lock while holding the current one.
    cutoff, slots = _account(lt)
    by_digest = {}
    expected = {}
    for member in lt["member_task_ids"]:
        if member == task["task_id"]:
            history = rows[:-1] if pending else rows
        else:
            directory = task_dir_for(member, root)
            sibling = read_json(directory / "task.json")
            state = read_json(directory / "state.json")
            log = read_json(directory / f"{stage}_review.json")
            history = log["rounds"]
            require(sibling["task_id"] == member and sibling["logical_task_id"] == task["logical_task_id"]
                    and isinstance(history, list) and state[stage + "_rounds"] == len(history)
                    and log.get("latest") == (history[-1]["verdict"] if history else None),
                    "Missing or inconsistent sibling evidence")
        expected[member] = len(history)
        for i, row in enumerate(history, 1):
            seal = digest(row)
            require(row["stage"] == stage and row["task_id"] == member and type(row["round"]) is int
                    and row["round"] == i and seal not in by_digest, "Invalid evidence owner")
            by_digest[seal] = row
    counts = dict.fromkeys(expected, 0)
    last_seq = 0
    for receipt in lt[stage + "_evidence_history"]:
        row = by_digest.pop(receipt.get("record_sha256"), None)
        require(row is not None and receipt["packet_sha256"] == row["preview_sha256"]
                and receipt["evidence_fp"] == _fingerprint(row)
                and receipt["verdict"] == row["verdict"]["verdict"], "Unassigned or conflicting verdict")
        member = row["task_id"]
        counts[member] += 1
        require(row["round"] == counts[member], "Out-of-order receipt")
        if "call_id" in row:
            cid = row["call_id"]
            owner, kind, seq = _slot(cid)
            require((owner, kind) == (member, stage) and last_seq < seq and cid not in lt["pending_calls"]
                    and (seq <= cutoff or lt["settled_calls"].count(cid) == 1), "Unbound verdict")
            last_seq = seq
    require(not by_digest and counts == expected, "Unsettled member history")
    # Pre-update rows have no embedded ID. Require enough settled slots, allowing verdictless calls
    # but never use one member's retained ID as evidence of another member's settlement.
    retained = slots[:len(lt["settled_calls"])]
    require(sum(max(0, n - sum(o == m and s == stage for o, s, _ in retained))
                for m, n in expected.items()) <= cutoff, "Insufficient settled slots")


def _history(root, task, state, lt, stage, log, *, pending=None):
    rows = log.get("rounds")
    require(isinstance(rows, list) and rows and len(rows) == state[stage + "_rounds"]
            and rows[-1]["verdict"] == log["latest"], "Incomplete review history")
    receipts = lt[stage + "_evidence_history"]
    cutoff, slots = _account(lt)
    if len(lt["member_task_ids"]) == 1:
        require(len(receipts) == len(rows) - int(pending is not None), "Unmatched stage receipt")
    else:
        _coverage(root, task, lt, stage, rows, pending)
    require(len(rows) <= cutoff + sum((owner, s) == (task["task_id"], stage) for owner, s, _ in slots),
            "Missing calls for this owner")
    last, last_seq, calls = -1, 0, set()
    for i, row in enumerate(rows, 1):
        require(row["task_id"] == task["task_id"] and row["stage"] == stage and type(row["round"]) is int
                and row["round"] == i and row["protocol_version"] == task_protocol(task)
                and row["reviewed_version_sha256"] and row["reviewed_plan_sha256"]
                and (stage == "final" or row["reviewed_version_sha256"] == row["reviewed_plan_sha256"]),
                "Misordered or unrelated review")
        seal = digest(row)
        matches = [j for j, e in enumerate(receipts) if e.get("record_sha256") == seal]
        if pending is not None and i == len(rows):
            owner, s, seq = _slot(pending)
            require((owner, s) == (task["task_id"], stage) and last_seq < seq == lt["next_call_seq"]
                    and not matches and pending == row.get("call_id") and pending not in calls,
                    "Conflicting pending record")
            continue
        require(len(matches) == 1 and matches[0] > last, "Missing or ambiguous settled review")
        last = matches[0]
        receipt = receipts[last]
        require(receipt.get("packet_sha256") == row["preview_sha256"]
                and receipt.get("verdict") == row["verdict"]["verdict"]
                and receipt.get("evidence_fp") == _fingerprint(row), "Conflicting evidence")
        # Older histories can lack embedded call IDs. Recovery always requires the new binding.
        if "call_id" in row:
            cid = row["call_id"]
            owner, s, seq = _slot(cid)
            # Outside the proven retention window the unique settled receipt above still binds
            # the complete row including this ID. Never infer a missing ID within that window.
            require((owner, s) == (task["task_id"], stage) and seq > last_seq and cid not in calls
                    and cid not in lt["pending_calls"] and (seq <= cutoff or lt["settled_calls"].count(cid) == 1),
                    "Conflicting settlement ID")
            last_seq = seq
            calls.add(cid)
    _bound(task, state, rows[-1], stage)
    _decision(task, state, lt, rows[-1])


def require_committed(directory, task, state):
    """Check both stage histories under the task lock before any L2+ acceptance."""
    if int(task.get("level", 2)) < 2:
        return
    require(directory.name == task["task_id"], "Wrong task directory")
    lt = _owner(directory.parent, task)
    require(not lt["pending_calls"] and not state.get("user_paused") and not lt["open_blocking_issues"]
            and not state["open_blocking_issues"], "Pending, paused or unresolved review")
    require(state["approved_plan_sha256"] == state["plan_binding_sha256"]
            and state["final_reviewed_sha256"] == state["deliverable_sha256"], "Unapproved version")
    ok, why, _ = verify_frozen_contract(directory, task, state, read_json(directory / "acceptance_criteria.json"))
    require(ok, why)
    for stage in ("plan", "final"):
        _history(directory.parent, task, state, lt, stage, read_json(directory / f"{stage}_review.json"))


def _definitely_gone(pid):
    if type(pid) is not int or pid <= 0 or pid == os.getpid():
        return False
    if os.name == "nt":
        import ctypes
        lib = ctypes.WinDLL("kernel32", use_last_error=True)
        lib.OpenProcess.restype = ctypes.c_void_p
        lib.CloseHandle.argtypes = [ctypes.c_void_p]
        if pid >= 2 ** 32:
            return False
        h = lib.OpenProcess(0x1000, False, pid)
        if h:
            lib.CloseHandle(h)
            return False
        return ctypes.get_last_error() == 87  # ERROR_INVALID_PARAMETER for an absent PID
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except OSError:
        return False
    return False


def _check_shards(directory, rec):
    packet = read_text_if_exists(directory / "preview_final_packet.md")
    parts = packet.split("\n\n" + SHARD_BOUNDARY_MARKER + "\n\n")
    require(sha256_text(packet) == rec["preview_sha256"] and len(parts) == rec["shard_count"] > 1,
            "Incomplete preview")
    for text, part in zip(parts, rec["shards"]):
        meta = part["meta"]
        sid = meta["shard_id"]
        key = rec["preview_sha256"][:24] + "_" + sha256_text(rec["recipient"])[:16]
        cache = read_json(directory / "_shard_cache" / f"final_{key}_{sid}.json")
        require(cache == dict(stage="final", shard_id=sid, recipient=rec["recipient"],
                preview_sha256=rec["preview_sha256"], shard_packet_sha256=sha256_text(text),
                verdict=part["result"]), "Cached receipt does not match journal")
        parsed = parse_review_verdict(canonical_json(part["result"]), protocol_version=rec["protocol_version"])
        checked = {item["path"] for item in parsed["reviewed_files"] if item["status"] == "checked"}
        require(parsed["verdict"] == "PASS" and checked.issuperset(meta["files"]), "Incomplete verdict")
    prior, version = rec["prior_issues"], rec["reviewed_version_sha256"]
    if prior:
        require(all(v["id"] == k and v["stage"] == "final" for k, v in prior.items()), "Unrelated prior issue")
        pairs = [(p["meta"], p["result"]) for p in rec["shards"]]
        valid = {i for _, rv in pairs for i, c in p0_confirmations(rv).items()
                 if c["stage"] == "final" and c["version_sha256"] == version}
        replay = aggregate_shard_verdicts(
            pairs, stage="final", round_num=rec["round"], prior_open_issues=prior,
            response_md=read_text_if_exists(directory / "response.md"), confirmed_p0_valid=valid,
            version_changed=rec["previous_version_sha256"] != version,
            expected_shards=[m for m, _ in pairs], protocol_version=rec["protocol_version"], version_sha256=version,
        )
        require(replay["verdict"] == "PASS" and not replay["blockers"] and not replay["missing_evidence"]
                and all(v["priority"] != "P0" or i in valid for i, v in prior.items()), "Prior issues not resolved")


def repair_completed(gate, barrier, ticket, *, confirm):
    """Only for a sole dead writer during a drain. Recheck after confirmation. Leave the drain in place."""
    root = gate.root.parent
    expected = None
    for commit in (False, True):
        with file_lock(gate.lock):
            data = gate._current()
            require(data["mode"] == "draining" and data.get("barrier") == barrier and
                    not data["uncertain"] and set(data["inflight"]) == {ticket}, "Need exclusive drain")
            active = data["inflight"][ticket]
            require(active["operation"] == "run_review" and active["generation"] == gate.generation
                    and _definitely_gone(active["pid"]) and active.get("completed_final"),
                    "Uncertain, live or unjournaled writer")
            journal = active["completed_final"]
            require(active.get("completed_hash") == digest(journal), "Damaged recovery journal")
            tid = active["task_id"]
            directory = task_dir_for(tid, root)
            with file_lock(directory / ".lock"):
                phase, task, state = compute_effective_state(directory)
                rec = journal["record"]
                require(phase == "AWAIT_SIGNOFF" and state["phase"] == phase and task["task_id"] == tid
                        and digest(read_json(directory / "state.json")) == journal["state"]
                        and state["final_reviewed_sha256"] == state["deliverable_sha256"]
                        and state["plan_binding_sha256"] == state["approved_plan_sha256"]
                        and state["preview_fingerprint"] == rec["preview_sha256"]
                        and state["preview_recipient"] == rec["recipient"]
                        and not state.get("open_blocking_issues") and not state.get("user_paused"),
                        "Task changed or incomplete")
                require(digest(rec) == journal["seal"] and rec["verdict"]["verdict"] == "PASS"
                        and rec["response_sha256"] == sha256_text(read_text_if_exists(directory / "response.md"))
                        and not any(rec["verdict"][k] for k in ("blockers", "findings", "missing_evidence"))
                        and type(journal["seconds"]) in (int, float) and math.isfinite(journal["seconds"])
                        and journal["seconds"] >= 0,
                        "No complete clean result")
                _bound(task, state, rec, "final")
                _check_shards(directory, rec)
                ok, why, _ = verify_frozen_contract(directory, task, state, read_json(directory / "acceptance_criteria.json"))
                require(ok, why)
                require_formal_validation(task, read_json(directory / "validation.json"), state["deliverable_sha256"],
                                          plan_binding_sha256=state["plan_binding_sha256"])
                lt = _owner(root, task)
                plan = read_json(directory / "plan_review.json")
                _history(root, task, state, lt, "plan", plan)
                log = read_json(directory / "final_review.json")
                missing = digest(log) == journal["prior"]
                if missing:
                    require(log["latest"] == (log["rounds"][-1]["verdict"] if log["rounds"] else None),
                            "Conflicting prior history")
                    after = dict(log, rounds=log["rounds"] + [rec], latest=rec["verdict"])
                else:
                    require(log["rounds"] and log["rounds"][-1] == rec, "Unexpected latest review")
                    after = log
                require(digest(after) == journal["after"], "Conflicting retained history")
                cid, pending = journal["call_id"], lt["pending_calls"]
                require(rec.get("call_id") == cid and cid.startswith(f"{tid}:final:")
                        and journal["evidence"] == _fingerprint(rec), "Journal call or evidence mismatch")
                if pending:
                    require(set(pending) == {cid} and cid not in lt["settled_calls"], "Ambiguous reservation")
                    item = pending[cid]
                    require(item["pid"] == active["pid"] and item["task_id"] == tid and item["stage"] == "final"
                            and item["call_id"] == cid and item["packet_sha256"] == rec["preview_sha256"]
                            and item["evidence_fp"] == journal["evidence"], "Reservation changed")
                else:
                    require(not missing, "Settled before history")
                    require(lt["settled_calls"] and lt["settled_calls"][-1] == cid, "Wrong last settlement")
                expected_usage = dict(journal["usage"])
                if not pending:
                    key = "cumulative_review_duration"
                    expected_usage[key] = round(float(expected_usage[key]) + journal["seconds"], 3)
                require(usage(lt) == expected_usage, "Review charge changed")
                require(lt["open_blocking_issues"] == (rec["prior_issues"] if pending else {}),
                        "Logical issues changed")
                _history(root, task, state, lt, "final", after, pending=cid if pending else None)
                proposal = dict(task_id=tid, generation=gate.generation, ticket=ticket, call_id=cid,
                                action="finish-recording-only", record=journal["seal"], preview=rec["preview_sha256"],
                                append_history=missing, settle=bool(pending), seconds=journal["seconds"],
                                binding=digest([data, task, state, lt, log, plan, read_json(directory / "validation.json")]))
                if commit:
                    require(expected == digest(proposal), "Repair confirmation expired")
                    if missing:
                        write_json(directory / "final_review.json", after)
                    if pending:
                        settle_review_slot(root, task["logical_task_id"], cid, stage="final", elapsed_s=journal["seconds"],
                                           verdict="PASS", packet_sha256=rec["preview_sha256"], evidence_fp=journal["evidence"],
                                           open_blockers={}, record_sha256=journal["seal"])
                    require_committed(directory, task, state)
                    del data["inflight"][ticket]
                    data.setdefault("reconciled", []).append(dict(proposal, decision=expected, ts=utc_now_iso()))
                    data["revision"] += 1
                    write_json(gate.path, data)
                    return proposal
        expected = digest(proposal)
        require(confirm is not None and confirm(dict(proposal)) is True, "Explicit confirmation required")
