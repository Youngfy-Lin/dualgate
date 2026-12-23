"""Short registration locks and drain barriers shared by the launcher and the kernel."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from functools import wraps
import os
from pathlib import Path
import time
import uuid

from .policy import require
from .state import file_lock, read_json, write_json, utc_now_iso

_active = ContextVar("admission_ticket", default=None)


class Admission:
    def __init__(self, runs, *, generation=None):
        self.root = Path(runs) / "_runtime"
        self.lock = self.root / "admission.lock"
        self.path = self.root / "admission.json"
        self.generation = self.snapshot()["generation"] if generation is None else generation

    def snapshot(self):
        if not self.path.exists():
            return {"generation": 0, "mode": "open", "revision": 0, "inflight": {}, "uncertain": {}}
        data = read_json(self.path)
        require(data["mode"] in ("open", "draining", "maintenance") and type(data["generation"]) is int
                and isinstance(data["inflight"], dict) and isinstance(data["uncertain"], dict),
                "Invalid admission state")
        return data

    def _current(self):
        data = self.snapshot()
        require(data["generation"] == self.generation, "Runtime generation changed. Reopen the launcher.")
        return data

    def require_open(self):
        require(self._current()["mode"] == "open", "Maintenance in progress")

    def _related(self, task_id):
        # Tasks sharing a ledger also share unresolved issues. Unrelated ledgers can run in parallel.
        from .governance import load_logical_registry
        owners = load_logical_registry(self.root.parent)["task_to_logical"]
        lid = owners.get(task_id)
        return {task_id} | {k for k, v in owners.items() if lid and v == lid}

    @contextmanager
    def enter(self, operation, task_id=""):
        key = uuid.uuid4().hex
        with file_lock(self.lock):
            data = self._current()
            require(data["mode"] == "open", "Maintenance in progress")
            exclusive = ("run_review", "recover", "accept_task", "reconcile_interrupted_task")
            if operation in exclusive:
                related = self._related(task_id)
                require(not any(e["task_id"] in related and e["operation"] in exclusive
                                for e in data["inflight"].values()), "Review or recovery already active")
            if operation in exclusive:
                require(not any(e["task_id"] in related for e in data["uncertain"].values()),
                        "Uncertain external result requires reconciliation")
            data["inflight"][key] = {"operation": operation, "task_id": task_id, "pid": os.getpid(),
                                     "started": utc_now_iso(), "generation": self.generation}
            # The read-only Git gate participates in drain, but does not start work.
            # A separate ledger fingerprint still detects any unexpected mutation.
            if operation != "precommit":
                data["revision"] += 1
            write_json(self.path, data)
        token = _active.set((self.path, key))
        returned = False
        try:
            yield key
            returned = True
        finally:
            _active.reset(token)
            with file_lock(self.lock):
                data = self._current()
                require(key in data["inflight"], "Unregistered completion")
                item = data["inflight"][key]
                if not returned and "dispatch" in item and "completed_final" not in item:
                    # BaseException (including KeyboardInterrupt/SystemExit) may bypass the backend handler.
                    # Publish the hold and retire this live ticket in the same atomic admission write.
                    data["uncertain"].setdefault(key, {**item, "packet": item["dispatch"]["packet"]})
                if returned or "completed_final" not in item:
                    del data["inflight"][key]
                write_json(self.path, data)

    def recheck(self, *, uncertain=False, packet=""):
        entry = _active.get()
        require(entry and entry[0] == self.path, "Missing admission ticket")
        with file_lock(self.lock):
            data = self._current()
            key = entry[1]
            require(data["mode"] != "maintenance" and key in data["inflight"], "Invalid or late completion")
            if uncertain:
                data["uncertain"][key] = {**data["inflight"][key], "packet": packet}
                write_json(self.path, data)

    def dispatching(self, call_id, stage, packet, shard, *, released=False):
        entry = _active.get()
        require(entry and entry[0] == self.path, "Dispatch outside admission")
        with file_lock(self.lock):
            data = self._current()
            item = data["inflight"].get(entry[1])
            require(item and item["operation"] == "run_review" and data["mode"] != "maintenance"
                    and "completed_final" not in item, "Not an active review")
            if released:
                require(item.get("dispatch", {}).get("call_id", call_id) == call_id, "Wrong released slot")
                item.pop("dispatch", None)
            else:
                item["dispatch"] = dict(call_id=call_id, stage=stage, packet=packet, shard=shard)
            write_json(self.path, data)

    def require_reconciled(self, task_id, cid, reservation):
        with file_lock(self.lock):
            current = self._current()
            matches = [e for e in current.get("reconciled", []) if e.get("task_id") == task_id
                       and e.get("dispatch", {}).get("call_id") == cid and e.get("ticket")
                       and e.get("operation") == "run_review" and e.get("evidence")
                       and e.get("packet") == reservation["packet_sha256"]
                       and e["dispatch"]["stage"] == reservation["stage"]]
            require(len(matches) == 1, "Unconfirmed review reservation requires reconciliation")

    def remember_completed(self, journal):
        entry = _active.get()
        require(entry and entry[0] == self.path, "Missing admission ticket")
        with file_lock(self.lock):
            data = self._current()
            item = data["inflight"].get(entry[1])
            require(item and item["operation"] == "run_review" and item["task_id"] == journal["record"]["task_id"]
                    and "completed_final" not in item, "Wrong review admission")
            from .review_commit import digest
            item["completed_final"] = journal
            item["completed_hash"] = digest(journal)
            write_json(self.path, data)

    def stop(self):
        with file_lock(self.lock):
            data = self._current()
            require(data["mode"] == "open", "Maintenance already requested")
            data.update(mode="draining", barrier=uuid.uuid4().hex)
            write_json(self.path, data)
            return data["barrier"]

    def drain(self, barrier, *, timeout=5.0):
        deadline = time.monotonic() + timeout
        while True:
            with file_lock(self.lock):
                data = self._current()
                require(data["mode"] == "draining" and data["barrier"] == barrier, "Wrong barrier")
                require(not data["uncertain"], "Reconcile uncertain dispatches before switching")
                if not data["inflight"]:
                    data["mode"] = "maintenance"
                    write_json(self.path, data)
                    return data["revision"]
            if time.monotonic() >= deadline:
                raise TimeoutError("Drain timed out. Keep both versions on hold.")
            time.sleep(0.025)

    def resume(self, barrier, *, advance=False):
        with file_lock(self.lock):
            data = self._current()
            require(data["mode"] != "open" and data["barrier"] == barrier, "Wrong maintenance barrier")
            if advance:
                require(data["mode"] == "maintenance" and not data["inflight"] and not data["uncertain"],
                        "Must drain before changing generations")
                data["generation"] += 1
            data.pop("barrier")
            data["mode"] = "open"
            write_json(self.path, data)
            return data["generation"]

    def reconcile(self, ticket, evidence, *, confirm):
        def inspect(data):
            entry = data["uncertain"].get(ticket)
            require(entry and len(evidence.strip()) >= 12, "Unknown hold or inadequate evidence")
            related = self._related(entry["task_id"])
            require(ticket not in data["inflight"] and not any(
                e["task_id"] in related for e in data["inflight"].values()), "Writer still active")
            return entry

        with file_lock(self.lock):
            item = inspect(self._current())
        require(confirm(dict(item, evidence=evidence, ticket=ticket)) is True, "Human reconciliation required")
        with file_lock(self.lock):
            current = self._current()
            require(inspect(current) == item, "Hold changed")
            del current["uncertain"][ticket]
            current.setdefault("reconciled", []).append(dict(item, evidence=evidence, ticket=ticket, ts=utc_now_iso()))
            current["revision"] += 1
            write_json(self.path, current)


def admitted(fn):
    @wraps(fn)
    def wrapped(self, *args, **kwargs):
        tid = kwargs.get("task_id", args[0] if args else "")
        with self.admission.enter(fn.__name__, tid):
            return fn(self, *args, **kwargs)
    return wrapped
