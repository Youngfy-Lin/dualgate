"""Side-by-side installs for isolated rehearsals. No discovery of host or project paths."""
from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import tempfile
import uuid


def check(condition, message):
    if not condition:
        raise ValueError(message)


def label(name):
    check(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_+.-]{0,79}", name)
          and not name.endswith(".") and not re.fullmatch(r"(?i:con|aux|prn|nul|com\d|lpt\d)(\..*)?", name),
          "Invalid component name")
    return name


def files_in(root):
    check(root.is_dir() and root.absolute() == root.resolve(), "Unsafe or missing directory")
    for path in root.iterdir():
        check(not path.is_symlink() and path.resolve() == path.absolute()
              and not (getattr(path.lstat(), "st_file_attributes", 0) & 1024), "Linked entry")
        if path.is_dir():
            yield from files_in(path)
        else:
            check(path.is_file() and path.stat().st_nlink == 1, "Unexpected file type")
            yield path


def fingerprint(files):
    hashes = {name: sha256(data).hexdigest() for name, data in files.items()}
    return sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()


def read(path):
    check(path.absolute() == path.resolve() and path.is_file(), "Unsafe or missing state")
    return json.loads(path.read_bytes())


def publish(path, value):
    check(path.absolute() == path.resolve(), "Unsafe publish path")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(json.dumps(value, sort_keys=True).encode())
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)


START = """\
from pathlib import Path
import sys
root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / 'manager'))
from controller import VersionManager
manager = VersionManager(root)
active = manager.current()
sys.path[:0] = [str(manager.directory(row)) for row in active['pair']]
if sys.argv[1:] == ['probe']:
    from dualgate.extensions import API_VERSION
    from adapter_entry import probe
    if API_VERSION != 1 or probe(API_VERSION) is not True:
        raise SystemExit('Incompatible runtime')
elif sys.argv[1:] in (['--help'], ['--version']):
    from dualgate.cli import main
    sys.exit(main())
else:
    raise SystemExit('Only isolated diagnostics are enabled')
"""


class VersionManager:
    @classmethod
    def create(cls, root):
        root = Path(root).absolute()
        check(root == root.resolve() and root.name != ".dualgate-local", "Fresh isolated directory required")
        root.mkdir(mode=0o700)
        for name in ("manager", "launcher", "config", "state/runs/_runtime", "audit", "versions",
                     "experiments", "adapters", "recovery"):
            (root / name).mkdir(parents=True)
        (root / "manager/controller.py").write_bytes(Path(__file__).read_bytes())
        (root / "launcher/start.py").write_bytes(START.encode())
        publish(root / "config/layout.json", {"format": 1, "rehearsal": True})
        return cls(root)

    def __init__(self, root):
        self.root = Path(root).absolute()
        self.pointer = self.root / "active.json"
        self.runs = self.root / "state/runs"
        check(read(self.root / "config/layout.json") == {"format": 1, "rehearsal": True},
              "Unsupported installation")

    def directory(self, row):
        name, version = label(row["name"]), label(row["version"])
        base = self.root / "versions" if name == "core" else self.root / "adapters" / name
        target = base / version
        check(target == target.resolve(), "Unsafe version directory")
        return target

    def prepare(self, name, version, files, *, expected, schema=1, api=1):
        check(files and fingerprint(files) == expected, "Source integrity mismatch")
        check(len({p.lower() for p in files}) == len(files), "Duplicate names")
        row = dict(name=name, version=version, digest=expected, schema=schema, api=api)
        target = self.directory(row)
        check(not target.exists(), "Version already exists")
        for path in files:
            for part in path.split("/"):
                label(part)
        target.parent.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=target.parent) as temp:
            staging = Path(temp) / "build"
            for rel, data in files.items():
                dest = staging / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                with dest.open("xb") as handle:
                    handle.write(data)
            staging.rename(target)
        return row

    def verify(self, pair):
        core, adapter = pair
        check(core["name"] == "core" and adapter["name"] != "core", "Expected core and adapter")
        for row in pair:
            check(row["schema"] == 1 and row["api"] == 1, "Incompatible schema or extension API")
            root = self.directory(row)
            found = {p.relative_to(root).as_posix(): p.read_bytes() for p in files_in(root)}
            check(fingerprint(found) == row["digest"], "Installed component changed")

    def current(self):
        active = read(self.pointer)
        state = read(self.runs / "_runtime/admission.json")
        check(state["mode"] == "open" and state["generation"] == active["generation"],
              "Maintenance or stale pointer")
        self.verify(active["pair"])
        check(read(self.pointer) == active, "Pointer changed during verification")
        return active

    def bind_host(self, host, build, *, compatible):
        row = {"host": label(host), "build": label(build)}
        check(compatible(dict(row)) is True, "Host compatibility check failed")
        publish(self.root / "config" / ("host-" + host + ".json"), row)

    def ledger(self):
        # Exclude transient locks, the admission barrier and machine credentials.
        data = {}
        for p in files_in(self.runs):
            name = p.relative_to(self.runs).as_posix()
            if p.suffix in (".lock", ".token") or name == "_runtime/admission.json":
                continue
            if name == "_runtime/leases.json":
                check(all(v.get("invalidated") for v in read(p)["leases"].values()), "Outstanding lease")
            if name == "_runtime/logical_tasks.json":
                check(not any(v.get("pending_calls") for v in read(p)["logical_tasks"].values()),
                      "Pending dispatch")
            data[name] = p.read_bytes()
        return data

    def activate(self, control, pair=None, *, health, rollback=False, timeout=5):
        check(control.root == self.runs / "_runtime", "Wrong ledger")
        before = self.current() if self.pointer.exists() else None
        if rollback:
            check(pair is None and before and before["previous"], "No compatible rollback recorded")
            pair = before["previous"]
        pair = json.loads(json.dumps(pair))
        self.verify(pair)
        check(before is None or before["generation"] == control.generation, "Stale controller")
        check(health(tuple(map(self.directory, pair)), "preflight") is True, "Preflight failed")
        barrier = control.stop()
        # Failures during drain or checkpoint intentionally leave the barrier in place.
        revision = control.drain(barrier, timeout=timeout)
        check(before == (read(self.pointer) if self.pointer.exists() else None), "Pointer drift")
        data = self.ledger()
        digest = fingerprint(data)
        if rollback:
            check(digest == before["ledger"] and revision == before["revision"],
                  "Reconcile new work before reverting")
        snapshot = self.root / "recovery" / uuid.uuid4().hex
        check(snapshot.resolve() == snapshot, "Unsafe checkpoint")
        snapshot.mkdir()
        for name, contents in data.items():
            copy = snapshot / "ledger" / name
            copy.parent.mkdir(parents=True, exist_ok=True)
            with copy.open("xb") as f:
                f.write(contents)
        check(fingerprint({p.relative_to(snapshot / "ledger").as_posix(): p.read_bytes()
                           for p in files_in(snapshot)}) == digest, "Checkpoint verification failed")
        active = dict(pair=pair, previous=before["pair"] if before else None, revision=revision,
                      generation=control.generation + 1, ledger=digest, snapshot=snapshot.name)
        publish(snapshot / "change.json", dict(before=before, proposed=active, rollback=rollback))
        audit = self.root / "audit" / (snapshot.name + ".json")
        publish(audit, dict(status="hold", proposed=active))

        def unchanged():
            admission = control.snapshot()
            return (admission["mode"] == "maintenance" and admission["barrier"] == barrier
                    and admission["revision"] == revision and not admission["uncertain"]
                    and not admission["inflight"] and fingerprint(self.ledger()) == digest)

        check(unchanged(), "State drift")
        self.verify(pair)
        publish(self.pointer, active)
        try:
            check(health(tuple(map(self.directory, pair)), "active") is True, "Health check failed")
            self.verify(pair)
            check(read(self.pointer) == active and unchanged(), "Reconciliation required")
        except Exception:
            if read(self.pointer) == active and unchanged():
                if before:
                    self.verify(before["pair"])
                    publish(self.pointer, before)
                else:
                    self.pointer.unlink()
                control.resume(barrier)
                publish(audit, dict(status="cancelled", proposed=active))
            raise
        control.resume(barrier, advance=True)
        publish(audit, dict(status="activated", proposed=active))
        return active
