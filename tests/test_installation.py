from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from dualgate.admission import Admission
from dualgate.installation import VersionManager, fingerprint, publish, read


def ok(dirs, stage):
    return all(p.is_dir() for p in dirs)


class ManagerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.manager = m = VersionManager.create(Path(tmp.name).resolve() / "install")
        self.ledger = m.runs / "_runtime/logical_tasks.json"
        publish(self.ledger, {"logical_tasks": {"alpha": {"cumulative_review_count": 2}}})
        self.first = self.stage("core", "1")
        self.second = self.stage("core", "2")
        self.adapter = self.stage("domain", "1")
        self.original = m.activate(Admission(m.runs), [self.first, self.adapter], health=ok)

    def stage(self, component, version, **kw):
        data = {"lib/__init__.py": version.encode()}
        return self.manager.prepare(component, version, data, expected=fingerprint(data), **kw)

    def test_independent_versions_backup_and_rollback(self):
        m = self.manager
        old = Admission(m.runs)
        m.bind_host("editor", "build1", compatible=lambda _: True)
        with self.assertRaises(ValueError):
            m.bind_host("editor", "build2", compatible=lambda _: False)
        self.assertEqual(read(m.root / "config/host-editor.json")["build"], "build1")
        record = m.activate(old, [self.second, self.adapter], health=ok)
        backup = m.root / "recovery" / record["snapshot"] / "ledger/_runtime/logical_tasks.json"
        self.assertEqual(backup.read_bytes(), self.ledger.read_bytes())
        with self.assertRaisesRegex(ValueError, "generation"):
            old.stop()
        with Admission(m.runs).enter("precommit"):
            self.assertEqual(m.current()["revision"], record["revision"])
        m.activate(Admission(m.runs), rollback=True, health=ok)
        self.assertEqual(m.current()["pair"], self.original["pair"])
        self.assertEqual(read(self.ledger)["logical_tasks"]["alpha"]["cumulative_review_count"], 2)

    def test_health_failure_restores_only_with_clean_ledger(self):
        m = self.manager
        with self.assertRaisesRegex(ValueError, "Health"):
            m.activate(Admission(m.runs), [self.second, self.adapter], health=lambda d, s: s == "preflight")
        self.assertEqual(m.current(), self.original)

        def drift(dirs, stage):
            if stage == "preflight":
                return True
            publish(self.ledger, {"logical_tasks": {"added": {}}})
            return False

        with self.assertRaises(ValueError):
            m.activate(Admission(m.runs), [self.second, self.adapter], health=drift)
        self.assertEqual(Admission(m.runs).snapshot()["mode"], "maintenance")
        with self.assertRaises(ValueError):
            m.current()
        self.assertIn("added", read(self.ledger)["logical_tasks"])

    def test_new_work_fences_rollback(self):
        m = self.manager
        m.activate(Admission(m.runs), [self.second, self.adapter], health=ok)
        control = Admission(m.runs)
        with control.enter("new_task"):
            pass
        with self.assertRaisesRegex(ValueError, "Reconcile"):
            m.activate(control, rollback=True, health=ok)
        self.assertEqual(control.snapshot()["mode"], "maintenance")

    def test_invalid_package_and_tampering(self):
        m = self.manager
        invalid = self.stage("core", "3", schema=2)
        with self.assertRaisesRegex(ValueError, "Incompatible"):
            m.activate(Admission(m.runs), [invalid, self.adapter], health=ok)
        for name in ("../escape", "con.py", "x:y", "A\\B"):
            files = {name: b"bad"}
            with self.assertRaises(ValueError):
                m.prepare("core", "4", files, expected=fingerprint(files))
        (m.directory(self.second) / "extra").write_bytes(b"extra")
        with self.assertRaisesRegex(ValueError, "changed"):
            m.activate(Admission(m.runs), [self.second, self.adapter], health=ok)
        self.assertEqual(m.current(), self.original)

    def test_outstanding_lease_blocks_activation(self):
        m = self.manager
        publish(m.runs / "_runtime/leases.json", {"leases": {"l": {"invalidated": False}}})
        with self.assertRaisesRegex(ValueError, "Outstanding"):
            m.activate(Admission(m.runs), [self.second, self.adapter], health=ok)
        self.assertEqual(Admission(m.runs).snapshot()["mode"], "maintenance")
