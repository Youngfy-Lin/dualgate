"""Offline coverage for printable plans, submission and review boundaries."""
from __future__ import annotations

import io
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from dualgate.cli import main  # noqa: E402
from dualgate.i18n import PLAN_SECTION_PATTERNS  # noqa: E402
from dualgate.mcp_server import DualGateMcpServer  # noqa: E402
from dualgate.orchestrator import Orchestrator  # noqa: E402
from dualgate.plan_template import scaffold_plan  # noqa: E402
from dualgate.reviewer import build_plan_review_packet, require_complete_plan  # noqa: E402


class TestPlanTemplate(unittest.TestCase):
    def test_headings_and_unfilled_sections_in_all_languages(self) -> None:
        keys = [key for key, _ in PLAN_SECTION_PATTERNS]
        self.assertEqual(scaffold_plan(), scaffold_plan("en"))
        for language in ("en", "zh", "ja"):
            with self.subTest(language=language):
                draft = scaffold_plan(language)
                headings = [line for line in draft.splitlines() if line.startswith("## ")]
                self.assertEqual(len(headings), 9)
                self.assertEqual(len(set(headings)), 9)
                for n, ((_, pattern), line) in enumerate(zip(PLAN_SECTION_PATTERNS, headings, strict=True), 1):
                    self.assertTrue(line.startswith(f"## {n}. "))
                    self.assertRegex(line, pattern)
                self.assertEqual(re.findall(r"\[\[dualgate:(\w+) \| .+?\]\]", draft), keys)
                with self.assertRaisesRegex(ValueError, ", ".join(keys)):
                    require_complete_plan(draft)
                filled = re.sub(r"^\[\[dualgate:.*$", "实际内容 / 実際の内容 / TODO follow-up", draft, flags=re.M)
                require_complete_plan(filled)

    def test_scaffold_is_utf8_and_needs_no_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp).resolve()
            env = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONIOENCODING="ascii")
            cmd = [sys.executable, "-B", "-m", "dualgate", "scaffold-plan"]
            for language in (None, "en", "zh", "ja", "invalid"):
                with self.subTest(language=language):
                    if language == "en":
                        (ws / "dualgate.toml").write_text("invalid = [", encoding="utf-8")
                        (ws / "plan.md").write_text("existing draft", encoding="utf-8")
                    before = {f.name: f.read_bytes() for f in ws.iterdir()}
                    args = cmd if language is None else [*cmd, "--lang", language]
                    proc = subprocess.run(args, cwd=ws, env=env, capture_output=True, encoding="utf-8", timeout=30)
                    if language == "invalid":
                        self.assertEqual(proc.returncode, 2)
                        self.assertFalse(proc.stdout)
                        self.assertIn("--lang", proc.stderr)
                    else:
                        self.assertEqual(proc.returncode, 0, proc.stderr)
                        self.assertEqual(proc.stderr, "")
                        self.assertEqual(proc.stdout, scaffold_plan(language or "en"))
                    self.assertEqual({f.name: f.read_bytes() for f in ws.iterdir()}, before)
        with mock.patch("dualgate.cli.Orchestrator") as orch, mock.patch("dualgate.cli.load_config") as cfg, \
                mock.patch("sys.stdout", new_callable=io.StringIO), mock.patch("socket.socket") as socket:
            self.assertEqual(main(["scaffold-plan"]), 0)
            orch.assert_not_called()
            cfg.assert_not_called()
            socket.assert_not_called()

    def test_cli_and_mcp_keep_existing_plan_and_approval_on_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp).resolve()
            runs = ws / ".dualgate" / "runs"
            (ws / "module.py").write_text("x = 1\n", encoding="utf-8")
            orch = Orchestrator(workspace_root=ws, runs_dir=runs, profile_name="http-ci")
            tid = orch.begin_task(goal="Update a module", task_type="code", level=2, write_scope=["module.py"])["task_id"]
            task = runs / tid
            plan = (ROOT / "examples" / "limiter" / "plan.md").read_text(encoding="utf-8")
            orch.write_plan(tid, plan + "\nTODO follow-up / 後で確認 / 稍后确认\n")
            preview = orch.run_review(tid, "plan", preview_only=True)
            orch.authorize_outbound(tid, preview["preview_sha256"], stage="plan",
                                    scope=preview["scope"], fields=preview["fields"],
                                    user_source="Offline test", confirm=lambda _: True)
            protected = ("plan.md", "state.json", "outbound_auth.json", "preview_plan_packet.md")
            before = {name: (task / name).read_bytes() for name in protected}
            server = DualGateMcpServer(workspace_root=ws, runs_dir=runs)
            for language in ("en", "zh", "ja"):
                with self.subTest(language=language):
                    draft = re.sub(r"^\[\[dualgate:(?!risks ).*$", "Filled", scaffold_plan(language), flags=re.M)
                    with mock.patch("sys.stdin", io.StringIO(draft)), mock.patch("sys.stderr", new_callable=io.StringIO) as err:
                        code = main(["--workspace-root", str(ws), "--runs-dir", str(runs), "write-plan", tid])
                    self.assertEqual(code, 1)
                    self.assertIn("sections: risks", err.getvalue())
                    reply = server.handle_request({
                        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": "dualgate_write_plan", "arguments": {"task_id": tid, "plan_markdown": draft}},
                    })
                    self.assertTrue(reply["result"]["isError"])
                    self.assertIn("sections: risks", reply["result"]["content"][0]["text"])
                    self.assertEqual({name: (task / name).read_bytes() for name in protected}, before)

    def test_unfilled_marker_blocks_packet_construction(self) -> None:
        with self.assertRaisesRegex(ValueError, "template markers"):
            build_plan_review_packet(task_obj={}, plan_md=scaffold_plan("ja"), acceptance_criteria=[],
                                     plan_binding_sha256="", domain_context={}, previous_review=None, response_md="")
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp).resolve()
            reviewer = mock.Mock()
            orch = Orchestrator(workspace_root=ws, reviewer_fn=reviewer, strict_outbound_auth=False)
            tid = orch.begin_task(goal="Edit a module", level=2, write_scope=["module.py"])["task_id"]
            task = orch.runs_dir / tid
            # Simulate an unfinished plan saved by an older client.
            (task / "plan.md").write_text(scaffold_plan("zh"), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "template markers"):
                orch.run_review(tid, "plan")
            reviewer.assert_not_called()
            self.assertFalse((task / "preview_plan_packet.md").exists())
