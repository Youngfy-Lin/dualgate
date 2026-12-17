"""Offline tests for public release boundaries and live authorization using local fakes."""
from __future__ import annotations

from dataclasses import replace
import io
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

from dualgate.backends.http_api import HttpApiBackend
from dualgate.cli import main
from dualgate.config import SecurityConfig, active_profile_config, default_profiles, load_config, recipient_id
from dualgate.governance import build_final_deliverable_plan, build_smart_deliverable_bundle
from dualgate.hosts.installer import install_host_integrations
from dualgate.mcp_server import DualGateMcpServer, TOOL_DEFINITIONS
from dualgate.orchestrator import Orchestrator, SCHEMA_PATH
from dualgate.policy import SecurityViolationError, safe_outbound_text
from dualgate.reviewer import ReviewNotSentError, parse_review_verdict
from dualgate.state import read_json, write_json
from dualgate.validation import verification_argv, verification_env


class ReleaseGuards(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.ws = self.root / "workspace"
        self.runs = self.root / "runs"
        (self.ws / "src").mkdir(parents=True)
        (self.ws / "src" / "module.py").write_text("x = 1\n", encoding="utf-8")
        self.orch = Orchestrator(workspace_root=self.ws, runs_dir=self.runs, profile_name="http-ci")

    def task(self):
        return self.orch.begin_task(goal="Implement a module", level=2, task_type="code",
                                    write_scope=["src"])["task_id"]

    def test_sensitive_paths_fail_before_packet_construction(self):
        for path in ("internal/spec.txt", "data/raw/set.csv", "src/local.pem", ".env", "dir/.env.local",
                     ".dualgate.local.toml", ".dualgate-audit.local.txt", "test/.claude/settings.local.json",
                     ".dualgate/runs/task.json", "secrets/secret.txt"):
            with self.subTest(path=path), self.assertRaises(SecurityViolationError):
                self.orch.begin_task(goal="Implement a module", level=2, write_scope=[path])
        nested = self.ws / "src" / ".env.local"
        nested.touch()
        with mock.patch("dualgate.orchestrator.capture_initial_baseline") as capture:
            with self.assertRaises(SecurityViolationError):
                self.task()
            capture.assert_not_called()
        nested.unlink()
        tid = self.task()
        tdir = self.runs / tid
        task = read_json(tdir / "task.json")
        protected = self.ws / "src" / "private"
        protected.mkdir()
        (protected / "notes.txt").write_text("ordinary text", encoding="utf-8")
        cfg = SecurityConfig(sensitive_outbound_prefixes=("src/private/",))
        build = mock.Mock()
        with self.assertRaises(SecurityViolationError):
            build_final_deliverable_plan(tdir, task, build_packet_fn=build, security_cfg=cfg)
        with self.assertRaises(SecurityViolationError):
            build_smart_deliverable_bundle(tdir, task, measure_fn=build, security_cfg=cfg)
        build.assert_not_called()
        state = read_json(tdir / "state.json")
        state["affected_files"] = ["internal/absent.txt"]
        write_json(tdir / "state.json", state)
        with self.assertRaises(SecurityViolationError):
            build_final_deliverable_plan(tdir, task, build_packet_fn=build)
        build.assert_not_called()

    def test_recipient_binds_authorization_to_endpoint_and_preview(self):
        tid = self.task()
        self.orch.write_plan(tid, (ROOT / "examples" / "limiter" / "plan.md").read_text(encoding="utf-8"))
        env = {"DUALGATE_API_BASE": "https://api.example.org/review", "DUALGATE_API_KEY": "fake-key"}
        backend = HttpApiBackend()
        self.orch._backend = backend
        with mock.patch.dict(os.environ, env), mock.patch("urllib.request.build_opener") as opener:
            preview = self.orch.run_review(tid, "plan", preview_only=True)
            fp = preview["preview_sha256"]
            args = dict(stage="plan", scope=preview["scope"], fields=preview["fields"],
                        user_source="Local test approval", confirm=lambda grant: True)
            self.assertIn("api.example.org", preview["recipient"])
            for change in ({"confirm": None}, {"confirm": lambda _: False}, {"scope": ["src", "tests"]},
                           {"fields": ["goal"]}, {"fields": [*preview["fields"], "unrelated_field"]}):
                with self.assertRaises(ValueError):
                    self.orch.authorize_outbound(tid, fp, **{**args, **change})
            os.environ["DUALGATE_API_BASE"] = "https://api.example.org/other"
            with self.assertRaisesRegex(ValueError, "Recipient changed"):
                self.orch.authorize_outbound(tid, fp, **args)
            os.environ["DUALGATE_API_BASE"] = env["DUALGATE_API_BASE"]
            self.orch.authorize_outbound(tid, fp, **args)
            os.environ["DUALGATE_API_BASE"] = "https://other.example.org/review"
            with self.assertRaises(SecurityViolationError):
                self.orch.run_review(tid, "plan", send_token=fp)
            with self.assertRaises(ReviewNotSentError):
                backend.invoke("test", profile=self.orch.profile, workspace_root=self.ws,
                               schema_path=SCHEMA_PATH, expected_recipient=preview["recipient"])
            opener.assert_not_called()

    def test_http_key_scope_and_endpoint_privacy(self):
        prof = self.orch.profile
        backend = HttpApiBackend()
        with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "synthetic"}, clear=True):
            backend.probe_startup(prof, self.ws)
            os.environ["DUALGATE_API_BASE"] = "https://review.example.org/v1?token=synthetic"
            with self.assertRaises(ReviewNotSentError):
                backend.probe_startup(prof, self.ws)
            self.assertNotIn("synthetic", recipient_id(prof))
            with self.assertRaises(ReviewNotSentError):
                backend.probe_startup(replace(prof, api_key_env="OPENAI_API_KEY"), self.ws)
            os.environ["DUALGATE_API_KEY"] = "synthetic"
            backend.probe_startup(prof, self.ws)
            os.environ["DUALGATE_API_BASE"] = "https://review.example.org/private-path?token=synthetic"
            self.assertEqual(backend.health(prof)["binary"], "https://review.example.org")
            with self.assertRaises(ReviewNotSentError):
                backend.probe_startup(replace(prof, api_base_env="MISSING_ENDPOINT"), self.ws)

    def test_invalid_private_rules_never_echo(self):
        private_term = "private-fixture("
        cfg = SecurityConfig(extra_secret_patterns=(private_term,))
        for fn in (safe_outbound_text, parse_review_verdict):
            with self.assertRaises(SecurityViolationError) as caught:
                fn("{}", security_cfg=cfg)
            self.assertNotIn(private_term, str(caught.exception))
            self.assertIn("#1", str(caught.exception))
        for value in ("https://localhost/docs", "https://docs.example.org/?access_token=sample",
                      "ghp_" + "z" * 24, "https://docs.example.internal/a"):
            with self.assertRaises(SecurityViolationError):
                safe_outbound_text(value)
        safe_outbound_text("https://docs.example.org")

    def test_validation_zero_tests_and_direct_execution(self):
        tid = self.task()
        failed = self.orch.validate_task(tid)
        self.assertEqual(failed["status"], "FAIL")
        self.assertEqual(failed["validated_sha256"], "")
        self.assertEqual(failed["total_test_cases"], 0)
        (self.ws / "notes.md").write_text("Release notes", encoding="utf-8")
        doc = self.orch.begin_task(goal="Edit notes", write_scope=["notes.md"], task_type="docs", level=1)
        self.assertEqual(self.orch.validate_task(doc["task_id"])["status"], "PASS")
        with mock.patch.dict(os.environ, {"OTHER_PRIVATE_VALUE": "synthetic", "OPENAI_API_KEY": "synthetic"}):
            self.assertNotIn("OTHER_PRIVATE_VALUE", verification_env())
            self.assertNotIn("OPENAI_API_KEY", verification_env())
        for cmd in ("python -m unittest && echo done", "sh -c example", "cmd /c example"):
            with self.assertRaises(SecurityViolationError):
                verification_argv(cmd)
        with mock.patch("dualgate.validation.subprocess.run", return_value=subprocess.CompletedProcess([], 0, "", "")) as run:
            self.orch.validate_task(tid, commands=[{"cmd": "python -B -m unittest discover"}])
            self.assertIs(run.call_args.kwargs["shell"], False)
            self.assertIsInstance(run.call_args.args[0], list)

    def test_subagent_validation_and_profile_changes_denied(self):
        tid = self.task()
        server = DualGateMcpServer(workspace_root=self.ws, runs_dir=self.runs)
        base = ["--workspace-root", str(self.ws), "--runs-dir", str(self.runs)]
        self.assertNotIn("dualgate_authorize", {tool["name"] for tool in TOOL_DEFINITIONS})
        with self.assertRaises(SecurityViolationError):
            server._dispatch_tool("dualgate_authorize", {"task_id": tid})
        with self.assertRaises(ValueError):
            server._dispatch_tool("dualgate_validate", {"task_id": tid, "commands": ["unrecognized-tool"]})
        with mock.patch.dict(os.environ, {"DUALGATE_SUBAGENT": "1"}), mock.patch("sys.stderr", io.StringIO()):
            for cmd in (["profile", "use", "fast"], ["validate", tid], ["init", "--host", "codex"], ["health", "--probe"]):
                self.assertEqual(main(base + cmd), 1)
            for name, args in (("dualgate_profile", {"action": "use", "name": "fast"}),
                               ("dualgate_validate", {"task_id": tid}), ("dualgate_health", {"probe": True})):
                with self.assertRaises(SecurityViolationError):
                    server._dispatch_tool(name, args)
        self.assertFalse((self.ws / ".dualgate.local.toml").exists())
        self.assertFalse((self.ws / "AGENTS.md").exists())

    def test_init_reports_ignore_gaps_without_writing_gitignore(self):
        ignore = self.ws / ".gitignore"
        ignore.write_bytes(b"unrelated\n")
        with mock.patch("dualgate.hosts.installer.subprocess.run",
                        return_value=subprocess.CompletedProcess([], 0, b".dualgate/runs/check\n", b"")):
            result = install_host_integrations(self.ws, dry_run=True)
        self.assertEqual(len(result["warnings"]), 1)
        self.assertIn(".dualgate.local.toml", result["warnings"][0])
        self.assertEqual(ignore.read_bytes(), b"unrelated\n")
        self.assertFalse((self.ws / "AGENTS.md").exists())

    def test_template_and_documented_env_names(self):
        (self.ws / "dualgate.toml").write_bytes((ROOT / "dualgate.example.toml").read_bytes())
        cfg = load_config(self.ws, env={})
        self.assertEqual(cfg.profiles, default_profiles())
        with mock.patch("dualgate.config.tomllib", None):
            self.assertEqual(load_config(self.ws, env={}), cfg)
        self.assertEqual(set(cfg.profiles), {"fast", "standard", "deep", "claude-opus", "http-ci"})
        self.assertEqual(active_profile_config(cfg, "http-ci").api_base_env, "DUALGATE_API_BASE")
        (self.ws / "dualgate.toml").write_text('[profiles.http-ci]\napi_base = "ignored"\n', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "api_base_env"):
            load_config(self.ws, env={})

    def test_offline_example_completes_in_isolation(self):
        demo = ROOT / "examples" / "limiter" / "demo.py"
        run = subprocess.run([sys.executable, "-I", "-B", str(demo)], cwd=self.ws,
                             env=verification_env(), capture_output=True, text=True, timeout=90)
        self.assertEqual(run.returncode, 0, run.stderr)
        for step in ("plan review (simulated) -> READY", "local unit tests -> PASS",
                     "final review (simulated) -> AWAIT_SIGNOFF", "example sign-off -> DONE"):
            self.assertIn(step, run.stdout)
        self.assertFalse((self.ws / ".dualgate").exists())


if __name__ == "__main__":
    unittest.main()
