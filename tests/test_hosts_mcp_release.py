"""Integration tests for Antigravity/Claude Code/Codex hooks, installer, stdio MCP server, and release audit."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from dualgate import __version__  # noqa: E402
from dualgate.hosts import HookCore, check_git_pre_commit, handle_antigravity_event, handle_claude_code_event  # noqa: E402
from dualgate.hosts.antigravity import _extract_patch_targets  # noqa: E402
from dualgate.hosts.core import (  # noqa: E402
    _is_path_within_scope, _is_primary_readonly_command, _parse_safe_read_command,
)
from dualgate.hosts.installer import install_host_integrations  # noqa: E402
from dualgate.orchestrator import Orchestrator  # noqa: E402
from dualgate.policy import atomic_write as real_atomic_write  # noqa: E402
from dualgate.scheduler import acquire_lease  # noqa: E402
from dualgate.state import bind_conversation_task, read_json, write_json  # noqa: E402


def _directory_link(target: Path, link: Path) -> None:
    if os.name != "nt":
        os.symlink(target, link, target_is_directory=True)
        return
    # Use a native error code instead of parsing localized mklink output.
    import _winapi

    try:
        _winapi.CreateJunction(str(target), str(link))
    except OSError as exc:
        if exc.winerror not in (5, 1314):  # access denied / privilege not held
            raise
        raise unittest.SkipTest(f"Windows junction creation denied (WinError {exc.winerror})") from exc


def _load_audit_module():
    spec = importlib.util.spec_from_file_location("audit_public_release", REPO_ROOT / "scripts" / "audit_public_release.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestHostsAndInstaller(unittest.TestCase):
    def test_real_system_read_tools(self) -> None:
        # POSIX runners may put third-party shims ahead of system tools.
        # Use the OS search path here and keep the production trust checks intact.
        system_env = {} if os.name == "nt" else {"PATH": os.defpath}
        reader = "findstr" if os.name == "nt" else "grep"
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, system_env):
            ws = Path(tmp).resolve()
            self.assertTrue(_is_primary_readonly_command("git -C . status", workspace_root=ws))
            self.assertFalse(_is_primary_readonly_command("git diff --output=out", workspace_root=ws))
            ok, _, targets = _parse_safe_read_command(f"{reader} needle pkg/mod.py", workspace_root=ws)
            self.assertTrue(ok, f"Expected a trusted system {reader}")
            self.assertEqual(targets, ["pkg/mod.py"])

            # Simulate tools shadowed by executable files inside the workspace.
            for exe in ("git", reader):
                fake = ws / (exe + ".exe" if os.name == "nt" else exe)
                fake.write_text("not a system tool", encoding="utf-8")
                fake.chmod(0o755)
            with mock.patch.dict(os.environ, {"PATH": str(ws)}):
                self.assertFalse(_is_primary_readonly_command("git -C . status", workspace_root=ws))
                self.assertFalse(_parse_safe_read_command(f"{reader} needle pkg/mod.py", workspace_root=ws)[0])

    def test_antigravity_and_claude_code_hooks_plus_git_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws, runs = Path(tmp) / "ws", Path(tmp) / "runs"
            (ws / "src").mkdir(parents=True)
            (ws / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
            orch = Orchestrator(workspace_root=ws, runs_dir=runs, strict_outbound_auth=False, reviewer_fn=lambda *a, **k: {})
            st = orch.begin_task(goal="Implement feature", write_scope=["src/app.py"], task_type="code", level=2, conversation_id="conv-main")
            tid = st["task_id"]
            core = HookCore(ws, runs_dir=runs)

            # Antigravity: pre-plan write denied; automatic git commit denied; Stop continues
            ag_start = handle_antigravity_event(core, "SessionStart", {"conversationId": "conv-main"})
            self.assertIn("injectSteps", ag_start)
            ag_deny = handle_antigravity_event(core, "PreToolUse", {"conversationId": "conv-main", "toolName": "write_file", "toolArgs": {"Path": str(ws / "src" / "app.py")}})
            self.assertEqual(ag_deny["decision"], "deny")
            ag_git = handle_antigravity_event(core, "PreToolUse", {"conversationId": "conv-main", "toolName": "run_command", "toolArgs": {"CommandLine": "git commit -m auto"}})
            self.assertEqual(ag_git["decision"], "deny")
            ag_stop = handle_antigravity_event(core, "Stop", {"conversationId": "conv-main", "terminationReason": "NO_TOOL_CALL"})
            self.assertEqual(ag_stop["decision"], "continue")

            # Claude Code: hookSpecificOutput permissionDecision deny + Stop block
            cc_start = handle_claude_code_event(core, "SessionStart", {"session_id": "conv-main"})
            self.assertIn("additionalContext", cc_start["hookSpecificOutput"])
            cc_deny = handle_claude_code_event(core, "PreToolUse", {"session_id": "conv-main", "tool_name": "Edit", "tool_input": {"file_path": str(ws / "src" / "app.py")}})
            self.assertEqual(cc_deny["hookSpecificOutput"]["permissionDecision"], "deny")
            cc_stop = handle_claude_code_event(core, "Stop", {"session_id": "conv-main", "stop_hook_active": False})
            self.assertEqual(cc_stop["decision"], "block")

            # Worker guardrail blocks nested agent spawn
            bind_conversation_task("conv-worker", tid, is_subagent=True, worker_id="W1", runs_dir=runs)
            cc_w = handle_claude_code_event(core, "PreToolUse", {"session_id": "conv-worker", "tool_name": "Task", "tool_input": {}})
            self.assertEqual(cc_w["hookSpecificOutput"]["permissionDecision"], "deny")

            # PostToolUse marks AWAIT_SIGNOFF task STALE on file edit
            tdir = runs / tid
            s = read_json(tdir / "state.json")
            s["phase"] = "AWAIT_SIGNOFF"
            write_json(tdir / "state.json", s)
            handle_claude_code_event(core, "PostToolUse", {"session_id": "conv-main", "tool_name": "Write", "tool_input": {"file_path": str(ws / "src" / "app.py")}})
            self.assertEqual(read_json(tdir / "state.json")["phase"], "STALE")

            # Codex git pre-commit gate blocks unfinished L2 task, allows after pause
            ok_pre, _, _ = check_git_pre_commit(ws, runs)
            self.assertFalse(ok_pre)
            orch.pause_task(tid, reason="Paused for test")
            ok_paused, _, _ = check_git_pre_commit(ws, runs)
            self.assertTrue(ok_paused)

    def test_init_scaffolds_all_three_hosts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            res = install_host_integrations(ws, host="all")
            self.assertEqual(res["hosts"], ["antigravity", "claude-code", "codex"])
            for rel in (
                ".agents/hooks.json",
                ".agents/rules/dualgate.md",
                ".agents/skills/dualgate/SKILL.md",
                ".claude/settings.json",
                ".mcp.json",
                "CLAUDE.md",
                ".claude/skills/dualgate/SKILL.md",
                "AGENTS.md",
                ".codex/config.toml",
                ".githooks/pre-commit",
            ):
                self.assertTrue((ws / rel).is_file(), f"Missing scaffolded file: {rel}")

    def test_s1_hooks_worker_leases_containment_commands_symlinks_targets_git_and_claude_no_allow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws, runs, outside = root / "ws", root / "runs", root / "outside"
            (ws / "src").mkdir(parents=True)
            (ws / "pkg").mkdir(parents=True)
            (ws / "pkg-other").mkdir(parents=True)
            (ws / "secrets").mkdir(parents=True)
            outside.mkdir(parents=True)
            (ws / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
            (ws / "src" / "app.py.bak").write_text("x = 0\n", encoding="utf-8")
            (ws / "pkg" / "mod.py").write_text("y = 1\n", encoding="utf-8")
            (ws / "pkg-other" / "file.py").write_text("z = 1\n", encoding="utf-8")
            (ws / "secrets" / "cred.txt").write_text("topsecret\n", encoding="utf-8")
            (outside / "ext.py").write_text("ext = 1\n", encoding="utf-8")

            orch = Orchestrator(workspace_root=ws, runs_dir=runs, strict_outbound_auth=False, reviewer_fn=lambda *a, **k: {})
            tid = orch.begin_task(goal="Security hook checks", write_scope=["src/app.py", "pkg"], task_type="code", level=2, conversation_id="conv-main")["task_id"]
            core = HookCore(ws, runs_dir=runs)

            # Header lacking lease credentials or env-only worker identity cannot read/write or bypass PLANNING
            unleased_hdr = f"[DUALGATE_WORKER task_id={tid} worker_id=W_UNLEASED]"
            for tool_name, args in (("read_file", {"Path": str(ws / "src" / "app.py")}), ("write_file", {"Path": str(ws / "src" / "app.py")})):
                res_ag = handle_antigravity_event(core, "PreToolUse", {"conversationId": "conv-fake-ag", "lastUserInput": unleased_hdr, "toolName": tool_name, "toolArgs": args})
                self.assertEqual(res_ag["decision"], "deny")
            for tool_name, tinp in (("Read", {"file_path": str(ws / "src" / "app.py")}), ("Write", {"file_path": str(ws / "src" / "app.py")})):
                res_cc = handle_claude_code_event(core, "PreToolUse", {"session_id": "conv-fake-cc", "prompt": unleased_hdr, "tool_name": tool_name, "tool_input": tinp})
                self.assertEqual(res_cc["hookSpecificOutput"]["permissionDecision"], "deny")
            with mock.patch.dict(os.environ, {"DUALGATE_SUBAGENT": "1", "DUALGATE_WORKER_ID": "W_ENV"}):
                env_ag = handle_antigravity_event(core, "PreToolUse", {"conversationId": "conv-env", "toolName": "read_file", "toolArgs": {"Path": str(ws / "src" / "app.py")}})
                self.assertEqual(env_ag["decision"], "deny")
                env_cc = handle_claude_code_event(core, "PreToolUse", {"session_id": "conv-env", "tool_name": "Write", "tool_input": {"file_path": str(ws / "src" / "app.py")}})
                self.assertEqual(env_cc["hookSpecificOutput"]["permissionDecision"], "deny")

            # Primary shell writes and mutating git/substituted-exe/non-isolated python commands blocked during PLANNING
            for cmd in (
                "echo changed > src/app.py",
                "echo bad > secrets/cred.txt",
                "git diff --no-index --output=src/app.py before.txt after.txt",
                "git branch -D topic",
                "git tag v1",
                "git remote add origin upstream",
                "git remote show origin",
                "python -B -m dualgate status",
                "./pwd",
            ):
                ag_cmd = handle_antigravity_event(core, "PreToolUse", {"conversationId": "conv-main", "toolName": "run_command", "toolArgs": {"CommandLine": cmd}})
                self.assertEqual(ag_cmd["decision"], "deny", f"AG expected deny in PLANNING: {cmd}")
                cc_cmd = handle_claude_code_event(core, "PreToolUse", {"session_id": "conv-main", "tool_name": "Bash", "tool_input": {"command": cmd}})
                self.assertEqual(cc_cmd["hookSpecificOutput"]["permissionDecision"], "deny", f"CC expected deny in PLANNING: {cmd}")

            # Isolate command semantics from the runner's choice of Git.
            with mock.patch("dualgate.hosts.core._is_trusted_system_binary", return_value=True):
                for ok_git in ("git -C . status", "git --no-pager diff", "git log -n 3"):
                    res = handle_antigravity_event(core, "PreToolUse", {"conversationId": "conv-main", "toolName": "run_command", "toolArgs": {"CommandLine": ok_git}})
                    self.assertEqual(res["decision"], "allow", f"Expected allow for: {ok_git!r}")
                # Claude Code leaves allowed tools to the host's normal permission checks.
                cc_git_ok = handle_claude_code_event(core, "PreToolUse", {"session_id": "conv-main", "tool_name": "Bash", "tool_input": {"command": "git status"}})
                self.assertEqual(cc_git_ok, {})
            cc_other = handle_claude_code_event(core, "PreToolUse", {"session_id": "conv-main", "tool_name": "WebSearch", "tool_input": {"query": "docs"}})
            self.assertEqual(cc_other, {})

            # Two Level 2 PLANNING tasks still gate writes & track PostToolUse
            (ws / "plain_a.txt").write_text("a\n", encoding="utf-8")
            (ws / "plain_b.txt").write_text("b\n", encoding="utf-8")
            tid2 = orch.begin_task(goal="Second task", write_scope=["plain_b.txt"], task_type="code", level=2)["task_id"]
            self.assertEqual(
                handle_antigravity_event(core, "PreToolUse", {"conversationId": "unbound-sess", "toolName": "write_file", "toolArgs": {"Path": str(ws / "plain_b.txt")}})["decision"],
                "deny",
            )
            self.assertEqual(
                handle_antigravity_event(core, "PreToolUse", {"conversationId": "unbound-sess", "toolName": "write_file", "toolArgs": {"Path": str(ws / "src" / "app.py")}})["decision"],
                "deny",
            )

            # Advance both tasks to EXECUTING to test permanent prohibitions and PostToolUse staleness independently of PLANNING
            for cur_tid in (tid, tid2):
                cur_dir = runs / cur_tid
                st_cur = read_json(cur_dir / "state.json")
                st_cur["phase"] = "EXECUTING"
                st_cur["validation_stale"] = False
                write_json(cur_dir / "state.json", st_cur)

            # Unbound PostToolUse updates matching task's affected_files and invalidates validation
            handle_claude_code_event(core, "PostToolUse", {"session_id": "unbound-sess", "tool_name": "Write", "tool_input": {"file_path": str(ws / "plain_b.txt")}})
            s2_after = read_json(runs / tid2 / "state.json")
            self.assertTrue(s2_after["validation_stale"])
            self.assertIn("plain_b.txt", s2_after["affected_files"])

            # Unbound PostToolUse EXEC_CMD with unrelated log redirect still invalidates all unfinished tasks
            handle_claude_code_event(core, "PostToolUse", {"session_id": "unbound-sess", "tool_name": "Bash", "tool_input": {"command": "python tools/update_src.py > logs/run.txt"}})
            self.assertTrue(read_json(runs / tid / "state.json")["validation_stale"])
            self.assertTrue(read_json(runs / tid2 / "state.json")["validation_stale"])

            # Permanent git commit/push (including grouping, call, bash -lc, exec, env -u) and secret shell writes denied in EXECUTING
            for bad_exec in (
                "git -C . push",
                "git.exe push origin main",
                "   /usr/bin/git -c user.name=x commit -m msg",
                "echo ok\ngit push",
                'sh -c "git commit -m x"',
                "bash -lc 'git push'",
                "exec git push",
                "env -u DG_UNUSED git push",
                "(git push)",
                "(git commit -m x)",
                'cmd /c "call git push"',
                'cmd /c "call git commit -m x"',
                "echo bad > secrets/cred.txt",
            ):
                res_ag = handle_antigravity_event(core, "PreToolUse", {"conversationId": "conv-main", "toolName": "run_command", "toolArgs": {"CommandLine": bad_exec}})
                self.assertEqual(res_ag["decision"], "deny", f"AG expected deny in EXECUTING: {bad_exec!r}")
                res_cc = handle_claude_code_event(core, "PreToolUse", {"session_id": "conv-main", "tool_name": "Bash", "tool_input": {"command": bad_exec}})
                self.assertEqual(res_cc["hookSpecificOutput"]["permissionDecision"], "deny", f"CC expected deny in EXECUTING: {bad_exec!r}")

            # Permitted mutating shell command updates affected_files and invalidates validation
            tdir = runs / tid
            handle_claude_code_event(core, "PostToolUse", {"session_id": "conv-main", "tool_name": "Bash", "tool_input": {"command": "echo changed > src/app.py"}})
            s_after = read_json(tdir / "state.json")
            self.assertTrue(s_after["validation_stale"])
            self.assertIn("src/app.py", s_after["affected_files"])

            # Unauthorized absolute destination and resolution failure denied
            abs_out = handle_antigravity_event(core, "PreToolUse", {"conversationId": "conv-main", "toolName": "write_file", "toolArgs": {"Path": str(outside / "ext.py")}})
            self.assertEqual(abs_out["decision"], "deny")
            with mock.patch.object(Path, "resolve", side_effect=OSError("boom")):
                res_fail = handle_antigravity_event(core, "PreToolUse", {"conversationId": "conv-main", "toolName": "write_file", "toolArgs": {"Path": str(ws / "src" / "app.py")}})
                self.assertEqual(res_fail["decision"], "deny")

            # Valid worker lease confinement, SearchDirectory, patch parsing, and safe read commands
            (ws / "allowed").mkdir()
            (ws / "allowed" / "query.sql").write_text("-- comment\nSELECT 1;\n", encoding="utf-8")
            (ws / "pkg" / "$DG_TARGET").write_text("literal dollar file\n", encoding="utf-8")
            lease = acquire_lease(
                runs, task_id=tid, worker_id="W1", role="writer", workspace_root=ws,
                write_scopes=["src/app.py", "allowed/query.sql"], read_scopes=["pkg"], epoch=1,
            )
            valid_hdr = f"[DUALGATE_WORKER task_id={tid} worker_id=W1 epoch=1 lease_id={lease['lease_id']}]"

            # Exact authorized file & directory descendant allowed; sibling prefix, file suffix, and case-distinct paths rejected
            self.assertEqual(
                handle_antigravity_event(core, "PreToolUse", {"conversationId": "w1-sess", "lastUserInput": valid_hdr, "toolName": "write_file", "toolArgs": {"Path": str(ws / "src" / "app.py")}})["decision"],
                "allow",
            )
            self.assertEqual(
                handle_antigravity_event(core, "PreToolUse", {"conversationId": "w1-sess", "toolName": "read_file", "toolArgs": {"Path": str(ws / "pkg" / "mod.py")}})["decision"],
                "allow",
            )
            for out_p in (ws / "pkg-other" / "file.py", ws / "src" / "app.py.bak"):
                self.assertEqual(
                    handle_antigravity_event(core, "PreToolUse", {"conversationId": "w1-sess", "toolName": "read_file", "toolArgs": {"Path": str(out_p)}})["decision"],
                    "deny",
                )
            self.assertFalse(_is_path_within_scope(ws / "src" / "App.py", ws / "src" / "app.py", case_sensitive=True))
            self.assertFalse(_is_path_within_scope(ws / "src" / "app.py ", ws / "src" / "app.py", case_sensitive=True))

            # find_by_name extracts SearchDirectory; unauthorized dir denied even when cwd is leased; authorized dir allowed
            fbn_deny = handle_antigravity_event(
                core, "PreToolUse",
                {"conversationId": "w1-sess", "toolName": "find_by_name", "toolArgs": {"SearchDirectory": str(ws / "pkg-other"), "Pattern": "*"}, "cwd": str(ws / "pkg")},
            )
            self.assertEqual(fbn_deny["decision"], "deny")
            fbn_ok = handle_antigravity_event(
                core, "PreToolUse",
                {"conversationId": "w1-sess", "toolName": "find_by_name", "toolArgs": {"SearchDirectory": str(ws / "pkg"), "Pattern": "*"}, "cwd": str(ws)},
            )
            self.assertEqual(fbn_ok["decision"], "allow")

            # Custom patch and unified diff with '--- comment' / '+++ counter' hunk lines extract only actual file targets
            sql_custom_patch = "*** Begin Patch\n*** Update File: allowed/query.sql\n@@\n--- comment\n+++ counter\n SELECT 1;\n*** End Patch\n"
            sql_unified_patch = "--- a/allowed/query.sql\n+++ b/allowed/query.sql\n@@ -1,2 +1,2 @@\n--- comment\n+++ counter\n SELECT 1;\n"
            self.assertEqual(_extract_patch_targets(sql_custom_patch), ["allowed/query.sql"])
            self.assertEqual(_extract_patch_targets(sql_unified_patch), ["allowed/query.sql"])
            self.assertEqual(
                handle_antigravity_event(core, "PreToolUse", {"conversationId": "w1-sess", "toolName": "apply_patch", "toolArgs": sql_custom_patch})["decision"],
                "allow",
            )
            patch_bad = "*** Begin Patch\n*** Update File: pkg-other/file.py\n@@\n-z = 1\n+z = 2\n*** End Patch\n"
            self.assertEqual(
                handle_antigravity_event(core, "PreToolUse", {"conversationId": "w1-sess", "toolName": "apply_patch", "toolArgs": patch_bad})["decision"],
                "deny",
            )
            self.assertEqual(
                handle_antigravity_event(core, "PreToolUse", {"conversationId": "w1-sess", "toolName": "apply_patch", "toolArgs": {"patch": "no-header"}})["decision"],
                "deny",
            )
            self.assertEqual(
                handle_antigravity_event(core, "PreToolUse", {"conversationId": "w1-sess", "toolName": "write_file", "toolArgs": {"Path": " src/app.py"}})["decision"],
                "deny",
            )
            cc_glob_omit = handle_claude_code_event(core, "PreToolUse", {"session_id": "w1-sess", "tool_name": "Glob", "tool_input": {"pattern": "**/*.py"}, "cwd": str(ws)})
            self.assertEqual(cc_glob_omit["hookSpecificOutput"]["permissionDecision"], "deny")

            # Worker EXEC_CMD rejects shell expansion ($DG_TARGET even when literal file exists), grep -R, untrusted PATH binary, and out-of-lease benign file
            fake_bin_dir = root / "fakebin"
            fake_bin_dir.mkdir()
            fake_cat = fake_bin_dir / ("cat.exe" if os.name == "nt" else "cat")
            fake_cat.write_text("fake\n", encoding="utf-8")
            with mock.patch("dualgate.hosts.core.shutil.which", return_value=str(fake_cat)):
                self.assertEqual(
                    handle_antigravity_event(core, "PreToolUse", {"conversationId": "w1-sess", "toolName": "run_command", "toolArgs": {"CommandLine": "cat pkg/mod.py"}})["decision"],
                    "deny",
                )
                self.assertEqual(
                    handle_claude_code_event(core, "PreToolUse", {"session_id": "w1-sess", "tool_name": "Bash", "tool_input": {"command": "cat pkg/mod.py"}})["hookSpecificOutput"]["permissionDecision"],
                    "deny",
                )

            # Check a real system reader against the active lease before testing
            # command syntax independently of which implementation of cat is installed.
            reader = "findstr" if os.name == "nt" else "grep"
            with mock.patch.dict(os.environ, {} if os.name == "nt" else {"PATH": os.defpath}):
                for target, expected in (("pkg/mod.py", "allow"), ("pkg-other/file.py", "deny")):
                    read = handle_antigravity_event(core, "PreToolUse", {
                        "conversationId": "w1-sess", "toolName": "run_command",
                        "toolArgs": {"CommandLine": f"{reader} needle {target}"},
                    })
                    self.assertEqual(read["decision"], expected)
            with mock.patch("dualgate.hosts.core._is_trusted_system_binary", return_value=True):
                for bad_wcmd in (
                    'cat "$DG_TARGET"',
                    "grep -R x pkg",
                    f"cat {ws / 'pkg-other' / 'file.py'}",
                    f"cat {ws / 'secrets' / 'cred.txt'}",
                    f"./cat {ws / 'src' / 'app.py'}",
                    f"rg --pre /bin/sh x {ws / 'pkg' / 'mod.py'}",
                    "rg x",
                ):
                    self.assertEqual(
                        handle_antigravity_event(core, "PreToolUse", {"conversationId": "w1-sess", "toolName": "run_command", "toolArgs": {"CommandLine": bad_wcmd}, "cwd": str(ws / "pkg")})["decision"],
                        "deny",
                        f"AG expected worker deny for: {bad_wcmd}",
                    )
                    self.assertEqual(
                        handle_claude_code_event(core, "PreToolUse", {"session_id": "w1-sess", "tool_name": "Bash", "tool_input": {"command": bad_wcmd}, "cwd": str(ws / "pkg")})["hookSpecificOutput"]["permissionDecision"],
                        "deny",
                        f"CC expected worker deny for: {bad_wcmd}",
                    )
                # Authorized literal read command inside lease succeeds
                self.assertEqual(
                    handle_antigravity_event(core, "PreToolUse", {"conversationId": "w1-sess", "toolName": "run_command", "toolArgs": {"CommandLine": "cat pkg/mod.py"}})["decision"],
                    "allow",
                )
                # Expired lease denies worker command
                leases_p = runs / "_runtime" / "leases.json"
                ldata = read_json(leases_p)
                ldata["leases"][lease["lease_id"]]["expires_epoch"] = 1.0
                write_json(leases_p, ldata)
                self.assertEqual(
                    handle_antigravity_event(core, "PreToolUse", {"conversationId": "w1-sess", "toolName": "run_command", "toolArgs": {"CommandLine": "cat pkg/mod.py"}})["decision"],
                    "deny",
                )

    def test_s1_escaping_symlink_write_denied(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws, runs, outside = root / "ws", root / "runs", root / "outside"
            (ws / "src").mkdir(parents=True)
            outside.mkdir()
            (outside / "ext.py").write_text("ext = 1\n", encoding="utf-8")
            target_p = ws / "src" / "link.py"
            try:
                os.symlink(outside / "ext.py", target_p)
            except OSError as exc:
                if os.name != "nt" or exc.winerror not in (5, 1314):
                    raise
                junction = ws / "src" / "link_dir"
                _directory_link(outside, junction)
                target_p = junction / "ext.py"
            core = HookCore(ws, runs_dir=runs)
            sym_res = handle_antigravity_event(core, "PreToolUse", {"conversationId": "conv-main", "toolName": "write_file", "toolArgs": {"Path": str(target_p)}})
            self.assertEqual(sym_res["decision"], "deny")

    def test_s2_installer_preserves_settings_fails_on_malformed_and_sets_pre_commit_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            settings_p = ws / ".claude" / "settings.json"
            settings_p.parent.mkdir(parents=True)
            custom_hook = {"matcher": "Bash", "hooks": [{"type": "command", "command": "custom-sec-check"}]}
            compound_hook = {
                "matcher": "",
                "hooks": [{"type": "command", "command": "python -B -m dualgate hook --host claude-code PreToolUse && python security_guard.py"}],
            }
            marker_quote_hook = {
                "matcher": "",
                "hooks": [{"type": "command", "command": 'echo "dualgate hook --host claude-code"'}],
            }
            settings_p.write_text(
                json.dumps(
                    {
                        "permissions": {"deny": ["Bash(rm -rf *)"]},
                        "hooks": {"PreToolUse": [custom_hook, compound_hook, marker_quote_hook], "CustomEvent": [custom_hook]},
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

            # Capture requested atomic_write modes and check non-destructive merge + idempotence
            modes: dict[str, int] = {}

            def _capture_write(path: Path, content: str, *, mode: int = 0o600, **kw: object) -> None:
                modes[path.relative_to(ws.resolve()).as_posix()] = mode
                real_atomic_write(path, content, mode=mode)

            with mock.patch("dualgate.hosts.installer.atomic_write", side_effect=_capture_write):
                install_host_integrations(ws, host="all", force=False)
                first_bytes = settings_p.read_bytes()
                install_host_integrations(ws, host="all", force=False)
                second_bytes = settings_p.read_bytes()

            self.assertEqual(first_bytes, second_bytes)
            merged = json.loads(first_bytes.decode("utf-8"))
            self.assertEqual(merged["permissions"], {"deny": ["Bash(rm -rf *)"]})
            self.assertEqual(merged["hooks"]["CustomEvent"], [custom_hook])
            self.assertIn(custom_hook, merged["hooks"]["PreToolUse"])
            self.assertIn(compound_hook, merged["hooks"]["PreToolUse"])
            self.assertIn(marker_quote_hook, merged["hooks"]["PreToolUse"])
            self.assertEqual(len(merged["hooks"]["PreToolUse"]), 4)
            self.assertEqual(modes[".githooks/pre-commit"], 0o755)
            hook = ws / ".githooks" / "pre-commit"
            self.assertEqual(hook.read_bytes(), b"#!/usr/bin/env sh\npython -B -m dualgate hook --host git-pre-commit PreCommit\n")
            if os.name == "posix":
                self.assertTrue(os.access(hook, os.X_OK))
            self.assertEqual(modes[".claude/settings.json"], 0o644)
            self.assertEqual(modes[".agents/hooks.json"], 0o644)
            self.assertEqual(modes[".codex/config.toml"], 0o644)

            # Malformed settings.json aborts without modifying file when force=False
            bad_bytes = b"{invalid json\n"
            settings_p.write_bytes(bad_bytes)
            with self.assertRaises(ValueError):
                install_host_integrations(ws, host="claude-code", force=False)
            self.assertEqual(settings_p.read_bytes(), bad_bytes)


class TestStdioMcpServerAndAudit(unittest.TestCase):
    def _send_mcp_session(self, ws: Path, runs: Path, messages: list[dict], *, framing: str = "jsonl", extra_env: dict[str, str] | None = None) -> list[dict]:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT / "src")
        if extra_env:
            env.update(extra_env)
        proc = sp.Popen(
            [sys.executable, "-B", "-m", "dualgate", "--workspace-root", str(ws), "--runs-dir", str(runs), "mcp-serve"],
            stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE, env=env,
        )
        assert proc.stdin is not None and proc.stdout is not None
        payload = bytearray()
        for msg in messages:
            raw = json.dumps(msg).encode("utf-8")
            if framing == "lsp":
                payload.extend(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw)
            else:
                payload.extend(raw + b"\n")
        out_bytes, err_bytes = proc.communicate(bytes(payload), timeout=15)
        self.assertEqual(proc.returncode, 0, f"mcp-serve failed: {err_bytes.decode('utf-8', errors='replace')}")
        replies: list[dict] = []
        if framing == "lsp":
            idx = 0
            while idx < len(out_bytes):
                sep = out_bytes.find(b"\r\n\r\n", idx)
                if sep == -1:
                    break
                hdr = out_bytes[idx:sep].decode("ascii")
                length = int(hdr.split(":", 1)[1].strip())
                body_start = sep + 4
                replies.append(json.loads(out_bytes[body_start : body_start + length].decode("utf-8")))
                idx = body_start + length
        else:
            for line in out_bytes.decode("utf-8").splitlines():
                if line.strip():
                    replies.append(json.loads(line))
        return replies

    def test_mcp_stdio_jsonl_lsp_and_subagent_denial(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws, runs = Path(tmp) / "ws", Path(tmp) / "runs"
            (ws / "src").mkdir(parents=True)
            (ws / "src" / "x.py").write_text("x = 1\n", encoding="utf-8")
            replies = self._send_mcp_session(
                ws, runs,
                [
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "dualgate_profile", "arguments": {"action": "list"}}},
                    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "dualgate_begin", "arguments": {"goal": "Build x", "scope": ["src/x.py"], "level": 2}}},
                ],
                framing="jsonl",
            )
            self.assertEqual(replies[0]["result"]["serverInfo"], {"name": "dualgate", "version": __version__})
            self.assertGreaterEqual(len(replies[1]["result"]["tools"]), 15)
            prof_res = json.loads(replies[2]["result"]["content"][0]["text"])
            self.assertIn("claude-opus", prof_res["profiles"])
            begin = replies[3]["result"]
            self.assertEqual(len(begin["content"]), 1)
            self.assertEqual(begin["content"][0]["type"], "text")
            text = begin["content"][0]["text"]
            if begin["isError"]:
                category = text.partition(":")[0]
                if category not in {"SecurityViolationError", "PermissionError", "ValueError", "OSError"}:
                    category = "tool error"
                self.fail(f"dualgate_begin failed before producing JSON ({category})")
            begin_res = json.loads(text)
            self.assertEqual(begin_res["phase"], "PLANNING")

            # Content-Length framing + subagent control-tool refusal
            lsp_replies = self._send_mcp_session(
                ws, runs,
                [
                    {"jsonrpc": "2.0", "id": 10, "method": "ping"},
                    {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "dualgate_begin", "arguments": {"goal": "Illegal", "scope": ["src/x.py"]}}},
                ],
                framing="lsp",
                extra_env={"DUALGATE_SUBAGENT": "1"},
            )
            self.assertEqual(lsp_replies[0]["result"], {})
            self.assertTrue(lsp_replies[1]["result"]["isError"])
            self.assertIn("Subagent", lsp_replies[1]["result"]["content"][0]["text"])

    def test_s2_mcp_subagent_session_override_blocked_and_malformed_envelopes_survive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws, runs = Path(tmp) / "ws", Path(tmp) / "runs"
            (ws / "src").mkdir(parents=True)
            (ws / "src" / "x.py").write_text("x = 1\n", encoding="utf-8")
            orch = Orchestrator(workspace_root=ws, runs_dir=runs, strict_outbound_auth=False, reviewer_fn=lambda *a, **k: {})
            tid = orch.begin_task(goal="MCP priv check", write_scope=["src/x.py"], task_type="code", level=2)["task_id"]
            bind_conversation_task("mcp-sub-1", tid, is_subagent=True, worker_id="W1", runs_dir=runs)
            bind_conversation_task("mcp-parent-1", tid, is_subagent=False, runs_dir=runs)

            # Subagent env session stays denied across omitted, whitespace, unknown, and parent conversation_id args
            clean_env = {k: v for k, v in os.environ.items() if k not in ("DUALGATE_SUBAGENT", "DUALGATE_WORKER_ID", "DUALGATE_CONVERSATION_ID")}
            calls = [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "dualgate_pause", "arguments": {"task_id": tid}}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "dualgate_pause", "arguments": {"task_id": tid, "conversation_id": "   "}}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "dualgate_pause", "arguments": {"task_id": tid, "conversation_id": "unknown-id"}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "dualgate_pause", "arguments": {"task_id": tid, "conversation_id": "mcp-parent-1"}}},
            ]
            with mock.patch.dict(os.environ, clean_env, clear=True):
                sub_replies = self._send_mcp_session(ws, runs, calls, framing="jsonl", extra_env={"DUALGATE_CONVERSATION_ID": "mcp-sub-1"})
            self.assertEqual(len(sub_replies), 4)
            for rep in sub_replies:
                self.assertTrue(rep["result"]["isError"])
                self.assertIn("Subagent", rep["result"]["content"][0]["text"])
            self.assertFalse(orch.get_status(tid)["user_paused"])

            # Legitimate coordinator succeeds
            with mock.patch.dict(os.environ, clean_env, clear=True):
                ok_replies = self._send_mcp_session(
                    ws, runs,
                    [{"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "dualgate_pause", "arguments": {"task_id": tid}}}],
                    framing="jsonl", extra_env={"DUALGATE_CONVERSATION_ID": "mcp-parent-1"},
                )
            self.assertFalse(ok_replies[0]["result"]["isError"])
            self.assertTrue(orch.get_status(tid)["user_paused"])

            # Envelope/id validation, notification suppression, and server survival
            env = {**clean_env, "PYTHONPATH": str(REPO_ROOT / "src")}
            proc = sp.Popen(
                [sys.executable, "-B", "-m", "dualgate", "--workspace-root", str(ws), "--runs-dir", str(runs), "mcp-serve"],
                stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE, env=env,
            )
            raw_stream = (
                b"null\n"
                b"[]\n"
                b"42\n"
                + json.dumps({"jsonrpc": "2.0", "id": 90, "method": "tools/call", "params": [1]}).encode("utf-8") + b"\n"
                + json.dumps({"id": 92, "method": "ping"}).encode("utf-8") + b"\n"
                + json.dumps({"jsonrpc": "1.0", "id": 93, "method": "ping"}).encode("utf-8") + b"\n"
                + json.dumps({"jsonrpc": "2.0", "id": True, "method": "tools/call", "params": {"name": "dualgate_begin", "arguments": {"goal": "bad", "scope": ["src/x.py"]}}}).encode("utf-8") + b"\n"
                + json.dumps({"jsonrpc": "2.0", "id": [], "method": "tools/call", "params": {"name": "dualgate_begin", "arguments": {"goal": "bad", "scope": ["src/x.py"]}}}).encode("utf-8") + b"\n"
                + json.dumps({"jsonrpc": "2.0", "id": {}, "method": "tools/call", "params": {"name": "dualgate_begin", "arguments": {"goal": "bad", "scope": ["src/x.py"]}}}).encode("utf-8") + b"\n"
                + json.dumps({"jsonrpc": "2.0", "method": "ping"}).encode("utf-8") + b"\n"
                + json.dumps({"jsonrpc": "2.0", "method": "unknown/notify"}).encode("utf-8") + b"\n"
                + json.dumps({"jsonrpc": "2.0", "id": 94, "method": "notifications/initialized"}).encode("utf-8") + b"\n"
                + json.dumps({"jsonrpc": "2.0", "id": 91, "method": "ping"}).encode("utf-8") + b"\n"
            )
            out_b, err_b = proc.communicate(raw_stream, timeout=15)
            self.assertEqual(proc.returncode, 0, err_b.decode("utf-8", errors="replace"))
            lines = [json.loads(ln) for ln in out_b.decode("utf-8").splitlines() if ln.strip()]
            # 9 invalid requests + 1 ID-bearing notifications/initialized (-32601) + 1 final ping = 11 responses (2 idless notifications suppressed)
            self.assertEqual(len(lines), 11)
            for idx in (0, 1, 2, 4, 5, 6, 7, 8):
                self.assertEqual(lines[idx]["error"]["code"], -32600)
            self.assertEqual(lines[3]["error"]["code"], -32602)
            self.assertEqual(lines[9]["id"], 94)
            self.assertEqual(lines[9]["error"]["code"], -32601)
            self.assertEqual(lines[10], {"jsonrpc": "2.0", "id": 91, "result": {}})
            # Verify invalid-id tools/call never created a second task
            self.assertEqual(len([p for p in runs.iterdir() if p.is_dir() and not p.name.startswith("_")]), 1)

            # Malformed JSON inside a Content-Length frame responds with Content-Length framing and stays synchronized
            bad_body = b"{bad json"
            ping_body = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"}).encode("utf-8")
            lsp_stream = (
                f"Content-Length: {len(bad_body)}\r\n\r\n".encode("ascii") + bad_body
                + f"Content-Length: {len(ping_body)}\r\n\r\n".encode("ascii") + ping_body
            )
            proc_lsp = sp.Popen(
                [sys.executable, "-B", "-m", "dualgate", "--workspace-root", str(ws), "--runs-dir", str(runs), "mcp-serve"],
                stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE, env=env,
            )
            out_lsp, err_lsp = proc_lsp.communicate(lsp_stream, timeout=15)
            self.assertEqual(proc_lsp.returncode, 0, err_lsp.decode("utf-8", errors="replace"))
            self.assertTrue(out_lsp.startswith(b"Content-Length:"))
            lsp_parsed: list[dict] = []
            pos = 0
            while pos < len(out_lsp):
                sep = out_lsp.find(b"\r\n\r\n", pos)
                self.assertNotEqual(sep, -1)
                ln = int(out_lsp[pos:sep].decode("ascii").split(":", 1)[1].strip())
                lsp_parsed.append(json.loads(out_lsp[sep + 4 : sep + 4 + ln].decode("utf-8")))
                pos = sep + 4 + ln
            self.assertEqual(len(lsp_parsed), 2)
            self.assertEqual(lsp_parsed[0]["error"]["code"], -32700)
            self.assertEqual(lsp_parsed[1], {"jsonrpc": "2.0", "id": 99, "result": {}})

    def test_public_release_audit_clean_and_violation_detection(self) -> None:
        audit_mod = _load_audit_module()
        rep = audit_mod.audit_repository(REPO_ROOT)
        self.assertTrue(rep["ok"], f"Public release audit violations: {rep['violations']}")
        with tempfile.TemporaryDirectory() as tmp:
            bad_repo = Path(tmp)
            (bad_repo / "leak.txt").write_text("secret " + "sk-" + "z" * 20 + "\n", encoding="utf-8")
            bad_rep = audit_mod.audit_repository(bad_repo)
            self.assertFalse(bad_rep["ok"])
            self.assertTrue(any(v["rule"] == "raw_secret_token" for v in bad_rep["violations"]))

    def test_ci_uses_only_the_public_release_audit(self) -> None:
        ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("scripts/audit_public_release.py --root .", ci_text)
        self.assertNotIn("--strict-maintainer", ci_text)
        self.assertNotIn("--terms-file", ci_text)

    def test_audit_rejects_directory_link_without_reading_external_files(self) -> None:
        audit = _load_audit_module()
        with tempfile.TemporaryDirectory() as tmp:
            repo, outside = Path(tmp) / "repo", Path(tmp) / "outside"
            repo.mkdir()
            outside.mkdir()
            (repo / "clean.txt").write_text("hello\n", encoding="utf-8")
            (outside / "secret.txt").write_text("sk-" + "a" * 24, encoding="utf-8")
            _directory_link(outside, repo / "link")
            report = audit.audit_repository(repo)
            self.assertFalse(report["ok"])
            self.assertEqual(report["scanned_files"], 1)
            self.assertEqual({v["rule"] for v in report["violations"]}, {"forbidden_symlink"})

    def test_s3_audit_containment_and_replacement_races(self) -> None:
        audit = _load_audit_module()
        # Type swaps run even when this account cannot create links.
        for kind in ("root", "dir", "file"):
            for as_link in (False, True):
                with self.subTest(kind=kind, as_link=as_link), tempfile.TemporaryDirectory() as tmp:
                    repo, outside = Path(tmp) / "repo", Path(tmp) / "outside"
                    repo.mkdir()
                    outside.mkdir()
                    secret = outside / "secret.txt"
                    secret.write_text("sk-" + "a" * 24, encoding="utf-8")
                    if kind == "dir":
                        (repo / "sub").mkdir()
                    elif kind == "file":
                        (repo / "target.txt").write_text("safe", encoding="utf-8")

                    def swap(entry: str, path: Path) -> None:
                        if entry != kind:
                            return
                        if kind == "file":
                            path.unlink()
                        else:
                            path.rmdir()
                        if as_link:
                            if kind == "file" and os.name != "nt":
                                os.symlink(secret, path)
                            else:
                                _directory_link(outside, path)
                        elif kind == "file":
                            path.mkdir()
                        else:
                            path.write_text("changed", encoding="utf-8")

                    report = audit.audit_repository(repo, _after_lstat_hook=swap)
                    self.assertFalse(report["ok"])
                    rules = {v["rule"] for v in report["violations"]}
                    self.assertTrue(rules & {"forbidden_symlink", "containment_error"})
                    self.assertNotIn("raw_secret_token", rules)
                    if kind == "root":
                        self.assertEqual(report["scanned_files"], 0)


class TestPublicAuditPolicy(unittest.TestCase):
    def setUp(self) -> None:
        self.audit = _load_audit_module()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.repo = self.base / "repo"
        self.repo.mkdir()
        self.terms = self.base / "rules.txt"
        self.terms.write_text("private-fixture\n", encoding="utf-8")

    def test_public_examples_images_and_local_artifacts(self) -> None:
        docs = self.repo / "docs"
        docs.mkdir()
        article = docs / "README.ja.md"
        article.write_text("日本語 中文 ordinary demo@example.org /home/dev/app /home/dev paths", encoding="utf-8")
        image = docs / "demo.png"
        image.write_bytes(b"\x89PNG\r\n\x1a\n" + b"illustration")
        self.assertTrue(self.audit.audit_repository(self.repo)["ok"])
        image.write_bytes(b"\x00not an image")
        self.assertFalse(self.audit.audit_repository(self.repo)["ok"])
        image.unlink()
        article.write_text("ghp_" + "z" * 32, encoding="utf-8")
        rep = self.audit.audit_repository(self.repo)
        self.assertFalse(rep["ok"])
        self.assertNotIn("z" * 32, json.dumps(rep))
        self.assertNotIn(str(self.repo), json.dumps(rep))
        for text, rule in (
            ("https://review." + "corp/path", "private_network"),
            (".".join(("192", "168", "0", "12")), "private_network"),
            ("APP_API_KEY=" + "q" * 16, "literal_credential"),
            (f"password={'q' * 6!r}", "literal_credential"),
            ("user@" + "example.org.invalid", "email_literal"),
            ("/Users/" + "dev-team/project", "local_home_path"),
        ):
            article.write_text(text, encoding="utf-8")
            rep = self.audit.audit_repository(self.repo)
            self.assertIn(rule, {item["rule"] for item in rep["violations"]})
            self.assertNotIn(text, json.dumps(rep))
        article.write_text("plain text", encoding="utf-8")
        (self.repo / ".git").mkdir()
        (self.repo / ".dualgate.local.toml").touch()
        visible = b"docs/README.ja.md\0"
        with mock.patch.object(self.audit, "_git", return_value=visible):
            self.assertTrue(self.audit.audit_repository(self.repo)["ok"])
            self.assertFalse(self.audit.audit_repository(self.repo, snapshot=True)["ok"])
        with mock.patch.object(self.audit, "_git", return_value=visible + b".dualgate.local.toml\0"):
            self.assertFalse(self.audit.audit_repository(self.repo)["ok"])

    def test_private_terms_and_history_modes(self) -> None:
        (self.repo / ".git").write_text("linked tree", encoding="utf-8")
        (self.repo / "demo.py").write_text('word = "private-" + "fixture"', encoding="utf-8")
        author = b"contributor" + b"@" + b"example.org"
        oid = b"1" * 40
        # The second tree no longer contains the first tree's private file.
        log = b"\0".join((oid, b"Dev", author, b"Dev", author, b"head",
                          b"2" * 40, b"dev", author, b"Dev", author, b"private-fixture", b""))
        deleted = b"private" + br"\x2dfixture"
        size = str(len(deleted)).encode()
        replies = {
            "ls-files": b"demo.py\0", "config": b"", "rev-parse": b"false\n", "log": log,
            "cat-file": oid + b" blob " + size + b"\n" + deleted + b"\n",
        }

        def fake_git(repo, cmd, *args, **kwargs):
            if cmd == "ls-tree":
                if args[-1].startswith("1"):
                    return b""
                return b"100644 blob " + oid + b" " + size + b"\tdeleted.txt\0"
            return replies[cmd]

        def strict(**kw):
            return self.audit.audit_repository(self.repo, strict_maintainer=True, terms_file=self.terms, **kw)

        with mock.patch.object(self.audit, "_git", side_effect=fake_git):
            self.assertTrue(self.audit.audit_repository(self.repo)["ok"])
            blocked = strict()
            self.assertEqual(blocked["history_commits"], 2)
            self.assertEqual([x["rule"] for x in blocked["violations"]], ["private_term"] * 3)
            self.assertNotIn("private-fixture", json.dumps(blocked))
            self.assertNotIn(author.decode(), json.dumps(blocked))
            self.terms.write_text("other-fake-term", encoding="utf-8")
            self.assertTrue(strict()["ok"])
            self.assertFalse(strict(require_noreply=True)["ok"])
            replies["rev-parse"] = b"true"
            self.assertFalse(strict()["ok"])

    def test_history_and_private_policy_fail_closed(self) -> None:
        self.assertFalse(self.audit.audit_repository(self.repo, strict_maintainer=True)["ok"])
        (self.repo / ".git").mkdir()
        with mock.patch.object(self.audit, "_git", return_value=b""):
            for path in (None, self.repo / "missing", self.repo / "rules"):
                if path and path.name == "rules":
                    path.write_text("sample", encoding="utf-8")
                self.assertFalse(self.audit.audit_repository(
                    self.repo, strict_maintainer=True, terms_file=path)["ok"])
        with mock.patch.object(self.audit.subprocess, "run", return_value=sp.CompletedProcess([], 128, b"", b"fatal")) as run:
            self.assertFalse(self.audit.audit_repository(self.repo)["ok"])
            self.assertIn("--no-replace-objects", run.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
