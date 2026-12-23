"""Offline unit tests for DualGate Milestone 1 (config, policy, state, schema, and adversarial containment)."""
from __future__ import annotations

import contextlib
import errno
import json
import os
from pathlib import Path, PurePosixPath
import stat
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

import dualgate.config as config_mod  # noqa: E402
import dualgate.policy as policy_mod  # noqa: E402
from dualgate.config import BudgetConfig, ProfileConfig, SecurityConfig, _parse_simple_toml, active_profile_config, compute_effective_token_budget, load_config, parse_toml, recipient_id, save_active_profile  # noqa: E402
from dualgate.policy import (SecurityViolationError, atomic_write, canonicalize_physical_scope_path, normalize_rel_path, physical_paths_overlap, safe_append_line, safe_outbound_text, safe_read_text, sanitize_minimal_outbound_payload, sha256_text, should_auto_upgrade_level1, validate_outbound_grant)  # noqa: E402
from dualgate.state import (ALL_STATES, append_audit, bind_conversation_task, compute_effective_state, compute_scope_fingerprint, ensure_control_token, file_lock, generate_task_id, init_task_files, list_tasks, load_sessions, normalize_phase, read_json, write_json)  # noqa: E402


class _Node:
    def __init__(self, kind: str, ino: int, *, data: bytes = b"", target: str = "", mode: int = 0o700, uid: int = 1000) -> None:
        self.kind, self.ino, self.mode, self.target, self.locked_by = kind, ino, mode, target, None
        self.uid = uid
        self.nlink = 1
        self.io_touched = False
        self.children: dict[str, _Node] = {}
        self.data = bytearray(data)

    def stat(self) -> types.SimpleNamespace:
        if self.kind == "dir":
            fmt = stat.S_IFDIR
        elif self.kind == "link":
            fmt = stat.S_IFLNK
        elif self.kind == "fifo":
            fmt = stat.S_IFIFO
        else:
            fmt = stat.S_IFREG
        return types.SimpleNamespace(st_mode=fmt | self.mode, st_dev=7, st_ino=self.ino, st_size=len(self.data), st_nlink=self.nlink, st_uid=self.uid)


class _FakePosixOps:
    """In-memory POSIX dir_fd/O_NOFOLLOW simulator enforcing final-component-only O_NOFOLLOW."""

    O_RDONLY, O_WRONLY, O_RDWR, O_CREAT, O_EXCL, O_APPEND, O_DIRECTORY, O_NOFOLLOW, O_NONBLOCK = 0, 1, 2, 0x40, 0x80, 0x400, 0x10000, 0x20000, 0x800

    def __init__(self, *, euid: int = 1000) -> None:
        self._ino, self._seq, self._fds, self._euid = 1, 10, {}, euid
        self.root = self._new("dir")

    def geteuid(self) -> int: return self._euid

    def _new(self, kind: str, *, data: bytes = b"", target: str = "", mode: int = 0o700, uid: int | None = None) -> _Node:
        self._ino += 1
        return _Node(kind, self._ino, data=data, target=target, mode=mode, uid=(self._euid if uid is None else uid))

    def _res(self, path: str, *, dir_fd: int | None = None, follow_last: bool = True, hops: int = 0) -> tuple[_Node, str, _Node | None]:
        if hops > 16:
            raise OSError(errno.ELOOP, "ELOOP")
        cur = self.root if (path.startswith("/") or dir_fd is None) else self._fds[dir_fd][0]
        parts = [p for p in PurePosixPath(path).parts if p not in ("/", "", ".")]
        if not parts:
            return cur, "", cur
        for i, seg in enumerate(parts):
            if cur.kind != "dir":
                raise OSError(errno.ENOTDIR, "ENOTDIR")
            last, ch = i == len(parts) - 1, cur.children.get(seg)
            if ch is None:
                if last:
                    return cur, seg, None
                raise FileNotFoundError(path)
            if ch.kind == "link":
                if last and not follow_last:
                    return cur, seg, ch
                _, _, ch = self._res(ch.target if ch.target.startswith("/") else f"/{ch.target}", follow_last=True, hops=hops + 1)
                if ch is None:
                    raise FileNotFoundError(path)
            if last:
                return cur, seg, ch
            cur = ch
        return cur, "", cur

    def mkdir_p(self, path: str) -> _Node:
        cur = self.root
        for seg in [p for p in PurePosixPath(path).parts if p not in ("/", "")]:
            cur = cur.children.setdefault(seg, self._new("dir"))
        return cur

    def wf(self, path: str, text: str, *, mode: int = 0o600) -> None:
        p = PurePosixPath(path)
        self.mkdir_p(str(p.parent)).children[p.name] = self._new("file", data=text.encode("utf-8"), mode=mode)

    def rf(self, path: str) -> str:
        n = self._res(path, follow_last=False)[2]
        assert n is not None and n.kind == "file"
        return bytes(n.data).decode("utf-8")

    def ls(self, path: str) -> set[str]:
        n = self._res(path, follow_last=False)[2]
        assert n is not None and n.kind == "dir"
        return set(n.children.keys())

    def ln(self, lp: str, target: str) -> None:
        p = PurePosixPath(lp)
        self.mkdir_p(str(p.parent)).children[p.name] = self._new("link", target=target)

    def hardlink(self, existing: str, new_path: str) -> None:
        src_node = self._res(existing, follow_last=False)[2]
        assert src_node is not None and src_node.kind == "file"
        p = PurePosixPath(new_path)
        self.mkdir_p(str(p.parent)).children[p.name] = src_node
        src_node.nlink += 1

    def mkfifo(self, path: str, *, mode: int = 0o600) -> _Node:
        p = PurePosixPath(path)
        node = self._new("fifo", mode=mode)
        self.mkdir_p(str(p.parent)).children[p.name] = node
        return node

    def mv(self, old_p: str, new_p: str) -> None:
        op, np = PurePosixPath(old_p), PurePosixPath(new_p)
        opar, npar = self._res(str(op.parent), follow_last=False)[2], self._res(str(np.parent), follow_last=False)[2]
        assert opar is not None and npar is not None
        npar.children[np.name] = opar.children.pop(op.name)

    def listdir_fd(self, fd: int) -> list[str]: return sorted(self._fds[fd][0].children.keys())
    def realpath(self, p: str) -> str: return p
    def fstat(self, fd: int) -> types.SimpleNamespace: return self._fds[fd][0].stat()
    def read_all(self, fd: int) -> bytes:
        n = self._fds[fd][0]
        n.io_touched = True
        return bytes(n.data)
    def fsync(self, fd: int) -> None: _ = self._fds[fd]

    def lstat(self, path: str, *, dir_fd: int | None = None) -> types.SimpleNamespace:
        if (n := self._res(path, dir_fd=dir_fd, follow_last=False)[2]) is None:
            raise FileNotFoundError(path)
        return n.stat()

    def open(self, path: str, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        nf = bool(flags & self.O_NOFOLLOW)
        par, seg, n = self._res(path, dir_fd=dir_fd, follow_last=not nf)
        if n is not None and n.kind == "link" and nf: raise OSError(errno.ELOOP, path)
        if n is None:
            if not (flags & self.O_CREAT): raise FileNotFoundError(path)
            n = par.children[seg] = self._new("file", mode=mode & 0o777)
        elif (flags & self.O_CREAT) and (flags & self.O_EXCL): raise FileExistsError(path)
        if n.kind == "fifo":
            if not (flags & self.O_NONBLOCK):
                raise RuntimeError(f"Blocking FIFO open without O_NONBLOCK on {path}")
            if flags & (self.O_WRONLY | self.O_RDWR):
                raise OSError(getattr(errno, "ENXIO", 6), f"Peerless FIFO {path}")
        if (flags & self.O_DIRECTORY) and n.kind != "dir": raise OSError(errno.ENOTDIR, path)
        if not (flags & self.O_DIRECTORY) and (flags & (self.O_WRONLY | self.O_RDWR)) and n.kind == "dir": raise OSError(errno.EISDIR, path)
        self._seq += 1; self._fds[self._seq] = (n, flags); return self._seq

    def close(self, fd: int) -> None:
        n, _ = self._fds.pop(fd)
        if n.locked_by == fd: n.locked_by = None

    def mkdir(self, name: str, mode: int = 0o700, *, dir_fd: int | None = None) -> None:
        par, seg, n = self._res(name, dir_fd=dir_fd, follow_last=False)
        if n is not None: raise FileExistsError(name)
        par.children[seg] = self._new("dir", mode=mode & 0o777)

    def rmdir(self, name: str, *, dir_fd: int | None = None) -> None:
        par, seg, n = self._res(name, dir_fd=dir_fd, follow_last=False)
        if n is None: raise FileNotFoundError(name)
        if n.kind != "dir" or n.children: raise OSError(errno.ENOTEMPTY, name)
        par.children.pop(seg)

    def replace(self, src: str, dst: str, *, src_dir_fd: int | None = None, dst_dir_fd: int | None = None) -> None:
        sp, sn, snode = self._res(src, dir_fd=src_dir_fd, follow_last=False)
        dp, dn, old_dst = self._res(dst, dir_fd=dst_dir_fd, follow_last=False)
        if snode is None: raise FileNotFoundError(src)
        if old_dst is not None:
            old_dst.nlink = max(0, old_dst.nlink - 1)
        dp.children[dn] = sp.children.pop(sn)

    def unlink(self, name: str, *, dir_fd: int | None = None) -> None:
        par, seg, n = self._res(name, dir_fd=dir_fd, follow_last=False)
        if n is None: raise FileNotFoundError(name)
        n.nlink = max(0, n.nlink - 1)
        par.children.pop(seg)

    def write_all(self, fd: int, data: bytes) -> None:
        n, fl = self._fds[fd]
        n.io_touched = True
        n.data.extend(data) if (fl & self.O_APPEND) else setattr(n, "data", bytearray(data))

    def try_flock(self, fd: int) -> bool:
        n = self._fds[fd][0]
        if n.locked_by is not None and n.locked_by != fd: return False
        n.locked_by = fd; return True

    def unflock(self, fd: int) -> None:
        if (n := self._fds[fd][0]).locked_by == fd: n.locked_by = None


class TestConfigAndProfiles(unittest.TestCase):
    def test_simple_toml_fallback_parser(self) -> None:
        sample = (
            'active_profile = "deep" # comment\n[security]\nextra_secret_patterns = [\'\\bCONFIDENTIAL_99\\b\']\n'
            '[profiles.custom]\nbackend = "claude-cli"\nmodel = "claude-opus-4-6"\nfallback_models = ["claude-sonnet-4-6"]\n'
            'strict_model_lock = true\nbudget = { max_plan_reviews = 3, max_review_duration_s = 1200.5, full_threshold_chars = 175000, max_packet_chars = 185000 }\n'
        )
        doc = _parse_simple_toml(sample)
        self.assertEqual(doc, parse_toml(sample))
        with mock.patch("dualgate.config.tomllib", None):
            self.assertEqual(doc, parse_toml(sample))
        self.assertEqual(doc["security"]["extra_secret_patterns"], [r"\bCONFIDENTIAL_99\b"])
        p = doc["profiles"]["custom"]
        self.assertEqual((doc["active_profile"], p["backend"], p["fallback_models"], p["strict_model_lock"], p["budget"]["max_plan_reviews"], p["budget"]["max_packet_chars"]), ("deep", "claude-cli", ["claude-sonnet-4-6"], True, 3, 185000))
        for bad in ("a = '''multi'''\n", 'a = "\\d+"\n', "a = True\n"):
            with self.assertRaises(ValueError):
                _parse_simple_toml(bad)
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "dualgate.toml").write_text("[security]\nextra_secret_patterns = ['\\bCONFIDENTIAL_99\\b']\n", encoding="utf-8")
            with mock.patch("dualgate.config.tomllib", None):
                cfg = load_config(ws, env={})
            self.assertEqual(cfg.security.extra_secret_patterns, (r"\bCONFIDENTIAL_99\b",))
            with self.assertRaises(SecurityViolationError):
                safe_outbound_text("has CONFIDENTIAL_99 here", security_cfg=cfg.security)

    def test_precedence_and_save_active_profile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "dualgate.toml").write_text('active_profile = "fast"\n[security]\nextra_secret_patterns = ["NDA_A"]\n', encoding="utf-8")
            (ws / ".dualgate.local.toml").write_text('active_profile = "claude-opus"\n[security]\nextra_secret_patterns = ["NDA_B"]\n[profiles.claude-opus]\neffort = "max"\n', encoding="utf-8")
            cfg = load_config(ws, env={})
            prof = active_profile_config(cfg)
            self.assertEqual((cfg.active_profile, prof.effort, recipient_id(prof), cfg.profiles["deep"].budget.full_threshold_chars, cfg.profiles["deep"].budget.max_packet_chars, cfg.profiles["deep"].budget.sweet_spot_tokens, set(cfg.security.extra_secret_patterns)), ("claude-opus", "max", "claude-cli:claude-opus-4-6", 44000, 64000, 13000, {"NDA_A", "NDA_B"}))
            self.assertEqual(recipient_id(active_profile_config(load_config(ws, env={"DUALGATE_PROFILE": "deep", "DUALGATE_MODEL": "o3-pro"}))), "codex-cli:o3-pro")
            self.assertEqual((save_active_profile(ws, "standard", local=True).name, load_config(ws, env={}).active_profile), (".dualgate.local.toml", "standard"))
            with self.assertRaises(KeyError):
                save_active_profile(ws, "missing")

            # profile-name injection cannot inject [security] tables; quotes/backslashes round-trip safely
            mal_name = 'standard"\n[security]\nforbidden_write_prefixes = []\n#'
            quoted_name = 'team\\"quote\\slash'
            (ws / "dualgate.toml").write_text(
                'active_profile = "standard"\n'
                '[security]\nforbidden_write_prefixes = ["secrets/"]\n'
                '[profiles."standard\\"\\n[security]\\nforbidden_write_prefixes = []\\n#"]\nbackend = "codex-cli"\nmodel = "o3"\n'
                '[profiles."team\\\\\\"quote\\\\slash"]\nbackend = "codex-cli"\nmodel = "o3"\n',
                encoding="utf-8",
            )
            (ws / ".dualgate.local.toml").write_text('active_profile = "standard"\n', encoding="utf-8")
            for pname in (mal_name, quoted_name):
                save_active_profile(ws, pname, local=True)
                reloaded = load_config(ws, env={})
                self.assertEqual(reloaded.active_profile, pname)
                self.assertEqual(reloaded.security.forbidden_write_prefixes, ("secrets/",))
                with mock.patch("dualgate.config.tomllib", None):
                    reloaded_fb = load_config(ws, env={})
                    self.assertEqual(reloaded_fb.active_profile, pname)
                    self.assertEqual(reloaded_fb.security.forbidden_write_prefixes, ("secrets/",))

            # bare, single-quoted, and double-quoted active_profile keys all update cleanly in both parsers
            for key_line in ('active_profile = "fast"', "'active_profile' = \"fast\"", '"active_profile" = "fast"'):
                (ws / ".dualgate.local.toml").write_text(f"{key_line}\nruns_dir = \".dualgate/runs\"\n", encoding="utf-8")
                save_active_profile(ws, "deep", local=True)
                c1 = load_config(ws, env={})
                self.assertEqual((c1.active_profile, c1.runs_dir), ("deep", ".dualgate/runs"))
                with mock.patch("dualgate.config.tomllib", None):
                    c2 = load_config(ws, env={})
                    self.assertEqual((c2.active_profile, c2.runs_dir), ("deep", ".dualgate/runs"))

            # guard multiline tomllib-only tests so Python 3.10 fallback passes cleanly
            if config_mod.tomllib is not None:
                (ws / ".dualgate.local.toml").write_text(
                    'active_profile = "standard"\n'
                    '[profiles.standard]\n'
                    'extra_args = [\n  "--example",\n  "--flag",\n]\n',
                    encoding="utf-8",
                )
                save_active_profile(ws, "deep", local=True)
                c_ml = load_config(ws, env={})
                self.assertEqual(c_ml.active_profile, "deep")
                self.assertEqual(c_ml.profiles["standard"].extra_args, ("--example", "--flag"))

                # quoted active_profile line inside multiline string is preserved byte-for-byte
                ml_doc = (
                    'active_profile = "standard"\n'
                    'profiles = { selected = { extra_args = [\'\'\'--example\n'
                    '"active_profile" = "keep"\n'
                    '\'\'\'] } }\n'
                )
                (ws / ".dualgate.local.toml").write_text(ml_doc, encoding="utf-8")
                save_active_profile(ws, "selected", local=True)
                c_ml2 = load_config(ws, env={})
                self.assertEqual(c_ml2.active_profile, "selected")
                self.assertEqual(c_ml2.profiles["selected"].extra_args, ('--example\n"active_profile" = "keep"\n',))

            # hard_max_shard_tokens is never raised above configured ceiling; sweet_spot clamped to it
            for eff_name in ("low", "medium", "high", "xhigh", "max"):
                for mod in ("code", "docs", "architecture"):
                    p_eq = ProfileConfig("eq", "eq", "codex-cli", "o3", eff_name, (), True, BudgetConfig(sweet_spot_tokens=18000, hard_max_shard_tokens=18000))
                    res_b = compute_effective_token_budget(p_eq, mod)
                    self.assertEqual(res_b["hard_max_shard_tokens"], 18000)
                    self.assertLessEqual(res_b["sweet_spot_tokens"], 18000)
            with self.assertRaises(ValueError):
                compute_effective_token_budget(None, "code", budget_cfg=BudgetConfig(hard_max_shard_tokens=0))


class TestPolicySecurity(unittest.TestCase):
    def test_posix_system_aliases_keep_reads_inside_the_same_workspace(self) -> None:
        ops = _FakePosixOps()
        ops.mkdir_p("/private/var/work/src")
        ops.wf("/private/var/work/src/a.txt", "inside\r\n")
        ops.wf("/private/var/outside.txt", "outside")
        ops.ln("/private/var/work/src/link", "/private/var/outside.txt")
        # Only the operating system prefix may be canonicalized, never user links.
        with mock.patch.object(ops, "realpath", side_effect=lambda p: "/private/var" if p == "/var" else p):
            for root in ("/var/work", "/private/var/work"):
                for path in ("/var/work/src/a.txt", "/private/var/work/src/a.txt", "src/a.txt"):
                    with self.subTest(root=root, path=path):
                        self.assertEqual(safe_read_text(path, root, _posix_ops=ops), "inside\n")
                for path in ("/var/outside.txt", "/var/work/../outside.txt", "/var/work/src/link"):
                    with self.subTest(root=root, denied=path), self.assertRaises(SecurityViolationError):
                        safe_read_text(path, root, _posix_ops=ops)

    def test_path_normalization_and_physical_overlap(self) -> None:
        self.assertEqual(normalize_rel_path("./src\\app.py"), "src/app.py")
        # reject drive-qualified paths hidden behind leading ./ or .\ prefixes
        for bad in (
            "", "../x.py", "/etc/passwd", "C" + ":/win.txt", "a\x00b",
            "./" + "C" + ":/outside.txt", "./" + "C" + ":outside.txt",
            "././" + "D" + ":\\outside.txt", ".\\" + "C" + ":\\outside.txt",
        ):
            with self.assertRaises(SecurityViolationError):
                normalize_rel_path(bad)
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            f1 = ws / "src" / "a.py"
            f1.parent.mkdir(parents=True)
            f1.write_text("x = 1\n", encoding="utf-8")
            real_p, norm = canonicalize_physical_scope_path(ws, "src/a.py")
            self.assertEqual(norm, "src/a.py")
            (ws / "src" / "crlf.txt").write_bytes(b"line1\r\nline2\r\n")
            self.assertEqual(safe_read_text(ws / "src" / "crlf.txt", ws), "line1\nline2\n")
            self.assertTrue(physical_paths_overlap([ws / "src"], [real_p]))
            f2 = ws / "src" / "b.py"
            try:
                os.link(real_p, f2)
                ov = physical_paths_overlap([real_p], [f2])
            except (PermissionError, OSError):
                f2.write_text("x = 1\n", encoding="utf-8")
                with mock.patch("dualgate.policy._collect_inodes", return_value={(1, 999)}):
                    ov = physical_paths_overlap([real_p], [f2])
            self.assertTrue(any("same_inode" in x for x in ov))

    def test_secret_firewall_and_payload_allowlist(self) -> None:
        for sample in (
            "tok " + "sk-" + "a" * 20, "mail alice@example.com",
            "dir /Users/dev/x",
            "hdr -----BEGIN " + "RSA PRIVATE " + "KEY-----",
            '{"api_key":"synthetic-value"}', json.dumps({"note": '{"api_key":"synthetic-value"}'}),
            "Authorization: Bearer synthetic-token", "Authorization: Bearer plainalphatoken",
            "Bearer tok_live_12345", "{'password': 'synthetic'}",
        ):
            with self.assertRaises(SecurityViolationError):
                safe_outbound_text(sample)
        # Open-source default permits public documentation URLs and generic words unless strict toggles are enabled
        self.assertIn("example.org", safe_outbound_text("See https://example.org/docs and manuals guide"))
        strict_sec = SecurityConfig(block_public_urls=True, strict_pdf_and_manuals_filter=True)
        for strict_sample in ("url https://example.org/a", "path docs/manuals/a", "file report.pdf"):
            with self.assertRaises(SecurityViolationError):
                safe_outbound_text(strict_sample, security_cfg=strict_sec)
        sec = SecurityConfig(extra_secret_patterns=("CONFIDENTIAL_99",))
        with self.assertRaises(SecurityViolationError):
            safe_outbound_text("contains CONFIDENTIAL_99", security_cfg=sec)
        for clean in ("clean text", r"\n@contextlib.contextmanager", "+" + "@contextlib.contextmanager", "Bearer authorization syntax"):
            self.assertEqual(safe_outbound_text(clean, security_cfg=sec), clean)
        with self.assertRaises(SecurityViolationError):
            safe_outbound_text(r"\nalice@example.com", security_cfg=sec)
        with self.assertRaises(SecurityViolationError):
            sanitize_minimal_outbound_payload("plan", {"goal": "ok", "stdout": "bad"})
        self.assertEqual(sanitize_minimal_outbound_payload("plan", {"goal": "ok", "scope": ["src/a.py"]})["goal"], "ok")
        self.assertTrue(should_auto_upgrade_level1("doc", ["src/a.py"])[0])

    def test_dynamic_six_field_outbound_grant(self) -> None:
        vsha, psha = sha256_text("plan-v1"), sha256_text("preview-v1")
        grant = {
            "recipient": "claude-cli:claude-opus-4-6", "purpose": "independent_plan_review",
            "scope": ["src/a.py"], "fields": ["goal", "scope"],
            "stage_version": {"stage": "plan", "version_sha256": vsha, "preview_sha256": psha},
            "user_source": "Explicit CLI approval by maintainer",
        }
        kw = dict(stage="plan", version_sha256=vsha, preview_sha256=psha, requested_scope=["src/a.py"], requested_fields=["goal", "scope"])
        self.assertTrue(validate_outbound_grant(grant, expected_recipient="claude-cli:claude-opus-4-6", **kw)[0])
        self.assertFalse(validate_outbound_grant(
            dict(grant, fields=["goal", "scope", "acceptance_criteria"]),
            expected_recipient=grant["recipient"], **kw,
        )[0])
        self.assertFalse(validate_outbound_grant(grant, expected_recipient="codex-cli:o3", **kw)[0])
        self.assertFalse(validate_outbound_grant(dict(grant, user_source="auto_inferred"), expected_recipient="claude-cli:claude-opus-4-6", **kw)[0])


class TestStateMachineAndSchema(unittest.TestCase):
    def test_posix_lock_contended_creation_reopens_only_an_existing_file(self) -> None:
        for peer in ("file", "missing", "symlink"):
            with self.subTest(peer=peer):
                ops = _FakePosixOps()
                ops.mkdir_p("/ws")
                opened = []
                real_open = ops.open

                def race(path, flags, mode=0o777, *, dir_fd=None):
                    if path == "token.lock":
                        opened.append((flags, dir_fd))
                        if len(opened) == 1:
                            if peer == "file":
                                ops.close(real_open(path, flags, mode, dir_fd=dir_fd))
                            elif peer == "symlink":
                                ops.ln("/ws/token.lock", "/ws")
                            raise FileNotFoundError(errno.ENOENT, "Concurrent creation", path)
                    return real_open(path, flags, mode, dir_fd=dir_fd)

                with mock.patch.object(ops, "open", side_effect=race):
                    lock = file_lock("/ws/token.lock", trusted_root="/ws", _posix_ops=ops)
                    if peer == "file":
                        with lock:
                            self.assertIsNotNone(ops.root.children["ws"].children["token.lock"].locked_by)
                    else:
                        with self.assertRaises(SecurityViolationError), lock:
                            self.fail("Acquired an invalid lock")
                self.assertEqual(len(opened), 2)
                self.assertIsNotNone(opened[0][1])
                self.assertEqual(opened[1], (ops.O_RDWR | ops.O_NOFOLLOW, opened[0][1]))
                self.assertFalse(ops._fds)

    def test_states_locks_contention_drift_and_sessions(self) -> None:
        self.assertEqual(len(ALL_STATES), 16)
        for terminal in ("RETIRED", "SUPERSEDED"):
            self.assertEqual(normalize_phase(terminal), terminal)
        self.assertEqual(normalize_phase("AWAIT_SIGNOFF"), "AWAIT_SIGNOFF")
        with self.assertRaises(ValueError):
            normalize_phase("UNSUPPORTED_OLD_PHASE")
        with tempfile.TemporaryDirectory() as tmp:
            ws, runs = Path(tmp) / "ws", Path(tmp) / "runs"
            target = ws / "src" / "demo.py"
            target.parent.mkdir(parents=True)
            target.write_text("v = 1\n", encoding="utf-8")
            tok = ensure_control_token(runs)
            self.assertEqual((tok, len(tok) >= 48), (ensure_control_token(runs), True))
            race_runs, bar, out_toks, errs = Path(tmp) / "race_runs", threading.Barrier(6), [], []
            def _race() -> None:
                try:
                    bar.wait(timeout=5)
                    out_toks.append(ensure_control_token(race_runs))
                except BaseException as exc:
                    errs.append(exc)
            ts = [threading.Thread(target=_race) for _ in range(6)]
            for th in ts:
                th.start()
            for th in ts:
                th.join(timeout=10)
            self.assertEqual((errs, len(out_toks), len(set(out_toks))), ([], 6, 1))
            self.assertEqual((out_toks[0], ensure_control_token(race_runs)), ((race_runs / "_runtime" / "orchestrator_control.token").read_text(encoding="utf-8").strip(), out_toks[0]))
            tid = generate_task_id("ARCH", runs)
            tdir = init_task_files(task_id=tid, task_type="architecture", level=2, sanitized_goal="demo", write_scope=["src/demo.py"], non_goals=[], risk_flags=[], adapter_name="architecture", workspace_root=ws, conversation_id="conv-1", runs_dir=runs, profile_name="claude-opus")
            with file_lock(tdir / ".lock", trusted_root=tdir):
                append_audit(tdir, "test_event", {"ok": True})
                with self.assertRaises(RuntimeError):
                    with file_lock(tdir / ".lock", timeout_s=0.05, trusted_root=tdir):
                        pass
            st = read_json(tdir / "state.json")
            st["phase"], st["approved_plan_sha256"] = "READY", st["plan_binding_sha256"]
            write_json(tdir / "state.json", st)
            (tdir / "plan.md").write_text("# changed\n", encoding="utf-8")
            self.assertEqual(compute_effective_state(tdir)[0], "REPLAN")
            eff_st = compute_effective_state(tdir)[2]
            st = read_json(tdir / "state.json")
            st.update({"phase": "AWAIT_SIGNOFF", "approved_plan_sha256": eff_st["plan_binding_sha256"], "final_reviewed_sha256": eff_st["deliverable_sha256"]})
            write_json(tdir / "state.json", st)
            target.write_text("v = 2\n", encoding="utf-8")
            self.assertEqual(compute_effective_state(tdir)[0], "STALE")
            bind_conversation_task("conv-1", tid, runs_dir=runs)
            self.assertEqual((load_sessions(runs)["conv-1"]["task_id"], len(list_tasks(runs))), (tid, 1))

    def test_verdict_schema_fields(self) -> None:
        schema = json.loads((REPO_ROOT / "src" / "dualgate" / "schemas" / "review_verdict.schema.json").read_text(encoding="utf-8"))
        self.assertEqual(set(schema["required"]), {"verdict", "summary", "blockers", "findings", "missing_evidence", "required_checks", "confirmed_p0", "reviewed_files"})



class TestAdversarialContainment(unittest.TestCase):
    """Deterministic adversarial substitution & permission tests covering POSIX and Windows NT paths."""

    def _deny(self, *fns: object) -> None:
        for fn in fns:
            with self.assertRaises(SecurityViolationError):
                fn()

    def _nt_dacl(self, p: Path, verify: bool = False) -> str:
        h = int(policy_mod._k32.CreateFileW(str(p), 0x00020080, 0x7, None, 3, 0x80, None))
        try:
            owner, dacl = policy_mod._nt_handle_dacl_sddl(h)
            if verify:
                # Windows can render a built-in SID as an alias. Verify the binary SID
                # first, then require exactly one protected full-access grant to it.
                policy_mod._nt_verify_private_dacl(h)
                self.assertTrue(owner.startswith("O:") and dacl == f"D:P(A;;FA;;;{owner[2:]})",
                                "Expected one protected full-access grant to the verified owner")
            return dacl
        finally:
            policy_mod._nt_close(h)

    def _nt_mk_perm(self, target: Path, root: Path, sd: object, *, is_dir: bool, data: bytes = b"") -> None:
        with policy_mod._nt_pinned_parent(target, trusted_root=root, create_dirs=is_dir, write_parent=True) as (ph, _, leaf):
            acc = (policy_mod._NT_DIR_READ_ACCESS | 0x20000) if is_dir else 0xC0100000
            sh = policy_mod._NT_DIR_PIN_SHARE if is_dir else 0x7
            opt = policy_mod._NT_OPT_DIR_REPARSE if is_dir else policy_mod._NT_OPT_FILE_REPARSE
            st, h = policy_mod._nt_open_rel(ph, leaf, acc, sh, policy_mod._NT_FILE_CREATE, opt, sd=sd)
            self.assertEqual(st, 0)
            try:
                if data:
                    policy_mod._nt_write_all(h, data)
            finally:
                policy_mod._nt_close(h)

    def _assert_posix_4ops(self, ops: _FakePosixOps, ws_root: str, ext_sub: str, hook: object, restore: object) -> None:
        sub = f"{ws_root}/sub"
        for fn in (
            lambda: safe_read_text(f"{sub}/target.txt", ws_root, _hook=hook, _posix_ops=ops),
            lambda: atomic_write(f"{sub}/target.txt", "OVR", trusted_root=ws_root, _tmp_name=".tmp-adv", _hook=hook, _posix_ops=ops),
            lambda: safe_append_line(f"{sub}/audit.jsonl", "NEW\n", trusted_root=ws_root, _hook=hook, _posix_ops=ops),
            lambda: file_lock(f"{sub}/.lock", trusted_root=ws_root, _hook=hook, _posix_ops=ops).__enter__(),
        ):
            self._deny(fn)
            restore()
            self.assertEqual((ops.ls(ext_sub), ops.rf(f"{ext_sub}/target.txt"), ops.rf(f"{ext_sub}/audit.jsonl")), ({"target.txt", "audit.jsonl"}, "EXT_SENTINEL", "EXT_AUD\n"))

    @contextlib.contextmanager
    def _nt_reparse_ctx(self, rmap: dict[str, str]):
        real_open, real_q = policy_mod._nt_open_rel, policy_mod._nt_query_info
        tagged: set[int] = set()

        def _ow(ph: int, name: str, acc: int, sh: int, disp: int, opts: int, *, sd=None) -> tuple[int, int]:
            if (k := name.lower()) in rmap:
                st, h = real_open(ph, rmap[k] or name, acc, sh, disp, opts, sd=sd)
                if st == 0:
                    tagged.add(h)
                return st, h
            return real_open(ph, name, acc, sh, disp, opts, sd=sd)

        def _qw(h: int) -> tuple[int, tuple[int, int]]:
            a, f = real_q(h)
            return (a | policy_mod._NT_ATTR_REPARSE, f) if h in tagged else (a, f)

        with mock.patch("dualgate.policy._nt_open_rel", side_effect=_ow), mock.patch("dualgate.policy._nt_query_info", side_effect=_qw):
            yield tagged

    def _mk_slot_pair(self, base: Path) -> tuple[Path, Path]:
        ws, alt = base / "slot" / "ws", base / "alt" / "ws"
        for r, val, aud in ((ws, "INSIDE", "IN\n"), (alt, "EXT_SENTINEL", "EXT_AUD\n")):
            (r / "sub").mkdir(parents=True)
            (r / "sub" / "target.txt").write_text(val, encoding="utf-8")
            (r / "sub" / "audit.jsonl").write_text(aud, encoding="utf-8")
        return ws, alt

    def _assert_nt_4ops(self, ws: Path, ext_sub: Path, hook: object = None, reset: object = None) -> None:
        for fn in (
            lambda: safe_read_text(ws / "sub" / "target.txt", ws, _hook=hook),
            lambda: atomic_write(ws / "sub" / "target.txt", "OVR", trusted_root=ws, _tmp_name=".tmp-adv", _hook=hook),
            lambda: safe_append_line(ws / "sub" / "audit.jsonl", "NEW\n", trusted_root=ws, _hook=hook),
            lambda: file_lock(ws / "sub" / ".lock", trusted_root=ws, _hook=hook).__enter__(),
        ):
            self._deny(fn)
            if reset is not None:
                reset()
            self.assertEqual(({p.name for p in ext_sub.iterdir()}, (ext_sub / "target.txt").read_text(encoding="utf-8"), (ext_sub / "audit.jsonl").read_text(encoding="utf-8")), ({"target.txt", "audit.jsonl"}, "EXT_SENTINEL", "EXT_AUD\n"))

    def test_posix_p0_002_after_root_validate_symlink_and_identity_swap(self) -> None:
        for mode in ("symlink", "identity_swap"):
            ops = _FakePosixOps()
            ops.wf("/base/slot/ws/sub/target.txt", "INSIDE")
            ops.wf("/external/ws/sub/target.txt", "EXT_SENTINEL")
            ops.wf("/external/ws/sub/audit.jsonl", "EXT_AUD\n")
            self._assert_posix_4ops(
                ops, "/base/slot/ws", "/external/ws/sub",
                lambda st, _i, _o=ops, _m=mode: (_o.mv("/base/slot", "/base/slot_aside"), _o.ln("/base/slot", "/external") if _m == "symlink" else _o.mv("/external", "/base/slot")) if st == "after_root_validate" else None,
                lambda _o=ops, _m=mode: (_o.unlink("/base/slot") if _m == "symlink" else _o.mv("/base/slot", "/external"), _o.mv("/base/slot_aside", "/base/slot")),
            )

    def test_posix_p0_001_pre_create_lock_read_replace_and_flock_contention(self) -> None:
        ops = _FakePosixOps()
        ops.wf("/ws/sub/target.txt", "INSIDE_OLD")
        ops.wf("/ext/target.txt", "EXT_DEST_SENTINEL")
        ops.wf("/ext/.tmp-adv-match", "EXT_MATCHING_TMP")
        swap_sub = lambda st, _i: (ops.mv("/ws/sub", "/ws/sub_aside"), ops.ln("/ws/sub", "/ext")) if st == "before_dir_walk" else None
        for fn in (
            lambda: atomic_write("/ws/sub/out.txt", "X", trusted_root="/ws", _tmp_name=".tmp-adv-match", _hook=swap_sub, _posix_ops=ops),
            lambda: file_lock("/ws/sub/.lock", trusted_root="/ws", _hook=swap_sub, _posix_ops=ops).__enter__(),
            lambda: safe_read_text("/ws/sub/target.txt", "/ws", _hook=swap_sub, _posix_ops=ops),
        ):
            self._deny(fn)
            ops.unlink("/ws/sub")
            ops.mv("/ws/sub_aside", "/ws/sub")
            self.assertEqual(ops.ls("/ext"), {"target.txt", ".tmp-adv-match"})

        swap_leaf = lambda st, info: ops.ln(f"/ws/sub/{info['leaf']}", "/ext/target.txt") if st in ("before_leaf_open", "before_lock_open") else None
        self._deny(
            lambda: safe_read_text("/ws/sub/target.txt", "/ws", _hook=swap_leaf, _posix_ops=ops),
            lambda: file_lock("/ws/sub/.lock", trusted_root="/ws", _hook=swap_leaf, _posix_ops=ops).__enter__(),
        )
        ops.unlink("/ws/sub/.lock")
        ops.wf("/ws/sub/target.txt", "INSIDE_OLD")

        atomic_write("/ws/sub/target.txt", "INSIDE_NEW", trusted_root="/ws", _tmp_name=".tmp-adv-match", _hook=lambda st, _i: (ops.mv("/ws/sub", "/ws/sub_moved"), ops.ln("/ws/sub", "/ext")) if st == "before_replace" else None, _posix_ops=ops)
        self.assertEqual((ops.rf("/ext/.tmp-adv-match"), ops.rf("/ext/target.txt"), ops.ls("/ext"), ops.rf("/ws/sub_moved/target.txt")), ("EXT_MATCHING_TMP", "EXT_DEST_SENTINEL", {"target.txt", ".tmp-adv-match"}, "INSIDE_NEW"))
        ops.unlink("/ws/sub")
        ops.mv("/ws/sub_moved", "/ws/sub")

        self._deny(lambda: atomic_write("/ws/sub/target.txt", "BLK", trusted_root="/ws", _tmp_name=".tmp-adv-match", _hook=lambda st, _i: ops.ln("/ws/sub/target.txt", "/ext/target.txt") if st == "before_replace" else None, _posix_ops=ops))
        self.assertNotIn(".tmp-adv-match", ops.ls("/ws/sub"))
        self.assertEqual(ops.rf("/ext/target.txt"), "EXT_DEST_SENTINEL")

        # foreign-owned 0700 staging dir substituted between mkdir and open is rejected without payload write OR deleting pre-existing sentinel
        ops.wf("/ws/sub/target.txt", "ORIG_SAFE")
        foreign_stage_box: list[_Node] = []

        def _swap_foreign_stage(st: str, info: dict) -> None:
            if st == "after_stage_mkdir":
                sub_node = ops._res("/ws/sub", follow_last=False)[2]
                assert sub_node is not None
                fdir = ops._new("dir", mode=0o700, uid=9999)
                fdir.children[info["tmp_name"]] = ops._new("file", data=b"FOREIGN_SENTINEL", mode=0o600, uid=9999)
                sub_node.children[info["stage_name"]] = fdir
                foreign_stage_box.append(fdir)

        self._deny(
            lambda: atomic_write(
                "/ws/sub/target.txt", "SECRET_PAYLOAD", trusted_root="/ws", _tmp_name=".tmp-uid",
                _hook=_swap_foreign_stage, _posix_ops=ops,
            )
        )
        self.assertEqual(ops.rf("/ws/sub/target.txt"), "ORIG_SAFE")
        self.assertEqual(len(foreign_stage_box), 1)
        self.assertIn(".tmp-uid", foreign_stage_box[0].children)
        self.assertEqual(bytes(foreign_stage_box[0].children[".tmp-uid"].data), b"FOREIGN_SENTINEL")

        # EEXIST temp collision inside owned staging dir preserves pre-existing colliding file
        eexist_stage_box: list[_Node] = []

        def _seed_eexist(st: str, info: dict) -> None:
            if st == "after_stage_mkdir":
                snode = ops._res(f"/ws/sub/{info['stage_name']}", follow_last=False)[2]
                assert snode is not None
                snode.children[info["tmp_name"]] = ops._new("file", data=b"EXISTING_COLLISION", mode=0o600)
                eexist_stage_box.append(snode)

        self._deny(
            lambda: atomic_write(
                "/ws/sub/target.txt", "NEW_DATA", trusted_root="/ws", _tmp_name=".tmp-dup",
                _hook=_seed_eexist, _posix_ops=ops,
            )
        )
        self.assertEqual(ops.rf("/ws/sub/target.txt"), "ORIG_SAFE")
        self.assertIn(".tmp-dup", eexist_stage_box[0].children)
        self.assertEqual(bytes(eexist_stage_box[0].children[".tmp-dup"].data), b"EXISTING_COLLISION")

        # substituting staged temp source with symlink OR unrelated regular file before replace is rejected and preserves destination
        ops.wf("/ws/sub/target.txt", "ORIG_SAFE")
        self._deny(
            lambda: atomic_write(
                "/ws/sub/target.txt", "NEW_VAL", trusted_root="/ws", _tmp_name=".tmp-s1",
                _hook=lambda st, info: ops.ln(f"/ws/sub/{info['stage_name']}/{info['tmp_name']}", "/ext/target.txt") if st == "before_replace" else None,
                _posix_ops=ops,
            )
        )
        self.assertEqual(ops.rf("/ws/sub/target.txt"), "ORIG_SAFE")
        self._deny(
            lambda: atomic_write(
                "/ws/sub/target.txt", "NEW_VAL", trusted_root="/ws", _tmp_name=".tmp-s2",
                _hook=lambda st, info: ops.wf(f"/ws/sub/{info['stage_name']}/{info['tmp_name']}", "ROGUE_BYTES") if st == "before_replace" else None,
                _posix_ops=ops,
            )
        )
        self.assertEqual(ops.rf("/ws/sub/target.txt"), "ORIG_SAFE")
        atomic_write("/ws/sub/target.txt", "VERIFIED_NEW", trusted_root="/ws", _tmp_name=".tmp-ok", _posix_ops=ops)
        self.assertEqual(ops.rf("/ws/sub/target.txt"), "VERIFIED_NEW")

        # hard-linked outside sentinel inside trusted_root is rejected on append without modifying sentinel
        ops.wf("/ext_hl/outside.txt", "SENTINEL_UNTOUCHED\n")
        ops.hardlink("/ext_hl/outside.txt", "/ws/sub/alias.jsonl")
        self._deny(lambda: safe_append_line("/ws/sub/alias.jsonl", "INJECTED\n", trusted_root="/ws", _posix_ops=ops))
        self.assertEqual(ops.rf("/ext_hl/outside.txt"), "SENTINEL_UNTOUCHED\n")
        ops.wf("/ws/sub/clean_aud.jsonl", "L1\n")
        safe_append_line("/ws/sub/clean_aud.jsonl", "L2\n", trusted_root="/ws", _posix_ops=ops)
        self.assertEqual(ops.rf("/ws/sub/clean_aud.jsonl"), "L1\nL2\n")

        # peerless FIFOs in read, append, and fingerprint fail closed promptly without blocking or I/O
        fifo_r = ops.mkfifo("/ws/sub/pipe_r")
        fifo_a = ops.mkfifo("/ws/sub/pipe_a")
        fifo_f = ops.mkfifo("/ws/sub/pipe_f")
        self._deny(
            lambda: safe_read_text("/ws/sub/pipe_r", "/ws", _posix_ops=ops),
            lambda: safe_append_line("/ws/sub/pipe_a", "X\n", trusted_root="/ws", _posix_ops=ops),
            lambda: compute_scope_fingerprint("/ws", ["sub/pipe_f"], _posix_ops=ops),
        )
        self.assertEqual((fifo_r.io_touched, fifo_a.io_touched, fifo_f.io_touched), (False, False, False))
        # Also test FIFO insertion right at leaf-open hooks
        ops.wf("/ws/sub/hook_leaf.txt", "OK")
        self._deny(
            lambda: safe_read_text("/ws/sub/hook_leaf.txt", "/ws", _hook=lambda st, _i: ops.mkfifo("/ws/sub/hook_leaf.txt") if st == "before_leaf_open" else None, _posix_ops=ops),
            lambda: safe_append_line("/ws/sub/hook_leaf.txt", "X\n", trusted_root="/ws", _hook=lambda st, _i: ops.mkfifo("/ws/sub/hook_leaf.txt") if st == "before_append_open" else None, _posix_ops=ops),
            lambda: compute_scope_fingerprint("/ws", ["sub/hook_leaf.txt"], _hook=lambda st, _i: ops.mkfifo("/ws/sub/hook_leaf.txt") if st == "before_fingerprint_read" else None, _posix_ops=ops),
        )

        with file_lock("/ws/sub/.lock", trusted_root="/ws", _posix_ops=ops):
            with self.assertRaises(RuntimeError):
                with file_lock("/ws/sub/.lock", timeout_s=0.04, trusted_root="/ws", _posix_ops=ops):
                    pass

    def test_final_p0_001_002_003_posix_root_race_init_and_fingerprint(self) -> None:
        ops = _FakePosixOps()
        ops.wf("/base/slot/ws/sub/target.txt", "INSIDE")
        ops.wf("/external/ws/sub/target.txt", "EXT_SENTINEL")
        ops.wf("/external/ws/sub/audit.jsonl", "EXT_AUD\n")
        self._assert_posix_4ops(
            ops, "/base/slot/ws", "/external/ws/sub",
            lambda st, _i: (ops.mv("/base/slot", "/base/slot_aside"), ops.ln("/base/slot", "/external")) if st == "after_no_symlink_chain" else None,
            lambda: (ops.unlink("/base/slot"), ops.mv("/base/slot_aside", "/base/slot")),
        )
        ops.mkdir_p("/ext_runs")
        ops.ln("/bad_runs", "/ext_runs")
        self._deny(lambda: ensure_control_token("/bad_runs", _posix_ops=ops))
        self.assertEqual(ops.ls("/ext_runs"), set())
        ops.wf("/good_runs/_runtime/orchestrator_control.token", "a" * 48 + "\n", mode=0o644)
        self._deny(lambda: ensure_control_token("/good_runs", _posix_ops=ops))
        ops.wf("/fp/src/raw.txt", "a\r\nb\r\n")
        h_crlf = compute_scope_fingerprint("/fp", ["src"], _posix_ops=ops)
        ops.wf("/fp/src/raw.txt", "a\nb\n")
        self.assertNotEqual(h_crlf, compute_scope_fingerprint("/fp", ["src"], _posix_ops=ops))
        ops.wf("/ext_fp/secret.txt", "EXT_BYTES")
        self._deny(lambda: compute_scope_fingerprint("/fp", ["src/raw.txt"], _hook=lambda st, _i: ops.ln("/fp/src/raw.txt", "/ext_fp/secret.txt") if st == "before_fingerprint_read" else None, _posix_ops=ops))

    @unittest.skipUnless(os.name == "nt", "Windows NT handle-anchored kernel tests")
    def test_windows_nt_p0_002_after_root_validate_identity_and_reparse_swap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ws, alt = self._mk_slot_pair(base)
            self._assert_nt_4ops(
                ws, alt / "sub",
                hook=lambda st, _i: (os.rename(base / "slot", base / "slot_aside"), os.rename(base / "alt", base / "slot")) if st == "after_root_validate" else None,
                reset=lambda: (os.rename(base / "slot", base / "alt"), os.rename(base / "slot_aside", base / "slot")),
            )
            with self._nt_reparse_ctx({"slot": "alt"}):
                self._assert_nt_4ops(ws, alt / "sub")

    @unittest.skipUnless(os.name == "nt", "Windows NT handle-anchored kernel tests")
    def test_windows_nt_p0_001_pre_create_lock_read_and_replace_boundaries(self) -> None:
        rt = lambda p: p.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as td_ws, tempfile.TemporaryDirectory() as td_ext:
            ws, ext = Path(td_ws), Path(td_ext)
            sub = ws / "sub"
            sub.mkdir()
            (sub / "target.txt").write_text("INSIDE_OLD", encoding="utf-8")
            (ext / "target.txt").write_text("EXT_DEST_SENTINEL", encoding="utf-8")
            (ext / ".tmp-adv-match").write_text("EXT_MATCHING_TMP", encoding="utf-8")
            blocked, orig_cwd = False, os.getcwd()

            def _rep(st: str, _i: dict) -> None:
                nonlocal blocked
                if st == "before_replace":
                    try:
                        os.rename(sub, ws / "sub_swapped")
                    except PermissionError:
                        blocked = True
                    os.chdir(ext)

            try:
                atomic_write(sub / "target.txt", "INSIDE_NEW", trusted_root=ws, _tmp_name=".tmp-adv-match", _hook=_rep)
            finally:
                os.chdir(orig_cwd)
            self.assertTrue(blocked)
            self.assertEqual((rt(sub / "target.txt"), rt(ext / ".tmp-adv-match"), rt(ext / "target.txt"), {p.name for p in ext.iterdir()}), ("INSIDE_NEW", "EXT_MATCHING_TMP", "EXT_DEST_SENTINEL", {".tmp-adv-match", "target.txt"}))

            rmap: dict[str, str] = {"sub": ""}
            with self._nt_reparse_ctx(rmap) as tagged:
                self._deny(
                    lambda: atomic_write(sub / "new.txt", "X", trusted_root=ws, _tmp_name=".tmp-adv-match"),
                    lambda: file_lock(sub / ".lock", trusted_root=ws).__enter__(),
                    lambda: safe_read_text(sub / "target.txt", ws),
                )
                self.assertFalse((sub / ".lock").exists())
                for st_name, call in (
                    ("before_leaf_open", lambda h: safe_read_text(sub / "target.txt", ws, _hook=h)),
                    ("before_lock_open", lambda h: file_lock(sub / ".lock", trusted_root=ws, _hook=h).__enter__()),
                    ("before_replace", lambda h: atomic_write(sub / "target.txt", "ABORT", trusted_root=ws, _tmp_name=".tmp-adv-match", _hook=h)),
                ):
                    rmap.clear()
                    tagged.clear()
                    self._deny(lambda _c=call, _sn=st_name: _c(lambda st, info: rmap.__setitem__(info["leaf"].lower(), "") if st == _sn else None))
                self.assertFalse((sub / ".tmp-adv-match").exists())
                self.assertEqual((rt(sub / "target.txt"), rt(ext / ".tmp-adv-match"), rt(ext / "target.txt")), ("INSIDE_NEW", "EXT_MATCHING_TMP", "EXT_DEST_SENTINEL"))

    @unittest.skipUnless(os.name == "nt", "Windows NT handle-anchored kernel tests")
    def test_windows_private_creation_declares_owner_and_checks_readback(self) -> None:
        import ctypes

        # A protected DACL alone still lets Windows pick the token's default owner.
        with policy_mod._nt_private_sd(0o600) as descriptor:
            owner = ctypes.c_void_p()
            defaulted = ctypes.wintypes.BOOL()
            self.assertTrue(policy_mod._adv.GetSecurityDescriptorOwner(
                descriptor, ctypes.byref(owner), ctypes.byref(defaulted)
            ))
            self.assertTrue(owner.value is not None and not defaulted.value)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            private = root / "state.json"
            atomic_write(private, "{}", mode=0o600, trusted_root=root)
            self.assertEqual(policy_mod.safe_read_bytes_anchored(private, trusted_root=root, require_private=True), b"{}")
            with mock.patch.object(policy_mod, "_nt_owner_sid", return_value="S-1-0-0"):
                with self.assertRaisesRegex(SecurityViolationError, "owner SID mismatch"):
                    policy_mod.safe_read_bytes_anchored(private, trusted_root=root, require_private=True)

    @unittest.skipUnless(os.name == "nt", "Windows NT handle-anchored kernel tests")
    def test_final_p0_001_002_003_005_windows_nt_hardening(self) -> None:
        import ctypes

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ws, ext_ws = self._mk_slot_pair(base)
            rmap: dict[str, str] = {}
            with self._nt_reparse_ctx(rmap) as tagged:
                clr = lambda: (rmap.clear(), tagged.clear())
                self._assert_nt_4ops(ws, ext_ws / "sub", hook=lambda st, _i: rmap.__setitem__("slot", "alt") if st == "after_no_symlink_chain" else None, reset=clr)
                rmap["slot"] = "alt"
                self._deny(
                    lambda: ensure_control_token(base / "slot" / "runs_ext"),
                    lambda: init_task_files(
                        task_id="ARCH-20261216-099", task_type="architecture", level=2, sanitized_goal="g",
                        write_scope=["sub/target.txt"], non_goals=[], risk_flags=[], adapter_name="architecture",
                        workspace_root=ext_ws, runs_dir=base / "slot" / "runs_ext",
                    ),
                )
                self.assertFalse((base / "alt" / "runs_ext").exists() or (base / "alt" / "_runtime").exists())
                clr()
                (ws / "sub" / "raw.bin").write_bytes(b"line1\r\nline2\r\n")
                h1 = compute_scope_fingerprint(ws, ["sub"])
                (ws / "sub" / "raw.bin").write_bytes(b"line1\nline2\n")
                self.assertNotEqual(h1, compute_scope_fingerprint(ws, ["sub"]))
                self._deny(lambda: compute_scope_fingerprint(ws, ["sub/raw.bin"], _hook=lambda st, _i: rmap.__setitem__("raw.bin", "") if st == "before_fingerprint_read" else None))

            perm_dir, owner_sid, perm_sd = base / "permissive_parent", policy_mod._nt_owner_sid(), ctypes.c_void_p()
            assert policy_mod._adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(f"O:{owner_sid}D:P(A;OICI;FA;;;WD)(A;OICI;FA;;;{owner_sid})", 1, ctypes.byref(perm_sd), None)
            try:
                self._nt_mk_perm(perm_dir, base, perm_sd, is_dir=True)
                naive = perm_dir / "naive.txt"
                naive.write_text("public", encoding="utf-8")
                self.assertIn(";;;WD)", self._nt_dacl(naive))
                self.assertGreaterEqual(len(ensure_control_token(perm_dir)), 48)
                atomic_write(perm_dir / "private_state.json", "{}\n", mode=0o600, trusted_root=perm_dir)
                safe_append_line(perm_dir / "private_audit.jsonl", "{}\n", mode=0o600, trusted_root=perm_dir)
                for priv_p in (perm_dir / "_runtime" / "orchestrator_control.token", perm_dir / "private_state.json", perm_dir / "private_audit.jsonl"):
                    self._nt_dacl(priv_p, verify=True)
                bad_tok = perm_dir / "_runtime" / "orchestrator_control.token"
                os.unlink(bad_tok)
                self._nt_mk_perm(bad_tok, perm_dir, perm_sd, is_dir=False, data=("b" * 48 + "\n").encode("utf-8"))
                self._deny(lambda: ensure_control_token(perm_dir))
            finally:
                policy_mod._k32.LocalFree(perm_sd)

            # structured Win32 ACL verifier rejects conditional/callback non-owner grant (XA) while accepting owner-only
            cond_sd = ctypes.c_void_p()
            cond_sddl = f'O:{owner_sid}D:P(A;;FA;;;{owner_sid})(XA;;FR;;;WD;(@User.Department == "a;b;c;d;e;f"))'
            self.assertTrue(bool(policy_mod._adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(cond_sddl, 1, ctypes.byref(cond_sd), None)))
            try:
                cond_file = perm_dir / "cond_xa.token"
                self._nt_mk_perm(cond_file, perm_dir, cond_sd, is_dir=False, data=("c" * 48 + "\n").encode("utf-8"))
                self._deny(lambda: policy_mod.safe_read_bytes_anchored(cond_file, trusted_root=perm_dir, require_private=True))
            finally:
                policy_mod._k32.LocalFree(cond_sd)
            self.assertEqual(policy_mod.safe_read_bytes_anchored(perm_dir / "private_state.json", trusted_root=perm_dir, require_private=True), b"{}\n")

            # supplementary-plane UTF-16 names open, create, and rename without truncation or touching truncated sibling
            supp_dir = base / ("a\U0001F600b")
            trunc_dir = base / ("a\U0001F600")
            trunc_dir.mkdir()
            (trunc_dir / "sibling.txt").write_text("SIBLING_SAFE", encoding="utf-8")
            supp_file = supp_dir / ("f\U0001F600x.txt")
            atomic_write(supp_file, "SUPP_OK", mode=0o600, trusted_root=base)
            self.assertEqual(safe_read_text(supp_file, base), "SUPP_OK")
            self.assertEqual((trunc_dir / "sibling.txt").read_text(encoding="utf-8"), "SIBLING_SAFE")
            self.assertFalse((trunc_dir / "f\U0001F600x.txt").exists())


if __name__ == "__main__":
    unittest.main()
