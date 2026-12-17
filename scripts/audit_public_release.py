#!/usr/bin/env python3
"""Public tree checks and optional offline maintainer history checks."""
from __future__ import annotations

import argparse
import ctypes
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from typing import Any, Callable

FORBIDDEN_DIR_NAMES = frozenset({
    ".dualgate", "runs", "__pycache__", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", ".venv", "venv", ".tox", ".idea", ".vscode", "build", "dist", "htmlcov",
})
FORBIDDEN_FILE_NAMES = frozenset({
    ".dualgate.local.toml", ".env", "id_rsa", "id_ed25519",
    "orchestrator_control.token", ".coverage", ".ds_store", "thumbs.db",
})
FORBIDDEN_EXTS = frozenset({
    ".pyc", ".pyo", ".pem", ".p12", ".key", ".pfx", ".mat", ".wdf",
    ".pdf", ".log", ".bak", ".tmp", ".exe", ".dll", ".so", ".zip",
})
_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_MAX_FILE_BYTES = 8 * 1024 * 1024
_IMAGE_SIGNATURES = {".png": b"\x89PNG\r\n\x1a\n", ".jpg": b"\xff\xd8\xff", ".jpeg": b"\xff\xd8\xff"}

# Language is a documentation convention, not a credential signal.
FORBIDDEN_CONTENT_PATTERNS = (
    ("local_home_path", re.compile(
        r"(?i)(?:/(?:Users|home)/|(?<!\w)[a-z]:[\\/]+Users[\\/]+)"
        r"(?!(?:dev|example|user|test|demo)(?![\w.-]))[\w.-]+"
    )),
    ("private_network", re.compile(
        r"(?i)(?<![\w.])(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))(?:\.\d{1,3}){2}(?![\w.])"
        r"|https?://(?!(?:[\w-]+\.)*example\.)(?:[\w-]+\.)+(?:internal|corp|lan|local)(?![\w.-])"
    )),
    ("email_literal", re.compile(
        r"(?i)(?<![\\\w.+-])[\w.+-]+@"
        r"(?!(?:(?:[\w-]+\.)*example\.(?:com|net|org)|(?:users\.)?noreply\.github\.com)(?![\w-]|\.\w))"
        r"[\w.-]+\.[a-z]{2,}\b"
    )),
    ("raw_secret_token", re.compile(
        r"(?:sk-[\w-]{16,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|gh[pousr]_[\w]{20,}|"
        r"github_pat_[\w]{20,}|(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[\w-]{30,}|"
        r"(?:glpat-|xox[baprs]-|hf_|npm_)[\w-]{16,}|eyJ[\w-]{10,}\.[\w-]{8,}\.[\w-]{8,})"
    )),
    ("literal_credential", re.compile(
        r"(?i)\b(?:password|passwd|api[_-]?key|access[_-]?token|secret[_-]?key|auth[_-]?token|client_secret)"
        r"""["']?\s*[:=]\s*["'](?!synthetic(?:-value)?["']|example["']|<|\$\{)[^"'\r\n]{4,}["']"""
        r"|(?m:^[ \t]*(?:export[ \t]+)?(?:\w+_)?(?:password|passwd|api_key|access_token|secret_key|auth_token|client_secret)"
        r"[ \t]*=[ \t]*(?!synthetic\b|example\b)[\w+/.-]{8,}={0,2}[ \t]*$)"
        r"|\bBearer\s+[a-z0-9._~+/=-]{20,}|https?://[^/\s:@]+:[^/\s@]+@"
    )),
)
_ESCAPE_SEQ_RE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|U([0-9a-fA-F]{8}))")


def _decoded(text: str) -> str:
    def decode(m: re.Match[str]) -> str:
        value = int(next(g for g in m.groups() if g), 16)
        return chr(value) if value <= 0x10ffff else m[0]
    return _ESCAPE_SEQ_RE.sub(decode, text)


def _artifact(path: str) -> bool:
    parts = path.casefold().split("/")
    name = parts[-1]
    return (
        any(p in FORBIDDEN_DIR_NAMES or p.endswith(".egg-info") for p in parts[:-1])
        or name in FORBIDDEN_FILE_NAMES or name.startswith((".env.", ".dualgate-audit.local.", ".coverage."))
        or Path(name).suffix in FORBIDDEN_EXTS or parts[-2:] == [".claude", "settings.local.json"]
    )


def _is_symlink_or_reparse_stat(st: os.stat_result) -> bool:
    return bool(stat.S_ISLNK(st.st_mode) or (getattr(st, "st_file_attributes", 0) & _REPARSE_ATTR))


def _is_allowed_noreply_email(email: str) -> bool:
    low = (email or "").strip().lower()
    return low.endswith("@users.noreply.github.com") or low.endswith("@noreply.github.com")


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]


class _BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("dwFileAttributes", ctypes.c_uint32),
        ("ftCreationTime", _FILETIME),
        ("ftLastAccessTime", _FILETIME),
        ("ftLastWriteTime", _FILETIME),
        ("dwVolumeSerialNumber", ctypes.c_uint32),
        ("nFileSizeHigh", ctypes.c_uint32),
        ("nFileSizeLow", ctypes.c_uint32),
        ("nNumberOfLinks", ctypes.c_uint32),
        ("nFileIndexHigh", ctypes.c_uint32),
        ("nFileIndexLow", ctypes.c_uint32),
    ]


def _win32_kernel32() -> Any:
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.argtypes = [
        ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
    ]
    k32.CreateFileW.restype = ctypes.c_void_p
    k32.GetFileInformationByHandle.argtypes = [ctypes.c_void_p, ctypes.POINTER(_BY_HANDLE_FILE_INFORMATION)]
    k32.GetFileInformationByHandle.restype = ctypes.c_int
    k32.GetFinalPathNameByHandleW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32]
    k32.GetFinalPathNameByHandleW.restype = ctypes.c_uint32
    k32.ReadFile.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
    k32.ReadFile.restype = ctypes.c_int
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = ctypes.c_int
    return k32


def _win32_clean_final_path(raw: str) -> str:
    if raw.startswith("\\\\?\\UNC\\"):
        return "\\\\" + raw[8:]
    if raw.startswith("\\\\?\\"):
        return raw[4:]
    return raw


def _is_within_root(target: Path, root: Path) -> bool:
    t_parts = tuple(p.lower() for p in target.parts) if os.name == "nt" else target.parts
    r_parts = tuple(p.lower() for p in root.parts) if os.name == "nt" else root.parts
    return bool(r_parts) and len(t_parts) >= len(r_parts) and t_parts[: len(r_parts)] == r_parts


def _win32_open_verified_handle(
    path: Path, repo_root: Path | None, *, is_dir: bool
) -> tuple[Any, int, Path, _BY_HANDLE_FILE_INFORMATION]:
    """Open a Win32 handle with FILE_FLAG_OPEN_REPARSE_POINT and verify non-reparse identity & containment."""
    k32 = _win32_kernel32()
    generic_read = 0x80000000
    share = 0x00000001 | 0x00000002  # READ | WRITE (omit DELETE to prevent replacement while open)
    open_existing = 3
    flags = 0x00200000 | (0x02000000 if is_dir else 0)  # OPEN_REPARSE_POINT [| BACKUP_SEMANTICS]
    invalid = ctypes.c_void_p(-1).value
    handle = k32.CreateFileW(str(path), generic_read, share, None, open_existing, flags, None)
    if handle in (None, 0, invalid):
        err = ctypes.get_last_error()
        raise OSError(err, f"CreateFileW failed for {path} (winerror={err})")
    try:
        info = _BY_HANDLE_FILE_INFORMATION()
        if not k32.GetFileInformationByHandle(handle, ctypes.byref(info)):
            err = ctypes.get_last_error()
            raise OSError(err, f"GetFileInformationByHandle failed (winerror={err})")
        if info.dwFileAttributes & _REPARSE_ATTR:
            raise ValueError(f"Refusing symlink or reparse point: {path}")
        actual_is_dir = bool(info.dwFileAttributes & 0x10)
        if actual_is_dir != is_dir:
            raise ValueError(f"Path file type changed during open: {path}")
        need = k32.GetFinalPathNameByHandleW(handle, None, 0, 0)
        if need == 0:
            err = ctypes.get_last_error()
            raise OSError(err, f"GetFinalPathNameByHandleW failed (winerror={err})")
        buf = ctypes.create_unicode_buffer(need + 1)
        got = k32.GetFinalPathNameByHandleW(handle, buf, need + 1, 0)
        if got == 0:
            err = ctypes.get_last_error()
            raise OSError(err, f"GetFinalPathNameByHandleW failed (winerror={err})")
        final_path = Path(_win32_clean_final_path(buf.value))
        if repo_root is not None and not _is_within_root(final_path, repo_root):
            raise ValueError(f"Opened handle resolved outside repository root: {path}")
        return k32, handle, final_path, info
    except Exception:
        k32.CloseHandle(handle)
        raise


def _win32_read_all_handle(k32: Any, handle: int) -> bytes:
    chunks: list[bytes] = []
    buf = ctypes.create_string_buffer(65536)
    nread = ctypes.c_uint32(0)
    while True:
        ok = k32.ReadFile(handle, buf, 65536, ctypes.byref(nread), None)
        if not ok:
            err = ctypes.get_last_error()
            raise OSError(err, f"ReadFile failed (winerror={err})")
        if nread.value == 0:
            break
        chunks.append(buf.raw[: nread.value])
    return b"".join(chunks)


def _safe_read_contained_file(
    path: Path, repo_root: Path, expected_stat: os.stat_result, *, dir_fd: int | None = None
) -> bytes:
    """Open and read a regular file strictly inside repo_root using handle-anchored no-follow opens."""
    if os.name == "nt":
        k32, handle, _, _ = _win32_open_verified_handle(path, repo_root, is_dir=False)
        try:
            return _win32_read_all_handle(k32, handle)
        finally:
            k32.CloseHandle(handle)

    resolved = path.resolve()
    if not _is_within_root(resolved, repo_root):
        raise ValueError(f"Path resolved outside repository root: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path.name, flags, dir_fd=dir_fd) if dir_fd is not None else os.open(str(path), flags)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"Refusing non-regular file descriptor: {path}")
        if fst.st_dev != expected_stat.st_dev or fst.st_ino != expected_stat.st_ino:
            raise ValueError(f"File identity changed during open: {path}")
        chunks: list[bytes] = []
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            chunks.append(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


class AuditError(Exception):
    """A check could not complete. Only fixed error codes may reach the report."""


def _git(repo: Path, *args: str, data: bytes | None = None, optional: bool = False) -> bytes:
    cmd = ["git", "--no-optional-locks", "--no-replace-objects", "-c", "core.fsmonitor=false",
           "-C", str(repo), *args]
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0")
    try:
        proc = subprocess.run(cmd, input=data, capture_output=True, env=env, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        raise AuditError("git_query_failed") from None
    if optional and proc.returncode == 1 and not proc.stderr:
        return b""
    if proc.returncode:
        raise AuditError("git_query_failed")
    return proc.stdout


def _private_terms(repo: Path, terms_file: Path | None) -> tuple[str, ...]:
    if terms_file is None:
        raise AuditError("missing_private_terms")
    path = terms_file.expanduser().resolve(strict=True)
    if path.is_relative_to(repo) or not path.is_file():
        raise AuditError("invalid_private_terms_path")
    terms = tuple(t.strip().casefold() for t in path.read_text(encoding="utf-8-sig").splitlines() if t.strip())
    if not terms:
        raise AuditError("empty_private_terms")
    return terms


def _scan_text(label: str, text: str, terms: tuple[str, ...], violations: list[dict[str, str]]) -> None:
    decoded = _decoded(text)
    for rule, rx in FORBIDDEN_CONTENT_PATTERNS:
        match = rx.search(text) or rx.search(decoded)
        if match:
            line = match.string.count("\n", 0, match.start()) + 1
            violations.append({"file": f"{label}:{line}", "rule": rule})
    if terms:
        # Check simple source-level concatenations as well as escaped and literal text.
        folded = re.sub(r"""['"]\s*\+\s*[rRuU]?['"]""", "", decoded)
        variants = (text.casefold(), decoded.casefold(), folded.casefold())
        if any(term in value for value in variants for term in terms):
            violations.append({"file": label, "rule": "private_term"})


def _safe_label(path: str, terms: tuple[str, ...], violations: list[dict[str, str]]) -> str:
    before = len(violations)
    _scan_text("<redacted path>", path, terms, violations)
    return path if before == len(violations) else "<redacted path>"


def _scan_bytes(path: str, label: str, raw: bytes, terms: tuple[str, ...],
                violations: list[dict[str, str]]) -> None:
    suffix = Path(path).suffix.lower()
    if suffix in _IMAGE_SIGNATURES:
        if (not path.startswith(("docs/", "assets/")) or len(raw) > 2 * 1024 * 1024
                or not raw.startswith(_IMAGE_SIGNATURES[suffix])):
            violations.append({"file": label, "rule": "invalid_document_image"})
            return
        # Inspect visible byte strings, without claiming to inspect pixels or compressed metadata.
        text = raw.decode("utf-8", errors="replace")
    else:
        try:
            text = raw.decode("utf-8-sig")
            if "\0" in text:
                raise ValueError
        except ValueError:
            violations.append({"file": label, "rule": "non_utf8_binary"})
            return
    _scan_text(label, text, terms, violations)


def _audit_history(repo: Path, terms: tuple[str, ...], require_noreply: bool,
                   violations: list[dict[str, str]]) -> int:
    if _git(repo, "rev-parse", "--is-shallow-repository").strip() != b"false":
        raise AuditError("incomplete_history")
    if require_noreply:
        email = _git(repo, "config", "--local", "--get", "user.email", optional=True).decode().strip()
        if email and not _is_allowed_noreply_email(email):
            violations.append({"file": ".git/config", "rule": "git_non_noreply_email"})
    log = _git(repo, "log", "--all", "-z", "--format=%H%x00%an%x00%ae%x00%cn%x00%ce%x00%B")
    if not log:
        raise AuditError("empty_history")
    fields = log.decode("utf-8").removesuffix("\0").split("\0")
    if len(fields) % 6:
        raise AuditError("invalid_history")
    seen: set[tuple[str, str]] = set()
    for i in range(0, len(fields), 6):
        commit, author, ae, committer, ce, message = fields[i:i+6]
        prefix = commit[:12] + ":"
        # Addresses in identity fields have their own optional policy.
        _scan_text(prefix + "message", message, terms, violations)
        identity = "\n".join((author, ae, committer, ce)).casefold()
        if any(t in identity for t in terms):
            violations.append({"file": prefix + "identity", "rule": "private_term"})
        if require_noreply:
            for role, email in (("author", ae), ("committer", ce)):
                if not _is_allowed_noreply_email(email):
                    violations.append({"file": prefix + role, "rule": "git_history_non_noreply_email"})

        entries = _git(repo, "ls-tree", "-rlz", commit).decode().split("\0")
        pending: list[tuple[str, str, str, int]] = []
        for entry in filter(None, entries):
            meta, path = entry.split("\t", 1)
            mode, kind, oid, size = meta.split()
            if (oid, path) in seen:
                continue
            seen.add((oid, path))
            label = prefix + _safe_label(path, terms, violations)
            if kind != "blob" or mode not in ("100644", "100755") or _artifact(path):
                violations.append({"file": label, "rule": "forbidden_history_entry"})
            elif int(size) > _MAX_FILE_BYTES:
                violations.append({"file": label, "rule": "oversized_file"})
            else:
                pending.append((path, label, oid, int(size)))
        for start in range(0, len(pending), 8):
            batch = pending[start:start+8]
            ids = "".join(oid + "\n" for _, _, oid, _ in batch)
            raw = _git(repo, "cat-file", "--batch", data=ids.encode("ascii"))
            pos = 0
            for path, label, oid, size in batch:
                header = f"{oid} blob {size}\n".encode("ascii")
                if not raw.startswith(header, pos):
                    raise AuditError("missing_history_blob")
                pos += len(header)
                if raw[pos+size:pos+size+1] != b"\n":
                    raise AuditError("truncated_history_blob")
                _scan_bytes(path, label, raw[pos:pos+size], terms, violations)
                pos += size + 1
    return len(fields) // 6


def audit_repository(
    root: Path,
    *,
    snapshot: bool = False,
    strict_maintainer: bool = False,
    terms_file: Path | None = None,
    require_noreply: bool = False,
    _after_lstat_hook: Callable[[str, Path], None] | None = None,
) -> dict[str, Any]:
    """Scan Git-visible files by default. Never load private policy from the project."""
    try:
        if not strict_maintainer and (terms_file is not None or require_noreply):
            raise AuditError("requires_maintainer_mode")
        report = _audit_tree(root, snapshot=snapshot, strict_maintainer=strict_maintainer,
                             terms_file=terms_file, require_noreply=require_noreply,
                             _after_lstat_hook=_after_lstat_hook)
    except (AuditError, OSError, ValueError) as exc:
        rule = str(exc) if isinstance(exc, AuditError) else "audit_read_error"
        report = {"ok": False, "scanned_files": 0, "violations": [{"file": ".", "rule": rule}]}
    # Low-level OS errors can contain an absolute path or a private setting.
    report["root"] = "."
    report.setdefault("history_commits", None)
    for item in report["violations"]:
        item.pop("detail", None)
    return report


def _audit_tree(
    root: Path,
    *,
    snapshot: bool,
    strict_maintainer: bool,
    terms_file: Path | None,
    require_noreply: bool,
    _after_lstat_hook: Callable[[str, Path], None] | None = None,
) -> dict[str, Any]:
    violations: list[dict[str, str]] = []
    try:
        root_st = os.lstat(root)
    except OSError as exc:
        return {"ok": False, "root": str(root), "scanned_files": 0, "violations": [{"file": ".", "rule": "stat_error", "detail": str(exc)}]}
    if _is_symlink_or_reparse_stat(root_st) or not stat.S_ISDIR(root_st.st_mode):
        return {
            "ok": False,
            "root": str(root),
            "scanned_files": 0,
            "violations": [{"file": ".", "rule": "forbidden_symlink", "detail": "Repository root must be a real directory, not a symlink or reparse point"}],
        }
    if _after_lstat_hook is not None:
        _after_lstat_hook("root", root)

    scanned = 0
    if os.name == "nt":
        try:
            root_k32, root_handle, repo, root_info = _win32_open_verified_handle(root, None, is_dir=True)
        except (OSError, ValueError) as exc:
            rule = "forbidden_symlink" if "reparse" in str(exc).lower() or "symlink" in str(exc).lower() else "containment_error"
            return {"ok": False, "root": str(root), "scanned_files": 0, "violations": [{"file": ".", "rule": rule, "detail": str(exc)}]}
        if root_st.st_ino and root_info.nFileIndexLow:
            opened_ino = (root_info.nFileIndexHigh << 32) | root_info.nFileIndexLow
            if opened_ino != root_st.st_ino:
                root_k32.CloseHandle(root_handle)
                return {
                    "ok": False, "root": str(root), "scanned_files": 0,
                    "violations": [{"file": ".", "rule": "containment_error", "detail": "Repository root identity changed before handle open"}],
                }
    else:
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            root_fd = os.open(str(root), dir_flags)
        except OSError as exc:
            rule = "forbidden_symlink" if getattr(exc, "errno", 0) in (40, 62) else "containment_error"
            return {"ok": False, "root": str(root), "scanned_files": 0, "violations": [{"file": ".", "rule": rule, "detail": str(exc)}]}
        try:
            fst = os.fstat(root_fd)
            if not stat.S_ISDIR(fst.st_mode) or fst.st_dev != root_st.st_dev or fst.st_ino != root_st.st_ino:
                os.close(root_fd)
                return {
                    "ok": False, "root": str(root), "scanned_files": 0,
                    "violations": [{"file": ".", "rule": "containment_error", "detail": "Repository root identity changed before handle open"}],
                }
            repo = root.resolve()
        except Exception:
            os.close(root_fd)
            raise

    visible: set[str] | None = None
    terms: tuple[str, ...] = ()
    history_commits = None

    def prepare() -> None:
        nonlocal visible, terms, history_commits
        git_entry = repo / ".git"
        try:
            st = os.lstat(git_entry)
        except FileNotFoundError:
            if strict_maintainer:
                raise AuditError("missing_history")
            return
        if _is_symlink_or_reparse_stat(st) or not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            raise AuditError("invalid_git_entry")
        if not snapshot:
            visible = set()
            names = _git(repo, "ls-files", "-z", "--cached", "--others", "--exclude-standard").decode()
            for name in filter(None, names.split("\0")):
                visible.add(name)
                visible.update(parent.as_posix() for parent in Path(name).parents)
        if strict_maintainer:
            terms = _private_terms(repo, terms_file)
            history_commits = _audit_history(repo, terms, require_noreply, violations)

    def inspect_file(p: Path, rel: str, st: os.stat_result, dir_fd: int | None = None) -> None:
        nonlocal scanned
        label = _safe_label(rel, terms, violations)
        if _artifact(rel) or st.st_size > _MAX_FILE_BYTES:
            rule = "oversized_file" if st.st_size > _MAX_FILE_BYTES else "forbidden_artifact"
            violations.append({"file": label, "rule": rule})
            return
        if _after_lstat_hook is not None:
            _after_lstat_hook("file", p)
        scanned += 1
        try:
            raw = _safe_read_contained_file(p, repo, st, dir_fd=dir_fd)
        except (OSError, ValueError):
            violations.append({"file": label, "rule": "containment_error"})
            return
        _scan_bytes(rel, label, raw, terms, violations)

    def _audit_dir_windows(cur_dir: Path, rel_parts: tuple[str, ...], *, preopened: tuple[Any, int, Path] | None = None) -> None:
        nonlocal scanned
        rel_dir = "/".join(rel_parts) or "."
        if preopened is not None:
            k32, dhandle, final_dir = preopened
        else:
            try:
                k32, dhandle, final_dir, _ = _win32_open_verified_handle(cur_dir, repo, is_dir=True)
            except (OSError, ValueError) as exc:
                rule = "forbidden_symlink" if "reparse" in str(exc).lower() or "symlink" in str(exc).lower() else "containment_error"
                violations.append({"file": rel_dir, "rule": rule, "detail": str(exc)})
                return
        subdirs: list[tuple[Path, tuple[str, ...]]] = []
        try:
            try:
                with os.scandir(final_dir) as it:
                    entries = sorted(it, key=lambda e: e.name)
            except OSError as exc:
                violations.append({"file": rel_dir, "rule": "traversal_error", "detail": str(exc)})
                return
            for entry in entries:
                name = entry.name
                parts = (*rel_parts, name)
                rel_posix = "/".join(parts)
                if parts == (".git",) or (visible is not None and rel_posix not in visible):
                    continue
                p = final_dir / name
                try:
                    st = os.lstat(p)
                except OSError as exc:
                    violations.append({"file": rel_posix, "rule": "stat_error", "detail": str(exc)})
                    continue
                if _is_symlink_or_reparse_stat(st):
                    violations.append({
                        "file": rel_posix,
                        "rule": "forbidden_symlink",
                        "detail": "Symlink or directory reparse point forbidden in public repository",
                    })
                    continue
                if stat.S_ISDIR(st.st_mode):
                    if name.casefold() in FORBIDDEN_DIR_NAMES or name.casefold().endswith(".egg-info"):
                        violations.append({"file": rel_posix, "rule": "forbidden_directory", "detail": name})
                    else:
                        if _after_lstat_hook is not None:
                            _after_lstat_hook("dir", p)
                        subdirs.append((p, parts))
                    continue
                if not stat.S_ISREG(st.st_mode):
                    violations.append({"file": rel_posix, "rule": "forbidden_special_file", "detail": name})
                    continue
                inspect_file(p, rel_posix, st)
        finally:
            if preopened is None:
                k32.CloseHandle(dhandle)
        for sub_path, sub_parts in subdirs:
            _audit_dir_windows(sub_path, sub_parts)

    def _audit_dir_posix(cur_dir: Path, rel_parts: tuple[str, ...], parent_fd: int | None, open_name: str, *, preopened_fd: int | None = None) -> None:
        nonlocal scanned
        rel_dir = "/".join(rel_parts) or "."
        if preopened_fd is not None:
            dir_fd = preopened_fd
        else:
            dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
            try:
                dir_fd = os.open(open_name, dir_flags, dir_fd=parent_fd) if parent_fd is not None else os.open(str(cur_dir), dir_flags)
            except OSError as exc:
                rule = "forbidden_symlink" if getattr(exc, "errno", 0) in (40, 62) else "containment_error"
                violations.append({"file": rel_dir, "rule": rule, "detail": str(exc)})
                return
        try:
            with os.scandir(dir_fd) as it:
                names = sorted(e.name for e in it)
            for name in names:
                parts = (*rel_parts, name)
                rel_posix = "/".join(parts)
                if parts == (".git",) or (visible is not None and rel_posix not in visible):
                    continue
                p = cur_dir / name
                try:
                    st = os.lstat(name, dir_fd=dir_fd)
                except OSError as exc:
                    violations.append({"file": rel_posix, "rule": "stat_error", "detail": str(exc)})
                    continue
                if _is_symlink_or_reparse_stat(st):
                    violations.append({
                        "file": rel_posix,
                        "rule": "forbidden_symlink",
                        "detail": "Symlink or directory reparse point forbidden in public repository",
                    })
                    continue
                if stat.S_ISDIR(st.st_mode):
                    if name.casefold() in FORBIDDEN_DIR_NAMES or name.casefold().endswith(".egg-info"):
                        violations.append({"file": rel_posix, "rule": "forbidden_directory", "detail": name})
                    else:
                        if _after_lstat_hook is not None:
                            _after_lstat_hook("dir", p)
                        _audit_dir_posix(p, parts, dir_fd, name)
                    continue
                if not stat.S_ISREG(st.st_mode):
                    violations.append({"file": rel_posix, "rule": "forbidden_special_file", "detail": name})
                    continue
                inspect_file(p, rel_posix, st, dir_fd)
        finally:
            if preopened_fd is None:
                os.close(dir_fd)

    if os.name == "nt":
        try:
            prepare()
            _audit_dir_windows(repo, (), preopened=(root_k32, root_handle, repo))
        finally:
            root_k32.CloseHandle(root_handle)
    else:
        try:
            prepare()
            _audit_dir_posix(repo, (), None, str(repo), preopened_fd=root_fd)
        finally:
            os.close(root_fd)

    # Traversal failures can also contain sensitive names, even for unreadable directories.
    for item in violations:
        item["file"] = _safe_label(item["file"], terms, [])
    return {"ok": not violations, "scanned_files": scanned, "violations": violations,
            "history_commits": history_commits}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit DualGate repository for personal, secret, or domain leaks.")
    parser.add_argument("--root", default=".", help="Repository root directory to audit")
    parser.add_argument("--snapshot", action="store_true", help="Inspect ignored files too, including build products")
    parser.add_argument("--strict-maintainer", action="store_true", help="Require private terms and complete Git history")
    parser.add_argument("--terms-file", type=Path, help="External UTF-8 file, one private literal per line")
    parser.add_argument("--require-noreply", action="store_true", help="Require GitHub privacy addresses in strict mode")
    args = parser.parse_args(argv)
    report = audit_repository(Path(args.root), snapshot=args.snapshot, strict_maintainer=args.strict_maintainer,
                              terms_file=args.terms_file, require_noreply=args.require_noreply)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
