"""Standalone security, filesystem-root handle-anchored I/O, secret firewall, and 6-field outbound policy."""
from __future__ import annotations

import contextlib
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
from typing import Any, Callable, Iterable, Iterator

from .i18n import LEVEL1_UPGRADE_KEYWORDS_RE

_Hk = Callable[..., None] | None

MAX_OUTBOUND_DEPTH = 12
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
INVALID_USER_SOURCE_PREFIXES = ("inferred", "auto", "write_scope", "directory", "default", "legacy")
REQUIRED_OUTBOUND_AUTH_FIELDS = ("recipient", "purpose", "scope", "fields", "stage_version", "user_source")
STAGE_OUTBOUND_PURPOSES = {"plan": "independent_plan_review", "final": "independent_final_review"}
DEFAULT_FORBIDDEN_WRITE_PREFIXES = ("secrets/", "credentials/")
DEFAULT_SENSITIVE_OUTBOUND_PREFIXES = ("data/raw/", "internal/")
DEFAULT_PROTECTED_LEVEL2_PREFIXES = ("src/", "tests/", ".agents/", ".claude/")
BINARY_OR_RAW_EXTS = (".pem", ".p12", ".key", ".pfx", ".7z", ".zip", ".rar", ".mat", ".wdf", ".bin", ".pdf")

_CORE_SECRET_RE = re.compile(
    "(?i)" + "|".join((
        "/Users/", "/home/",
        r"(?<![A-Za-z0-9_])[a-z]:(?:/|\\\\|\\(?![nrt\"\\]))",
        r"(?:api[_-]?key|password|access_token|secret[_-]?key|auth[_-]?token)(?:\\?[\"'])?\s*[:=]",
        r"(?:authorization(?:\\?[\"'])?\s*[:=]\s*(?:\\?[\"'])?bearer\s+[^\s\"'\\]{4,}|\bbearer\s*[:=]|\bbearer\s+(?:(?=[A-Za-z0-9._~+/=-]*[0-9._~+/=-])[A-Za-z0-9._~+/=-]{8,}|[A-Za-z0-9]{20,}))",
        r"sk-[\w-]{16,}", r"-----BEGIN [A-Z ]*PRIVATE KEY",
        r"(?:gh[pousr]_|github_pat_|glpat-|xox[baprs]-|hf_|npm_)[\w-]{16,}|(?:AKIA|ASIA)[A-Z0-9]{16}",
        r"https?://[^/\s]+@|[?&](?:token|key|signature|sig|access_token|api_key)=[^\s&#]+",
        r"https?://(?:localhost|[\w.-]+\.(?:internal|local|lan|corp)|(?:10|127)\.\d+\.\d+\.\d+|"
        r"192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|\[(?:::1|f[cd][a-f\d:]+|fe80:[a-f\d:]+)\])(?=[:/?#\s]|$|[\"'])",
        r"(?:(?<![\\A-Za-z0-9_.+-])|(?<=\\[nrt]))[A-Za-z0-9][\w.+-]*@[\w.-]+\.[A-Za-z]{2,}",
    ))
)
_BUILTIN_SECRET_RE = _CORE_SECRET_RE
_STRICT_URL_RE = re.compile(r"(?i)https?://")
_STRICT_PDF_MANUALS_RE = re.compile(r"(?i)(?:\bmanuals\b|\.pdf\b)")
FORBIDDEN_OUTBOUND_KEYS = frozenset("raw_baseline full_baseline_text raw_logs stdout stderr old_snapshots audit_log sessions leases host_env credentials".split())
ALLOWED_OUTBOUND_FIELDS: dict[str, frozenset[str]] = {
    "plan": frozenset("protocol_version phase task_id logical_task_id task_type level goal scope non_goals risk_flags acceptance_criteria plan_markdown plan_binding_sha256 domain_context previous_review open_blocking_issues budget_context response_to_previous".split()),
    "final": frozenset("protocol_version phase task_id logical_task_id task_type level goal approved_plan_sha256 approved_plan_markdown frozen_contract acceptance_criteria actual_modified_scope approved_deliverable_or_diff execution_report test_results unverified_items previous_review open_blocking_issues response_to_previous deliverable_version_fingerprint domain_context shard_info global_architecture_map".split()),
}
_ISSUE = frozenset("id stage round priority severity requirement_ref evidence impact suggestion required_check".split())
_AC = frozenset("id description verification required command owner evidence checks scope".split())
NESTED_OUTBOUND_ALLOWLISTS: dict[str, frozenset[str]] = {
    "acceptance_criteria[]": _AC, "frozen_contract.frozen_acceptance_criteria[]": _AC, "domain_context": frozenset("adapter checklist".split()),
    "previous_review": frozenset("verdict summary missing_evidence required_checks blockers findings confirmed_p0".split()),
    "previous_review.blockers[]": _ISSUE, "previous_review.findings[]": _ISSUE, "open_blocking_issues[]": _ISSUE,
    "previous_review.confirmed_p0[]": frozenset("id stage version_sha256 evidence".split()),
    "budget_context": frozenset("projected_final_chars projected_final_tokens sweet_spot_tokens estimated_shards final_bundle_mode cumulative_review_count".split()),
    "frozen_contract": frozenset("frozen_at task_id logical_task_id original_objective approved_plan_sha256 frozen_write_scope frozen_non_goals confirmed_risk_boundaries frozen_acceptance_criteria baseline_manifest_sha256 contract_sha256".split()),
    "test_results": frozenset("mode status validated_at validated_sha256 plan_binding_sha256 total_test_cases mandatory_check_names skipped_mandatory_checks tiers checks summary snapshot".split()),
    "test_results.checks[]": frozenset("name tier cmd command is_mandatory returncode status test_count duration_s output_tail summary detail runner_verified passed_test_ids passed_test_files skipped_count executed_cases".split()),
    "shard_info": frozenset("shard_index total_shards shard_id shard_files full_task_scope shard_tokens_est".split()),
    "global_architecture_map": frozenset("total_files bundle_basis file_manifest module_interfaces".split()),
    "global_architecture_map.file_manifest[]": frozenset("path status sha256_16 lines tokens_est shard_id".split()),
    "global_architecture_map.module_interfaces[]": frozenset("path symbols".split()),
}
DYNAMIC_MAP_PATHS = frozenset({"test_results.tiers"})
_POSIX_OS_LINKS = frozenset({"/var", "/tmp", "/etc"})
_REPARSE_ATTR = 0x400


class SecurityViolationError(ValueError):
    """Raised on confidentiality, path-isolation, or authorization violations."""


def require(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(msg)


def sha256_text(text: str) -> str: return hashlib.sha256(text.encode("utf-8")).hexdigest()
def canonical_json(obj: object) -> str: return json.dumps(obj, ensure_ascii=False, sort_keys=True)
def _norm_eq(a: Path, b: Path) -> bool: return os.path.normcase(str(a)) == os.path.normcase(str(b))
def _emit_hook(hook: _Hk, stage: str, **info: Any) -> None:
    if hook is not None:
        hook(stage, info)


def normalize_rel_path(raw: str) -> str:
    if not isinstance(raw, str) or "\x00" in raw:
        raise SecurityViolationError(f"Invalid path: {raw!r}")
    s = raw.strip().replace("\\", "/")
    if not s or s.startswith("/") or re.match(r"^[A-Za-z]:", s):
        raise SecurityViolationError(f"Absolute/empty path forbidden: {raw}")
    while s.startswith("./"):
        s = s[2:]
    parts = [p for p in s.split("/") if p not in ("", ".")]
    if not parts or ".." in parts:
        raise SecurityViolationError(f"Traversal forbidden: {raw}")
    norm = "/".join(parts)
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm) or any(":" in p for p in parts):
        raise SecurityViolationError(f"Absolute/drive-qualified path forbidden: {raw}")
    return norm


def _seg_ok(name: str, label: str = "segment") -> str:
    if not isinstance(name, str) or not name or name in (".", "..") or any(c in name for c in ("/", "\\", ":", "\x00")):
        raise SecurityViolationError(f"Invalid {label}: {name!r}")
    return name


def is_symlink_or_reparse_stat(st: os.stat_result) -> bool:
    return bool(stat.S_ISLNK(st.st_mode) or (getattr(st, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", _REPARSE_ATTR)))


def is_symlink_or_reparse(path: Path) -> bool:
    try:
        return is_symlink_or_reparse_stat(os.lstat(path))
    except OSError:
        return False


def _within(child: Path, parent: Path) -> bool:
    try:
        Path(os.path.normcase(str(child))).relative_to(Path(os.path.normcase(str(parent))))
        return True
    except ValueError:
        return False


def _no_symlink_chain(path: Path) -> None:
    cur = path
    while cur != cur.parent:
        if os.name != "nt" and str(cur) in _POSIX_OS_LINKS:
            break
        if is_symlink_or_reparse(cur):
            raise SecurityViolationError(f"Symlink/reparse refused: {cur}")
        cur = cur.parent


# ---- Windows NT handle-anchored kernel primitives (stdlib ctypes) ----
_NT_DIR_READ_ACCESS, _NT_DIR_LIST_ACCESS, _NT_DIR_WRITE_ACCESS = 0x001000A0, 0x001000A1, 0x001001E6
_NT_DIR_PIN_SHARE, _NT_SHARE_ALL = 0x3, 0x7  # _NT_DIR_PIN_SHARE omits FILE_SHARE_DELETE
_NT_FILE_OPEN, _NT_FILE_CREATE, _NT_FILE_OPEN_IF = 1, 2, 3
_NT_OPT_DIR_REPARSE, _NT_OPT_FILE_REPARSE, _NT_OPT_OPEN_REPARSE = 0x00200021, 0x00200060, 0x00200020
_NT_NOT_FOUND = (0xC0000034, 0xC000003A)
_NT_STATUS_COLLISION, _NT_STATUS_NO_MORE = 0xC0000035, 0x80000006
_NT_ATTR_DIR, _NT_ATTR_NORMAL, _NT_ATTR_REPARSE = 0x10, 0x80, 0x400

if os.name == "nt":
    from ctypes import POINTER, c_longlong, c_size_t, c_uint32, c_void_p, wintypes

    _ntdll, _k32, _adv = ctypes.WinDLL("ntdll"), ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("advapi32", use_last_error=True)
    _NT_INVALID_HANDLE, _OWNER_SID_CACHE = wintypes.HANDLE(-1).value, ""
    _H, _DW, _UL, _VP, _B, _P, _LW = wintypes.HANDLE, wintypes.DWORD, wintypes.ULONG, c_void_p, wintypes.BOOL, POINTER, wintypes.LPWSTR

    class _UNICODE_STRING(ctypes.Structure):
        _fields_ = [("Length", wintypes.USHORT), ("MaximumLength", wintypes.USHORT), ("Buffer", _LW)]

    class _OBJECT_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Length", _UL), ("RootDirectory", _H), ("ObjectName", _P(_UNICODE_STRING)), ("Attributes", _UL), ("SecurityDescriptor", _VP), ("SecurityQualityOfService", _VP)]

    class _IO_STATUS_BLOCK(ctypes.Structure):
        _fields_ = [("Status", _VP), ("Information", c_size_t)]

    class _BY_HANDLE_FILE_INFO(ctypes.Structure):
        _fields_ = [("dwFileAttributes", _DW), ("_t", wintypes.FILETIME * 3), ("dwVolumeSerialNumber", _DW), ("nFileSizeHigh", _DW), ("nFileSizeLow", _DW), ("nNumberOfLinks", _DW), ("nFileIndexHigh", _DW), ("nFileIndexLow", _DW)]

    class _ACL_SIZE_INFORMATION(ctypes.Structure):
        _fields_ = [("AceCount", _DW), ("AclBytesInUse", _DW), ("AclBytesFree", _DW)]

    class _ACE_HEADER(ctypes.Structure):
        _fields_ = [("AceType", ctypes.c_ubyte), ("AceFlags", ctypes.c_ubyte), ("AceSize", wintypes.USHORT)]

    for _fn, _at, _rt in (
        (_ntdll.NtCreateFile, [_P(_H), _DW, _P(_OBJECT_ATTRIBUTES), _P(_IO_STATUS_BLOCK), _P(c_longlong), _UL, _UL, _UL, _UL, _VP, _UL], c_uint32),
        (_ntdll.NtSetInformationFile, [_H, _P(_IO_STATUS_BLOCK), _VP, _UL, _UL], c_uint32),
        (_ntdll.NtQueryDirectoryFile, [_H, _H, _VP, _VP, _P(_IO_STATUS_BLOCK), _VP, _UL, _UL, wintypes.BOOLEAN, _P(_UNICODE_STRING), wintypes.BOOLEAN], c_uint32),
        (_k32.CreateFileW, [wintypes.LPCWSTR, _DW, _DW, _VP, _DW, _DW, _H], _H),
        (_k32.GetFileInformationByHandle, [_H, _P(_BY_HANDLE_FILE_INFO)], _B),
        (_k32.GetFinalPathNameByHandleW, [_H, _LW, _DW, _DW], _DW),
        (_k32.WriteFile, [_H, _VP, _DW, _P(_DW), _VP], _B), (_k32.ReadFile, [_H, _VP, _DW, _P(_DW), _VP], _B),
        (_k32.FlushFileBuffers, [_H], _B), (_k32.CloseHandle, [_H], _B), (_k32.GetCurrentProcess, [], _H), (_k32.LocalFree, [_VP], _VP),
        (_adv.OpenProcessToken, [_H, _DW, _P(_H)], _B), (_adv.GetTokenInformation, [_H, _DW, _VP, _DW, _P(_DW)], _B),
        (_adv.ConvertSidToStringSidW, [_VP, _P(_LW)], _B),
        (_adv.ConvertStringSidToSidW, [wintypes.LPCWSTR, _P(_VP)], _B),
        (_adv.ConvertStringSecurityDescriptorToSecurityDescriptorW, [wintypes.LPCWSTR, _DW, _P(_VP), _P(_UL)], _B),
        (_adv.GetSecurityInfo, [_H, _DW, _DW, _P(_VP), _P(_VP), _P(_VP), _P(_VP), _P(_VP)], _DW),
        (_adv.GetAclInformation, [_VP, _VP, _DW, _DW], _B),
        (_adv.GetAce, [_VP, _DW, _P(_VP)], _B),
        (_adv.IsValidSid, [_VP], _B),
        (_adv.EqualSid, [_VP, _VP], _B),
        (_adv.ConvertSecurityDescriptorToStringSecurityDescriptorW, [_VP, _DW, _DW, _P(_LW), _P(_UL)], _B),
    ):
        _fn.argtypes, _fn.restype = _at, _rt

    def _nt_close(h: int) -> None:
        if h and h != _NT_INVALID_HANDLE:
            _k32.CloseHandle(h)

    def _nt_close_all(hs: list[int]) -> None:
        for h in reversed(hs):
            _nt_close(h)

    def _nt_owner_sid() -> str:
        global _OWNER_SID_CACHE
        if _OWNER_SID_CACHE: return _OWNER_SID_CACHE
        tok = _H()
        if not _adv.OpenProcessToken(_k32.GetCurrentProcess(), 8, ctypes.byref(tok)): raise SecurityViolationError("OpenProcessToken failed")
        try:
            need = _DW(0); _adv.GetTokenInformation(tok, 1, None, 0, ctypes.byref(need))
            buf = ctypes.create_string_buffer(max(64, int(need.value)))
            if not _adv.GetTokenInformation(tok, 1, buf, len(buf), ctypes.byref(need)): raise SecurityViolationError("GetTokenInformation failed")
            sp = _LW()
            if not _adv.ConvertSidToStringSidW(ctypes.cast(buf, _P(_VP))[0], ctypes.byref(sp)): raise SecurityViolationError("ConvertSidToStringSidW failed")
            try: _OWNER_SID_CACHE = str(sp.value)
            finally: _k32.LocalFree(sp)
        finally: _k32.CloseHandle(tok)
        return _OWNER_SID_CACHE

    @contextlib.contextmanager
    def _nt_private_sd(mode: int) -> Iterator[c_void_p | None]:
        if mode & 0o077: yield None; return
        # The token's default owner can be a group. Set the same user we verify on the handle.
        owner = _nt_owner_sid()
        sd_ptr = _VP()
        if not _adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(f"O:{owner}D:P(A;;FA;;;{owner})", 1, ctypes.byref(sd_ptr), None):
            raise SecurityViolationError("Owner SD build failed")
        try: yield sd_ptr
        finally: _k32.LocalFree(sd_ptr)

    def _nt_handle_dacl_sddl(handle: int) -> tuple[str, str]:
        out_sd = _VP()
        if _adv.GetSecurityInfo(handle, 1, 5, None, None, None, None, ctypes.byref(out_sd)) != 0: raise SecurityViolationError("GetSecurityInfo failed")
        try:
            res = []
            for flag in (1, 4):
                sp = _LW()
                if not _adv.ConvertSecurityDescriptorToStringSecurityDescriptorW(out_sd, 1, flag, ctypes.byref(sp), None): raise SecurityViolationError("SDDL format failed")
                try: res.append(str(sp.value))
                finally: _k32.LocalFree(sp)
            return res[0], res[1]
        finally: _k32.LocalFree(out_sd)

    def _nt_verify_private_dacl(handle: int) -> None:
        """Inspect structured Win32 owner SID and DACL ACE entries directly (rejecting callback/non-owner grants)."""
        owner_str = _nt_owner_sid()
        expected_sid = _VP()
        if not _adv.ConvertStringSidToSidW(owner_str, ctypes.byref(expected_sid)):
            raise SecurityViolationError("ConvertStringSidToSidW failed")
        out_sd, owner_sid, dacl_ptr = _VP(), _VP(), _VP()
        try:
            if _adv.GetSecurityInfo(handle, 1, 5, ctypes.byref(owner_sid), None, ctypes.byref(dacl_ptr), None, ctypes.byref(out_sd)) != 0:
                raise SecurityViolationError("GetSecurityInfo failed")
            try:
                if not owner_sid.value or not _adv.IsValidSid(owner_sid) or not _adv.EqualSid(owner_sid, expected_sid):
                    raise SecurityViolationError("Private file owner SID mismatch")
                if not dacl_ptr.value:
                    raise SecurityViolationError("NULL DACL grants universal access")
                acl_info = _ACL_SIZE_INFORMATION()
                if not _adv.GetAclInformation(dacl_ptr, ctypes.byref(acl_info), ctypes.sizeof(acl_info), 2):
                    raise SecurityViolationError("GetAclInformation failed")
                ace_count = int(acl_info.AceCount)
                if ace_count <= 0:
                    raise SecurityViolationError("Private DACL has no ACE entries")
                owner_allow_count = 0
                for idx in range(ace_count):
                    ace_ptr = _VP()
                    if not _adv.GetAce(dacl_ptr, idx, ctypes.byref(ace_ptr)) or not ace_ptr.value:
                        raise SecurityViolationError(f"GetAce failed at index {idx}")
                    hdr = _ACE_HEADER.from_address(int(ace_ptr.value))
                    ace_type, ace_size = int(hdr.AceType), int(hdr.AceSize)
                    if ace_type == 0:  # ACCESS_ALLOWED_ACE_TYPE
                        if ace_size < 16:
                            raise SecurityViolationError(f"Malformed allow ACE at index {idx}")
                        sid_ptr = c_void_p(int(ace_ptr.value) + 8)
                        if not _adv.IsValidSid(sid_ptr) or not _adv.EqualSid(sid_ptr, expected_sid):
                            raise SecurityViolationError(f"Non-owner allow ACE at index {idx}")
                        owner_allow_count += 1
                    elif ace_type == 1:  # ACCESS_DENIED_ACE_TYPE (non-callback deny)
                        continue
                    else:
                        raise SecurityViolationError(f"Unsupported or callback ACE type {ace_type} at index {idx}")
                if owner_allow_count < 1:
                    raise SecurityViolationError("Private DACL missing owner allow ACE")
            finally:
                if out_sd.value:
                    _k32.LocalFree(out_sd)
        finally:
            if expected_sid.value:
                _k32.LocalFree(expected_sid)

    def _nt_query_info(handle: int) -> tuple[int, tuple[int, int]]:
        info = _BY_HANDLE_FILE_INFO()
        if not _k32.GetFileInformationByHandle(handle, ctypes.byref(info)): raise SecurityViolationError("GetFileInformationByHandle failed")
        return int(info.dwFileAttributes), (int(info.dwVolumeSerialNumber), (int(info.nFileIndexHigh) << 32) | int(info.nFileIndexLow))

    def _nt_query_nlinks(handle: int) -> int:
        info = _BY_HANDLE_FILE_INFO()
        if not _k32.GetFileInformationByHandle(handle, ctypes.byref(info)): raise SecurityViolationError("GetFileInformationByHandle failed")
        return int(info.nNumberOfLinks)

    def _nt_final_path(handle: int) -> Path:
        cap = 512
        for _ in range(4):
            buf = ctypes.create_unicode_buffer(cap)
            if (n := _k32.GetFinalPathNameByHandleW(handle, buf, cap, 0)) == 0: raise SecurityViolationError("GetFinalPathNameByHandleW failed")
            if n < cap:
                raw = buf.value
                return Path("\\\\" + raw[8:] if raw.startswith("\\\\?\\UNC\\") else (raw[4:] if raw.startswith("\\\\?\\") else raw))
            cap = int(n) + 16
        raise SecurityViolationError("Final path too long")

    def _nt_verify_handle(h: int, *, expect_dir: bool, expected_path: Path | None = None, expected_id: tuple[int, int] | None = None) -> tuple[Path, tuple[int, int]]:
        attrs, fid = _nt_query_info(h)
        if (attrs & _NT_ATTR_REPARSE) or bool(attrs & _NT_ATTR_DIR) != expect_dir: raise SecurityViolationError("Reparse/type mismatch")
        fp = _nt_final_path(h)
        if (expected_path is not None and not _norm_eq(fp, expected_path)) or (expected_id is not None and fid != expected_id):
            raise SecurityViolationError(f"Handle path/id mismatch: {fp}")
        return fp, fid

    def _nt_open_rel(parent_h: int, name: str, access: int, share: int, disp: int, opts: int, *, sd: c_void_p | None = None) -> tuple[int, int]:
        seg = _seg_ok(name)
        utf16_bytes = seg.encode("utf-16-le")
        byte_len = len(utf16_bytes)
        if byte_len == 0 or byte_len + 2 > 0xFFFE:
            raise SecurityViolationError(f"Segment UTF-16 byte length out of range: {name!r}")
        nb = ctypes.create_string_buffer(utf16_bytes + b"\x00\x00")
        us = _UNICODE_STRING(byte_len, byte_len + 2, ctypes.cast(nb, _LW))
        oa, iosb, out_h = _OBJECT_ATTRIBUTES(ctypes.sizeof(_OBJECT_ATTRIBUTES), parent_h, ctypes.pointer(us), 0x40, sd, None), _IO_STATUS_BLOCK(), _H()
        return int(_ntdll.NtCreateFile(ctypes.byref(out_h), access, ctypes.byref(oa), ctypes.byref(iosb), None, _NT_ATTR_NORMAL, share, disp, opts, None, 0)), int(out_h.value or 0)

    def _nt_open_root_chain(abs_root: Path, *, leaf_acc: int = _NT_DIR_READ_ACCESS, expected_id: tuple[int, int] | None = None) -> tuple[list[int], Path, tuple[int, int]]:
        drive, segs, handles = Path(abs_root.anchor), list(abs_root.parts[1:]), []
        try:
            dh = int(_k32.CreateFileW(str(drive), leaf_acc if not segs else _NT_DIR_READ_ACCESS, _NT_DIR_PIN_SHARE, None, 3, 0x02200000, None) or 0)
            if not dh or dh == _NT_INVALID_HANDLE: raise SecurityViolationError(f"Volume root pin failed: {drive}")
            handles.append(dh)
            prev_p, fid = _nt_verify_handle(dh, expect_dir=True, expected_path=drive, expected_id=(expected_id if not segs else None))
            for i, seg in enumerate(segs):
                end = i == len(segs) - 1
                st, ch = _nt_open_rel(handles[-1], seg, leaf_acc if end else _NT_DIR_READ_ACCESS, _NT_DIR_PIN_SHARE, _NT_FILE_OPEN, _NT_OPT_DIR_REPARSE)
                if st != 0: raise SecurityViolationError(f"NT walk refused {seg!r} (0x{st:08x})")
                handles.append(ch)
                cur_p, fid = _nt_verify_handle(ch, expect_dir=True, expected_id=(expected_id if end else None))
                if not _norm_eq(cur_p.parent, prev_p) or ("~" not in seg and os.path.normcase(cur_p.name) != os.path.normcase(seg)):
                    raise SecurityViolationError(f"Root drifted at {seg!r}: {cur_p}")
                prev_p = cur_p
            return handles, prev_p, fid
        except BaseException:
            _nt_close_all(handles); raise

    def _nt_listdir_handle(dir_h: int) -> list[str]:
        qbuf, iosb, names, restart = ctypes.create_string_buffer(16384), _IO_STATUS_BLOCK(), [], 1
        while True:
            st = int(_ntdll.NtQueryDirectoryFile(dir_h, None, None, None, ctypes.byref(iosb), qbuf, len(qbuf), 12, 0, None, restart))
            restart = 0
            if st == _NT_STATUS_NO_MORE: return sorted(names)
            if st != 0: raise SecurityViolationError(f"NtQueryDirectoryFile failed (0x{st:08x})")
            off = 0
            while True:
                nxt, nlen = c_uint32.from_buffer(qbuf, off).value, c_uint32.from_buffer(qbuf, off + 8).value
                if (nm := qbuf.raw[off + 12 : off + 12 + nlen].decode("utf-16-le")) not in (".", ".."): names.append(nm)
                if nxt == 0: break
                off += nxt

    def _nt_write_all(h: int, data: bytes) -> None:
        view, total = memoryview(data), 0
        while total < len(data):
            chunk, w = bytes(view[total : total + 65536]), _DW(0)
            if not _k32.WriteFile(h, chunk, len(chunk), ctypes.byref(w), None): raise OSError(f"WriteFile ({ctypes.get_last_error()})")
            total += int(w.value)
        if not _k32.FlushFileBuffers(h): raise OSError(f"FlushFileBuffers ({ctypes.get_last_error()})")

    def _nt_read_all(h: int) -> bytes:
        chunks, buf = [], ctypes.create_string_buffer(65536)
        while True:
            got = _DW(0)
            if not _k32.ReadFile(h, buf, 65536, ctypes.byref(got), None):
                if (err := ctypes.get_last_error()) == 109: break
                raise OSError(f"ReadFile ({err})")
            if got.value == 0: break
            chunks.append(buf.raw[: int(got.value)])
        return b"".join(chunks)

    def _nt_rename_in_dir(h: int, new_leaf: str) -> None:
        dest = _seg_ok(new_leaf, "leaf")
        utf16_bytes = dest.encode("utf-16-le")
        byte_len = len(utf16_bytes)
        if byte_len == 0 or byte_len > 0xFFFF:
            raise SecurityViolationError(f"Rename target UTF-16 byte length out of range: {new_leaf!r}")
        n_units = byte_len // 2
        class _FRI(ctypes.Structure):
            _fields_ = [("ReplaceIfExists", wintypes.BOOLEAN), ("RootDirectory", _H), ("FileNameLength", _UL), ("FileName", ctypes.c_uint16 * n_units)]
        ri = _FRI()
        ri.ReplaceIfExists = 1
        ri.RootDirectory = None
        ri.FileNameLength = byte_len
        ctypes.memmove(ctypes.addressof(ri.FileName), utf16_bytes, byte_len)
        iosb = _IO_STATUS_BLOCK()
        if (st := int(_ntdll.NtSetInformationFile(h, ctypes.byref(iosb), ctypes.byref(ri), ctypes.sizeof(ri), 10))) != 0:
            raise SecurityViolationError(f"Handle rename failed (0x{st:08x})")

    def _nt_delete_on_close(h: int) -> None:
        disp, iosb = wintypes.BOOLEAN(1), _IO_STATUS_BLOCK()
        _ntdll.NtSetInformationFile(h, ctypes.byref(iosb), ctypes.byref(disp), ctypes.sizeof(disp), 13)

    def _nt_probe_leaf_safe(ph: int, leaf: str) -> None:
        st, h = _nt_open_rel(ph, leaf, 0x00100080, _NT_SHARE_ALL, _NT_FILE_OPEN, _NT_OPT_OPEN_REPARSE)
        if st in _NT_NOT_FOUND: return
        if st != 0: raise SecurityViolationError(f"Leaf probe refused: {leaf!r}")
        try:
            attrs, _ = _nt_query_info(h)
            if (attrs & _NT_ATTR_REPARSE) or (attrs & _NT_ATTR_DIR): raise SecurityViolationError(f"Unsafe leaf: {leaf!r}")
        finally:
            _nt_close(h)

    def _nt_walk_root_nofollow(raw_root: Path | str, expected_real_root: str = "", *, _hook: _Hk = None) -> tuple[Path, tuple[int, int]]:
        raw = Path(raw_root)
        if "\x00" in str(raw) or ".." in raw.parts:
            raise SecurityViolationError(f"Traversal forbidden: {raw_root}")
        abs_raw = Path(os.path.abspath(str(raw)))
        _no_symlink_chain(abs_raw)
        _emit_hook(_hook, "after_no_symlink_chain", root=abs_raw)
        handles, final_p, fid = _nt_open_root_chain(abs_raw)
        _nt_close_all(handles)
        if expected_real_root and not _norm_eq(final_p, Path(os.path.abspath(str(expected_real_root)))):
            raise SecurityViolationError(f"Root drifted: {final_p}")
        return final_p, fid

    def _nt_split_target(target: Path | str, trusted_root: Path | str | None, *, _hook: _Hk = None) -> tuple[Path, tuple[int, int], list[str], str]:
        tp = Path(target)
        if "\x00" in str(tp) or ".." in tp.parts:
            raise SecurityViolationError(f"Traversal forbidden: {target}")
        abs_t = Path(os.path.abspath(str(tp)))
        leaf = _seg_ok(abs_t.name, "leaf")
        if trusted_root is not None:
            raw_r = Path(os.path.abspath(str(trusted_root)))
            exp_r, exp_id = _nt_walk_root_nofollow(raw_r, _hook=_hook)
            base = exp_r if (_within(abs_t, exp_r) and not _norm_eq(abs_t, exp_r)) else (raw_r if ("~" in str(raw_r) and _within(abs_t, raw_r) and not _norm_eq(abs_t, raw_r)) else None)
            if base is None:
                raise SecurityViolationError(f"Outside root: {target}")
            rel = list(abs_t.parts[len(base.parts):])
            return exp_r, exp_id, rel[:-1], _seg_ok(rel[-1], "leaf")
        anc, tail = abs_t.parent, []
        while anc != anc.parent and not anc.exists():
            tail.append(_seg_ok(anc.name))
            anc = anc.parent
        exp_r, exp_id = _nt_walk_root_nofollow(anc, _hook=_hook)
        return exp_r, exp_id, list(reversed(tail)), leaf

    @contextlib.contextmanager
    def _nt_pinned_parent(
        target: Path | str, *, trusted_root: Path | str | None = None, create_dirs: bool = False, write_parent: bool = False,
        list_parent: bool = False, _hook: _Hk = None,
    ) -> Iterator[tuple[int, Path, str]]:
        exp_r, exp_id, rel_dirs, leaf = _nt_split_target(target, trusted_root, _hook=_hook)
        _emit_hook(_hook, "after_root_validate", trusted_root=trusted_root, target=target)
        _emit_hook(_hook, "before_dir_walk", trusted_root=trusted_root, target=target)
        lacc = _NT_DIR_WRITE_ACCESS if write_parent else (_NT_DIR_LIST_ACCESS if list_parent else _NT_DIR_READ_ACCESS)
        racc = lacc if not rel_dirs else (_NT_DIR_WRITE_ACCESS if create_dirs else _NT_DIR_READ_ACCESS)
        handles, cur_p, _ = _nt_open_root_chain(exp_r, leaf_acc=racc, expected_id=exp_id)
        try:
            with _nt_private_sd(0o700 if create_dirs else 0o755) as dsd:
                for i, seg in enumerate(rel_dirs):
                    acc = lacc if i == len(rel_dirs) - 1 else (_NT_DIR_WRITE_ACCESS if create_dirs else _NT_DIR_READ_ACCESS)
                    st, ch = _nt_open_rel(handles[-1], seg, acc, _NT_DIR_PIN_SHARE, _NT_FILE_OPEN_IF if create_dirs else _NT_FILE_OPEN, _NT_OPT_DIR_REPARSE, sd=dsd)
                    if st != 0:
                        if not create_dirs and st in _NT_NOT_FOUND:
                            raise FileNotFoundError(str(cur_p / seg))
                        raise SecurityViolationError(f"Dir refused {seg!r} (0x{st:08x})")
                    handles.append(ch)
                    cur_p = cur_p / seg
                    _nt_verify_handle(ch, expect_dir=True, expected_path=cur_p)
            yield handles[-1], cur_p, leaf
        finally:
            _nt_close_all(handles)


# ---- POSIX filesystem-root dir_fd primitives (injectable _PosixOps) ----
class _PosixOps:
    """Thin POSIX dir_fd/O_NOFOLLOW adapter (real os/fcntl on POSIX; injectable in tests)."""

    O_RDONLY, O_WRONLY, O_RDWR = getattr(os, "O_RDONLY", 0), getattr(os, "O_WRONLY", 1), getattr(os, "O_RDWR", 2)
    O_CREAT, O_EXCL, O_APPEND = getattr(os, "O_CREAT", 0x40), getattr(os, "O_EXCL", 0x80), getattr(os, "O_APPEND", 0x400)
    O_DIRECTORY, O_NOFOLLOW, O_NONBLOCK = getattr(os, "O_DIRECTORY", 0x10000), getattr(os, "O_NOFOLLOW", 0x20000), getattr(os, "O_NONBLOCK", 0x800)

    def open(self, path: str, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        return os.open(path, flags, mode) if dir_fd is None else os.open(path, flags, mode, dir_fd=dir_fd)

    def close(self, fd: int) -> None: os.close(fd)
    def fstat(self, fd: int) -> os.stat_result: return os.fstat(fd)
    def lstat(self, path: str, *, dir_fd: int | None = None) -> os.stat_result: return os.lstat(path) if dir_fd is None else os.lstat(path, dir_fd=dir_fd)
    def mkdir(self, name: str, mode: int = 0o700, *, dir_fd: int | None = None) -> None: os.mkdir(name, mode) if dir_fd is None else os.mkdir(name, mode, dir_fd=dir_fd)
    def rmdir(self, name: str, *, dir_fd: int | None = None) -> None: os.rmdir(name) if dir_fd is None else os.rmdir(name, dir_fd=dir_fd)
    def listdir_fd(self, dir_fd: int) -> list[str]: return sorted(os.listdir(dir_fd))
    def replace(self, src: str, dst: str, *, src_dir_fd: int | None = None, dst_dir_fd: int | None = None) -> None: os.replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
    def unlink(self, name: str, *, dir_fd: int | None = None) -> None: os.unlink(name) if dir_fd is None else os.unlink(name, dir_fd=dir_fd)
    def fsync(self, fd: int) -> None: os.fsync(fd)
    def realpath(self, path: str) -> str: return os.path.realpath(path)
    def geteuid(self) -> int: return int(os.geteuid()) if hasattr(os, "geteuid") else 0

    def read_all(self, fd: int) -> bytes:
        out = bytearray()
        while chunk := os.read(fd, 65536):
            out.extend(chunk)
        return bytes(out)

    def write_all(self, fd: int, data: bytes) -> None:
        view, total = memoryview(data), 0
        while total < len(data):
            total += os.write(fd, view[total:])

    def try_flock(self, fd: int) -> bool:
        import fcntl
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            return False

    def unflock(self, fd: int) -> None:
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_UN)


_DEFAULT_POSIX_OPS = _PosixOps()


def _pops(o: Any) -> Any:
    return o if o is not None else _DEFAULT_POSIX_OPS


def _posix_close_all(fds: list[int], ops: Any) -> None:
    for fd in reversed(fds):
        try: ops.close(fd)
        except OSError: pass


def _posix_canonical_str(raw: Path | str, ops: Any) -> str:
    s = str(raw).replace("\\", "/")
    if "\x00" in s or ".." in PurePosixPath(s).parts: raise SecurityViolationError(f"Traversal forbidden: {raw}")
    if not s.startswith("/"): s = str(PurePosixPath(os.getcwd().replace("\\", "/")) / s)
    for pfx in _POSIX_OS_LINKS:
        if s == pfx or s.startswith(pfx + "/"):
            if (rp := ops.realpath(pfx)) and rp != pfx: s = rp + s[len(pfx):]
            break
    return str(PurePosixPath(s))


def _posix_open_root_chain(parts: list[str], ops: Any, *, expected_id: tuple[int, int] | None = None) -> tuple[list[int], tuple[int, int]]:
    fds, dflags = [], ops.O_RDONLY | ops.O_DIRECTORY | ops.O_NOFOLLOW
    try:
        fds.append(ops.open("/", ops.O_RDONLY | ops.O_DIRECTORY))
        for seg in parts:
            _seg_ok(seg)
            try: fds.append(ops.open(seg, dflags, dir_fd=fds[-1]))
            except OSError as exc: raise SecurityViolationError(f"POSIX walk refused at {seg!r}: {exc}") from exc
        st_end = ops.fstat(fds[-1])
        rid = (int(st_end.st_dev), int(st_end.st_ino))
        if not stat.S_ISDIR(st_end.st_mode) or (expected_id is not None and rid != expected_id): raise SecurityViolationError("POSIX root type/identity mismatch")
        return fds, rid
    except BaseException:
        _posix_close_all(fds, ops); raise


def _posix_validate_root(root_path: Path | str, ops: Any, expected_real_root: str = "", *, _hook: _Hk = None) -> tuple[PurePosixPath, tuple[int, int]]:
    can, cur = PurePosixPath(_posix_canonical_str(root_path, ops)), PurePosixPath("/")
    for seg in can.parts[1:]:
        cur = cur / seg
        try: st = ops.lstat(str(cur))
        except OSError as exc: raise SecurityViolationError(f"Invalid root {root_path}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode): raise SecurityViolationError(f"Symlink in root: {cur}")
    _emit_hook(_hook, "after_no_symlink_chain", root=cur)
    fds, rid = _posix_open_root_chain(list(can.parts[1:]), ops)
    _posix_close_all(fds, ops)
    if expected_real_root and str(can) != _posix_canonical_str(expected_real_root, ops): raise SecurityViolationError(f"Root drifted: {can}")
    return can, rid


def _posix_split_target(target: Path | str, trusted_root: Path | str | None, ops: Any, *, _hook: _Hk = None) -> tuple[list[str], tuple[int, int], list[str], str]:
    tp = PurePosixPath(_posix_canonical_str(target, ops)); leaf = _seg_ok(tp.name, "leaf")
    if trusted_root is not None:
        exp_r, exp_id = _posix_validate_root(trusted_root, ops, _hook=_hook)
        try: rel = tp.relative_to(exp_r)
        except ValueError as exc: raise SecurityViolationError(f"Outside root: {target}") from exc
        if not rel.parts: raise SecurityViolationError(f"Target equals root: {target}")
        return list(exp_r.parts[1:]), exp_id, list(rel.parts[:-1]), leaf
    anc, tail = tp.parent, []
    while str(anc) != "/":
        try: ops.lstat(str(anc)); break
        except FileNotFoundError: tail.append(_seg_ok(anc.name)); anc = anc.parent
    exp_r, exp_id = _posix_validate_root(str(anc), ops, _hook=_hook)
    return list(exp_r.parts[1:]), exp_id, list(reversed(tail)), leaf


@contextlib.contextmanager
def _posix_pinned_parent(target: Path | str, *, trusted_root: Path | str | None = None, create_dirs: bool = False, _hook: _Hk = None, _posix_ops: Any = None) -> Iterator[tuple[int, str, Any]]:
    ops = _pops(_posix_ops)
    rparts, exp_id, rel_dirs, leaf = _posix_split_target(target, trusted_root, ops, _hook=_hook)
    _emit_hook(_hook, "after_root_validate", trusted_root=trusted_root, target=target)
    _emit_hook(_hook, "before_dir_walk", trusted_root=trusted_root, target=target)
    dflags = ops.O_RDONLY | ops.O_DIRECTORY | ops.O_NOFOLLOW
    fds, _ = _posix_open_root_chain(rparts, ops, expected_id=exp_id)
    try:
        for seg in rel_dirs:
            _seg_ok(seg)
            try: nxt = ops.open(seg, dflags, dir_fd=fds[-1])
            except FileNotFoundError:
                if not create_dirs: raise
                try: ops.mkdir(seg, 0o700, dir_fd=fds[-1])
                except FileExistsError: pass
                try: nxt = ops.open(seg, dflags, dir_fd=fds[-1])
                except OSError as exc: raise SecurityViolationError(f"POSIX dir refused: {exc}") from exc
            except OSError as exc: raise SecurityViolationError(f"POSIX dir refused: {exc}") from exc
            fds.append(nxt)
        yield fds[-1], leaf, ops
    finally: _posix_close_all(fds, ops)


def _use_posix(o: Any) -> bool:
    return o is not None or os.name != "nt"


def verify_trusted_workspace_root(ws_root: Path | str, expected_real_root: str = "", *, _hook: _Hk = None, _posix_ops: Any = None) -> Path:
    return verify_trusted_workspace_root_identity(ws_root, expected_real_root=expected_real_root, _hook=_hook, _posix_ops=_posix_ops)[0]


def verify_trusted_workspace_root_identity(ws_root: Path | str, expected_real_root: str = "", *, _hook: _Hk = None, _posix_ops: Any = None) -> tuple[Path, tuple[int, int]]:
    if _use_posix(_posix_ops):
        rp, rid = _posix_validate_root(ws_root, _pops(_posix_ops), expected_real_root=expected_real_root, _hook=_hook)
        return Path(str(rp)), rid
    return _nt_walk_root_nofollow(ws_root, expected_real_root=expected_real_root, _hook=_hook)


def safe_mkdir_anchored(path: Path | str, *, trusted_root: Path | str | None = None, exist_ok: bool = True, mode: int = 0o700, _hook: _Hk = None, _posix_ops: Any = None) -> Path:
    if _use_posix(_posix_ops):
        with _posix_pinned_parent(path, trusted_root=trusted_root, create_dirs=exist_ok, _hook=_hook, _posix_ops=_posix_ops) as (pfd, leaf, ops):
            try: ops.mkdir(leaf, mode, dir_fd=pfd)
            except FileExistsError:
                if not exist_ok: raise
            try: ops.close(ops.open(leaf, ops.O_RDONLY | ops.O_DIRECTORY | ops.O_NOFOLLOW, dir_fd=pfd))
            except OSError as exc: raise SecurityViolationError(f"Unsafe dir {leaf!r}: {exc}") from exc
        return Path(str(path))
    with _nt_pinned_parent(path, trusted_root=trusted_root, create_dirs=exist_ok, write_parent=True, _hook=_hook) as (ph, cur_p, leaf):
        with _nt_private_sd(mode) as dsd:
            st, dh = _nt_open_rel(ph, leaf, _NT_DIR_READ_ACCESS, _NT_DIR_PIN_SHARE, _NT_FILE_OPEN_IF if exist_ok else _NT_FILE_CREATE, _NT_OPT_DIR_REPARSE, sd=dsd)
        if st == _NT_STATUS_COLLISION and not exist_ok: raise FileExistsError(str(cur_p / leaf))
        if st != 0: raise SecurityViolationError(f"Anchored mkdir refused {leaf!r} (0x{st:08x})")
        try: return _nt_verify_handle(dh, expect_dir=True, expected_path=cur_p / leaf)[0]
        finally: _nt_close(dh)


def safe_read_bytes_anchored(path: Path | str, *, trusted_root: Path | str | None = None, missing_ok: bool = False, require_private: bool = False, _hook: _Hk = None, _posix_ops: Any = None) -> bytes | None:
    if _use_posix(_posix_ops):
        try:
            with _posix_pinned_parent(path, trusted_root=trusted_root, create_dirs=False, _hook=_hook, _posix_ops=_posix_ops) as (pfd, leaf, ops):
                _emit_hook(_hook, "before_leaf_open", leaf=leaf, parent_fd=pfd)
                nb_flag = getattr(ops, "O_NONBLOCK", 0)
                try: fd = ops.open(leaf, ops.O_RDONLY | ops.O_NOFOLLOW | nb_flag, dir_fd=pfd)
                except FileNotFoundError:
                    if missing_ok: return None
                    raise
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR, errno.EACCES, getattr(errno, "ENXIO", 6)): raise SecurityViolationError(f"Unsafe read {leaf!r}: {exc}") from exc
                    raise
                try:
                    st_f = ops.fstat(fd)
                    if not stat.S_ISREG(st_f.st_mode) or (require_private and (st_f.st_mode & 0o077)): raise SecurityViolationError(f"Unsafe file/perms: {leaf!r}")
                    return ops.read_all(fd)
                finally: ops.close(fd)
        except FileNotFoundError:
            if missing_ok: return None
            raise
    try:
        with _nt_pinned_parent(path, trusted_root=trusted_root, create_dirs=False, _hook=_hook) as (ph, cur_p, leaf):
            _emit_hook(_hook, "before_leaf_open", leaf=leaf, parent_path=cur_p)
            st, fh = _nt_open_rel(ph, leaf, 0x80120000 if require_private else 0x80100000, _NT_SHARE_ALL, _NT_FILE_OPEN, _NT_OPT_FILE_REPARSE)
            if st in _NT_NOT_FOUND:
                if missing_ok: return None
                raise FileNotFoundError(str(cur_p / leaf))
            if st != 0: raise SecurityViolationError(f"NT read refused {leaf!r} (0x{st:08x})")
            try:
                _nt_verify_handle(fh, expect_dir=False, expected_path=cur_p / leaf)
                if require_private: _nt_verify_private_dacl(fh)
                return _nt_read_all(fh)
            finally: _nt_close(fh)
    except FileNotFoundError:
        if missing_ok: return None
        raise


def safe_read_anchored(path: Path | str, *, trusted_root: Path | str | None = None, missing_ok: bool = False, require_private: bool = False, _hook: _Hk = None, _posix_ops: Any = None) -> str:
    raw = safe_read_bytes_anchored(path, trusted_root=trusted_root, missing_ok=missing_ok, require_private=require_private, _hook=_hook, _posix_ops=_posix_ops)
    return "" if raw is None else raw.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")


def safe_append_line(path: Path | str, line: str, *, mode: int = 0o600, trusted_root: Path | str | None = None, _hook: _Hk = None, _posix_ops: Any = None) -> None:
    data = line.encode("utf-8")
    if _use_posix(_posix_ops):
        with _posix_pinned_parent(path, trusted_root=trusted_root, create_dirs=True, _hook=_hook, _posix_ops=_posix_ops) as (pfd, leaf, ops):
            _emit_hook(_hook, "before_append_open", leaf=leaf, parent_fd=pfd)
            nb_flag = getattr(ops, "O_NONBLOCK", 0)
            try: fd = ops.open(leaf, ops.O_WRONLY | ops.O_CREAT | ops.O_APPEND | ops.O_NOFOLLOW | nb_flag, mode, dir_fd=pfd)
            except OSError as exc: raise SecurityViolationError(f"Unsafe append {leaf!r}: {exc}") from exc
            try:
                st_f = ops.fstat(fd)
                if not stat.S_ISREG(st_f.st_mode) or int(getattr(st_f, "st_nlink", 1)) > 1:
                    raise SecurityViolationError(f"Unsafe or hard-linked append target: {leaf!r}")
                ops.write_all(fd, data)
            finally: ops.close(fd)
        return
    with _nt_pinned_parent(path, trusted_root=trusted_root, create_dirs=True, write_parent=True, _hook=_hook) as (ph, cur_p, leaf):
        _emit_hook(_hook, "before_append_open", leaf=leaf, parent_path=cur_p)
        _nt_probe_leaf_safe(ph, leaf)
        with _nt_private_sd(mode) as fsd:
            st, fh = _nt_open_rel(ph, leaf, 0x00120084 if (mode & 0o077) == 0 else 0x00100084, _NT_SHARE_ALL, _NT_FILE_OPEN_IF, _NT_OPT_FILE_REPARSE, sd=fsd)
        if st != 0: raise SecurityViolationError(f"NT append refused {leaf!r} (0x{st:08x})")
        try:
            _nt_verify_handle(fh, expect_dir=False, expected_path=cur_p / leaf)
            if _nt_query_nlinks(fh) > 1:
                raise SecurityViolationError(f"Hard-linked append target refused: {leaf!r}")
            if (mode & 0o077) == 0: _nt_verify_private_dacl(fh)
            _nt_write_all(fh, data)
        finally: _nt_close(fh)


def atomic_write_bytes(path: Path | str, data: bytes, mode: int = 0o600, *, trusted_root: Path | str | None = None, _tmp_name: str = "", _hook: _Hk = None, _posix_ops: Any = None) -> None:
    if _use_posix(_posix_ops):
        with _posix_pinned_parent(path, trusted_root=trusted_root, create_dirs=True, _hook=_hook, _posix_ops=_posix_ops) as (pfd, leaf, ops):
            def _chk() -> None:
                try: st_l = ops.lstat(leaf, dir_fd=pfd)
                except FileNotFoundError: return
                if stat.S_ISLNK(st_l.st_mode) or stat.S_ISDIR(st_l.st_mode): raise SecurityViolationError(f"Unsafe target: {leaf!r}")
            _chk()
            tmp = _seg_ok(_tmp_name, "tmp_name") if _tmp_name else f".tmp-{secrets.token_hex(8)}"
            stage_dir = f".stg-{secrets.token_hex(8)}"
            _emit_hook(_hook, "before_temp_create", leaf=leaf, tmp_name=tmp, stage_name=stage_dir, parent_fd=pfd)
            created_stage = False
            stage_owned = False
            created_tmp = False
            try:
                ops.mkdir(stage_dir, 0o700, dir_fd=pfd)
                created_stage = True
            except OSError as exc:
                raise SecurityViolationError(f"Private staging dir create failed: {exc}") from exc
            _emit_hook(_hook, "after_stage_mkdir", leaf=leaf, tmp_name=tmp, stage_name=stage_dir, parent_fd=pfd)
            my_uid = int(ops.geteuid()) if hasattr(ops, "geteuid") else 0
            sfd: int | None = None
            tfd: int | None = None
            replaced = False
            try:
                try:
                    sfd = ops.open(stage_dir, ops.O_RDONLY | ops.O_DIRECTORY | ops.O_NOFOLLOW, dir_fd=pfd)
                except OSError as exc:
                    raise SecurityViolationError(f"Private staging dir open failed: {exc}") from exc
                st_sd = ops.fstat(sfd)
                if (
                    not stat.S_ISDIR(st_sd.st_mode)
                    or (st_sd.st_mode & 0o077)
                    or int(getattr(st_sd, "st_uid", my_uid)) != my_uid
                ):
                    raise SecurityViolationError(f"Private staging dir ownership/permissions invalid: {stage_dir!r}")
                stage_owned = True
                try:
                    tfd = ops.open(tmp, ops.O_WRONLY | ops.O_CREAT | ops.O_EXCL | ops.O_NOFOLLOW, mode, dir_fd=sfd)
                except OSError as exc:
                    raise SecurityViolationError(f"Temp create failed: {exc}") from exc
                st_t = ops.fstat(tfd)
                if (
                    not stat.S_ISREG(st_t.st_mode)
                    or int(getattr(st_t, "st_nlink", 1)) > 1
                    or int(getattr(st_t, "st_uid", my_uid)) != my_uid
                ):
                    raise SecurityViolationError(f"Temp file identity invalid: {tmp!r}")
                created_tmp = True
                expected_id = (int(st_t.st_dev), int(st_t.st_ino))
                ops.write_all(tfd, data)
                ops.fsync(tfd)
                _chk()
                _emit_hook(_hook, "before_replace", leaf=leaf, tmp_name=tmp, stage_name=stage_dir, parent_fd=pfd, stage_fd=sfd)
                _chk()
                st_sd2 = ops.fstat(sfd)
                if (
                    not stat.S_ISDIR(st_sd2.st_mode)
                    or (st_sd2.st_mode & 0o077)
                    or int(getattr(st_sd2, "st_uid", my_uid)) != my_uid
                ):
                    raise SecurityViolationError(f"Staging dir tampered before replace: {stage_dir!r}")
                try:
                    st_src = ops.lstat(tmp, dir_fd=sfd)
                except OSError as exc:
                    raise SecurityViolationError(f"Temp source missing before replace: {exc}") from exc
                if (
                    not stat.S_ISREG(st_src.st_mode)
                    or (int(st_src.st_dev), int(st_src.st_ino)) != expected_id
                    or int(getattr(st_src, "st_nlink", 1)) > 1
                ):
                    raise SecurityViolationError(f"Temp source substituted before replace: {tmp!r}")
                ops.replace(tmp, leaf, src_dir_fd=sfd, dst_dir_fd=pfd)
                replaced = True
                st_dst = ops.lstat(leaf, dir_fd=pfd)
                if not stat.S_ISREG(st_dst.st_mode) or (int(st_dst.st_dev), int(st_dst.st_ino)) != expected_id:
                    raise SecurityViolationError(f"Committed target identity mismatch: {leaf!r}")
            finally:
                if tfd is not None:
                    try: ops.close(tfd)
                    except OSError: pass
                if sfd is not None:
                    if stage_owned and created_tmp and not replaced:
                        try: ops.unlink(tmp, dir_fd=sfd)
                        except OSError: pass
                    try: ops.close(sfd)
                    except OSError: pass
                if created_stage and stage_owned:
                    try:
                        if hasattr(ops, "rmdir"):
                            ops.rmdir(stage_dir, dir_fd=pfd)
                        else:
                            ops.unlink(stage_dir, dir_fd=pfd)
                    except OSError:
                        pass
        return
    with _nt_pinned_parent(path, trusted_root=trusted_root, create_dirs=True, write_parent=True, _hook=_hook) as (ph, cur_p, leaf):
        _nt_probe_leaf_safe(ph, leaf)
        tmp_h, tmp_name = 0, ""
        cands = [_seg_ok(_tmp_name, "tmp_name")] if _tmp_name else [f".tmp-{secrets.token_hex(8)}" for _ in range(8)]
        _emit_hook(_hook, "before_temp_create", leaf=leaf, tmp_name=cands[0], parent_path=cur_p)
        with _nt_private_sd(mode) as fsd:
            for cand in cands:
                st, fh = _nt_open_rel(ph, cand, 0xC0130000, 0, _NT_FILE_CREATE, _NT_OPT_FILE_REPARSE, sd=fsd)
                if st == 0: tmp_h, tmp_name = fh, cand; break
                if st != _NT_STATUS_COLLISION or _tmp_name: raise SecurityViolationError(f"NT temp create refused {cand!r} (0x{st:08x})")
        if not tmp_h: raise SecurityViolationError("Temp create failed")
        renamed = False
        try:
            _nt_verify_handle(tmp_h, expect_dir=False, expected_path=cur_p / tmp_name)
            if (mode & 0o077) == 0: _nt_verify_private_dacl(tmp_h)
            _nt_write_all(tmp_h, data); _nt_probe_leaf_safe(ph, leaf)
            _emit_hook(_hook, "before_replace", leaf=leaf, tmp_name=tmp_name, parent_path=cur_p)
            _nt_probe_leaf_safe(ph, leaf); _nt_rename_in_dir(tmp_h, leaf); renamed = True
            _nt_verify_handle(tmp_h, expect_dir=False, expected_path=cur_p / leaf)
        except BaseException:
            if not renamed: _nt_delete_on_close(tmp_h)
            raise
        finally: _nt_close(tmp_h)


def atomic_write(path: Path | str, value: str, mode: int = 0o600, *, trusted_root: Path | str | None = None, _tmp_name: str = "", _hook: _Hk = None, _posix_ops: Any = None) -> None:
    atomic_write_bytes(path, value.encode("utf-8"), mode=mode, trusted_root=trusted_root, _tmp_name=_tmp_name, _hook=_hook, _posix_ops=_posix_ops)


def safe_hash_scope_anchored(ws_root: Path | str, scopes: Iterable[str], *, expected_real_root: str = "", _hook: _Hk = None, _posix_ops: Any = None) -> dict[str, str]:
    norm_scopes = sorted({normalize_rel_path(s) for s in scopes if str(s).strip()})
    for s in norm_scopes:
        if is_hard_forbidden_path(s): raise SecurityViolationError(f"Forbidden path: {s}")
    out: dict[str, str] = {}
    if _use_posix(_posix_ops):
        ops = _pops(_posix_ops)
        exp_r, exp_id = _posix_validate_root(ws_root, ops, expected_real_root=expected_real_root, _hook=_hook)
        _emit_hook(_hook, "after_root_validate", trusted_root=ws_root)
        fds, _ = _posix_open_root_chain(list(exp_r.parts[1:]), ops, expected_id=exp_id)
        dflags = ops.O_RDONLY | ops.O_DIRECTORY | ops.O_NOFOLLOW
        try:
            def _wp(pfd: int, pfx: str, segs: list[str]) -> None:
                seg, cur = _seg_ok(segs[0]), f"{pfx}/{segs[0]}" if pfx else segs[0]
                if len(segs) > 1:
                    try: cfd = ops.open(seg, dflags, dir_fd=pfd)
                    except FileNotFoundError: out[f"{pfx}/{'/'.join(segs)}" if pfx else "/".join(segs)] = "MISSING"; return
                    except OSError as exc: raise SecurityViolationError(f"Scope dir refused {cur}: {exc}") from exc
                    try: _wp(cfd, cur, segs[1:])
                    finally: ops.close(cfd)
                    return
                _emit_hook(_hook, "before_fingerprint_read", rel=cur, parent_fd=pfd)
                nb_flag = getattr(ops, "O_NONBLOCK", 0)
                try: fd = ops.open(seg, ops.O_RDONLY | ops.O_NOFOLLOW | nb_flag, dir_fd=pfd)
                except FileNotFoundError: out[cur] = "MISSING"; return
                except OSError as exc: raise SecurityViolationError(f"Symlink/unsafe leaf refused: {cur}") from exc
                try:
                    m = ops.fstat(fd).st_mode
                    if stat.S_ISREG(m): out[cur] = hashlib.sha256(ops.read_all(fd)).hexdigest()
                    elif stat.S_ISDIR(m):
                        for name in ops.listdir_fd(fd): _wp(fd, cur, [name])
                    else: raise SecurityViolationError(f"Unsupported type: {cur}")
                finally: ops.close(fd)
            for sc in norm_scopes: _wp(fds[-1], "", sc.split("/"))
            return out
        finally: _posix_close_all(fds, ops)
    exp_r, exp_id = _nt_walk_root_nofollow(ws_root, expected_real_root=expected_real_root, _hook=_hook)
    _emit_hook(_hook, "after_root_validate", trusted_root=ws_root)
    handles, cur_p, _ = _nt_open_root_chain(exp_r, leaf_acc=_NT_DIR_LIST_ACCESS, expected_id=exp_id)
    try:
        def _wn(ph: int, pp: Path, pfx: str, segs: list[str]) -> None:
            seg, cur = _seg_ok(segs[0]), f"{pfx}/{segs[0]}" if pfx else segs[0]
            if len(segs) > 1:
                st, ch = _nt_open_rel(ph, seg, _NT_DIR_LIST_ACCESS, _NT_DIR_PIN_SHARE, _NT_FILE_OPEN, _NT_OPT_DIR_REPARSE)
                if st in _NT_NOT_FOUND: out[f"{pfx}/{'/'.join(segs)}" if pfx else "/".join(segs)] = "MISSING"; return
                if st != 0: raise SecurityViolationError(f"Scope dir refused: {cur}")
                try: _nt_verify_handle(ch, expect_dir=True, expected_path=pp / seg); _wn(ch, pp / seg, cur, segs[1:])
                finally: _nt_close(ch)
                return
            _emit_hook(_hook, "before_fingerprint_read", rel=cur, parent_path=pp)
            st, fh = _nt_open_rel(ph, seg, 0x80100001, _NT_SHARE_ALL, _NT_FILE_OPEN, _NT_OPT_OPEN_REPARSE)
            if st in _NT_NOT_FOUND: out[cur] = "MISSING"; return
            if st != 0: raise SecurityViolationError(f"NT fingerprint refused: {cur}")
            try:
                attrs, _ = _nt_query_info(fh)
                if (attrs & _NT_ATTR_REPARSE) or not _norm_eq(_nt_final_path(fh), pp / seg): raise SecurityViolationError(f"Reparse/drift: {cur}")
                if attrs & _NT_ATTR_DIR:
                    for name in _nt_listdir_handle(fh): _wn(fh, pp / seg, cur, [name])
                else: out[cur] = hashlib.sha256(_nt_read_all(fh)).hexdigest()
            finally: _nt_close(fh)
        for sc in norm_scopes: _wn(handles[-1], cur_p, "", sc.split("/"))
        return out
    finally: _nt_close_all(handles)


def _match_pfx(rel: str, cfg: Any, attr: str, default: tuple[str, ...]) -> bool:
    vals = getattr(cfg, attr, None) if cfg is not None else None
    pfxs = tuple(str(v).replace("\\", "/").lower() for v in vals) if vals is not None else default
    low = normalize_rel_path(rel).lower()
    return any(low == p.rstrip("/") or low.startswith(p.rstrip("/") + "/") for p in pfxs if p)


def is_hard_forbidden_path(rel: str, security_cfg: Any = None) -> bool: return _match_pfx(rel, security_cfg, "forbidden_write_prefixes", DEFAULT_FORBIDDEN_WRITE_PREFIXES)
def is_protected_level2_path(rel: str, security_cfg: Any = None) -> bool: return _match_pfx(rel, security_cfg, "protected_level2_prefixes", DEFAULT_PROTECTED_LEVEL2_PREFIXES)
def is_sensitive_outbound_path(rel: str, security_cfg: Any = None) -> bool:
    low = normalize_rel_path(rel).lower()
    parts = low.split("/")
    return (
        low.endswith(BINARY_OR_RAW_EXTS)
        or any(p in (".git", ".dualgate", ".dualgate.local.toml", ".env", "id_rsa", "id_ed25519",
                     "orchestrator_control.token") or p.startswith((".env.", ".dualgate-audit.local.")) for p in parts)
        or parts[-2:] == [".claude", "settings.local.json"]
        or _match_pfx(low, security_cfg, "sensitive_outbound_prefixes", DEFAULT_SENSITIVE_OUTBOUND_PREFIXES)
    )


def require_outbound_path(rel: str, security_cfg: Any = None) -> None:
    if is_sensitive_outbound_path(rel, security_cfg) or is_hard_forbidden_path(rel, security_cfg):
        raise SecurityViolationError("Sensitive path in review scope. Narrow the scope and preview again.")


def should_auto_upgrade_level1(goal: str, write_scope: Iterable[str], security_cfg: Any = None) -> tuple[bool, str]:
    for item in write_scope:
        if is_hard_forbidden_path(item, security_cfg) or is_protected_level2_path(item, security_cfg):
            return True, f"Protected path touched: {item}"
    return (True, "High-impact engineering/security keywords detected") if LEVEL1_UPGRADE_KEYWORDS_RE.search(goal or "") else (False, "")


def path_matches_scope(rel: str, scopes: Iterable[str]) -> bool:
    n = normalize_rel_path(rel)
    return any(n == (s := normalize_rel_path(sc)) or n.startswith(s + "/") for sc in scopes)


def scopes_overlap(a_in: Iterable[str], b_in: Iterable[str]) -> list[str]:
    na, nb = [normalize_rel_path(x) for x in a_in if x.strip()], [normalize_rel_path(x) for x in b_in if x.strip()]
    return [f"{a} <-> {b}" for a in na for b in nb if a == b or a.startswith(b + "/") or b.startswith(a + "/")]


def canonicalize_physical_scope_path(ws_root: Path | str, rel_path: str, *, expected_real_root: str = "", security_cfg: Any = None) -> tuple[Path, str]:
    norm = normalize_rel_path(rel_path)
    if is_hard_forbidden_path(norm, security_cfg):
        raise SecurityViolationError(f"Forbidden path: {norm}")
    ws_real = verify_trusted_workspace_root(ws_root, expected_real_root=expected_real_root)
    cur = ws_real
    for part in norm.split("/"):
        cur = cur / part
        if is_symlink_or_reparse(cur):
            raise SecurityViolationError(f"Symlink refused: {norm}")
    exp, real = ws_real / norm, Path(os.path.realpath(str(ws_real / norm)))
    if not _norm_eq(real, exp) or not _within(real, ws_real):
        raise SecurityViolationError(f"Path escaped root: {norm}")
    return real, norm


def safe_read_text(path: Path | str, root: Path | str, *, _hook: _Hk = None, _posix_ops: Any = None) -> str:
    if _use_posix(_posix_ops):
        ops = _pops(_posix_ops)
        rp, _ = _posix_validate_root(root, ops, _hook=_hook)
        s = str(path).replace("\\", "/")
        if s.startswith("/"):
            # Match the root's system aliases without resolving links inside the workspace.
            absolute = PurePosixPath(_posix_canonical_str(s, ops))
            try:
                s = absolute.relative_to(rp).as_posix()
            except ValueError as exc:
                raise SecurityViolationError(f"Outside root: {path}") from exc
        rel = normalize_rel_path(s)
        target, troot = str(rp / rel), str(rp)
    else:
        ws_real, raw_r, p = verify_trusted_workspace_root(root, _hook=_hook), Path(os.path.abspath(str(root))), Path(path)
        abs_t = Path(os.path.abspath(str(p if p.is_absolute() else (ws_real / p))))
        base = ws_real if _within(abs_t, ws_real) else (raw_r if ("~" in str(raw_r) and _within(abs_t, raw_r)) else None)
        if base is None:
            raise SecurityViolationError(f"Outside root: {path}")
        rel = normalize_rel_path("/".join(abs_t.parts[len(base.parts):]))
        target, troot = ws_real / rel, ws_real
    if is_hard_forbidden_path(rel):
        raise SecurityViolationError(f"Forbidden path: {rel}")
    return safe_read_anchored(target, trusted_root=troot, _hook=_hook, _posix_ops=_posix_ops)


def _collect_inodes(target: Path) -> set[tuple[int, int]]:
    out: set[tuple[int, int]] = set()
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        return out
    if is_symlink_or_reparse_stat(st):
        raise SecurityViolationError(f"Symlink refused: {target}")
    if stat.S_ISREG(st.st_mode):
        out.add((st.st_dev, st.st_ino))
    elif stat.S_ISDIR(st.st_mode):
        for name in os.listdir(target):
            out.update(_collect_inodes(target / name))
    return out


def physical_paths_overlap(paths_a: Iterable[Path | str], paths_b: Iterable[Path | str]) -> list[str]:
    pa, pb = [Path(x) for x in paths_a], [Path(x) for x in paths_b]
    ia, ib, hits = [_collect_inodes(a) for a in pa], [_collect_inodes(b) for b in pb], []
    for i, a in enumerate(pa):
        for j, b in enumerate(pb):
            if _norm_eq(a, b) or _within(a, b) or _within(b, a):
                hits.append(f"{a.name} <-> {b.name}")
            elif ia[i] and ib[j] and (ia[i] & ib[j]):
                hits.append(f"{a.name} <-> {b.name} (same_inode)")
    return hits


def safe_outbound_text(text: str, *, label: str = "payload", max_chars: int = 48000, security_cfg: Any = None) -> str:
    if not isinstance(text, str) or len(text) > max_chars: raise SecurityViolationError(f"Outbound {label} invalid or exceeds {max_chars}")
    if _CORE_SECRET_RE.search(text): raise SecurityViolationError(f"Outbound {label} matched built-in secret/path filter")
    if security_cfg is not None and getattr(security_cfg, "block_public_urls", False) and _STRICT_URL_RE.search(text):
        raise SecurityViolationError(f"Outbound {label} matched strict URL filter")
    if security_cfg is not None and getattr(security_cfg, "strict_pdf_and_manuals_filter", False) and _STRICT_PDF_MANUALS_RE.search(text):
        raise SecurityViolationError(f"Outbound {label} matched strict document/manuals filter")
    for index, pat in enumerate(getattr(security_cfg, "extra_secret_patterns", ()), 1):
        try: rx = re.compile(str(pat), re.IGNORECASE)
        except (re.error, OverflowError, RecursionError):
            raise SecurityViolationError(f"Invalid custom secret rule #{index}") from None
        if rx.search(text): raise SecurityViolationError(f"Outbound {label} matched custom secret pattern")
    return text


def _sanitize_node(val: Any, path: str, depth: int) -> Any:
    if depth > MAX_OUTBOUND_DEPTH: raise SecurityViolationError(f"Max depth exceeded at {path}")
    if val is None or isinstance(val, (bool, int, float, str)): return val
    if isinstance(val, list): return [_sanitize_node(x, f"{path}[]", depth + 1) for x in val]
    if isinstance(val, dict):
        if path in DYNAMIC_MAP_PATHS: return {str(k): _sanitize_node(v, f"{path}.*", depth + 1) for k, v in val.items()}
        if (allow := NESTED_OUTBOUND_ALLOWLISTS.get(path)) is None: raise SecurityViolationError(f"Undeclared nested object: {path}")
        for k in val:
            if k in FORBIDDEN_OUTBOUND_KEYS or k not in allow: raise SecurityViolationError(f"Disallowed key '{k}' at {path}")
        return {k: _sanitize_node(v, f"{path}.{k}", depth + 1) for k, v in val.items()}
    raise SecurityViolationError(f"Unsupported type at {path}")


def sanitize_minimal_outbound_payload(stage: str, payload: dict[str, Any]) -> dict[str, Any]:
    if (allow := ALLOWED_OUTBOUND_FIELDS.get(stage)) is None: raise SecurityViolationError(f"Unsupported stage: {stage}")
    for k in payload:
        if k in FORBIDDEN_OUTBOUND_KEYS or k not in allow: raise SecurityViolationError(f"Disallowed key '{k}' for stage '{stage}'")
    return {k: _sanitize_node(v, k, 1) for k, v in payload.items()}


def validate_outbound_grant(grant: dict[str, Any] | None, *, stage: str, version_sha256: str, preview_sha256: str, requested_scope: Iterable[str], requested_fields: Iterable[str], expected_recipient: str, allow_backend_wildcard: bool = False) -> tuple[bool, str]:
    if not isinstance(grant, dict) or any(f not in grant for f in REQUIRED_OUTBOUND_AUTH_FIELDS): return False, "Missing grant fields"
    rec, exp = str(grant.get("recipient") or "").strip(), (expected_recipient or "").strip()
    if ":" not in exp or not (rec == exp or (allow_backend_wildcard and rec == f"{exp.split(':', 1)[0]}:*")): return False, f"Recipient mismatch: {rec!r} != {exp!r}"
    if grant.get("purpose") != STAGE_OUTBOUND_PURPOSES.get(stage): return False, "Purpose mismatch"
    sv = grant.get("stage_version")
    if not isinstance(sv, dict) or sv.get("stage") != stage or not HEX64_RE.fullmatch(str(sv.get("version_sha256") or "")) or sv.get("version_sha256") != version_sha256 or not HEX64_RE.fullmatch(str(sv.get("preview_sha256") or "")) or sv.get("preview_sha256") != preview_sha256:
        return False, "stage_version mismatch"
    rs = grant.get("scope")
    if not isinstance(rs, list) or not rs: return False, "Empty grant scope"
    gs = []
    for item in rs:
        s = str(item).strip()
        if not s or s in (".", "./", "/") or any(c in s for c in "*?[]"): return False, f"Wildcard/root scope forbidden: {s!r}"
        gs.append(normalize_rel_path(s))
    if set(gs) != {normalize_rel_path(p) for p in requested_scope}: return False, "Grant scope must match preview"
    rf, allow = grant.get("fields"), ALLOWED_OUTBOUND_FIELDS.get(stage, frozenset())
    if not isinstance(rf, list) or not rf: return False, "Empty grant fields"
    gf = {str(f).strip() for f in rf}
    if any(f not in allow for f in gf) or set(requested_fields) != gf: return False, "Grant fields must match preview"
    src = str(grant.get("user_source") or "").strip()
    if len(src) < 8 or src.lower().startswith(INVALID_USER_SOURCE_PREFIXES): return False, "Explicit human user_source required"
    return True, "ok"
