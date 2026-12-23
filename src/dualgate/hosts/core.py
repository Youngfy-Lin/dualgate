"""Host-agnostic lifecycle hook policy engine shared by Antigravity, Claude Code, and Git gates."""
from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import shutil
import stat
import sys
from typing import Any

from ..config import DualGateConfig, active_profile_config, load_config, recipient_id
from ..admission import Admission
from ..i18n import NEGATED_PAUSE_RE, USER_PAUSE_RE
from ..policy import (
    is_hard_forbidden_path,
    is_protected_level2_path,
    is_symlink_or_reparse,
    normalize_rel_path,
    path_matches_scope,
)
from ..report import task_guidance
from ..router import route_prompt
from ..scheduler import verify_active_lease
from ..state import (
    MAX_STOP_CONTINUES,
    bind_conversation_task,
    compute_effective_state,
    default_runs_dir,
    ensure_runs_root,
    file_lock,
    list_tasks,
    load_sessions,
    read_json,
    save_sessions,
    task_dir_for,
    utc_now_iso,
    write_json,
)

WORKER_HEADER_RE = re.compile(r"\[DUALGATE_WORKER\s+task_id=([A-Za-z0-9_-]+)\s+worker_id=([A-Za-z0-9_-]+)([^\]]*)\]")
WORKER_EPOCH_RE = re.compile(r"\bepoch=(\d+)")
WORKER_LEASE_RE = re.compile(r"\blease_id=([A-Za-z0-9_-]+)")
DESTRUCTIVE_PROTECTED_CMD_RE = re.compile(
    r"(?i)(?:\brm\b|\bunlink\b|\brmdir\b|\bdel\b|\berase\b|\bremove-item\b|shutil\.rmtree).*(?:data[/\\]raw|secrets|credentials)"
)
SHELL_META_RE = re.compile(r"[|;&><`\n\r]|\$\(")
WORKER_SHELL_EXPANSION_RE = re.compile(r"[$%~*?{}\[\]!()]")
REDIR_TARGET_RE = re.compile(r"(?:^|[\s;&|])(?:\d*>>?)\s*(?:\"([^\"]+)\"|'([^']+)'|([^\s;&|<>]+))")
WORKER_SAFE_READ_CMDS = frozenset({"cat", "head", "tail", "wc", "ls", "stat", "grep", "rg", "diff", "cmp", "file", "findstr"})
WORKER_FORBIDDEN_CLI_RE = re.compile(
    r"(?i)\bdualgate\b.*\b(?:begin|write-plan|write-response|set-ac|plan-review|final-review|authorize|validate|profile\s+use|init|resume|health\s+--probe|register-worker|schedule-init|verify-node|rework-node|accept|arbitrate|pause|reconcile|request-extension|grant-extension|adjudicate|re-evaluate|supersede|retire|trial)\b"
)
PRE_APPROVAL_PHASES = frozenset({"CREATED", "PLANNING", "PLAN_REVIEW", "REPLAN", "WAITING_AUTHORIZATION"})

_GIT_VALUE_OPTS = frozenset({
    "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env", "--exec-path",
})
_GIT_BOOL_OPTS = frozenset({
    "--bare", "--no-pager", "-p", "--paginate", "--no-replace-objects", "--literal-pathspecs",
    "--glob-pathspecs", "--noglob-pathspecs", "--icase-pathspecs", "--no-optional-locks",
    "--no-advice", "-P", "--version", "--help", "--html-path", "--man-path", "--info-path",
})
_GIT_STRICT_READ_SUBCMDS = frozenset({
    "status", "diff", "log", "show", "rev-parse", "ls-files", "grep",
    "shortlog", "blame", "merge-base", "cat-file", "name-rev", "check-ignore", "version",
})
_GIT_MUTATING_OR_OUTPUT_FLAGS = frozenset({
    "--output", "-o", "--ext-diff", "--textconv", "--exec-path", "--write-tree", "--edit",
})
_GIT_BRANCH_SAFE_FLAGS = frozenset({
    "-a", "--all", "-r", "--remotes", "-v", "-vv", "--verbose", "--list", "--show-current",
    "--abbrev", "--no-abbrev", "--color", "--no-color", "--format", "--sort", "--contains", "--merged", "--no-merged",
})
_GIT_BRANCH_VAL_FLAGS = frozenset({"--format", "--sort", "--contains", "--merged", "--no-merged", "--color", "--abbrev"})
_GIT_TAG_SAFE_FLAGS = frozenset({"-l", "--list", "-n", "--sort", "--format", "--contains", "--merged", "--no-merged", "--color", "--no-color"})
_GIT_TAG_VAL_FLAGS = frozenset({"--sort", "--format", "--contains", "--merged", "--no-merged", "--color"})
_SHELL_WRAPPER_BINS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash", "cmd", "powershell", "pwsh"})
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

_RG_NO_ARG_FLAGS = frozenset({
    "-n", "-N", "-i", "-s", "-S", "-w", "-F", "-l", "-c", "-H", "-I", "-v",
    "--line-number", "--no-line-number", "--ignore-case", "--case-sensitive", "--smart-case",
    "--word-regexp", "--fixed-strings", "--files-with-matches", "--count", "--no-heading",
    "--with-filename", "--no-filename", "--hidden", "--no-ignore", "--invert-match", "--files",
})
_RG_VAL_FLAGS = frozenset({"-A", "-B", "-C", "-m", "-g", "-t", "-T", "-e", "--glob", "--type", "--type-not", "--max-count", "--regexp"})
_GREP_NO_ARG_FLAGS = frozenset({
    "-n", "-i", "-w", "-F", "-E", "-l", "-c", "-H", "-h", "-o", "-v", "-q", "-s",
    "--line-number", "--ignore-case", "--word-regexp", "--fixed-strings", "--extended-regexp",
    "--files-with-matches", "--count", "--with-filename", "--no-filename", "--only-matching",
    "--invert-match",
})
_GREP_VAL_FLAGS = frozenset({"-A", "-B", "-C", "-m", "-e", "--regexp", "--max-count"})
_SIMPLE_READ_FLAGS: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "cat": (frozenset({"-n", "-b", "-s", "-A", "-E", "-T", "-v"}), frozenset()),
    "head": (frozenset({"-q", "-v"}), frozenset({"-n", "-c"})),
    "tail": (frozenset({"-q", "-v"}), frozenset({"-n", "-c"})),
    "wc": (frozenset({"-l", "-w", "-c", "-m", "-L"}), frozenset()),
    "ls": (frozenset({"-a", "-A", "-l", "-1", "-h", "-t", "-r", "-S", "-d", "-F"}), frozenset()),
    "stat": (frozenset(), frozenset({"-c", "-f"})),
    "diff": (frozenset({"-u", "-c", "-q", "-b", "-w", "-B", "-i", "-N", "--unified", "--brief"}), frozenset({"-U"})),
    "cmp": (frozenset({"-s", "-l", "-b"}), frozenset()),
    "file": (frozenset({"-b", "-i", "--brief", "--mime", "--mime-type"}), frozenset()),
}
_FINDSTR_SAFE_FLAGS = frozenset({"/n", "/i", "/l", "/r", "/v", "/b", "/e", "/x", "/m", "/o", "/p"})
_PYTHON_BIN_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?$|^py$")


@dataclass
class HookEvent:
    session_id: str = ""
    prompt_text: str = ""
    invocation_num: int = 0
    tool_kind: str = "OTHER"  # WRITE_FS | READ_FS | EXEC_CMD | SPAWN_AGENT | OTHER
    tool_name: str = ""
    target_paths: list[str] = field(default_factory=list)
    target_extraction_incomplete: bool = False
    command: str = ""
    termination_reason: str = ""
    stop_hook_active: bool = False
    cwd: str = ""


@dataclass
class HookDecision:
    action: str = "allow"  # allow | deny | continue | inject | noop
    reason: str = ""
    system_message: str = ""


def parse_worker_header(text: str) -> tuple[str, str, int | None, str] | None:
    matched = None
    for m in WORKER_HEADER_RE.finditer(text or ""):
        rest = m.group(3) or ""
        em, lm = WORKER_EPOCH_RE.search(rest), WORKER_LEASE_RE.search(rest)
        matched = (m.group(1), m.group(2), int(em.group(1)) if em else None, lm.group(1) if lm else "")
    return matched


def _exe_basename(tok: str) -> str:
    raw = tok.replace("\\", "/")
    name = raw.rsplit("/", 1)[-1].lower()
    return re.sub(r"\.(?:exe|cmd|bat)$", "", name)


def _tokenize_command_segment(seg: str) -> list[str] | None:
    """Tokenize a single shell-operator-free command segment; returns None on malformed quotes."""
    s = seg.strip()
    if not s:
        return []
    tokens: list[str] = []
    cur: list[str] = []
    in_tok = False
    quote = ""
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if quote == "'":
            if ch == "'":
                quote = ""
            else:
                cur.append(ch)
            i += 1
            continue
        if quote == '"':
            if ch == '"':
                quote = ""
                i += 1
                continue
            if ch == "\\" and i + 1 < n and s[i + 1] in ('"', "\\"):
                cur.append(s[i + 1])
                i += 2
                continue
            cur.append(ch)
            i += 1
            continue
        if ch in " \t":
            if in_tok:
                tokens.append("".join(cur))
                cur.clear()
                in_tok = False
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            in_tok = True
            i += 1
            continue
        if os.name != "nt" and ch == "\\" and i + 1 < n:
            cur.append(s[i + 1])
            in_tok = True
            i += 2
            continue
        cur.append(ch)
        in_tok = True
        i += 1
    if quote:
        return None
    if in_tok:
        tokens.append("".join(cur))
    return tokens


def _split_shell_segments(cmd: str) -> list[str] | None:
    """Split a shell command on unquoted command separators (newlines, ;, &&, ||, |, &)."""
    segs: list[str] = []
    cur: list[str] = []
    quote = ""
    i = 0
    n = len(cmd or "")
    while i < n:
        ch = cmd[i]
        if quote == "'":
            cur.append(ch)
            if ch == "'":
                quote = ""
            i += 1
            continue
        if quote == '"':
            if ch == "\\" and i + 1 < n:
                cur.append(ch)
                cur.append(cmd[i + 1])
                i += 2
                continue
            cur.append(ch)
            if ch == '"':
                quote = ""
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            cur.append(ch)
            i += 1
            continue
        if ch in ("\n", "\r", ";", "|", "&", "(", ")", "{", "}"):
            seg = "".join(cur).strip()
            if seg:
                segs.append(seg)
            cur.clear()
            if ch in ("|", "&") and i + 1 < n and cmd[i + 1] == ch:
                i += 2
            else:
                i += 1
            continue
        cur.append(ch)
        i += 1
    if quote:
        return None
    tail = "".join(cur).strip()
    if tail:
        segs.append(tail)
    return segs


def _strip_prefix_wrappers(toks: list[str]) -> tuple[list[str], bool]:
    """Unwrap env/exec/command/nohup/time/sudo/nice prefixes with accurate option-argument semantics.

    Returns (remaining_tokens, fully_understood). If fully_understood is False, callers must fail closed.
    """
    i = 0
    while i < len(toks):
        t = toks[i]
        if _ENV_ASSIGN_RE.match(t):
            i += 1
            continue
        base = _exe_basename(t)
        if base == "env":
            i += 1
            while i < len(toks):
                opt = toks[i]
                if opt == "--":
                    i += 1
                    break
                if _ENV_ASSIGN_RE.match(opt):
                    i += 1
                    continue
                if opt in ("-u", "--unset", "-C", "--chdir", "-S", "--split-string"):
                    if i + 1 >= len(toks):
                        return toks[i:], False
                    if opt in ("-S", "--split-string"):
                        sub = _tokenize_command_segment(toks[i + 1])
                        if sub is None:
                            return toks[i:], False
                        toks = [*toks[:i], *sub, *toks[i + 2 :]]
                        break
                    i += 2
                    continue
                if opt.startswith(("--unset=", "--chdir=", "-u", "-C")):
                    i += 1
                    continue
                if opt.startswith("--split-string="):
                    sub = _tokenize_command_segment(opt.split("=", 1)[1])
                    if sub is None:
                        return toks[i:], False
                    toks = [*toks[:i], *sub, *toks[i + 1 :]]
                    break
                if opt in ("-i", "-0", "--ignore-environment", "--null", "-v", "--debug"):
                    i += 1
                    continue
                if opt.startswith("-"):
                    return toks[i:], False
                break
            continue
        if base == "exec":
            i += 1
            while i < len(toks):
                opt = toks[i]
                if opt == "--":
                    i += 1
                    break
                if opt == "-a":
                    if i + 1 >= len(toks):
                        return toks[i:], False
                    i += 2
                    continue
                if opt in ("-c", "-l") or (opt.startswith("-") and not opt.startswith("--") and set(opt[1:]) <= {"c", "l"}):
                    i += 1
                    continue
                if opt.startswith("-"):
                    return toks[i:], False
                break
            continue
        if base in ("command", "builtin", "nohup", "time", "setsid", "call"):
            i += 1
            while i < len(toks):
                opt = toks[i]
                if opt == "--":
                    i += 1
                    break
                if opt in ("-p", "-v", "-V", "-w"):
                    i += 1
                    continue
                if opt.startswith("-"):
                    return toks[i:], False
                break
            continue
        if base == "nice":
            i += 1
            while i < len(toks):
                opt = toks[i]
                if opt == "--":
                    i += 1
                    break
                if opt in ("-n", "--adjustment"):
                    if i + 1 >= len(toks):
                        return toks[i:], False
                    i += 2
                    continue
                if opt.startswith(("--adjustment=", "-n")) or re.fullmatch(r"-\d+", opt):
                    i += 1
                    continue
                if opt.startswith("-"):
                    return toks[i:], False
                break
            continue
        if base == "sudo":
            i += 1
            while i < len(toks):
                opt = toks[i]
                if opt == "--":
                    i += 1
                    break
                if opt in ("-u", "-g", "-C", "-h", "-p", "-r", "-t", "-T", "-U"):
                    if i + 1 >= len(toks):
                        return toks[i:], False
                    i += 2
                    continue
                if opt in ("-E", "-H", "-n", "-S", "-k", "-K", "-A", "-b", "-P"):
                    i += 1
                    continue
                if opt.startswith("-"):
                    return toks[i:], False
                break
            continue
        break
    return toks[i:], True


def _parse_git_subcommand(toks: list[str]) -> tuple[bool, str | None, int, bool]:
    """Return (is_git, subcommand_or_None, subcmd_index_in_core, has_config_override)."""
    core, understood = _strip_prefix_wrappers(toks)
    if not understood or not core or _exe_basename(core[0]) != "git":
        return False, None, -1, False
    i = 1
    has_cfg = False
    while i < len(core):
        tok = core[i]
        if tok == "--":
            i += 1
            break
        if tok in _GIT_VALUE_OPTS:
            if i + 1 >= len(core):
                return True, None, -1, True
            if tok in ("-c", "--config-env", "--exec-path"):
                has_cfg = True
                if tok in ("-c", "--config-env") and core[i + 1].lower().startswith("alias."):
                    return True, None, -1, True
            i += 2
            continue
        if any(tok.startswith(f"{opt}=") for opt in _GIT_VALUE_OPTS) or (tok.startswith(("-C", "-c")) and len(tok) > 2):
            if tok.startswith(("-c", "--config-env=", "--exec-path=")):
                has_cfg = True
                if tok.lower().startswith(("-calias.", "--config-env=alias.")):
                    return True, None, -1, True
            i += 1
            continue
        if tok in _GIT_BOOL_OPTS:
            i += 1
            continue
        if tok.startswith("-"):
            return True, None, -1, has_cfg
        return True, tok.lower(), i, has_cfg
    if i < len(core):
        return True, core[i].lower(), i, has_cfg
    return True, None, -1, has_cfg


def _command_invokes_forbidden_git(cmd: str, _depth: int = 0) -> bool:
    """Fail-closed detector for git commit / git push across global options, paths, wrappers, and newlines."""
    if not cmd or not cmd.strip():
        return False
    has_git_word = bool(re.search(r"(?i)\bgit(?:\.exe)?\b", cmd))
    if _depth > 3:
        return has_git_word
    segs = _split_shell_segments(cmd)
    if segs is None:
        return has_git_word
    for seg in segs:
        seg_has_git = bool(re.search(r"(?i)\bgit(?:\.exe)?\b", seg))
        if ("`" in seg or "$(" in seg) and seg_has_git:
            return True
        toks = _tokenize_command_segment(seg)
        if toks is None:
            if seg_has_git:
                return True
            continue
        core, understood = _strip_prefix_wrappers(toks)
        if not understood:
            if seg_has_git:
                return True
            continue
        if not core:
            continue
        base = _exe_basename(core[0])
        if base == "eval":
            if _command_invokes_forbidden_git(" ".join(core[1:]), _depth + 1):
                return True
            continue
        if base in _SHELL_WRAPPER_BINS:
            matched_sub = False
            for idx, tok in enumerate(core[1:], start=1):
                low = tok.lower()
                if low in ("-encodedcommand", "-enc"):
                    return True
                is_c_flag = (
                    low in ("-c", "/c", "-command", "--command")
                    or (low.startswith("-") and not low.startswith("--") and len(low) > 1 and "c" in low[1:] and set(low[1:]) <= set("abcdehiklmnorstuvx"))
                )
                if is_c_flag:
                    matched_sub = True
                    if idx + 1 >= len(core):
                        if seg_has_git:
                            return True
                    elif _command_invokes_forbidden_git(core[idx + 1], _depth + 1):
                        return True
            if not matched_sub and seg_has_git:
                return True
            continue
        if base == "xargs" and seg_has_git:
            return True
        is_git, sub, _, _ = _parse_git_subcommand(core)
        if is_git:
            if sub in ("commit", "push") or sub is None:
                return True
        elif seg_has_git and re.search(r"(?i)\b(?:commit|push)\b", seg):
            return True
    return False


def _is_path_within_scope(target: Path, scope_path: Path, *, case_sensitive: bool | None = None) -> bool:
    """Component-wise canonical containment distinguishing exact files from directory descendants."""
    cs = (os.name != "nt") if case_sensitive is None else bool(case_sensitive)
    t_parts = target.parts if cs else tuple(p.lower() for p in target.parts)
    s_parts = scope_path.parts if cs else tuple(p.lower() for p in scope_path.parts)
    if not t_parts or not s_parts:
        return False
    if t_parts == s_parts:
        return True
    if len(t_parts) > len(s_parts) and t_parts[: len(s_parts)] == s_parts:
        try:
            if is_symlink_or_reparse(scope_path):
                return False
            return scope_path.is_dir()
        except OSError:
            return False
    return False


def _is_trusted_system_binary(exe_name: str, workspace_root: Path, *, allow_python_exe: bool = False) -> bool:
    """Verify bare command resolves via PATH to a trusted system directory outside workspace/temp."""
    if not exe_name or "/" in exe_name or "\\" in exe_name or ":" in exe_name or exe_name.startswith("."):
        return False
    found = shutil.which(exe_name)
    if not found:
        return False
    try:
        bin_path = Path(found).resolve()
        st = os.stat(bin_path)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode):
        return False
    if _is_path_within_scope(bin_path, workspace_root):
        return False

    trusted_roots: list[Path] = []
    if os.name == "nt":
        for env_key in ("SYSTEMROOT", "WINDIR", "ProgramFiles", "ProgramFiles(x86)"):
            val = (os.environ.get(env_key) or "").strip()
            if val:
                try:
                    trusted_roots.append(Path(val).resolve())
                except OSError:
                    pass
    else:
        if st.st_mode & 0o022:
            return False
        for raw_dir in ("/bin", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"):
            p = Path(raw_dir)
            if p.exists():
                try:
                    trusted_roots.append(p.resolve())
                except OSError:
                    pass
    if allow_python_exe:
        try:
            trusted_roots.append(Path(sys.executable).resolve().parent)
        except OSError:
            pass
    return any(_is_path_within_scope(bin_path, tr) for tr in trusted_roots)


def _dir_contains_symlink_or_reparse(root_dir: Path) -> bool:
    """Return True if root_dir or any descendant is a symlink or reparse point (no following)."""
    stack = [root_dir]
    while stack:
        cur = stack.pop()
        try:
            if is_symlink_or_reparse(cur):
                return True
            with os.scandir(cur) as it:
                for entry in it:
                    est = os.lstat(entry.path)
                    if stat.S_ISLNK(est.st_mode) or (getattr(est, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)):
                        return True
                    if stat.S_ISDIR(est.st_mode):
                        stack.append(Path(entry.path))
        except OSError:
            return True
    return False


def _parse_safe_read_command(cmd: str, *, workspace_root: Path | None = None) -> tuple[bool, str, list[str]]:
    """Parse a strictly allowlisted direct read-only command and return (ok, reason, target_paths)."""
    if not cmd or not cmd.strip():
        return False, "Empty command", []
    if SHELL_META_RE.search(cmd):
        return False, "Shell chaining/redirection is disallowed", []
    if WORKER_SHELL_EXPANSION_RE.search(cmd):
        return False, "Shell variable expansion, globbing, or metacharacters are disallowed for worker commands", []
    toks = _tokenize_command_segment(cmd)
    if not toks:
        return False, "Malformed command string", []
    exe_tok = toks[0]
    if "/" in exe_tok or "\\" in exe_tok or ":" in exe_tok or exe_tok.startswith("."):
        return False, f"Explicit path executable '{exe_tok}' is disallowed for read-only execution", []
    head = exe_tok.lower()
    if os.name == "nt" and head.endswith(".exe"):
        head = head[:-4]
    if head not in WORKER_SAFE_READ_CMDS:
        return False, f"Command '{head}' is outside the safe read-only allowlist", []
    if workspace_root is not None and not _is_trusted_system_binary(exe_tok, workspace_root):
        return False, f"Executable '{exe_tok}' does not resolve to a trusted system binary", []

    args = toks[1:]
    paths: list[str] = []
    if head == "findstr":
        positionals: list[str] = []
        has_pattern = False
        for tok in args:
            low = tok.lower()
            if low.startswith("/"):
                if low.startswith("/c:"):
                    has_pattern = True
                    continue
                if low in _FINDSTR_SAFE_FLAGS:
                    continue
                return False, f"Disallowed option '{tok}' for findstr", []
            positionals.append(tok)
        if has_pattern:
            paths = positionals
        else:
            if len(positionals) < 2:
                return False, "findstr requires an explicit authorized target path", []
            paths = positionals[1:]
    elif head in ("rg", "grep"):
        no_arg = _RG_NO_ARG_FLAGS if head == "rg" else _GREP_NO_ARG_FLAGS
        val_flags = _RG_VAL_FLAGS if head == "rg" else _GREP_VAL_FLAGS
        has_pattern = False
        positionals = []
        i = 0
        end_opts = False
        while i < len(args):
            tok = args[i]
            if end_opts:
                positionals.append(tok)
                i += 1
                continue
            if tok == "--":
                end_opts = True
                i += 1
                continue
            if tok.startswith("-"):
                if tok in ("-e", "--regexp"):
                    if i + 1 >= len(args):
                        return False, f"Missing pattern argument for {tok}", []
                    has_pattern = True
                    i += 2
                    continue
                if tok.startswith("--regexp="):
                    has_pattern = True
                    i += 1
                    continue
                if tok in val_flags:
                    if i + 1 >= len(args):
                        return False, f"Missing value for option {tok}", []
                    i += 2
                    continue
                if any(tok.startswith(f"{vf}=") for vf in val_flags if vf.startswith("--")):
                    i += 1
                    continue
                if tok in no_arg:
                    i += 1
                    continue
                if not tok.startswith("--") and len(tok) > 2 and all(f"-{ch}" in no_arg for ch in tok[1:]):
                    i += 1
                    continue
                return False, f"Disallowed option '{tok}' for {head}", []
            positionals.append(tok)
            i += 1
        if head == "rg" and "--files" in args:
            paths = positionals
        elif has_pattern:
            paths = positionals
        else:
            if len(positionals) < 2:
                return False, f"{head} requires an explicit authorized target path", []
            paths = positionals[1:]
    else:
        no_arg, val_flags = _SIMPLE_READ_FLAGS[head]
        i = 0
        end_opts = False
        while i < len(args):
            tok = args[i]
            if end_opts:
                paths.append(tok)
                i += 1
                continue
            if tok == "--":
                end_opts = True
                i += 1
                continue
            if tok.startswith("-"):
                if tok in val_flags:
                    if i + 1 >= len(args):
                        return False, f"Missing value for option {tok}", []
                    i += 2
                    continue
                if head in ("head", "tail") and re.fullmatch(r"-(?:n|c)?\d+", tok):
                    i += 1
                    continue
                if tok in no_arg:
                    i += 1
                    continue
                if not tok.startswith("--") and len(tok) > 2 and all(f"-{ch}" in no_arg for ch in tok[1:]):
                    i += 1
                    continue
                return False, f"Disallowed option '{tok}' for {head}", []
            paths.append(tok)
            i += 1

    if not paths:
        return False, f"Read command '{head}' must specify explicit target path(s)", []
    return True, "ok", paths


def _is_safe_git_readonly(core: list[str], workspace_root: Path) -> bool:
    """Strictly classify non-mutating git read commands with trusted executable and safe arguments."""
    if not core or "/" in core[0] or "\\" in core[0] or ":" in core[0] or core[0].startswith("."):
        return False
    if not _is_trusted_system_binary(core[0], workspace_root):
        return False
    is_git, sub, sub_idx, has_cfg = _parse_git_subcommand(core)
    if not is_git or sub is None or has_cfg or sub_idx < 0:
        return False
    sub_args = core[sub_idx + 1 :]
    for tok in sub_args:
        if tok == "--":
            break
        if tok in _GIT_MUTATING_OR_OUTPUT_FLAGS or tok.startswith(("--output=", "-o", "--ext-diff", "--textconv", "--exec-path=")):
            return False
    if sub in _GIT_STRICT_READ_SUBCMDS:
        return True
    if sub == "branch":
        i = 0
        while i < len(sub_args):
            tok = sub_args[i]
            if tok in _GIT_BRANCH_VAL_FLAGS:
                i += 2
                continue
            if tok in _GIT_BRANCH_SAFE_FLAGS or any(tok.startswith(f"{vf}=") for vf in _GIT_BRANCH_VAL_FLAGS):
                i += 1
                continue
            return False
        return True
    if sub == "tag":
        i = 0
        saw_list = not sub_args
        while i < len(sub_args):
            tok = sub_args[i]
            if tok in ("-l", "--list"):
                saw_list = True
                i += 1
                continue
            if tok in _GIT_TAG_VAL_FLAGS:
                i += 2
                continue
            if tok in _GIT_TAG_SAFE_FLAGS or any(tok.startswith(f"{vf}=") for vf in _GIT_TAG_VAL_FLAGS):
                i += 1
                continue
            if saw_list and not tok.startswith("-"):
                i += 1
                continue
            return False
        return saw_list
    if sub == "remote":
        if not sub_args or sub_args in (["-v"], ["--verbose"]):
            return True
        return False
    return False


def _is_primary_readonly_command(cmd: str, *, workspace_root: Path) -> bool:
    """Classify commands provably non-mutating for pre-approval phase and post-tool staleness."""
    if not cmd or not cmd.strip() or SHELL_META_RE.search(cmd) or WORKER_SHELL_EXPANSION_RE.search(cmd):
        return False
    toks = _tokenize_command_segment(cmd)
    if not toks:
        return False
    core, understood = _strip_prefix_wrappers(toks)
    if not understood or not core:
        return False
    if _exe_basename(core[0]) == "git":
        return _is_safe_git_readonly(core, workspace_root)
    exe_tok = core[0]
    if "/" in exe_tok or "\\" in exe_tok or ":" in exe_tok or exe_tok.startswith("."):
        return False
    base = _exe_basename(exe_tok)
    if base == "dualgate":
        return _is_trusted_system_binary(exe_tok, workspace_root, allow_python_exe=True) and not (
            {"init", "validate", "verify-node", "use", "--probe"} & set(core[1:])
        )
    if _PYTHON_BIN_RE.fullmatch(base):
        if not _is_trusted_system_binary(exe_tok, workspace_root, allow_python_exe=True):
            return False
        i = 1
        isolated = False
        while i < len(core) and core[i] != "-m":
            tok = core[i]
            if tok in ("-W", "-X", "--check-hash-based-pycs"):
                i += 2
                continue
            if tok.startswith(("-W", "-X", "--check-hash-based-pycs=")):
                i += 1
                continue
            if tok.startswith("-") and len(tok) > 1 and set(tok[1:]) <= set("bBdEIOqsSuv"):
                if "I" in tok[1:]:
                    isolated = True
                i += 1
                continue
            return False
        if isolated and i + 1 < len(core) and core[i] == "-m" and core[i + 1] == "dualgate":
            return not ({"init", "validate", "verify-node", "use", "--probe"} & set(core[i + 2 :]))
        return False
    ok, _, _ = _parse_safe_read_command(cmd, workspace_root=workspace_root)
    if ok:
        return True
    if base in ("pwd", "which", "where"):
        return _is_trusted_system_binary(exe_tok, workspace_root)
    return False


def _extract_command_write_targets(cmd: str) -> list[str]:
    """Extract explicit file redirection targets from a shell command."""
    targets: list[str] = []
    for m in REDIR_TARGET_RE.finditer(cmd or ""):
        raw = m.group(1) or m.group(2) or m.group(3) or ""
        if raw and raw not in ("/dev/null", "NUL", "nul", "&1", "&2") and not raw.startswith("&"):
            targets.append(raw)
    return targets


class HookCore:
    def __init__(self, workspace_root: Path | str, runs_dir: Path | str | None = None) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.config: DualGateConfig = load_config(self.workspace_root)
        eff_runs = Path(runs_dir).resolve() if runs_dir is not None else default_runs_dir(self.workspace_root)
        self.runs_dir = ensure_runs_root(eff_runs)

    def _detect_role(self, ev: HookEvent) -> dict[str, Any]:
        sessions = load_sessions(self.runs_dir)
        entry = sessions.get(ev.session_id, {}) if ev.session_id else {}
        hdr = parse_worker_header(ev.prompt_text)

        if entry.get("is_subagent") and entry.get("task_id") and entry.get("worker_id"):
            b_tid, b_wid = str(entry["task_id"]), str(entry["worker_id"])
            b_ep, b_lid = entry.get("worker_epoch"), str(entry.get("worker_lease_id") or "")
            conflict = hdr is not None and (hdr[0], hdr[1], hdr[2], hdr[3]) != (b_tid, b_wid, b_ep, b_lid)
            return {
                "is_subagent": True, "task_id": b_tid, "worker_id": b_wid,
                "epoch": b_ep, "lease_id": b_lid, "binding_conflict": conflict,
            }

        if hdr is not None:
            tid, wid, ep, lid = hdr
            lease_verified = False
            if tid and wid and ep is not None and lid:
                ok, _, _ = verify_active_lease(self.runs_dir, task_id=tid, worker_id=wid, lease_id=lid, epoch=ep)
                lease_verified = bool(ok)
            if lease_verified and ev.session_id:
                bind_conversation_task(ev.session_id, tid, is_subagent=True, worker_id=wid, runs_dir=self.runs_dir)
                with file_lock(self.runs_dir / "_runtime" / "sessions.lock"):
                    sess = load_sessions(self.runs_dir)
                    sess.setdefault(ev.session_id, {}).update({"worker_epoch": ep, "worker_lease_id": lid})
                    save_sessions(sess, self.runs_dir)
            return {
                "is_subagent": True, "task_id": tid, "worker_id": wid,
                "epoch": ep, "lease_id": lid if lease_verified else "",
                "binding_conflict": False, "lease_verified": lease_verified,
            }

        if os.environ.get("DUALGATE_SUBAGENT", "").strip() or os.environ.get("DUALGATE_WORKER_ID", "").strip():
            return {
                "is_subagent": True,
                "task_id": str(entry.get("task_id") or ""),
                "worker_id": os.environ.get("DUALGATE_WORKER_ID", "").strip() or str(entry.get("worker_id") or ""),
                "epoch": entry.get("worker_epoch"),
                "lease_id": str(entry.get("worker_lease_id") or ""),
                "binding_conflict": False,
            }

        return {
            "is_subagent": False, "task_id": str(entry.get("task_id") or ""),
            "worker_id": "", "epoch": None, "lease_id": "", "binding_conflict": False,
        }

    def _inspect_target_path(self, raw_path: str, cwd: str) -> dict[str, Any]:
        """Inspect both requested workspace-relative path and resolved canonical destination fail-closed."""
        if not isinstance(raw_path, str) or raw_path == "" or "\x00" in raw_path:
            return {"ok": False, "error": "Empty or invalid path", "resolved": None, "rel": None, "req_rel": None, "escaped": True, "has_symlink": False}
        try:
            base = Path(cwd).resolve() if cwd else self.workspace_root
        except OSError:
            return {"ok": False, "error": f"Unable to resolve cwd: {cwd}", "resolved": None, "rel": None, "req_rel": None, "escaped": True, "has_symlink": False}
        raw_p = Path(raw_path)
        joined = raw_p if raw_p.is_absolute() else (base / raw_p)

        # Compute lexical workspace-relative path if requested path lies inside workspace_root
        req_rel: str | None = None
        try:
            norm_req = Path(os.path.normpath(str(joined)))
            if _is_path_within_scope(norm_req, self.workspace_root):
                req_rel = normalize_rel_path(norm_req.relative_to(self.workspace_root).as_posix())
        except Exception:
            req_rel = None

        # Check target and ancestors strictly inside workspace_root for symlink/reparse points
        has_symlink = False
        try:
            checked: list[Path] = []
            cur = joined
            while True:
                if cur == self.workspace_root:
                    break
                try:
                    if cur.exists() and not is_symlink_or_reparse(cur) and cur.resolve() == self.workspace_root:
                        break
                except OSError:
                    pass
                checked.append(cur)
                par = cur.parent
                if par == cur:
                    break
                cur = par
            # Only enforce symlink checks on components inside workspace_root (external paths fail escaped check below)
            if cur == self.workspace_root or (cur.exists() and not is_symlink_or_reparse(cur) and cur.resolve() == self.workspace_root):
                for item in checked:
                    if is_symlink_or_reparse(item):
                        has_symlink = True
                        break
            elif is_symlink_or_reparse(joined):
                has_symlink = True
        except OSError:
            return {"ok": False, "error": f"Unable to stat target path: {raw_path}", "resolved": None, "rel": None, "req_rel": req_rel, "escaped": True, "has_symlink": True}

        try:
            resolved = joined.resolve()
        except OSError:
            return {"ok": False, "error": f"Unable to resolve target path: {raw_path}", "resolved": None, "rel": None, "req_rel": req_rel, "escaped": True, "has_symlink": has_symlink}

        if os.name == "nt" and joined.name != resolved.name and joined.name.rstrip(" .") == resolved.name:
            resolved = resolved.parent / joined.name

        in_ws = _is_path_within_scope(resolved, self.workspace_root)
        rel: str | None = None
        if in_ws:
            try:
                rel_posix = resolved.relative_to(self.workspace_root).as_posix()
                rel = normalize_rel_path(rel_posix) if rel_posix not in ("", ".") else "."
            except Exception:
                rel = None
        return {
            "ok": True, "error": "", "resolved": resolved, "rel": rel, "req_rel": req_rel,
            "escaped": not in_ws, "has_symlink": has_symlink,
        }

    def _verify_worker_lease_for_role(self, role: dict[str, Any]) -> tuple[bool, str, dict[str, Any] | None]:
        tid = str(role.get("task_id") or "").strip()
        wid = str(role.get("worker_id") or "").strip()
        lid = str(role.get("lease_id") or "").strip()
        ep = role.get("epoch")
        if not tid or not wid or not lid or ep is None:
            return False, "Missing required worker lease credentials (task_id, worker_id, epoch, lease_id)", None
        return verify_active_lease(self.runs_dir, task_id=tid, worker_id=wid, lease_id=lid, epoch=ep)

    def _candidate_tasks_for_session(self, role: dict[str, Any]) -> list[tuple[str, dict[str, Any], dict[str, Any]]]:
        """Return bound task or all unfinished tasks when session is unbound (fail-closed across multi-task workspaces)."""
        tid = role.get("task_id") or ""
        if tid and (self.runs_dir / tid / "task.json").is_file():
            eff, t, s = compute_effective_state(self.runs_dir / tid)
            s["phase"] = eff
            return [(tid, t, s)]
        out: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
        for item in list_tasks(self.runs_dir, include_done=False):
            u_tid = item["task_id"]
            eff, t, s = compute_effective_state(self.runs_dir / u_tid)
            s["phase"] = eff
            out.append((u_tid, t, s))
        return out

    def _active_task_for_session(self, role: dict[str, Any]) -> tuple[str, dict[str, Any], dict[str, Any]] | None:
        cands = self._candidate_tasks_for_session(role)
        return cands[0] if len(cands) == 1 else None

    def on_session_start(self, ev: HookEvent) -> HookDecision:
        role = self._detect_role(ev)
        if role["is_subagent"]:
            return HookDecision(
                action="inject",
                system_message=(
                    "[DualGate Worker Guardrail] You are a delegated worker. Stay strictly inside your leased scope, "
                    "do not spawn subagents, do not run DualGate control commands, and report concise results."
                ),
            )
        prof = active_profile_config(self.config)
        unfinished = list_tasks(self.runs_dir, include_done=False)
        lines = [
            f"[DualGate Active] Profile: {prof.name} ({recipient_id(prof)}, effort={prof.effort})",
            "- Routing: Level 0 (direct Q&A), Level 1 (light doc + validate), Level 2/3 (plan -> plan-review -> execute -> validate -> final-review -> accept).",
        ]
        if unfinished:
            lines.append(f"- Unfinished tasks ({len(unfinished)}); resume rather than duplicating:")
            for item in unfinished[:5]:
                hint = task_guidance(self.runs_dir, item["phase"], item, item)["next_action"]
                lines.append(f"  * {item['task_id']} [L{item['level']} | {item['phase']}] -> {hint}")
        return HookDecision(action="inject", system_message="\n".join(lines))

    def on_prompt_submit(self, ev: HookEvent) -> HookDecision:
        if ev.invocation_num > 0:
            return HookDecision(action="noop")
        role = self._detect_role(ev)
        if role["is_subagent"]:
            return HookDecision(
                action="inject",
                system_message=f"[DualGate Worker Context] task_id={role['task_id'] or 'unassigned'} worker_id={role['worker_id'] or 'subagent'} lease_id={role['lease_id'] or 'none'}.",
            )
        if ev.prompt_text and USER_PAUSE_RE.search(ev.prompt_text) and not NEGATED_PAUSE_RE.search(ev.prompt_text):
            if ev.session_id:
                with file_lock(self.runs_dir / "_runtime" / "sessions.lock"):
                    sess = load_sessions(self.runs_dir)
                    sess.setdefault(ev.session_id, {})["user_paused"] = True
                    save_sessions(sess, self.runs_dir)
            return HookDecision(action="inject", system_message="[DualGate] User pause intent noted; Stop hook will allow immediate stop.")
        route = route_prompt(ev.prompt_text, security_cfg=self.config.security)
        active = self._active_task_for_session(role)
        if active:
            tid, t, s = active
            hint = task_guidance(self.runs_dir, s["phase"], t, s)["next_action"]
            return HookDecision(
                action="inject",
                system_message=f"[DualGate Active Task] {tid} [L{t['level']} | {s['phase']}] -> {hint}",
            )
        if route["should_create_task"]:
            return HookDecision(
                action="inject",
                system_message=f"[DualGate Router Suggestion] Level {route['level']} ({route['task_type']}): {route['reason']}.",
            )
        return HookDecision(action="noop")

    def on_pre_tool_use(self, ev: HookEvent) -> HookDecision:
        if ev.tool_kind != "READ_FS" and Admission(self.runs_dir).snapshot()["mode"] != "open":
            return HookDecision(action="deny", reason="Maintenance in progress")
        role = self._detect_role(ev)
        if role.get("binding_conflict"):
            return HookDecision(action="deny", reason="Worker session header conflict; refusing rebinding")

        candidate_tasks = self._candidate_tasks_for_session(role)

        if ev.tool_kind == "EXEC_CMD":
            cmd = ev.command or ""
            if _command_invokes_forbidden_git(cmd):
                return HookDecision(action="deny", reason="Automatic git commit/push is blocked; explicit human confirmation required")
            if DESTRUCTIVE_PROTECTED_CMD_RE.search(cmd):
                return HookDecision(action="deny", reason="Destructive deletion of raw data or secrets is blocked")
            if role["is_subagent"]:
                if WORKER_FORBIDDEN_CLI_RE.search(cmd):
                    return HookDecision(action="deny", reason="Workers cannot invoke DualGate orchestrator control commands")
                ok_l, l_reason, rec = self._verify_worker_lease_for_role(role)
                if not ok_l or rec is None:
                    return HookDecision(action="deny", reason=f"Worker lease invalid: {l_reason}")
                ok_cmd, c_reason, cmd_paths = _parse_safe_read_command(cmd, workspace_root=self.workspace_root)
                if not ok_cmd:
                    return HookDecision(action="deny", reason=c_reason)
                allowed_phys = [Path(ap) for ap in (list(rec.get("write_scopes", [])) + list(rec.get("read_scopes", [])))]
                for raw_p in cmd_paths:
                    info = self._inspect_target_path(raw_p, ev.cwd)
                    if not info["ok"] or info["escaped"] or info["has_symlink"]:
                        return HookDecision(action="deny", reason=f"Worker command path outside trusted workspace: {raw_p}")
                    if info["rel"] and info["rel"] != "." and is_hard_forbidden_path(info["rel"], self.config.security):
                        return HookDecision(action="deny", reason=f"Worker command hits hard-forbidden path: {info['rel']}")
                    if not any(_is_path_within_scope(info["resolved"], ap) for ap in allowed_phys):
                        return HookDecision(action="deny", reason=f"Worker command path outside active lease scope: {raw_p}")
                    if info["resolved"].is_dir() and _dir_contains_symlink_or_reparse(info["resolved"]):
                        return HookDecision(action="deny", reason=f"Worker command directory contains forbidden symlink/reparse point: {raw_p}")
                return HookDecision(action="allow")

            # Primary session EXEC_CMD: enforce hard-forbidden targets and pre-approval phase restrictions
            redir_targets = _extract_command_write_targets(cmd)
            for raw_t in redir_targets:
                info = self._inspect_target_path(raw_t, ev.cwd)
                if not info["ok"] or info["escaped"] or info["has_symlink"]:
                    return HookDecision(action="deny", reason=f"Command redirection target escapes workspace or uses symlink: {raw_t}")
                for cand in (info["req_rel"], info["rel"]):
                    if cand and cand != "." and is_hard_forbidden_path(cand, self.config.security):
                        return HookDecision(action="deny", reason=f"Command writes to hard-forbidden path: {cand}")
            if not _is_primary_readonly_command(cmd, workspace_root=self.workspace_root):
                if re.search(r"(?i)(?:secrets[/\\]|credentials[/\\]|data[/\\]raw[/\\]|\.env\b|\.(?:pem|p12|key|pfx)\b)", cmd):
                    return HookDecision(action="deny", reason="Mutating command references hard-forbidden secret or raw-data path")
                for seg in (_split_shell_segments(cmd) or []):
                    for tok in (_tokenize_command_segment(seg) or [])[1:]:
                        if not tok or tok.startswith("-"):
                            continue
                        t_info = self._inspect_target_path(tok, ev.cwd)
                        if t_info["ok"] and not t_info["escaped"]:
                            for cand in (t_info["req_rel"], t_info["rel"]):
                                if cand and cand != "." and is_hard_forbidden_path(cand, self.config.security):
                                    return HookDecision(action="deny", reason=f"Mutating command references hard-forbidden path: {cand}")
                for tid, t, s in candidate_tasks:
                    if int(t["level"]) >= 2 and s["phase"] in PRE_APPROVAL_PHASES:
                        return HookDecision(
                            action="deny",
                            reason=f"Task {tid} is in {s['phase']}; plan review must PASS before running non-read-only commands",
                        )
            return HookDecision(action="allow")

        if role["is_subagent"]:
            if ev.tool_kind == "SPAWN_AGENT":
                return HookDecision(action="deny", reason="Delegated workers cannot spawn nested subagents or swarms")
            if ev.tool_kind in ("WRITE_FS", "READ_FS"):
                ok_l, l_reason, rec = self._verify_worker_lease_for_role(role)
                if not ok_l or rec is None:
                    return HookDecision(action="deny", reason=f"Worker lease invalid: {l_reason}")
                if ev.target_extraction_incomplete or not ev.target_paths:
                    return HookDecision(action="deny", reason=f"Worker {ev.tool_kind} target path(s) could not be determined")
                allowed_phys = (
                    [Path(ap) for ap in rec.get("write_scopes", [])]
                    if ev.tool_kind == "WRITE_FS"
                    else [Path(ap) for ap in (list(rec.get("write_scopes", [])) + list(rec.get("read_scopes", [])))]
                )
                for raw_p in ev.target_paths:
                    info = self._inspect_target_path(raw_p, ev.cwd)
                    if not info["ok"] or info["escaped"] or info["has_symlink"]:
                        return HookDecision(action="deny", reason=f"Worker {ev.tool_kind} target escapes workspace or uses symlink: {raw_p}")
                    for cand in (info["req_rel"], info["rel"]):
                        if cand and cand != "." and is_hard_forbidden_path(cand, self.config.security):
                            return HookDecision(action="deny", reason=f"Worker {ev.tool_kind} hits hard-forbidden path: {cand}")
                    if not any(_is_path_within_scope(info["resolved"], ap) for ap in allowed_phys):
                        return HookDecision(action="deny", reason=f"Worker {ev.tool_kind} path outside active lease scope: {raw_p}")

        if ev.tool_kind == "WRITE_FS":
            if ev.target_extraction_incomplete or not ev.target_paths:
                return HookDecision(action="deny", reason="Refusing filesystem write with undetermined target paths")
            for raw_p in ev.target_paths:
                info = self._inspect_target_path(raw_p, ev.cwd)
                if not info["ok"]:
                    return HookDecision(action="deny", reason=f"Write target resolution failed: {info['error']}")
                if info["escaped"] or info["has_symlink"]:
                    return HookDecision(action="deny", reason=f"Write target escapes workspace or traverses symlink: {raw_p}")
                candidates = [c for c in (info["req_rel"], info["rel"]) if c and c != "."]
                if not candidates:
                    return HookDecision(action="deny", reason=f"Write target does not resolve to a valid workspace file: {raw_p}")
                for cand in candidates:
                    if is_hard_forbidden_path(cand, self.config.security):
                        return HookDecision(action="deny", reason=f"Write hits hard-forbidden path: {cand}")
                    for tid, t, s in candidate_tasks:
                        if int(t["level"]) >= 2 and s["phase"] in PRE_APPROVAL_PHASES:
                            if is_protected_level2_path(cand, self.config.security) or path_matches_scope(cand, t["write_scope"]):
                                return HookDecision(
                                    action="deny",
                                    reason=f"Task {tid} is in {s['phase']}; plan review must PASS before modifying {cand}",
                                )
        return HookDecision(action="allow")

    def on_post_tool_use(self, ev: HookEvent) -> HookDecision:
        if ev.tool_kind not in ("WRITE_FS", "EXEC_CMD"):
            return HookDecision(action="noop")
        if ev.tool_kind == "EXEC_CMD" and _is_primary_readonly_command(ev.command or "", workspace_root=self.workspace_root):
            return HookDecision(action="noop")
        role = self._detect_role(ev)
        candidate_tasks = self._candidate_tasks_for_session(role)
        if not candidate_tasks:
            return HookDecision(action="noop")
        raw_targets = list(ev.target_paths) if ev.tool_kind == "WRITE_FS" else _extract_command_write_targets(ev.command or "")
        rels: list[str] = []
        for raw_p in raw_targets:
            info = self._inspect_target_path(raw_p, ev.cwd)
            rel = info.get("rel")
            if rel and rel != "." and rel not in rels:
                rels.append(rel)
        bound = bool(role.get("task_id"))
        for tid, t, _ in candidate_tasks:
            # For EXEC_CMD, parsed redirection targets are not a complete mutation set, so never skip unbound tasks.
            if ev.tool_kind == "WRITE_FS" and not bound and len(candidate_tasks) > 1 and rels:
                if not any(path_matches_scope(r, t.get("write_scope", [])) for r in rels):
                    continue
            tdir = task_dir_for(tid, self.runs_dir)
            with file_lock(tdir / ".lock"):
                s = read_json(tdir / "state.json")
                aff = list(s.get("affected_files") or [])
                for rel in rels:
                    if rel not in aff:
                        aff.append(rel)
                s["affected_files"] = sorted(set(aff))
                s["validation_stale"] = True
                if s.get("phase") in ("AWAIT_SIGNOFF", "DONE"):
                    s["phase"] = "STALE"
                s["updated_at"] = utc_now_iso()
                write_json(tdir / "state.json", s)
        return HookDecision(action="noop")

    def on_stop(self, ev: HookEvent) -> HookDecision:
        role = self._detect_role(ev)
        if role["is_subagent"]:
            return HookDecision(action="allow")
        if ev.termination_reason in ("USER_CANCELED", "TERMINAL_STEP_TYPE", "ERROR", "RATE_LIMIT"):
            return HookDecision(action="allow")
        sessions = load_sessions(self.runs_dir)
        if ev.session_id and sessions.get(ev.session_id, {}).get("user_paused"):
            return HookDecision(action="allow")
        active = self._active_task_for_session(role)
        if not active:
            return HookDecision(action="allow")
        tid, t, s = active
        if s.get("user_paused") or s["phase"] in ("DONE", "BLOCKED", "WAITING_AUTHORIZATION"):
            return HookDecision(action="allow")
        guidance = task_guidance(self.runs_dir, s["phase"], t, s)
        if guidance["block_reason"]:
            return HookDecision(action="allow")
        tdir = task_dir_for(tid, self.runs_dir)
        with file_lock(tdir / ".lock"):
            st = read_json(tdir / "state.json")
            cnt = int(st.get("stop_continue_count", 0))
            if cnt >= MAX_STOP_CONTINUES or (ev.stop_hook_active and cnt >= MAX_STOP_CONTINUES):
                return HookDecision(action="allow")
            st["stop_continue_count"] = cnt + 1
            st["updated_at"] = utc_now_iso()
            write_json(tdir / "state.json", st)
        return HookDecision(
            action="continue",
            reason=f"DualGate task {tid} is unfinished ({s['phase']}). Next step: {guidance['next_action']}",
        )
