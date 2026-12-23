"""Five-tier local verification runner with formal/precheck separation and deliverable auditing."""
from __future__ import annotations

import ast
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
from typing import Any

from .policy import SecurityViolationError, is_symlink_or_reparse, normalize_rel_path, safe_read_text, verify_trusted_workspace_root
from .state import append_audit, compute_deliverable_fingerprint, compute_plan_binding, file_lock, read_json, utc_now_iso, write_json

VALID_TIERS = ("static_checks", "unit_tests", "live_integration", "hook_tests", "data_integrity")
_TIER_ALIASES = {"mock_unit_tests": "unit_tests", "live_model_integration": "live_integration", "hook_trigger_tests": "hook_tests"}
STUB_ONLY_RE = re.compile(r"(?i)^\s*(?:todo|tbd|pending|wip|placeholder|none|n/?a)\s*\.?\s*$")
UNITTEST_RE = re.compile(r"(?m)^-{60,}\r?\nRan\s+(\d+)\s+tests?\s+in\s+[0-9.]+s\r?\n\r?\n(OK|FAILED|NO TESTS RAN)")
PYTEST_RE = re.compile(r"(?m)(?:^|[\s=,])(\d+)\s+passed\b[^\r\n]*\bin\s+[0-9.]+s")
PYTEST_ZERO_RE = re.compile(r"(?mi)\bno tests ran\b")
CARGO_RE = re.compile(r"(?m)^test result:\s*ok\.\s*(\d+)\s+passed;\s*0\s+failed\b")
GO_PASS_TEST_RE = re.compile(r"(?m)^---\s+PASS:\s+\S+")
GO_FAIL_RE = re.compile(r"(?m)^FAIL\b")
_GO_NON_EXEC_FLAGS = frozenset({"-list", "--list", "-c", "-n", "-h", "-help", "--help"})
JS_TEST_RE = re.compile(r"(?m)^\s*Tests?:?\s+(\d+)\s+passed\b")
NODE_TEST_RE = re.compile(r"(?m)^(?:#|\u2139)\s*pass\s+(\d+)\s*$")
_PYTHON_EXE_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?$|^py$")
_PY_VER_FLAG_RE = re.compile(r"^-\d+(?:\.\d+)*(?:-32|-64)?$")
_PYTEST_EXE_RE = re.compile(r"^(?:pytest|py\.test|pytest-\d+(?:\.\d+)*)$")


def normalize_tier(tier: str) -> str:
    raw = str(tier or "static_checks").strip()
    mapped = _TIER_ALIASES.get(raw, raw)
    if mapped not in VALID_TIERS:
        raise ValueError(f"Unsupported validation tier: {tier!r}")
    return mapped


def audit_deliverables(ws_root: Path, write_scope: list[str]) -> dict[str, Any]:
    ws_real = verify_trusted_workspace_root(ws_root)
    checked: list[str] = []
    errors: list[str] = []
    for raw in write_scope:
        norm = normalize_rel_path(raw)
        p = ws_real / norm
        if is_symlink_or_reparse(p):
            raise SecurityViolationError(f"Refusing symlink deliverable: {norm}")
        if not p.exists():
            continue
        files = [c for c in sorted(p.rglob("*")) if c.is_file()] if p.is_dir() else [p]
        for fp in files:
            rel = fp.relative_to(ws_real).as_posix()
            text = safe_read_text(fp, ws_real)
            if not text.strip() or STUB_ONLY_RE.match(text):
                errors.append(f"Empty or placeholder stub deliverable: {rel}")
                continue
            if fp.suffix == ".py":
                try:
                    ast.parse(text, filename=rel)
                except SyntaxError as exc:
                    errors.append(f"Python syntax error in {rel}: {exc}")
                    continue
            elif fp.suffix == ".json":
                try:
                    json.loads(text)
                except json.JSONDecodeError as exc:
                    errors.append(f"Invalid JSON in {rel}: {exc}")
                    continue
            checked.append(rel)
    ok = not errors and bool(checked)
    return {
        "name": "deliverable_content_audit",
        "tier": "static_checks",
        "cmd": "(internal deliverable content & AST audit)",
        "is_mandatory": True,
        "returncode": 0 if ok else 1,
        "status": "PASS" if ok else "FAIL",
        "test_count": 0,
        "duration_s": 0.0,
        "output_tail": (f"Verified {len(checked)} deliverable(s)" if ok else "; ".join(errors or ["No deliverable files found"])),
    }


def _sanitize_cmd_and_output(text: str, ws_real: Path) -> str:
    out = text or ""
    exe_res = str(Path(sys.executable).resolve())
    home_str = str(Path.home())
    ws_str = str(ws_real)
    for raw, repl in (
        (sys.executable, "python"),
        (sys.executable.replace("\\", "\\\\"), "python"),
        (exe_res, "python"),
        (exe_res.replace("\\", "\\\\"), "python"),
        (ws_str, "<WORKSPACE>"),
        (ws_str.replace("\\", "\\\\"), "<WORKSPACE>"),
        (ws_real.as_posix(), "<WORKSPACE>"),
        (home_str, "<HOME>"),
        (home_str.replace("\\", "\\\\"), "<HOME>"),
        (Path.home().as_posix(), "<HOME>"),
    ):
        if raw and len(raw) > 3:
            out = re.sub(re.escape(raw), repl, out, flags=re.IGNORECASE)
    return out


def domain_review_evidence(validation, definitions, root):
    """Project trusted validator commands to fingerprints before any packet is built."""
    expected = {s["name"]: _sanitize_cmd_and_output(s["cmd"].strip(), root) for s in definitions}
    checks = []
    seen = set()
    for item in validation["checks"]:
        row = dict(item)
        name = row["name"]
        if name in expected:
            if (name in seen or row.get("is_mandatory") is not True or row.get("cmd") != expected[name]
                    or "command" in row):
                raise SecurityViolationError("Domain validator evidence changed. Revalidate before review.")
            seen.add(name)
            row["cmd"] = "domain-validator sha256=" + sha256(row["cmd"].encode("utf-8")).hexdigest()
        checks.append(row)
    if seen != set(expected):
        raise SecurityViolationError("Missing mandatory domain validator evidence")
    return dict(validation, checks=checks)


def _tokenize_direct_command(cmd: str) -> list[str] | None:
    """Tokenize a direct (non-shell) invocation, rejecting shell operators and control characters."""
    if not isinstance(cmd, str) or not cmd.strip() or "\n" in cmd or "\r" in cmd:
        return None
    s = cmd.strip()
    tokens: list[str] = []
    if " " in sys.executable and (
        s == sys.executable or s.startswith(sys.executable + " ") or s.startswith(sys.executable + "\t")
    ):
        tokens.append(sys.executable)
        s = s[len(sys.executable):].lstrip(" \t")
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
            if ch == "`" or (ch == "$" and i + 1 < n and s[i + 1] == "("):
                return None
            if ch == "\\" and i + 1 < n:
                if os.name != "nt" and s[i + 1] in ('"', "\\", "$", "`"):
                    cur.append(s[i + 1])
                    i += 2
                    continue
                if os.name == "nt" and s[i + 1] == '"':
                    cur.append('"')
                    i += 2
                    continue
            cur.append(ch)
            i += 1
            continue
        if ch in ";&|<>`$()":
            return None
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
    return tokens or None


def verification_env() -> dict[str, str]:
    """Do not hand arbitrary host credentials to tests or DAG verification jobs."""
    keep = {"PATH", "HOME", "USER", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TEMP", "TMP",
            "SYSTEMROOT", "WINDIR", "PATHEXT", "USERPROFILE", "LOCALAPPDATA", "APPDATA",
            "HOMEDRIVE", "HOMEPATH", "COMSPEC", "VIRTUAL_ENV"}
    env = {k: v for k, v in os.environ.items() if k.upper() in keep}
    env.update(PYTHONUTF8="1", PYTHONIOENCODING="utf-8", PYTHONDONTWRITEBYTECODE="1")
    return env


def verification_argv(cmd: str) -> list[str]:
    argv = _tokenize_direct_command(cmd)
    if not argv or not argv[0] or "\0" in cmd:
        raise SecurityViolationError("Expected one direct verification command without shell operators")
    exe = argv[0]
    resolved = (shutil.which(exe) or exe) if "/" not in exe and "\\" not in exe else exe
    if Path(resolved).stem.lower() in {"sh", "bash", "zsh", "dash", "cmd", "powershell", "pwsh"} or (
        os.name == "nt" and Path(resolved).suffix.lower() in {".cmd", ".bat", ".ps1"}
    ):
        raise SecurityViolationError("Shell verification commands are not supported")
    return [resolved, *argv[1:]]


def _parse_direct_test_runner(cmd: str) -> tuple[str | None, list[str]]:
    """Identify a directly invoked recognized test runner (rejecting shell wrappers and arbitrary scripts)."""
    tokens = _tokenize_direct_command(cmd)
    if not tokens:
        return None, []
    exe_base = re.sub(r"\.(?:exe|cmd|bat)$", "", Path(tokens[0]).name.lower())
    if _PYTHON_EXE_RE.fullmatch(exe_base):
        i = 1
        if exe_base == "py" and i < len(tokens) and _PY_VER_FLAG_RE.fullmatch(tokens[i]):
            i += 1
        while i < len(tokens):
            tok = tokens[i]
            if tok == "-m":
                if i + 1 < len(tokens) and tokens[i + 1] in ("unittest", "pytest"):
                    return tokens[i + 1], tokens
                return None, []
            if tok in ("-W", "-X", "--check-hash-based-pycs"):
                i += 2
                continue
            if tok.startswith(("-W", "-X", "--check-hash-based-pycs=")):
                i += 1
                continue
            if tok.startswith("-") and len(tok) > 1 and set(tok[1:]) <= set("bBdEIOqsSuv"):
                i += 1
                continue
            return None, []
        return None, []
    if _PYTEST_EXE_RE.fullmatch(exe_base):
        return "pytest", tokens
    if exe_base == "cargo":
        i = 1
        if i < len(tokens) and tokens[i].startswith("+"):
            i += 1
        while i < len(tokens):
            tok = tokens[i]
            if tok == "test":
                return "cargo", tokens
            if tok in ("-q", "-v", "-vv", "--quiet", "--verbose", "--locked", "--frozen", "--offline"):
                i += 1
                continue
            if tok in ("--color", "--manifest-path", "-Z", "--config", "-C"):
                i += 2
                continue
            if tok.startswith(("--color=", "--manifest-path=", "--config=")):
                i += 1
                continue
            return None, []
        return None, []
    if exe_base == "go":
        if len(tokens) >= 2 and tokens[1] == "test":
            for tok in tokens[2:]:
                if tok in _GO_NON_EXEC_FLAGS or tok.startswith(("-list=", "--list=")):
                    return None, []
            return "go", tokens
        return None, []
    if exe_base in ("jest", "vitest", "mocha"):
        return "js", tokens
    if exe_base == "node":
        seen_test = False
        for tok in tokens[1:]:
            if tok == "--":
                break
            if (
                tok in ("-e", "--eval", "-p", "--print", "-c", "--check", "-r", "--require", "--import", "--loader")
                or tok.startswith(("--eval=", "--print=", "--check=", "--require=", "--import=", "--loader="))
                or (tok.startswith("-") and not tok.startswith("--") and len(tok) > 1 and any(ch in tok[1:] for ch in "epcr"))
            ):
                return None, []
            if tok == "--test":
                seen_test = True
            elif not seen_test and not tok.startswith("-"):
                return None, []
        if seen_test:
            return "node_test", tokens
        return None, []
    return None, []


def _extract_runner_tests(cmd: str, combined_output: str, returncode: int) -> tuple[bool, int]:
    if returncode != 0:
        return False, 0
    runner_kind, _ = _parse_direct_test_runner(cmd)
    if runner_kind is None:
        return False, 0
    if runner_kind == "unittest":
        matches = list(UNITTEST_RE.finditer(combined_output))
        if matches and all(m.group(2) == "OK" and int(m.group(1)) > 0 for m in matches):
            return True, int(matches[-1].group(1))
        return False, 0
    if runner_kind == "pytest":
        if PYTEST_ZERO_RE.search(combined_output):
            return False, 0
        if m := PYTEST_RE.search(combined_output):
            cnt = int(m.group(1))
            return cnt > 0, cnt
        return False, 0
    if runner_kind == "cargo":
        total = sum(int(m.group(1)) for m in CARGO_RE.finditer(combined_output))
        return total > 0, total
    if runner_kind == "go":
        if GO_FAIL_RE.search(combined_output):
            return False, 0
        if pass_hits := GO_PASS_TEST_RE.findall(combined_output):
            return True, len(pass_hits)
        return False, 0
    if runner_kind == "js":
        if m := JS_TEST_RE.search(combined_output):
            cnt = int(m.group(1))
            return cnt > 0, cnt
        return False, 0
    if runner_kind == "node_test":
        if m := NODE_TEST_RE.search(combined_output):
            cnt = int(m.group(1))
            return cnt > 0, cnt
        return False, 0
    return False, 0


def _summarize_check_output(combined: str, *, passed: bool) -> str:
    """Keep full failure head+tail up to 4000 chars and elide verbose middle of passing logs."""
    if not passed:
        if len(combined) <= 4000:
            return combined
        omitted = len(combined) - 4000
        return f"{combined[:2000]}\n... [{omitted} chars elided] ...\n{combined[-2000:]}"
    if len(combined) <= 1200:
        return combined
    omitted = len(combined) - 1000
    return f"{combined[:500]}\n... [{omitted} chars elided] ...\n{combined[-500:]}"


def run_validation_suite(
    task_dir: Path,
    *,
    commands: list[dict[str, Any]] | None = None,
    precheck_only: bool = False,
    require_nonzero_tests: bool = False,
    timeout_s: int = 300,
) -> dict[str, Any]:
    with file_lock(task_dir / ".lock"):
        task_obj = read_json(task_dir / "task.json")
        state_obj = read_json(task_dir / "state.json")
        ws_real = verify_trusted_workspace_root(task_obj["workspace_root"], expected_real_root=str(task_obj.get("trusted_workspace_real_root") or ""))
        pre_deliv_sha = compute_deliverable_fingerprint(
            ws_real, task_obj.get("write_scope", []), state_obj.get("affected_files", []), expected_real_root=str(ws_real)
        )
        pre_plan_sha = compute_plan_binding(task_dir)
        checks: list[dict[str, Any]] = [audit_deliverables(ws_real, list(task_obj.get("write_scope", [])))]
        tiers: dict[str, str] = {t: "SKIPPED" for t in VALID_TIERS}
        tiers["static_checks"] = checks[0]["status"]
        total_tests = 0
        mandatory_names = ["deliverable_content_audit"]
        skipped_mandatory: list[str] = []

        for idx, spec in enumerate(commands or [], start=1):
            name = str(spec.get("name") or f"check_{idx}")
            tier = normalize_tier(str(spec.get("tier") or "static_checks"))
            cmd = str(spec.get("cmd") or "").strip()
            is_mand = bool(spec.get("is_mandatory", False))
            if is_mand and name not in mandatory_names:
                mandatory_names.append(name)
            t0 = time.monotonic()
            try:
                proc = subprocess.run(
                    verification_argv(cmd), cwd=ws_real, env=verification_env(), shell=False,
                    stdin=subprocess.DEVNULL, capture_output=True, text=True,
                    encoding="utf-8", errors="replace", timeout=timeout_s,
                )
                rc = proc.returncode
                combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
            except SecurityViolationError as exc:
                rc = 126
                combined = str(exc)
            except OSError:
                rc = 127
                combined = "Verification executable unavailable"
            except subprocess.TimeoutExpired:
                rc = 124
                combined = f"Command timed out after {timeout_s}s"
            dur = round(time.monotonic() - t0, 3)
            verified, tcount = _extract_runner_tests(cmd, combined, rc)
            if verified:
                total_tests += tcount
            status = "PASS" if rc == 0 else "FAIL"
            checks.append({
                "name": name, "tier": tier, "cmd": _sanitize_cmd_and_output(cmd, ws_real), "is_mandatory": is_mand, "returncode": rc,
                "status": status, "test_count": tcount, "runner_verified": verified,
                "duration_s": dur, "output_tail": _sanitize_cmd_and_output(_summarize_check_output(combined, passed=(rc == 0)), ws_real),
            })
            if tiers[tier] != "FAIL":
                tiers[tier] = status

        if require_nonzero_tests and not precheck_only:
            mandatory_names.append("nonzero_test_cases_gate")
            nz_ok = total_tests > 0
            checks.append({
                "name": "nonzero_test_cases_gate", "tier": "unit_tests", "cmd": "(internal runner test count audit)",
                "is_mandatory": True, "returncode": 0 if nz_ok else 1, "status": "PASS" if nz_ok else "FAIL",
                "test_count": total_tests, "duration_s": 0.0,
                "output_tail": f"Observed {total_tests} runner-verified test case(s)." if nz_ok else "Zero runner-verified tests executed",
            })
            if not nz_ok:
                tiers["unit_tests"] = "FAIL"

        post_deliv_sha = compute_deliverable_fingerprint(
            ws_real, task_obj.get("write_scope", []), state_obj.get("affected_files", []), expected_real_root=str(ws_real)
        )
        post_plan_sha = compute_plan_binding(task_dir)
        if post_deliv_sha != pre_deliv_sha or post_plan_sha != pre_plan_sha:
            mandatory_names.append("snapshot_immutability_gate")
            checks.append({
                "name": "snapshot_immutability_gate",
                "tier": "data_integrity",
                "cmd": "(internal validation snapshot stability audit)",
                "is_mandatory": True,
                "returncode": 1,
                "status": "FAIL",
                "test_count": 0,
                "duration_s": 0.0,
                "output_tail": "Deliverable files or plan binding changed during validation; refusing formal PASS.",
            })
            tiers["data_integrity"] = "FAIL"

        all_ok = all(c["status"] == "PASS" for c in checks)
        final_status = ("PRECHECK_PASS" if precheck_only else "PASS") if all_ok else "FAIL"
        val_obj = {
            "mode": "precheck" if precheck_only else "formal",
            "status": final_status,
            "validated_at": utc_now_iso(),
            "validated_sha256": post_deliv_sha if all_ok else "",
            "plan_binding_sha256": post_plan_sha,
            "total_test_cases": total_tests,
            "mandatory_check_names": mandatory_names,
            "skipped_mandatory_checks": skipped_mandatory,
            "tiers": tiers,
            "checks": checks,
            "snapshot": post_deliv_sha[:16],
        }
        write_json(task_dir / "validation.json", val_obj)
        if not precheck_only:
            if all_ok:
                state_obj["validation_stale"] = False
                if state_obj.get("phase") in ("READY", "EXECUTING", "FIX"):
                    state_obj["phase"] = "VALIDATING"
            else:
                state_obj["validation_stale"] = True
            state_obj["updated_at"] = utc_now_iso()
            write_json(task_dir / "state.json", state_obj)
        append_audit(task_dir, "validation_run", {"mode": val_obj["mode"], "status": final_status, "total_test_cases": total_tests})
        return val_obj
