"""Hierarchical configuration and switchable tier profile loader (Python 3.10+ stdlib)."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
import math
import os
from pathlib import Path
import re
from typing import Any, Mapping

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None

from .policy import SecurityViolationError, atomic_write, safe_read_anchored
from .review_protocol import LEGACY_PROTOCOL, validate_protocol

CONFIG_FILENAME = "dualgate.toml"
LOCAL_CONFIG_FILENAME = ".dualgate.local.toml"


@dataclass(frozen=True)
class BudgetConfig:
    max_plan_reviews: int = 2
    max_final_reviews: int = 2
    max_total_reviews: int = 4
    max_auto_reworks: int = 2
    max_review_duration_s: float = 900.0
    full_threshold_chars: int = 48000
    max_packet_chars: int = 64000
    sweet_spot_tokens: int = 14000
    hard_max_shard_tokens: int = 18000
    max_shards_per_round: int = 8
    max_extra_plan_reviews: int = 1
    max_extra_final_reviews: int = 1
    max_extra_total_reviews: int = 2
    max_extra_reworks: int = 1
    max_extra_duration_s: int = 300


@dataclass(frozen=True)
class ProfileConfig:
    name: str
    description: str
    backend: str
    model: str
    effort: str = "high"
    fallback_models: tuple[str, ...] = ()
    strict_model_lock: bool = True
    budget: BudgetConfig = field(default_factory=BudgetConfig)
    api_base_env: str = "DUALGATE_API_BASE"
    api_key_env: str = "DUALGATE_API_KEY"
    extra_args: tuple[str, ...] = ()
    review_protocol: str = LEGACY_PROTOCOL


@dataclass(frozen=True)
class SecurityConfig:
    extra_secret_patterns: tuple[str, ...] = ()
    forbidden_write_prefixes: tuple[str, ...] = ("secrets/", "credentials/")
    sensitive_outbound_prefixes: tuple[str, ...] = ("data/raw/", "internal/")
    protected_level2_prefixes: tuple[str, ...] = ("src/", "tests/", ".agents/", ".claude/")
    benign_build_targets: tuple[str, ...] = ()
    block_public_urls: bool = False
    strict_pdf_and_manuals_filter: bool = False


@dataclass(frozen=True)
class DualGateConfig:
    active_profile: str
    profiles: dict[str, ProfileConfig]
    security: SecurityConfig
    adapters: dict[str, dict[str, Any]] = field(default_factory=dict)
    runs_dir: str = ""


def default_profiles() -> dict[str, ProfileConfig]:
    return {
        "fast": ProfileConfig("fast", "Single-round fast review", "codex-cli", "o4-mini", "medium", (), False, BudgetConfig(1, 1, 2, 1, 600.0, 40000, 56000, 11000, 14000, 6)),
        "standard": ProfileConfig("standard", "Balanced two-round review", "codex-cli", "o3", "high", (), True, BudgetConfig(2, 2, 4, 2, 900.0, 48000, 64000, 14000, 18000, 8)),
        "deep": ProfileConfig("deep", "Maximum-rigor review", "codex-cli", "o3", "xhigh", (), True, BudgetConfig(2, 2, 4, 2, 1800.0, 44000, 64000, 13000, 16500, 10)),
        "claude-opus": ProfileConfig("claude-opus", "Cross-vendor Claude CLI review", "claude-cli", "claude-opus-4-6", "high", ("claude-sonnet-4-6",), True, BudgetConfig(2, 2, 4, 2, 1200.0, 52000, 72000, 15000, 19000, 8)),
        "http-ci": ProfileConfig("http-ci", "OpenAI-compatible HTTP reviewer", "openai-http", "o3", "high", (), True, BudgetConfig(2, 2, 4, 2, 900.0, 48000, 64000, 14000, 18000, 8)),
    }


_EFFORT_BUDGET_MULT = {"low": 1.10, "medium": 1.0, "high": 1.0, "xhigh": 0.92, "max": 0.88}
_PROSE_MODALITIES = frozenset({"docs", "paper", "thesis", "architecture"})
_JSON_STRUCT_CHARS = frozenset('\\"{}[]')


def estimate_packet_tokens(text: str) -> int:
    """Zero-dependency token estimator accounting for CJK density and JSON escape overhead."""
    if not text:
        return 0
    cjk = other_non_ascii = struct_ascii = plain_ascii = 0
    for ch in text:
        cp = ord(ch)
        if cp < 128:
            if ch in _JSON_STRUCT_CHARS:
                struct_ascii += 1
            else:
                plain_ascii += 1
        elif (0x2E80 <= cp <= 0x9FFF) or (0xAC00 <= cp <= 0xD7AF) or (0xF900 <= cp <= 0xFAFF) or (0xFF00 <= cp <= 0xFFEF):
            cjk += 1
        else:
            other_non_ascii += 1
    est = cjk * 1.2 + other_non_ascii * 1.0 + struct_ascii * 0.38 + (plain_ascii / 3.7)
    return max(1, int(math.ceil(est)))


def compute_effective_token_budget(profile: ProfileConfig | None, task_type: str = "code", *, budget_cfg: BudgetConfig | None = None) -> dict[str, int]:
    """Compute effective per-shard token targets adjusted for reasoning effort and content modality."""
    bcfg = budget_cfg if budget_cfg is not None else (profile.budget if profile is not None else BudgetConfig())
    eff_hard = int(bcfg.hard_max_shard_tokens)
    if eff_hard < 50:
        raise ValueError(f"hard_max_shard_tokens must be >= 50 (got {eff_hard})")
    effort = (profile.effort if profile is not None else "high").strip().lower()
    effort_mult = _EFFORT_BUDGET_MULT.get(effort, 1.0)
    mod_mult = 0.90 if (task_type or "").strip().lower() in _PROSE_MODALITIES else 1.0
    eff_sweet = min(eff_hard, max(50, int(round(bcfg.sweet_spot_tokens * effort_mult * mod_mult))))
    return {
        "sweet_spot_tokens": eff_sweet,
        "hard_max_shard_tokens": eff_hard,
        "max_shards_per_round": max(1, int(bcfg.max_shards_per_round)),
        "full_threshold_chars": int(bcfg.full_threshold_chars),
        "max_packet_chars": int(bcfg.max_packet_chars),
    }


def _strip_comment(line: str) -> str:
    q, esc = "", False
    for i, ch in enumerate(line):
        if esc:
            esc = False
        elif q == '"' and ch == "\\":
            esc = True
        elif ch in ("'", '"') and (not q or q == ch):
            q = "" if q else ch
        elif ch == "#" and not q:
            return line[:i]
    return line


_TOML_ESC = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", '"': '"', "\\": "\\"}
_TOML_INT_RE, _BARE_KEY_RE = re.compile(r"^[+-]?(?:0|[1-9](?:_?\d)*)$"), re.compile(r"^[A-Za-z0-9_-]+$")
_TOML_FLT_RE = re.compile(r"^[+-]?(?:0|[1-9](?:_?\d)*)(?:\.\d(?:_?\d)*)?(?:[eE][+-]?\d(?:_?\d)*)?$")


def _bad_ctrl(s: str) -> bool: return any((ord(c) < 0x20 and c != "\t") or ord(c) == 0x7F for c in s)


def _unescape_basic(inner: str) -> str:
    out, i, n = [], 0, len(inner)
    while i < n:
        ch = inner[i]
        if ch == '"' or (ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F:
            raise ValueError(f"Bad TOML char: {ch!r}")
        if ch != "\\":
            out.append(ch); i += 1; continue
        if i + 1 >= n:
            raise ValueError("Unterminated escape")
        e = inner[i + 1]
        if e in _TOML_ESC:
            out.append(_TOML_ESC[e]); i += 2
        elif e in ("u", "U"):
            w = 4 if e == "u" else 8
            hx = inner[i + 2 : i + 2 + w]
            if len(hx) != w or not re.fullmatch(r"[0-9A-Fa-f]+", hx):
                raise ValueError(f"Bad unicode escape: \\{e}{hx}")
            cp = int(hx, 16)
            if cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
                raise ValueError(f"Bad unicode scalar: {cp}")
            out.append(chr(cp)); i += 2 + w
        else:
            raise ValueError(f"Bad TOML escape: \\{e}")
    return "".join(out)


def _split_top(raw: str, sep: str = ",") -> list[str]:
    parts, buf, depth, q, esc = [], [], 0, "", False
    for ch in raw:
        if esc or (q == '"' and ch == "\\"):
            buf.append(ch); esc = not esc; continue
        if ch in ("'", '"') and (not q or q == ch):
            q = "" if q else ch
        elif not q:
            if ch in "[{": depth += 1
            elif ch in "]}": depth -= 1
            elif ch == sep and depth == 0:
                parts.append("".join(buf).strip()); buf = []; continue
        buf.append(ch)
    if q or esc or depth != 0:
        raise ValueError(f"Malformed TOML: {raw!r}")
    if tail := "".join(buf).strip():
        parts.append(tail)
    elif sep == ".":
        raise ValueError(f"Empty key segment: {raw!r}")
    return parts


def _split_kv(raw: str) -> tuple[str, str]:
    q, esc = "", False
    for i, ch in enumerate(raw):
        if esc or (q == '"' and ch == "\\"): esc = not esc
        elif ch in ("'", '"') and (not q or q == ch): q = "" if q else ch
        elif ch == "=" and not q: return raw[:i], raw[i + 1 :]
    raise ValueError(f"Expected key = value: {raw!r}")


def _parse_key(raw_k: str) -> str:
    k = raw_k.strip()
    if _BARE_KEY_RE.fullmatch(k): return k
    if len(k) >= 2 and not k.startswith(("'''", '"""')) and ((k[0] == "'" == k[-1]) or (k[0] == '"' == k[-1])):
        if isinstance(v := _parse_val(k), str): return v
    raise ValueError(f"Invalid TOML key: {raw_k!r}")


def _parse_val(raw: str) -> Any:
    s = raw.strip()
    if not s or s.startswith(("'''", '"""')): raise ValueError(f"Unsupported TOML literal: {raw!r}")
    if s in ("true", "false"): return s == "true"
    if len(s) >= 2 and s[0] == "'" == s[-1]:
        if "'" in (inner := s[1:-1]) or _bad_ctrl(inner): raise ValueError(f"Invalid literal string: {raw!r}")
        return inner
    if len(s) >= 2 and s[0] == '"' == s[-1]: return _unescape_basic(s[1:-1])
    if s[0] == "[" and s[-1] == "]":
        return [] if not (inner := s[1:-1].strip()) else [_parse_val(x) for x in _split_top(inner)]
    if s[0] == "{" and s[-1] == "}":
        inner = s[1:-1].strip()
        return {_parse_key(k): _parse_val(v) for pair in ([] if not inner else _split_top(inner)) for k, v in [_split_kv(pair)]}
    if _TOML_INT_RE.fullmatch(s): return int(s.replace("_", ""))
    if ("." in s or "e" in s or "E" in s) and _TOML_FLT_RE.fullmatch(s): return float(s.replace("_", ""))
    raise ValueError(f"Unsupported TOML literal: {raw!r}")


def _parse_simple_toml(text: str) -> dict[str, Any]:
    """Minimal stdlib TOML subset parser fallback for Python 3.10."""
    root: dict[str, Any] = {}
    cur = root
    for raw_line in text.splitlines():
        if not (line := _strip_comment(raw_line).strip()): continue
        if line[0] == "[" and line[-1] == "]":
            sec = line[1:-1].strip()
            if not sec or sec.startswith("["): raise ValueError(f"Unsupported header: {raw_line!r}")
            cur = root
            for part in _split_top(sec, "."):
                nxt = cur.setdefault(_parse_key(part), {})
                if not isinstance(nxt, dict): raise ValueError(f"Section conflict: [{sec}]")
                cur = nxt
            continue
        k, v = _split_kv(line)
        cur[_parse_key(k)] = _parse_val(v)
    return root


def parse_toml(text: str) -> dict[str, Any]:
    return dict(tomllib.loads(text)) if tomllib is not None else _parse_simple_toml(text)


def _apply_doc(cfg: DualGateConfig, doc: dict[str, Any]) -> DualGateConfig:
    raw_ap = doc.get("active_profile")
    active = raw_ap if isinstance(raw_ap, str) and raw_ap.strip() else cfg.active_profile
    runs_dir, sec = str(doc.get("runs_dir") or cfg.runs_dir).strip(), cfg.security
    if isinstance(rs := doc.get("security"), dict):
        extra = tuple(dict.fromkeys([*sec.extra_secret_patterns, *(str(x) for x in rs.get("extra_secret_patterns", []) if str(x))]))
        benign = tuple(dict.fromkeys([*sec.benign_build_targets, *(str(x) for x in rs.get("benign_build_targets", []) if str(x))]))
        sec_kw: dict[str, Any] = {
            "extra_secret_patterns": extra,
            "benign_build_targets": benign,
            **{k: tuple(rs[k]) for k in ("forbidden_write_prefixes", "sensitive_outbound_prefixes", "protected_level2_prefixes") if k in rs},
        }
        for bkey in ("block_public_urls", "strict_pdf_and_manuals_filter"):
            if bkey in rs:
                sec_kw[bkey] = bool(rs[bkey])
        sec = replace(sec, **sec_kw)
    profs = dict(cfg.profiles)
    for pname, pval in (doc.get("profiles") or {}).items():
        if not isinstance(pval, dict): continue
        if "api_key" in pval or "api_base" in pval:
            raise ValueError("Use api_key_env and api_base_env with environment variable names")
        for key in ("api_key_env", "api_base_env"):
            if key in pval and (not isinstance(pval[key], str)
                                or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", pval[key])):
                raise ValueError(f"{key} must be an environment variable name")
        base = profs.get(pname) or ProfileConfig(pname, pname, "codex-cli", "o3")
        kw: dict[str, Any] = {k: str(pval[k]) for k in ("description", "backend", "model", "effort", "api_base_env", "api_key_env") if k in pval}
        kw.update({k: tuple(str(x) for x in pval[k]) for k in ("fallback_models", "extra_args") if k in pval})
        if "strict_model_lock" in pval: kw["strict_model_lock"] = bool(pval["strict_model_lock"])
        if "review_protocol" in pval:
            kw["review_protocol"] = validate_protocol(pval["review_protocol"])
        if isinstance(rb := pval.get("budget"), dict):
            kw["budget"] = replace(base.budget, **{k: (float(rb[k]) if k == "max_review_duration_s" else int(rb[k])) for k in BudgetConfig.__dataclass_fields__ if k in rb})
        profs[pname] = replace(base, **kw)
    adapters = {**cfg.adapters, **{str(k): dict(v) for k, v in (doc.get("adapters") or {}).items() if isinstance(v, dict)}}
    return DualGateConfig(active, profs, sec, adapters, runs_dir)


def load_config(workspace_root: Path | str | None = None, env: Mapping[str, str] | None = None) -> DualGateConfig:
    cfg, ws = DualGateConfig("standard", default_profiles(), SecurityConfig()), Path(workspace_root) if workspace_root is not None else Path.cwd()
    for fname in (CONFIG_FILENAME, LOCAL_CONFIG_FILENAME):
        if text := safe_read_anchored(ws / fname, trusted_root=ws, missing_ok=True): cfg = _apply_doc(cfg, parse_toml(text))
    environ = os.environ if env is None else env
    if ep := (environ.get("DUALGATE_PROFILE") or "").strip(): cfg = replace(cfg, active_profile=ep)
    if (ov := {k: v for k, ek in (("backend", "DUALGATE_BACKEND"), ("model", "DUALGATE_MODEL"), ("effort", "DUALGATE_EFFORT")) if (v := (environ.get(ek) or "").strip())}) and cfg.active_profile in cfg.profiles:
        profs = dict(cfg.profiles); profs[cfg.active_profile] = replace(profs[cfg.active_profile], **ov); cfg = replace(cfg, profiles=profs)
    return cfg


def active_profile_config(cfg: DualGateConfig, profile_override: str | None = None) -> ProfileConfig:
    raw = profile_override if (profile_override is not None and profile_override != "") else cfg.active_profile
    name = raw if raw in cfg.profiles else raw.strip()
    if name not in cfg.profiles:
        raise KeyError(f"Unknown profile '{name}'. Available: {', '.join(sorted(cfg.profiles))}")
    profile = cfg.profiles[name]
    if profile.backend.strip().lower() != profile.backend:
        raise ValueError("Backend names must be lowercase without surrounding whitespace")
    return profile


def recipient_id(profile: ProfileConfig) -> str:
    """Bind the exact HTTP target without persisting its potentially private URL."""
    if profile.backend.strip().lower() == "openai-http":
        from .backends.http_api import http_recipient, resolve_endpoint
        return http_recipient(profile, resolve_endpoint(profile))
    return f"{profile.backend}:{profile.model}"


def _format_toml_basic_string(value: str) -> str:
    """Escape a string as a valid single-line TOML basic string (preventing injection)."""
    out = ['"']
    for ch in value:
        cp = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\r":
            out.append("\\r")
        elif cp < 0x20 or cp == 0x7F:
            out.append(f"\\u{cp:04X}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _is_top_level_active_profile_line(line: str) -> bool:
    stripped = _strip_comment(line).strip()
    if not stripped or stripped.startswith("["):
        return False
    try:
        raw_k, _ = _split_kv(stripped)
        return _parse_key(raw_k) == "active_profile"
    except ValueError:
        return False


def _scan_toml_line_state(line: str, ml_quote: str, depth: int) -> tuple[str, int]:
    """Track TOML multiline string and bracket/brace nesting across physical lines."""
    i, n = 0, len(line)
    while i < n:
        if ml_quote:
            if ml_quote == '"""' and line[i] == "\\":
                i += 2
                continue
            if line.startswith(ml_quote, i):
                ml_quote = ""
                i += 3
                continue
            i += 1
            continue
        ch = line[i]
        if ch == "#":
            break
        if line.startswith('"""', i) or line.startswith("'''", i):
            ml_quote = line[i : i + 3]
            i += 3
            continue
        if ch == '"':
            i += 1
            while i < n:
                if line[i] == "\\":
                    i += 2
                    continue
                if line[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        if ch == "'":
            i += 1
            while i < n and line[i] != "'":
                i += 1
            if i < n:
                i += 1
            continue
        if ch in "[{":
            depth += 1
        elif ch in "]}":
            depth = max(0, depth - 1)
        i += 1
    return ml_quote, depth


def save_active_profile(workspace_root: Path | str, profile_name: str, *, local: bool = True) -> Path:
    ws = Path(workspace_root)
    if profile_name not in load_config(ws).profiles:
        raise KeyError(f"Unknown profile '{profile_name}'")
    target = ws / (LOCAL_CONFIG_FILENAME if local else CONFIG_FILENAME)
    existing = safe_read_anchored(target, trusted_root=ws, missing_ok=True)
    before_doc = parse_toml(existing) if existing.strip() else {}
    new_line, out, replaced, in_sec = f"active_profile = {_format_toml_basic_string(profile_name)}", [], False, False
    ml_quote, depth = "", 0
    for ln in existing.splitlines():
        at_root_line = (not ml_quote) and (depth == 0)
        if at_root_line and _strip_comment(ln).strip().startswith("["):
            if not replaced and not in_sec:
                out.append(new_line)
                replaced = True
            in_sec = True
            out.append(ln)
        elif at_root_line and not in_sec and _is_top_level_active_profile_line(ln):
            if not replaced:
                out.append(new_line)
                replaced = True
        else:
            out.append(ln)
        ml_quote, depth = _scan_toml_line_state(ln, ml_quote, depth)
    if not replaced:
        out.insert(0, new_line)
    rendered = "\n".join(out).rstrip() + "\n"
    parsed_primary = parse_toml(rendered)
    if parsed_primary.get("active_profile") != profile_name:
        raise ValueError("Rewritten configuration failed active_profile validation")
    if existing.strip():
        before_other = {k: v for k, v in before_doc.items() if k != "active_profile"}
        after_other = {k: v for k, v in parsed_primary.items() if k != "active_profile"}
        if after_other != before_other:
            raise ValueError("Refusing save_active_profile: unrelated TOML settings would be modified")
    atomic_write(target, rendered, mode=0o600, trusted_root=ws)
    return target
