"""Zero-dependency stdlib OpenAI-compatible HTTP JSON Schema reviewer backend."""
from __future__ import annotations

from http import client as http_client
import hashlib
import ipaddress
import json
import os
from pathlib import Path
from typing import Any
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request

from ..config import ProfileConfig, SecurityConfig
from ..policy import safe_outbound_text
from ..reviewer import ReviewNotSentError, ReviewerExecutionError, parse_review_verdict, sanitize_diagnostic_tail
from .base import ReviewerBackend

DEFAULT_API_BASE = "https://api.openai.com/v1/chat/completions"


def _is_loopback_host(host: str) -> bool:
    low = (host or "").strip().lower()
    if low == "localhost":
        return True
    try:
        return ipaddress.ip_address(low).is_loopback
    except ValueError:
        return False


def _validate_endpoint(endpoint: str) -> tuple[str, bool]:
    """Enforce HTTPS for non-loopback endpoints and reject embedded URL credentials before dispatch."""
    if any(ord(c) < 33 or c in "\\\x7f" for c in endpoint):
        raise ReviewNotSentError("Invalid characters in HTTP reviewer endpoint")
    try:
        parsed = urllib_parse.urlparse(endpoint)
        _ = parsed.port
    except ValueError:
        raise ReviewNotSentError("Malformed HTTP reviewer endpoint URL (0 rounds consumed)") from None
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower()
    if not host or scheme not in ("http", "https"):
        raise ReviewNotSentError("Unsupported HTTP reviewer endpoint scheme or missing host (0 rounds consumed)")
    if parsed.username is not None or parsed.password is not None:
        raise ReviewNotSentError("HTTP reviewer endpoint must not embed credentials in URL (0 rounds consumed)")
    is_loopback = _is_loopback_host(host)
    if scheme != "https" and not is_loopback:
        raise ReviewNotSentError("Non-loopback HTTP reviewer endpoint must use HTTPS (0 rounds consumed)")
    return endpoint, is_loopback


def resolve_endpoint(profile: ProfileConfig) -> str:
    value = (os.environ.get(profile.api_base_env) or "").strip()
    if not value and profile.api_base_env != "DUALGATE_API_BASE":
        raise ReviewNotSentError("Missing configured HTTP reviewer endpoint")
    return _validate_endpoint(value or DEFAULT_API_BASE)[0]


def http_recipient(profile: ProfileConfig, endpoint: str) -> str:
    parsed = urllib_parse.urlsplit(_validate_endpoint(endpoint)[0])
    origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
    fingerprint = hashlib.sha256(endpoint.encode("utf-8")).hexdigest()
    return f"openai-http:{profile.model}@{origin}#{fingerprint}"


def _validate_api_key(key: str, profile: ProfileConfig) -> str:
    if not key:
        raise ReviewNotSentError("Missing dedicated HTTP reviewer credential (0 rounds consumed)")
    if any(ch in ("\r", "\n", "\x00") or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in key):
        raise ReviewNotSentError("HTTP reviewer API key contains forbidden control or newline characters (0 rounds consumed)")
    return key


def _sanitize_endpoint_for_display(endpoint: str) -> str:
    """Return only the origin. Paths and queries can include private identifiers."""
    try:
        parsed = urllib_parse.urlparse(endpoint)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").strip().lower()
        port = parsed.port
    except ValueError:
        return "<invalid-endpoint>"
    if scheme not in ("http", "https") or not host:
        return "<invalid-endpoint>"
    host_disp = f"[{host}]" if ":" in host else host
    netloc = f"{host_disp}:{port}" if port is not None else host_disp
    return f"{scheme}://{netloc}"


class _NoRedirectHandler(urllib_request.HTTPRedirectHandler):
    """Fail-closed redirect blocker preventing Bearer credential leakage across origins or HTTPS->HTTP downgrades."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise urllib_error.HTTPError(
            req.full_url, code, f"Refusing HTTP redirect ({code}) to preserve credential confidentiality", headers, fp
        )

    def http_error_302(self, req: Any, fp: Any, code: int, msg: str, headers: Any) -> Any:
        raise urllib_error.HTTPError(
            req.full_url, code, f"Refusing HTTP redirect ({code}) to preserve credential confidentiality", headers, fp
        )

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


class HttpApiBackend(ReviewerBackend):
    name = "openai-http"

    def _resolve_endpoint_and_key(self, profile: ProfileConfig) -> tuple[str, str]:
        base = resolve_endpoint(profile)
        key = (os.environ.get(profile.api_key_env) or "").strip()
        if base == DEFAULT_API_BASE and profile.api_key_env == "DUALGATE_API_KEY":
            key = key or (os.environ.get("OPENAI_API_KEY") or "").strip()
        elif base != DEFAULT_API_BASE and profile.api_key_env.upper() == "OPENAI_API_KEY":
            raise ReviewNotSentError("Custom HTTP reviewers require a dedicated credential")
        return base, key

    def health(self, profile: ProfileConfig) -> dict[str, Any]:
        base, key = "", ""
        endpoint_err = ""
        key_err = ""
        try:
            base, key = self._resolve_endpoint_and_key(profile)
        except ReviewNotSentError as exc:
            endpoint_err = str(exc)
        try:
            _validate_api_key(key, profile)
        except ReviewNotSentError as exc:
            key_err = str(exc)
        err = endpoint_err or key_err
        return {
            "backend": self.name,
            "model": profile.model,
            "effort": profile.effort,
            "binary": "<rejected-endpoint>" if endpoint_err else _sanitize_endpoint_for_display(base),
            "available": not err,
            "sandbox_restricted": False,
            "model_verified": False,
            "error": err,
        }

    def probe_startup(self, profile: ProfileConfig, workspace_root: Path) -> None:
        base, key = self._resolve_endpoint_and_key(profile)
        _validate_endpoint(base)
        _validate_api_key(key, profile)

    def invoke(
        self,
        packet: str,
        *,
        profile: ProfileConfig,
        schema_path: Path,
        workspace_root: Path,
        timeout_s: int = 900,
        security_cfg: SecurityConfig | None = None,
        expected_recipient: str | None = None,
    ) -> dict[str, Any]:
        clean_packet = safe_outbound_text(packet, label="review_packet", max_chars=profile.budget.max_packet_chars, security_cfg=security_cfg)
        endpoint, key = self._resolve_endpoint_and_key(profile)
        endpoint, is_loopback = _validate_endpoint(endpoint)
        if expected_recipient is not None and http_recipient(profile, endpoint) != expected_recipient:
            raise ReviewNotSentError("HTTP recipient changed. Preview and authorize again.")
        key = _validate_api_key(key, profile)
        schema_obj = json.loads(schema_path.read_text(encoding="utf-8")) if schema_path.is_file() else None
        payload: dict[str, Any] = {
            "model": profile.model,
            "messages": [{"role": "user", "content": clean_packet}],
        }
        if profile.effort:
            payload["reasoning_effort"] = profile.effort
        if schema_obj is not None:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": "dualgate_review_verdict", "strict": True, "schema": schema_obj},
            }
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            req = urllib_request.Request(
                endpoint,
                data=data,
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
                method="POST",
            )
            opener = (
                urllib_request.build_opener(urllib_request.ProxyHandler({}), _NoRedirectHandler())
                if is_loopback
                else urllib_request.build_opener(_NoRedirectHandler())
            )
            with opener.open(req, timeout=timeout_s) as resp:
                raw = resp.read().decode("utf-8")
        except (urllib_error.URLError, http_client.HTTPException, ValueError) as exc:
            raw_msg = str(exc).replace(key, "[redacted]") if key else str(exc)
            safe_msg = sanitize_diagnostic_tail(raw_msg, max_chars=300, security_cfg=security_cfg)
            raise ReviewerExecutionError(f"HTTP reviewer request failed: {safe_msg}") from None
        except OSError as exc:
            raw_msg = str(exc).replace(key, "[redacted]") if key else str(exc)
            safe_msg = sanitize_diagnostic_tail(raw_msg, max_chars=300, security_cfg=security_cfg)
            raise ReviewerExecutionError(f"HTTP reviewer I/O error: {safe_msg}") from None
        try:
            body = json.loads(raw)
            content = body["choices"][0]["message"]["content"]
            return parse_review_verdict(content, security_cfg=security_cfg, protocol_version=profile.review_protocol)
        except Exception as exc:
            safe_msg = sanitize_diagnostic_tail(str(exc), max_chars=300, security_cfg=security_cfg)
            raise ReviewerExecutionError(f"HTTP reviewer returned invalid verdict payload: {safe_msg}") from None
