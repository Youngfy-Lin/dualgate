"""Zero-dependency Python stdlib JSON-RPC 2.0 stdio MCP server for Codex CLI, Claude Code, and Antigravity."""
from __future__ import annotations

from dataclasses import asdict
import json
import os
from pathlib import Path
import sys
from typing import Any, BinaryIO

from . import __version__
from .config import active_profile_config, load_config, recipient_id, save_active_profile
from .orchestrator import Orchestrator, resolve_runs_dir
from .policy import SecurityViolationError
from .router import route_prompt
from .state import list_tasks, load_sessions

MCP_PROTOCOL_VERSION = "2024-11-05"
_EOF = object()
CONTROL_TOOLS = frozenset({
    "dualgate_begin", "dualgate_write_plan", "dualgate_set_ac", "dualgate_plan_review",
    "dualgate_authorize", "dualgate_register_worker", "dualgate_final_review",
    "dualgate_arbitrate", "dualgate_accept", "dualgate_pause", "dualgate_reconcile",
    "dualgate_validate", "dualgate_profile_use", "dualgate_health_probe",
})


def _tool_spec(name: str, description: str, properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {
        "name": name,
        "description": description,
        "inputSchema": {"type": "object", "properties": properties, "required": required or []},
    }


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    _tool_spec("dualgate_health", "Check active reviewer backend health.", {"probe": {"type": "boolean"}}),
    _tool_spec("dualgate_profile", "List, inspect, or switch DualGate tier profiles.", {
        "action": {"type": "string", "enum": ["list", "show", "use"]},
        "name": {"type": "string"},
        "project": {"type": "boolean"},
    }, ["action"]),
    _tool_spec("dualgate_route", "Classify a prompt into Level 0-3.", {"text": {"type": "string"}, "scope": {"type": "array", "items": {"type": "string"}}}, ["text"]),
    _tool_spec("dualgate_status", "Show status for a task_id or list tasks.", {"task_id": {"type": "string"}, "unfinished_only": {"type": "boolean"}}),
    _tool_spec("dualgate_begin", "Create a formal DualGate task.", {
        "goal": {"type": "string"}, "scope": {"type": "array", "items": {"type": "string"}},
        "task_type": {"type": "string"}, "level": {"type": "integer"}, "conversation_id": {"type": "string"},
    }, ["goal", "scope"]),
    _tool_spec("dualgate_write_plan", "Write structured 9-section plan.md.", {"task_id": {"type": "string"}, "plan_markdown": {"type": "string"}}, ["task_id", "plan_markdown"]),
    _tool_spec("dualgate_set_ac", "Set acceptance_criteria.json array.", {"task_id": {"type": "string"}, "acceptance_criteria": {"type": "array"}}, ["task_id", "acceptance_criteria"]),
    _tool_spec("dualgate_estimate_packet", "Estimate final review packet size.", {"task_id": {"type": "string"}, "planned_new_chars": {"type": "integer"}}, ["task_id"]),
    _tool_spec("dualgate_plan_review", "Preview or send plan review.", {"task_id": {"type": "string"}, "preview_only": {"type": "boolean"}, "send_token": {"type": "string"}}, ["task_id"]),
    _tool_spec("dualgate_register_worker", "Register a disjoint-scope worker lease.", {
        "task_id": {"type": "string"}, "worker_id": {"type": "string"}, "role": {"type": "string"},
        "write_scope": {"type": "array", "items": {"type": "string"}}, "read_scope": {"type": "array", "items": {"type": "string"}},
    }, ["task_id", "worker_id", "role"]),
    _tool_spec("dualgate_complete_worker", "Complete a worker and release its lease.", {
        "task_id": {"type": "string"}, "worker_id": {"type": "string"}, "summary": {"type": "string"},
        "epoch": {"type": "integer"}, "lease_id": {"type": "string"},
    }, ["task_id", "worker_id", "summary"]),
    _tool_spec("dualgate_validate", "Run local verification checks.", {
        "task_id": {"type": "string"}, "commands": {"type": "array", "items": {"type": "string"}}, "precheck": {"type": "boolean"},
    }, ["task_id"]),
    _tool_spec("dualgate_final_review", "Preview or send final review.", {"task_id": {"type": "string"}, "preview_only": {"type": "boolean"}, "send_token": {"type": "string"}}, ["task_id"]),
    _tool_spec("dualgate_arbitrate", "Record accept/rebut/defer arbitration.", {
        "task_id": {"type": "string"}, "issue_id": {"type": "string"}, "decision": {"type": "string"},
        "rationale": {"type": "string"}, "evidence": {"type": "string"},
    }, ["task_id", "issue_id", "decision", "rationale"]),
    _tool_spec("dualgate_accept", "Sign off a validated and reviewed task to DONE.", {
        "task_id": {"type": "string"}, "snapshot": {"type": "string"}, "ledger_text": {"type": "string"},
    }, ["task_id", "snapshot", "ledger_text"]),
    _tool_spec("dualgate_pause", "Pause a task so Stop hooks allow stop.", {"task_id": {"type": "string"}, "reason": {"type": "string"}}, ["task_id"]),
    _tool_spec("dualgate_reconcile", "Reconcile interrupted task leases/calls.", {"task_id": {"type": "string"}, "action": {"type": "string"}}, ["task_id"]),
]


class DualGateMcpServer:
    def __init__(self, *, workspace_root: Path, runs_dir: Path | None = None, profile_name: str | None = None) -> None:
        self.workspace_root = workspace_root.resolve()
        self.runs_dir = runs_dir.resolve() if runs_dir else None
        self.profile_name = profile_name

    def _orch(self) -> Orchestrator:
        return Orchestrator(workspace_root=self.workspace_root, runs_dir=self.runs_dir, profile_name=self.profile_name)

    def _enforce_privilege(self, tool_name: str, args: dict[str, Any], runs_dir: Path) -> None:
        if tool_name not in CONTROL_TOOLS:
            return
        if os.environ.get("DUALGATE_SUBAGENT", "").strip() or os.environ.get("DUALGATE_WORKER_ID", "").strip():
            raise SecurityViolationError(f"Subagent environment cannot invoke MCP control tool '{tool_name}'")
        env_conv = os.environ.get("DUALGATE_CONVERSATION_ID", "").strip()
        raw_arg_conv = args.get("conversation_id")
        if raw_arg_conv is not None and not isinstance(raw_arg_conv, str):
            raise SecurityViolationError("Invalid conversation_id argument type")
        arg_conv = (raw_arg_conv or "").strip()
        candidates: list[str] = []
        for cid in (env_conv, arg_conv):
            if cid and cid not in candidates:
                candidates.append(cid)
        if candidates:
            sessions = load_sessions(runs_dir)
            for cid in candidates:
                if sessions.get(cid, {}).get("is_subagent"):
                    raise SecurityViolationError(f"Subagent session '{cid}' cannot invoke MCP control tool '{tool_name}'")
        if env_conv and arg_conv and arg_conv != env_conv:
            raise SecurityViolationError(
                f"Conflicting client conversation_id '{arg_conv}' does not match session identity '{env_conv}'"
            )

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> Any:
        if name == "dualgate_profile":
            cfg = load_config(self.workspace_root)
            act = str(args.get("action") or "list")
            if act == "list":
                return {"active_profile": cfg.active_profile, "profiles": sorted(cfg.profiles)}
            if act == "show":
                p = active_profile_config(cfg, args.get("name"))
                return {**asdict(p), "recipient": recipient_id(p)}
            if act == "use":
                self._enforce_privilege("dualgate_profile_use", args, resolve_runs_dir(self.workspace_root, cfg, self.runs_dir))
                saved = save_active_profile(self.workspace_root, str(args["name"]), local=not bool(args.get("project")))
                return {"active_profile": str(args["name"]), "saved_to": str(saved)}
            raise ValueError(f"Unknown profile action: {act}")

        orch = self._orch()
        self._enforce_privilege(name, args, orch.runs_dir)

        if name == "dualgate_health":
            if args.get("probe"):
                self._enforce_privilege("dualgate_health_probe", args, orch.runs_dir)
            return orch.health(probe=bool(args.get("probe", False)))
        if name == "dualgate_route":
            return route_prompt(str(args["text"]), target_paths=args.get("scope"), security_cfg=orch.config.security)
        if name == "dualgate_status":
            return orch.get_status(str(args["task_id"])) if args.get("task_id") else list_tasks(orch.runs_dir, include_done=not bool(args.get("unfinished_only")))
        if name == "dualgate_begin":
            return orch.begin_task(goal=str(args["goal"]), write_scope=list(args["scope"]), task_type=args.get("task_type"), level=args.get("level"), conversation_id=str(args.get("conversation_id") or ""))
        if name == "dualgate_write_plan":
            return orch.write_plan(str(args["task_id"]), str(args["plan_markdown"]))
        if name == "dualgate_set_ac":
            return orch.set_acceptance_criteria(str(args["task_id"]), list(args["acceptance_criteria"]))
        if name == "dualgate_estimate_packet":
            return orch.estimate_packet_size(str(args["task_id"]), planned_new_chars=int(args.get("planned_new_chars") or 0))
        if name == "dualgate_plan_review":
            return orch.run_review(str(args["task_id"]), "plan", send_token=args.get("send_token"), preview_only=bool(args.get("preview_only", not args.get("send_token"))))
        if name == "dualgate_authorize":
            raise SecurityViolationError("A maintainer must approve the preview in an interactive DualGate CLI")
        if name == "dualgate_register_worker":
            return orch.register_worker(str(args["task_id"]), worker_id=str(args["worker_id"]), role=str(args["role"]), write_scope=list(args.get("write_scope") or []), read_scope=list(args.get("read_scope") or []))
        if name == "dualgate_complete_worker":
            return orch.complete_worker(str(args["task_id"]), str(args["worker_id"]), str(args["summary"]), epoch=args.get("epoch"), lease_id=str(args.get("lease_id") or ""))
        if name == "dualgate_validate":
            cmds = [{"name": f"check_{i + 1}", "tier": "unit_tests", "cmd": str(c)} for i, c in enumerate(args.get("commands") or [])]
            return orch.validate_task(str(args["task_id"]), commands=cmds, precheck_only=bool(args.get("precheck", False)),
                                      runners_only=True)
        if name == "dualgate_final_review":
            return orch.run_review(str(args["task_id"]), "final", send_token=args.get("send_token"), preview_only=bool(args.get("preview_only", not args.get("send_token"))))
        if name == "dualgate_arbitrate":
            return orch.record_arbitration(str(args["task_id"]), issue_id=str(args["issue_id"]), decision=str(args["decision"]), rationale=str(args["rationale"]), verification_evidence=str(args.get("evidence") or ""))
        if name == "dualgate_accept":
            return orch.accept_task(str(args["task_id"]), str(args["snapshot"]), str(args["ledger_text"]))
        if name == "dualgate_pause":
            return orch.pause_task(str(args["task_id"]), reason=str(args.get("reason") or "User paused"))
        if name == "dualgate_reconcile":
            return orch.reconcile_interrupted_task(str(args["task_id"]), action=str(args.get("action") or "pause"))
        raise KeyError(f"Unknown MCP tool: {name}")

    def handle_request(self, req: Any) -> dict[str, Any] | None:
        if not isinstance(req, dict):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: envelope must be a JSON object"}}
        has_id = "id" in req
        raw_id = req.get("id")
        if has_id and not (raw_id is None or (isinstance(raw_id, (str, int)) and not isinstance(raw_id, bool))):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: id must be a string, integer, or null"}}
        req_id = raw_id if has_id else None
        if req.get("jsonrpc") != "2.0":
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "Invalid Request: jsonrpc must be '2.0'"}}
        raw_method = req.get("method")
        if not isinstance(raw_method, str) or not raw_method.strip():
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "Invalid Request: method must be a non-empty string"}}
        method = raw_method
        # Per JSON-RPC 2.0, notifications are messages omitting the 'id' member and MUST NOT receive a response.
        if not has_id:
            return None
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "dualgate", "version": __version__},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFINITIONS}}
        if method == "tools/call":
            raw_params = req.get("params")
            if raw_params is None:
                params: dict[str, Any] = {}
            elif isinstance(raw_params, dict):
                params = raw_params
            else:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Invalid params: tools/call params must be an object"}}
            raw_tname = params.get("name")
            if not isinstance(raw_tname, str) or not raw_tname.strip():
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Invalid params: tool name must be a non-empty string"}}
            raw_targs = params.get("arguments")
            if raw_targs is not None and not isinstance(raw_targs, dict):
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Invalid params: tool arguments must be an object"}}
            tname = raw_tname
            targs = raw_targs or {}
            try:
                res = self._dispatch_tool(tname, targs)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, sort_keys=True)}], "isError": False},
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}], "isError": True},
                }
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


class _McpFrameError(ValueError):
    def __init__(self, message: str, *, framing: str) -> None:
        super().__init__(message)
        self.framing = framing


def read_mcp_message(stream: BinaryIO) -> tuple[Any, str]:
    """Read either a Content-Length framed or newline-delimited JSON-RPC 2.0 message."""
    while True:
        line = stream.readline()
        if not line:
            return _EOF, "jsonl"
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            try:
                length = int(stripped.split(b":", 1)[1].strip())
                if length < 0:
                    raise ValueError("Negative Content-Length header")
                while True:
                    hdr = stream.readline()
                    if not hdr or hdr in (b"\r\n", b"\n"):
                        break
                body = stream.read(length)
                if len(body) != length:
                    raise ValueError("Truncated Content-Length message body")
                return json.loads(body.decode("utf-8")), "lsp"
            except Exception as exc:
                raise _McpFrameError(str(exc), framing="lsp") from None
        try:
            return json.loads(stripped.decode("utf-8")), "jsonl"
        except Exception as exc:
            raise _McpFrameError(str(exc), framing="jsonl") from None


def write_mcp_message(stream: BinaryIO, message: dict[str, Any], framing: str) -> None:
    encoded = json.dumps(message, ensure_ascii=False).encode("utf-8")
    if framing == "lsp":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


def serve_stdio(*, workspace_root: Path, runs_dir: Path | None = None, profile_name: str | None = None) -> int:
    server = DualGateMcpServer(workspace_root=workspace_root, runs_dir=runs_dir, profile_name=profile_name)
    in_buf, out_buf = sys.stdin.buffer, sys.stdout.buffer
    while True:
        try:
            msg, framing = read_mcp_message(in_buf)
        except _McpFrameError as exc:
            write_mcp_message(out_buf, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}, exc.framing)
            continue
        except Exception as exc:
            write_mcp_message(out_buf, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}, "jsonl")
            continue
        if msg is _EOF:
            return 0
        try:
            reply = server.handle_request(msg)
        except Exception as exc:
            err_id = msg.get("id") if isinstance(msg, dict) and isinstance(msg.get("id"), (str, int)) and not isinstance(msg.get("id"), bool) else None
            reply = {"jsonrpc": "2.0", "id": err_id, "error": {"code": -32603, "message": f"Internal error: {exc}"}}
        if reply is not None:
            write_mcp_message(out_buf, reply, framing)
