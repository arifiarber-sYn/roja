"""Minimal MCP server over stdio: initialize, tools/list, tools/call.

No dependencies, no network. One JSON-RPC 2.0 object per line on stdin and
stdout. Configuration comes from the environment:

    ROJA_POLICY  path to the policy JSON (required by policy_check and halt)
    ROJA_LEDGER  path to the JSONL ledger (optional; enables audit trails)
    ROJA_TAINT   path to the taint store JSON (optional)

Run with::

    ROJA_POLICY=examples/dev-agent.json ROJA_LEDGER=/tmp/roja.jsonl \\
        python3 -m roja.mcp_server
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, TextIO

from . import __version__
from . import engine
from . import ledger as ledger_mod
from . import policy as policy_mod
from . import taint as taint_mod

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "roja", "version": __version__}


class RpcError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class ToolError(Exception):
    """A tool ran but refused or failed; reported as an MCP tool error."""


def _object_schema(
    properties: dict[str, Any], required: list[str] | None = None
) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": required or [],
        "additionalProperties": False,
    }


TOOLS: list[dict[str, Any]] = [
    {
        "name": "policy_check",
        "description": (
            "Decide one action against the policy (halt -> never -> taint -> rules "
            "-> default). Appends the verdict to ROJA_LEDGER when it is set."
        ),
        "inputSchema": _object_schema(
            {
                "domain": {"type": "string", "description": "e.g. files, email, bank"},
                "action": {"type": "string", "description": "e.g. read, write, send"},
                "account": {"type": "string"},
                "external": {
                    "type": "boolean",
                    "description": "true when the action leaves the machine",
                },
                "source_id": {"type": "string"},
                "content_sha256": {"type": "string"},
            },
            ["domain", "action"],
        ),
    },
    {
        "name": "audit_append",
        "description": "Append one event to the append-only JSONL ledger.",
        "inputSchema": _object_schema(
            {
                "account": {"type": "string"},
                "action": {"type": "string"},
                "detail": {"type": "string"},
                "result": {"type": "string"},
            },
            ["action"],
        ),
    },
    {
        "name": "ledger_verify",
        "description": "Verify the ledger hash chain; returns ok and first_bad_seq.",
        "inputSchema": _object_schema({}),
    },
    {
        "name": "halt",
        "description": "Flip the kill switch in the policy file (or clear it with resume).",
        "inputSchema": _object_schema(
            {
                "reason": {"type": "string"},
                "resume": {
                    "type": "boolean",
                    "description": "true clears the halt instead of setting it",
                },
            }
        ),
    },
]


class Server:
    def __init__(self, env: dict[str, str] | None = None) -> None:
        self.env = dict(os.environ if env is None else env)

    # -- config ---------------------------------------------------------
    def _policy_path(self) -> str:
        path = self.env.get("ROJA_POLICY")
        if not path:
            raise ToolError("ROJA_POLICY is not set")
        return path

    def _ledger_path(self) -> str | None:
        return self.env.get("ROJA_LEDGER") or None

    # -- JSON-RPC -------------------------------------------------------
    @staticmethod
    def _error(request_id: Any, code: int, message: str) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": code, "message": message},
        }

    def handle(self, request: Any) -> dict[str, Any] | None:
        if not isinstance(request, dict):
            return self._error(None, -32600, "Invalid Request")
        method = request.get("method")
        if not isinstance(method, str):
            return self._error(request.get("id"), -32600, "Invalid Request")
        request_id = request.get("id")
        is_notification = "id" not in request

        if method.startswith("notifications/"):
            return None

        try:
            if method == "initialize":
                result = self._initialize()
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                result = self._tools_call(request.get("params"))
            elif method == "ping":
                result = {}
            else:
                if is_notification:
                    return None
                return self._error(request_id, -32601, "Method not found")
        except RpcError as exc:
            return self._error(request_id, exc.code, exc.message)

        if is_notification:
            return None
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    def _initialize(self) -> dict[str, Any]:
        return {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": dict(SERVER_INFO),
        }

    # -- tools ----------------------------------------------------------
    def _tools_call(self, params: Any) -> dict[str, Any]:
        if not isinstance(params, dict):
            raise RpcError(-32602, "Invalid params: expected an object")
        name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(name, str):
            raise RpcError(-32602, "Invalid params: tool name is required")
        if not isinstance(arguments, dict):
            raise RpcError(-32602, "Invalid params: arguments must be an object")

        handlers = {
            "policy_check": self._tool_policy_check,
            "audit_append": self._tool_audit_append,
            "ledger_verify": self._tool_ledger_verify,
            "halt": self._tool_halt,
        }
        handler = handlers.get(name)
        if handler is None:
            raise RpcError(-32602, f"Unknown tool: {name}")

        try:
            payload = handler(arguments)
        except ToolError as exc:
            return {
                "content": [
                    {"type": "text", "text": json.dumps({"error": str(exc)})}
                ],
                "isError": True,
            }
        except (OSError, ValueError, KeyError) as exc:
            return {
                "content": [
                    {"type": "text", "text": json.dumps({"error": str(exc)})}
                ],
                "isError": True,
            }

        return {
            "content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}]
        }

    def _tool_policy_check(self, args: dict[str, Any]) -> dict[str, Any]:
        try:
            loaded = policy_mod.load_policy(self._policy_path())
        except policy_mod.PolicyError as exc:
            raise ToolError(str(exc)) from exc

        external = args.get("external", False)
        if not isinstance(external, bool):
            raise ToolError("external must be a boolean")

        taint_path = self.env.get("ROJA_TAINT")
        store = taint_mod.TaintStore(taint_path) if taint_path else None

        verdict = engine.check(
            loaded,
            domain=args.get("domain", ""),
            action=args.get("action", ""),
            account=args.get("account"),
            external=external,
            source_id=args.get("source_id"),
            content_sha256=args.get("content_sha256"),
            taint_store=store,
        )

        logged = False
        ledger_path = self._ledger_path()
        if ledger_path:
            detail = ledger_mod.canonical_json(
                {
                    "domain": args.get("domain"),
                    "action": args.get("action"),
                    "account": args.get("account"),
                    "external": external,
                    "source_id": args.get("source_id"),
                    "stance": verdict["stance"],
                    "reason": verdict["reason"],
                    "rule_id": verdict["rule_id"],
                }
            )
            ledger_mod.Ledger(ledger_path).append(
                account=str(args.get("account") or ""),
                action=f"{args.get('domain')}:{args.get('action')}",
                detail=detail,
                result=verdict["stance"],
            )
            logged = True

        return {"decision": verdict, "logged": logged}

    def _tool_audit_append(self, args: dict[str, Any]) -> dict[str, Any]:
        ledger_path = self._ledger_path()
        if not ledger_path:
            raise ToolError("ROJA_LEDGER is not set")
        action = args.get("action")
        if not isinstance(action, str) or not action.strip():
            raise ToolError("action must be a non-empty string")
        record = ledger_mod.Ledger(ledger_path).append(
            account=str(args.get("account") or ""),
            action=action,
            detail=str(args.get("detail") or ""),
            result=str(args.get("result") or "ok"),
        )
        return {"record": record}

    def _tool_ledger_verify(self, args: dict[str, Any]) -> dict[str, Any]:
        ledger_path = self._ledger_path()
        if not ledger_path:
            raise ToolError("ROJA_LEDGER is not set")
        if not Path(ledger_path).exists():
            return {"path": ledger_path, "ok": False, "first_bad_seq": None,
                    "error": "ledger_missing"}
        ok, first_bad = ledger_mod.verify(ledger_path)
        return {"path": ledger_path, "ok": ok, "first_bad_seq": first_bad}

    def _tool_halt(self, args: dict[str, Any]) -> dict[str, Any]:
        policy_path = self._policy_path()
        resume = args.get("resume", False)
        if not isinstance(resume, bool):
            raise ToolError("resume must be a boolean")
        reason = args.get("reason")
        if reason is not None and not isinstance(reason, str):
            raise ToolError("reason must be a string")
        data = policy_mod.set_halted(policy_path, not resume, reason=reason)
        return {
            "policy": policy_path,
            "halted": bool(data.get("halted")),
            "halt_reason": data.get("halt_reason"),
        }


def serve(
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    env: dict[str, str] | None = None,
) -> None:
    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    server = Server(env)
    for raw in stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            response: dict[str, Any] | None = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            }
        else:
            response = server.handle(request)
        if response is not None:
            stdout.write(json.dumps(response, sort_keys=True) + "\n")
            stdout.flush()


def main() -> int:
    serve()
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
