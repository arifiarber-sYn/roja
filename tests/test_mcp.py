"""MCP stdio server tests through real subprocess pipes."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "dev-agent.json"


def clean_env(**extra: str) -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if not key.startswith("ROJA_")}
    env["PYTHONPATH"] = str(ROOT)
    env.update(extra)
    return env


def run_mcp_raw(payload: str, env: dict[str, str] | None = None):
    return subprocess.run(
        [sys.executable, "-m", "roja.mcp_server"],
        cwd=ROOT,
        input=payload,
        capture_output=True,
        text=True,
        env=clean_env(**(env or {})),
        timeout=60,
    )


def run_mcp(requests: list[dict], env: dict[str, str] | None = None):
    payload = "".join(json.dumps(request) + "\n" for request in requests)
    proc = run_mcp_raw(payload, env)
    responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    return responses, proc


def text_payload(response: dict) -> dict:
    return json.loads(response["result"]["content"][0]["text"])


def copy_example(tmp_path: Path) -> Path:
    target = tmp_path / "policy.json"
    shutil.copyfile(EXAMPLE, target)
    return target


def test_initialize():
    responses, proc = run_mcp(
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "test", "version": "0"},
                },
            }
        ]
    )
    assert proc.returncode == 0, proc.stderr
    assert len(responses) == 1
    result = responses[0]["result"]
    assert result["protocolVersion"] == "2024-11-05"
    assert result["serverInfo"] == {"name": "roja", "version": "0.1.0"}
    assert result["capabilities"] == {"tools": {}}


def test_tools_list_has_four_tools():
    responses, _ = run_mcp([{"jsonrpc": "2.0", "id": 2, "method": "tools/list"}])
    tools = responses[0]["result"]["tools"]
    names = sorted(tool["name"] for tool in tools)
    assert names == ["audit_append", "halt", "ledger_verify", "policy_check"]
    for tool in tools:
        assert tool["inputSchema"]["type"] == "object"


def test_policy_check_tool_logs_and_ledger_verify_is_ok(tmp_path):
    policy_path = copy_example(tmp_path)
    ledger_path = tmp_path / "audit.jsonl"
    responses, proc = run_mcp(
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "policy_check",
                    "arguments": {"domain": "files", "action": "read"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "ledger_verify", "arguments": {}},
            },
        ],
        env={"ROJA_POLICY": str(policy_path), "ROJA_LEDGER": str(ledger_path)},
    )
    assert proc.returncode == 0, proc.stderr
    decision = text_payload(responses[1])
    assert decision["decision"]["stance"] == "allow"
    assert decision["logged"] is True

    verified = text_payload(responses[2])
    assert verified["ok"] is True
    assert verified["first_bad_seq"] is None
    assert len(ledger_path.read_text(encoding="utf-8").splitlines()) == 1


def test_audit_append_then_verify(tmp_path):
    policy_path = copy_example(tmp_path)
    ledger_path = tmp_path / "audit.jsonl"
    responses, _ = run_mcp(
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "audit_append",
                    "arguments": {
                        "account": "ops",
                        "action": "manual:note",
                        "detail": "hello",
                        "result": "ok",
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "ledger_verify", "arguments": {}},
            },
        ],
        env={"ROJA_POLICY": str(policy_path), "ROJA_LEDGER": str(ledger_path)},
    )
    record = text_payload(responses[0])["record"]
    assert record["seq"] == 1
    assert record["action"] == "manual:note"
    assert text_payload(responses[1])["ok"] is True


def test_unknown_method_returns_minus_32601():
    responses, _ = run_mcp(
        [{"jsonrpc": "2.0", "id": 7, "method": "does/not/exist"}]
    )
    assert responses[0]["error"]["code"] == -32601


def test_unknown_tool_returns_error():
    responses, _ = run_mcp(
        [
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {"name": "teleport", "arguments": {}},
            }
        ]
    )
    assert responses[0]["error"]["code"] == -32602


def test_halt_tool_blocks_policy_check(tmp_path):
    policy_path = copy_example(tmp_path)
    responses, _ = run_mcp(
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "policy_check",
                    "arguments": {"domain": "files", "action": "read"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "halt",
                    "arguments": {"reason": "test drill"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "policy_check",
                    "arguments": {"domain": "files", "action": "read"},
                },
            },
        ],
        env={"ROJA_POLICY": str(policy_path)},
    )
    assert text_payload(responses[0])["decision"]["stance"] == "allow"
    assert text_payload(responses[1])["halted"] is True
    halted = text_payload(responses[2])["decision"]
    assert halted["stance"] == "halt"
    assert "test drill" in halted["reason"]


def test_tool_error_when_policy_is_missing(tmp_path):
    responses, _ = run_mcp(
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "policy_check",
                    "arguments": {"domain": "files", "action": "read"},
                },
            }
        ],
        env={"ROJA_LEDGER": str(tmp_path / "audit.jsonl")},
    )
    assert responses[0]["result"]["isError"] is True
    error = text_payload(responses[0])
    assert "ROJA_POLICY" in error["error"]


def test_notification_gets_no_response():
    responses, proc = run_mcp(
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
        ]
    )
    assert proc.returncode == 0
    assert len(responses) == 1


def test_parse_error_is_reported():
    proc = run_mcp_raw("this is not json\n")
    assert proc.returncode == 0
    responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    assert responses[0]["error"]["code"] == -32700
