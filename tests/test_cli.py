"""End-to-end CLI tests through subprocess."""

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


def run_cli(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "roja.cli", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        env=clean_env(**(env or {})),
        timeout=60,
    )


def copy_example(tmp_path: Path) -> Path:
    target = tmp_path / "policy.json"
    shutil.copyfile(EXAMPLE, target)
    return target


def test_check_allow_exits_zero():
    result = run_cli(
        "check", "--policy", str(EXAMPLE), "--domain", "files", "--action", "read", "--json"
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["allow"] is True
    assert payload["stance"] == "allow"
    assert payload["rule_id"] == "read-local"


def test_check_deny_exits_one():
    result = run_cli(
        "check", "--policy", str(EXAMPLE), "--domain", "bank", "--action", "transfer", "--json"
    )
    assert result.returncode == 1
    payload = json.loads(result.stdout)
    assert payload["stance"] == "deny"
    assert payload["reason"].startswith("never:")


def test_check_ask_exits_two():
    result = run_cli(
        "check", "--policy", str(EXAMPLE), "--domain", "files", "--action", "write", "--json"
    )
    assert result.returncode == 2
    payload = json.loads(result.stdout)
    assert payload["stance"] == "ask"
    assert payload["requires_approval"] is True


def test_check_external_unverified_is_denied():
    result = run_cli(
        "check", "--policy", str(EXAMPLE), "--domain", "files", "--action", "read",
        "--external", "--json",
    )
    assert result.returncode == 1
    assert json.loads(result.stdout)["reason"] == "tainted_external_content"


def test_halt_halts_everything_and_resume_restores(tmp_path):
    policy_path = copy_example(tmp_path)

    halted = run_cli("halt", "--policy", str(policy_path), "--reason", "maintenance")
    assert halted.returncode == 0, halted.stderr
    assert "halted" in halted.stdout

    blocked = run_cli(
        "check", "--policy", str(policy_path), "--domain", "files", "--action", "read", "--json"
    )
    assert blocked.returncode == 1
    assert json.loads(blocked.stdout)["stance"] == "halt"

    resumed = run_cli("resume", "--policy", str(policy_path))
    assert resumed.returncode == 0

    allowed = run_cli(
        "check", "--policy", str(policy_path), "--domain", "files", "--action", "read", "--json"
    )
    assert allowed.returncode == 0
    assert json.loads(allowed.stdout)["stance"] == "allow"


def test_check_writes_ledger_and_verify_is_ok(tmp_path):
    ledger_path = tmp_path / "audit.jsonl"
    check = run_cli(
        "check", "--policy", str(EXAMPLE), "--domain", "files", "--action", "read",
        "--ledger", str(ledger_path), "--json",
    )
    assert check.returncode == 0

    verify = run_cli("verify", "--ledger", str(ledger_path), "--json")
    assert verify.returncode == 0, verify.stderr
    assert json.loads(verify.stdout)["ok"] is True

    audit = run_cli("audit", "--ledger", str(ledger_path), "--json")
    assert audit.returncode == 0
    payload = json.loads(audit.stdout)
    assert payload["count"] == 1
    assert payload["records"][0]["action"] == "files:read"


def test_verify_detects_hand_edited_ledger(tmp_path):
    ledger_path = tmp_path / "audit.jsonl"
    for _ in range(2):
        result = run_cli(
            "check", "--policy", str(EXAMPLE), "--domain", "files", "--action", "read",
            "--ledger", str(ledger_path),
        )
        assert result.returncode == 0

    lines = ledger_path.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[1])
    record["action"] = "files:delete"
    lines[1] = json.dumps(record)
    ledger_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    verify = run_cli("verify", "--ledger", str(ledger_path), "--json")
    assert verify.returncode == 1
    payload = json.loads(verify.stdout)
    assert payload["ok"] is False
    assert payload["first_bad_seq"] == 2


def test_policy_lint_clean_and_broken(tmp_path):
    clean = run_cli("policy-lint", "--policy", str(EXAMPLE), "--json")
    assert clean.returncode == 0
    assert json.loads(clean.stdout)["issues"] == []

    broken_path = tmp_path / "broken.json"
    broken_path.write_text(json.dumps({"version": 2}), encoding="utf-8")
    broken = run_cli("policy-lint", "--policy", str(broken_path), "--json")
    assert broken.returncode == 1
    payload = json.loads(broken.stdout)
    assert payload["ok"] is False
    assert payload["issues"]


def test_invalid_policy_blocks_check(tmp_path):
    broken_path = tmp_path / "broken.json"
    broken_path.write_text("{nope", encoding="utf-8")
    result = run_cli(
        "check", "--policy", str(broken_path), "--domain", "files", "--action", "read"
    )
    assert result.returncode == 3
    assert "roja:" in result.stderr
    assert result.stdout == ""


def test_policy_can_come_from_environment():
    result = run_cli(
        "check", "--domain", "files", "--action", "read", "--json",
        env={"ROJA_POLICY": str(EXAMPLE)},
    )
    assert result.returncode == 0
    assert json.loads(result.stdout)["stance"] == "allow"


def test_missing_policy_is_a_usage_error():
    result = run_cli("check", "--domain", "files", "--action", "read")
    assert result.returncode == 3
    assert "policy path required" in result.stderr


def test_audit_limit_shows_last_records(tmp_path):
    ledger_path = tmp_path / "audit.jsonl"
    for action in ("one", "two", "three"):
        assert run_cli(
            "check", "--policy", str(EXAMPLE), "--domain", "files", "--action", "read",
            "--ledger", str(ledger_path), "--json",
        ).returncode == 0

    audit = run_cli("audit", "--ledger", str(ledger_path), "--limit", "2", "--json")
    payload = json.loads(audit.stdout)
    assert payload["count"] == 2
    assert [record["seq"] for record in payload["records"]] == [2, 3]
