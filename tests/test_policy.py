"""Policy loading and lint tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from roja import policy

ROOT = Path(__file__).resolve().parents[1]


def base_policy(**overrides):
    data = {
        "version": 1,
        "halted": False,
        "default_stance": "ask",
        "never": [{"domain": "bank", "reason": "irreversible money movement"}],
        "rules": [
            {
                "id": "read-local",
                "match": {"domain": "files", "action": "read"},
                "stance": "allow",
            }
        ],
        "taint": {"block_external_when_unverified": True},
    }
    data.update(overrides)
    return data


def test_example_policies_are_clean():
    for name in ("dev-agent.json", "external-writer.json", "read-only.json"):
        data = policy.read_policy_dict(ROOT / "examples" / name)
        assert policy.lint_policy(data) == [], name


def test_valid_policy_loads():
    loaded = policy.load_policy(ROOT / "examples" / "dev-agent.json")
    assert loaded.version == 1
    assert loaded.halted is False
    assert loaded.default_stance == "ask"
    assert [rule.id for rule in loaded.rules][0] == "read-local"
    assert loaded.block_external_when_unverified is True
    assert loaded.never[0].match.domain == "bank"


def test_default_stance_falls_back_to_ask():
    data = base_policy()
    data.pop("default_stance")
    assert policy.lint_policy(data) == []
    assert policy.Policy.from_dict(data).default_stance == "ask"


def test_lint_rejects_bad_version():
    issues = policy.lint_policy(base_policy(version=2))
    assert any("version" in issue for issue in issues)


def test_lint_rejects_duplicate_rule_ids():
    data = base_policy(
        rules=[
            {"id": "dup", "match": {"action": "read"}, "stance": "allow"},
            {"id": "dup", "match": {"action": "write"}, "stance": "deny"},
        ]
    )
    issues = policy.lint_policy(data)
    assert any("duplicate" in issue for issue in issues)


def test_lint_rejects_bad_stance_and_unknown_match_key():
    data = base_policy(
        rules=[{"id": "x", "match": {"target": "files"}, "stance": "maybe"}]
    )
    issues = policy.lint_policy(data)
    assert any("stance" in issue for issue in issues)
    assert any("unknown key" in issue for issue in issues)


def test_lint_rejects_never_without_matcher():
    issues = policy.lint_policy(base_policy(never=[{"reason": "because"}]))
    assert any("never[0]" in issue for issue in issues)


def test_lint_rejects_unknown_top_level_key():
    data = base_policy()
    data["notes"] = "typo here"
    issues = policy.lint_policy(data)
    assert any("notes" in issue for issue in issues)


def test_load_policy_raises_on_invalid(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(base_policy(version=9)), encoding="utf-8")
    with pytest.raises(policy.PolicyError):
        policy.load_policy(path)


def test_load_policy_raises_on_missing_file(tmp_path):
    with pytest.raises(policy.PolicyError):
        policy.load_policy(tmp_path / "missing.json")


def test_load_policy_raises_on_broken_json(tmp_path):
    path = tmp_path / "broken.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(policy.PolicyError):
        policy.load_policy(path)


def test_set_halted_roundtrip_preserves_rules(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(base_policy()), encoding="utf-8")

    halted = policy.set_halted(path, True, reason="drill")
    assert halted["halted"] is True
    assert halted["halt_reason"] == "drill"
    assert len(halted["rules"]) == 1

    resumed = policy.set_halted(path, False)
    assert resumed["halted"] is False
    assert "halt_reason" not in resumed
    assert policy.load_policy(path).halted is False
