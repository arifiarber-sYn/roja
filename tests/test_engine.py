"""Decision precedence: halt -> never -> taint -> rules -> default."""

from __future__ import annotations

from roja import engine, policy, taint


def make_policy(**overrides) -> policy.Policy:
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
            },
            {
                "id": "write-local",
                "match": {"domain": "files", "action": "write"},
                "stance": "ask",
            },
            {
                "id": "deny-shell",
                "match": {"domain": "shell"},
                "stance": "deny",
            },
        ],
        "taint": {"block_external_when_unverified": True},
    }
    data.update(overrides)
    return policy.Policy.from_dict(data)


def test_allow_rule():
    verdict = engine.check(make_policy(), domain="files", action="read")
    assert verdict == {
        "allow": True,
        "stance": "allow",
        "rule_id": "read-local",
        "reason": "rule:read-local",
        "requires_approval": False,
    }


def test_ask_rule_requires_approval():
    verdict = engine.check(make_policy(), domain="files", action="write")
    assert verdict["allow"] is False
    assert verdict["stance"] == "ask"
    assert verdict["requires_approval"] is True
    assert verdict["rule_id"] == "write-local"


def test_deny_rule():
    verdict = engine.check(make_policy(), domain="shell", action="run")
    assert verdict["stance"] == "deny"
    assert verdict["allow"] is False
    assert verdict["requires_approval"] is False


def test_default_stance_when_no_rule_matches():
    verdict = engine.check(make_policy(), domain="calendar", action="read")
    assert verdict["stance"] == "ask"
    assert verdict["rule_id"] is None
    assert verdict["reason"] == "default:ask"


def test_halt_beats_every_rule():
    verdict = engine.check(
        make_policy(halted=True, halt_reason="drill"),
        domain="files",
        action="read",
    )
    assert verdict["stance"] == "halt"
    assert verdict["allow"] is False
    assert verdict["requires_approval"] is False
    assert "drill" in verdict["reason"]


def test_never_beats_an_allow_rule():
    pol = make_policy(
        never=[{"domain": "files", "action": "read", "reason": "no local reads"}],
    )
    verdict = engine.check(pol, domain="files", action="read")
    assert verdict["stance"] == "deny"
    assert verdict["reason"].startswith("never:")
    assert "no local reads" in verdict["reason"]


def test_first_matching_rule_wins():
    pol = make_policy(
        rules=[
            {"id": "files-deny", "match": {"domain": "files"}, "stance": "deny"},
            {
                "id": "read-allow",
                "match": {"domain": "files", "action": "read"},
                "stance": "allow",
            },
        ]
    )
    verdict = engine.check(pol, domain="files", action="read")
    assert verdict["rule_id"] == "files-deny"
    assert verdict["stance"] == "deny"


def test_wildcard_matches_any_value():
    pol = make_policy(
        rules=[{"id": "everything", "match": {"domain": "*", "action": "*"}, "stance": "allow"}],
        never=[],
        default_stance="deny",
    )
    assert engine.check(pol, domain="whatever", action="anything")["stance"] == "allow"
    assert engine.check(pol, domain="whatever", action="anything", account="a")[
        "stance"
    ] == "allow"


def test_account_scoped_rule():
    pol = make_policy(
        rules=[
            {
                "id": "staging-only",
                "match": {"domain": "files", "action": "write", "account": "staging"},
                "stance": "allow",
            }
        ]
    )
    assert engine.check(pol, domain="files", action="write", account="staging")[
        "stance"
    ] == "allow"
    assert engine.check(pol, domain="files", action="write", account="prod")[
        "stance"
    ] == "ask"


def test_empty_domain_is_denied():
    verdict = engine.check(make_policy(), domain="", action="read")
    assert verdict["stance"] == "deny"
    assert verdict["reason"] == "invalid_request"


def test_empty_action_is_denied():
    verdict = engine.check(make_policy(), domain="files", action="   ")
    assert verdict["stance"] == "deny"
    assert verdict["reason"] == "invalid_request"


def test_external_unverified_is_denied():
    verdict = engine.check(
        make_policy(), domain="files", action="read", external=True
    )
    assert verdict["stance"] == "deny"
    assert verdict["reason"] == "tainted_external_content"


def test_external_verified_explicitly_is_allowed():
    verdict = engine.check(
        make_policy(), domain="files", action="read", external=True, verified=True
    )
    assert verdict["stance"] == "allow"


def test_external_block_uses_taint_store():
    store = taint.TaintStore()
    store.mark("web-1", "a" * 64, origin="web")

    blocked = engine.check(
        make_policy(),
        domain="files",
        action="read",
        external=True,
        source_id="web-1",
        taint_store=store,
    )
    assert blocked["reason"] == "tainted_external_content"

    store.verify_source("web-1")
    allowed = engine.check(
        make_policy(),
        domain="files",
        action="read",
        external=True,
        source_id="web-1",
        taint_store=store,
    )
    assert allowed["stance"] == "allow"


def test_external_block_checks_content_hash():
    store = taint.TaintStore()
    store.mark("web-1", "a" * 64, origin="web", verified=True)
    verdict = engine.check(
        make_policy(),
        domain="files",
        action="read",
        external=True,
        source_id="web-1",
        content_sha256="b" * 64,
        taint_store=store,
    )
    assert verdict["reason"] == "tainted_external_content"


def test_taint_block_can_be_disabled_by_policy():
    pol = make_policy(taint={"block_external_when_unverified": False})
    verdict = engine.check(pol, domain="files", action="read", external=True)
    assert verdict["stance"] == "allow"
