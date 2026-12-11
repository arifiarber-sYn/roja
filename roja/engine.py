"""The single decision point: policy -> verdict.

Precedence is strict and fail-closed:

1. malformed input                  -> deny
2. policy.halted                    -> halt
3. policy.never match               -> deny
4. external + unverified taint      -> deny
5. first matching rule              -> that rule's stance
6. policy.default_stance            -> that stance (missing => "ask")
"""

from __future__ import annotations

from typing import Any

from .policy import Policy
from .taint import TaintStore


def _verdict(
    allow: bool,
    stance: str,
    rule_id: str | None,
    reason: str,
    requires_approval: bool | None = None,
) -> dict[str, Any]:
    if requires_approval is None:
        requires_approval = stance == "ask"
    return {
        "allow": allow,
        "stance": stance,
        "rule_id": rule_id,
        "reason": reason,
        "requires_approval": requires_approval,
    }


def check(
    policy: Policy,
    *,
    domain: str,
    action: str,
    account: str | None = None,
    external: bool = False,
    source_id: str | None = None,
    content_sha256: str | None = None,
    taint_store: TaintStore | None = None,
    verified: bool | None = None,
) -> dict[str, Any]:
    """Decide one action.

    ``external=True`` marks an action that leaves the machine. When the policy
    asks for it, such an action is denied unless the content has been verified:
    pass ``verified=True`` explicitly, or a ``taint_store`` plus the
    ``source_id`` (and optionally the exact ``content_sha256``) that was marked.
    """
    if not isinstance(domain, str) or not domain.strip():
        return _verdict(False, "deny", None, "invalid_request")
    if not isinstance(action, str) or not action.strip():
        return _verdict(False, "deny", None, "invalid_request")

    if policy.halted:
        reason = "policy_halted"
        if policy.halt_reason:
            reason = f"policy_halted: {policy.halt_reason}"
        return _verdict(False, "halt", None, reason, requires_approval=False)

    for never in policy.never:
        if never.match.matches(domain=domain, action=action, account=account):
            reason = "never: " + (never.reason or "blocked by never list")
            return _verdict(False, "deny", None, reason)

    if external and policy.block_external_when_unverified:
        is_trusted = verified
        if is_trusted is None:
            if taint_store is not None and source_id:
                is_trusted = taint_store.is_verified(source_id, content_sha256)
            else:
                is_trusted = False
        if not is_trusted:
            return _verdict(False, "deny", None, "tainted_external_content")

    for rule in policy.rules:
        if rule.match.matches(domain=domain, action=action, account=account):
            return _verdict(
                rule.stance == "allow",
                rule.stance,
                rule.id,
                f"rule:{rule.id}",
            )

    stance = policy.default_stance
    return _verdict(stance == "allow", stance, None, f"default:{stance}")
