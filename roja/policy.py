"""Policy loading, validation and linting for Roja.

A policy is a small JSON document:

    {
      "version": 1,
      "halted": false,
      "default_stance": "ask",
      "never": [{"domain": "bank", "reason": "irreversible money movement"}],
      "rules": [
        {"id": "read-local", "match": {"domain": "files", "action": "read"}, "stance": "allow"}
      ],
      "taint": {"block_external_when_unverified": true}
    }

Everything is fail-closed: an unreadable or invalid policy raises PolicyError,
and callers must not treat that as permission.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

POLICY_VERSION = 1
STANCES = ("allow", "ask", "deny")
MATCH_KEYS = ("domain", "account", "action")
TOP_LEVEL_KEYS = {
    "version",
    "halted",
    "halt_reason",
    "default_stance",
    "never",
    "rules",
    "taint",
}
RULE_KEYS = {"id", "match", "stance", "description"}
NEVER_KEYS = set(MATCH_KEYS) | {"reason"}


class PolicyError(ValueError):
    """Raised when a policy cannot be read, parsed, or fails lint."""


@dataclass(frozen=True)
class Matcher:
    """A partial matcher. ``None`` or ``"*"`` means "any value"."""

    domain: str | None = None
    account: str | None = None
    action: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Matcher":
        return cls(**{key: data.get(key) for key in MATCH_KEYS})

    @staticmethod
    def _field(expected: str | None, actual: str | None) -> bool:
        if expected is None or expected == "*":
            return True
        return actual is not None and actual == expected

    def matches(
        self,
        *,
        domain: str,
        action: str,
        account: str | None = None,
    ) -> bool:
        return (
            self._field(self.domain, domain)
            and self._field(self.account, account)
            and self._field(self.action, action)
        )


@dataclass(frozen=True)
class Rule:
    id: str
    match: Matcher
    stance: str
    description: str | None = None


@dataclass(frozen=True)
class NeverRule:
    match: Matcher
    reason: str | None = None


@dataclass(frozen=True)
class Policy:
    version: int
    halted: bool
    default_stance: str
    never: tuple[NeverRule, ...]
    rules: tuple[Rule, ...]
    block_external_when_unverified: bool = True
    halt_reason: str | None = None
    source: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], source: str | None = None) -> "Policy":
        taint_config = data.get("taint") or {}
        return cls(
            version=int(data.get("version", POLICY_VERSION)),
            halted=bool(data.get("halted", False)),
            halt_reason=data.get("halt_reason"),
            default_stance=data.get("default_stance", "ask"),
            never=tuple(
                NeverRule(Matcher.from_dict(entry), entry.get("reason"))
                for entry in data.get("never", [])
            ),
            rules=tuple(
                Rule(
                    id=rule["id"],
                    match=Matcher.from_dict(rule.get("match") or {}),
                    stance=rule["stance"],
                    description=rule.get("description"),
                )
                for rule in data.get("rules", [])
            ),
            block_external_when_unverified=bool(
                taint_config.get("block_external_when_unverified", True)
            ),
            source=str(source) if source is not None else None,
        )


def read_policy_dict(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Read a policy file as raw JSON. Raises PolicyError on any problem."""
    policy_path = Path(path)
    try:
        text = policy_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(
            f"cannot read policy {policy_path}: {exc.strerror or exc}"
        ) from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise PolicyError(f"policy {policy_path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise PolicyError(f"policy {policy_path} must be a JSON object")
    return data


def write_policy_dict(path: str | os.PathLike[str], data: Mapping[str, Any]) -> None:
    """Atomically replace a policy file (temp file + fsync + rename)."""
    policy_path = Path(path)
    policy_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=".roja-policy-", dir=str(policy_path.parent), text=True
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, policy_path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def set_halted(
    path: str | os.PathLike[str],
    halted: bool,
    reason: str | None = None,
) -> dict[str, Any]:
    """Flip the kill switch in place, preserving unknown keys."""
    data = read_policy_dict(path)
    data["halted"] = bool(halted)
    if halted and reason:
        data["halt_reason"] = str(reason)
    else:
        data.pop("halt_reason", None)
    write_policy_dict(path, data)
    return data


def lint_policy(data: Any) -> list[str]:
    """Return a list of human-readable problems. Empty list == clean."""
    issues: list[str] = []
    if not isinstance(data, dict):
        return ["policy: root must be a JSON object"]

    for key in sorted(data):
        if key not in TOP_LEVEL_KEYS:
            issues.append(f"policy: unknown top-level key {key!r}")

    version = data.get("version")
    if version is None:
        issues.append(f"version: missing (expected {POLICY_VERSION})")
    elif isinstance(version, bool) or not isinstance(version, int) or version != POLICY_VERSION:
        issues.append(f"version: expected {POLICY_VERSION}, got {version!r}")

    if "halted" in data and not isinstance(data["halted"], bool):
        issues.append("halted: must be a boolean")
    if "halt_reason" in data and not isinstance(data["halt_reason"], str):
        issues.append("halt_reason: must be a string")
    if "default_stance" in data and data["default_stance"] not in STANCES:
        issues.append(f"default_stance: must be one of {STANCES}")

    never = data.get("never", [])
    if not isinstance(never, list):
        issues.append("never: must be a list")
    else:
        for index, entry in enumerate(never):
            where = f"never[{index}]"
            if not isinstance(entry, dict):
                issues.append(f"{where}: must be an object")
                continue
            for key in entry:
                if key not in NEVER_KEYS:
                    issues.append(f"{where}: unknown key {key!r}")
            present = [key for key in MATCH_KEYS if key in entry]
            if not present:
                issues.append(
                    f"{where}: needs at least one of domain/account/action"
                )
            for key in present:
                value = entry[key]
                if not isinstance(value, str) or not value.strip():
                    issues.append(f"{where}.{key}: must be a non-empty string")
            if "reason" in entry and not isinstance(entry["reason"], str):
                issues.append(f"{where}.reason: must be a string")

    rules = data.get("rules", [])
    if not isinstance(rules, list):
        issues.append("rules: must be a list")
    else:
        seen: set[str] = set()
        for index, rule in enumerate(rules):
            where = f"rules[{index}]"
            if not isinstance(rule, dict):
                issues.append(f"{where}: must be an object")
                continue
            for key in rule:
                if key not in RULE_KEYS:
                    issues.append(f"{where}: unknown key {key!r}")
            rule_id = rule.get("id")
            if not isinstance(rule_id, str) or not rule_id.strip():
                issues.append(f"{where}.id: must be a non-empty string")
            elif rule_id in seen:
                issues.append(f"{where}.id: duplicate rule id {rule_id!r}")
            else:
                seen.add(rule_id)
            if "stance" not in rule:
                issues.append(f"{where}.stance: missing")
            elif rule["stance"] not in STANCES:
                issues.append(f"{where}.stance: must be one of {STANCES}")
            if "description" in rule and not isinstance(rule["description"], str):
                issues.append(f"{where}.description: must be a string")
            match = rule.get("match", {})
            if not isinstance(match, dict):
                issues.append(f"{where}.match: must be an object")
                continue
            for key in match:
                if key not in MATCH_KEYS:
                    issues.append(f"{where}.match: unknown key {key!r}")
            for key in MATCH_KEYS:
                if key in match:
                    value = match[key]
                    if not isinstance(value, str) or not value.strip():
                        issues.append(
                            f"{where}.match.{key}: must be a non-empty string"
                        )

    taint_config = data.get("taint", {})
    if not isinstance(taint_config, dict):
        issues.append("taint: must be an object")
    else:
        for key in taint_config:
            if key != "block_external_when_unverified":
                issues.append(f"taint: unknown key {key!r}")
        if "block_external_when_unverified" in taint_config and not isinstance(
            taint_config["block_external_when_unverified"], bool
        ):
            issues.append("taint.block_external_when_unverified: must be a boolean")

    return issues


def load_policy(path: str | os.PathLike[str]) -> Policy:
    """Load and lint a policy. Raises PolicyError if anything is off."""
    data = read_policy_dict(path)
    issues = lint_policy(data)
    if issues:
        raise PolicyError(
            f"invalid policy {path}: " + "; ".join(issues)
        )
    return Policy.from_dict(data, source=str(path))
