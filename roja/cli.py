"""Command line interface: check | audit | halt | resume | verify | policy-lint.

Exit codes are part of the contract:

    0  allow
    1  deny or halt
    2  ask (a human must approve)
    3  usage / policy / ledger error (nothing was allowed)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Sequence

from . import __version__
from . import engine
from . import ledger as ledger_mod
from . import policy as policy_mod
from . import taint as taint_mod

EXIT_ALLOW = 0
EXIT_DENY = 1
EXIT_ASK = 2
EXIT_ERROR = 3

_STANCE_EXIT = {"allow": EXIT_ALLOW, "deny": EXIT_DENY, "halt": EXIT_DENY, "ask": EXIT_ASK}


def _fail(message: str) -> int:
    print(f"roja: {message}", file=sys.stderr)
    return EXIT_ERROR


def _policy_path(args: argparse.Namespace) -> str | None:
    return args.policy or os.environ.get("ROJA_POLICY")


def _ledger_path(args: argparse.Namespace) -> str | None:
    return args.ledger or os.environ.get("ROJA_LEDGER")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="roja",
        description="A single policy gate, audit ledger and taint check for agent tools.",
    )
    parser.add_argument("--version", action="version", version=f"roja {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="decide one action")
    check.add_argument("--policy", help="policy JSON (default: $ROJA_POLICY)")
    check.add_argument("--domain", required=True)
    check.add_argument("--action", required=True)
    check.add_argument("--account", default=None)
    check.add_argument(
        "--external",
        action="store_true",
        help="the action leaves the machine (email, post, upload, payment)",
    )
    check.add_argument("--source-id", default=None)
    check.add_argument("--content-sha256", default=None)
    check.add_argument("--taint-file", default=None)
    check.add_argument("--ledger", help="append the decision here (default: $ROJA_LEDGER)")
    check.add_argument("--json", action="store_true")
    check.set_defaults(func=_cmd_check)

    audit = sub.add_parser("audit", help="print ledger records")
    audit.add_argument("--ledger", help="ledger path (default: $ROJA_LEDGER)")
    audit.add_argument("--limit", type=int, default=0, help="show only the last N")
    audit.add_argument("--json", action="store_true")
    audit.set_defaults(func=_cmd_audit)

    halt = sub.add_parser("halt", help="flip the kill switch")
    halt.add_argument("--policy", help="policy JSON (default: $ROJA_POLICY)")
    halt.add_argument("--reason", default=None)
    halt.add_argument("--json", action="store_true")
    halt.set_defaults(func=_cmd_halt)

    resume = sub.add_parser("resume", help="clear the kill switch")
    resume.add_argument("--policy", help="policy JSON (default: $ROJA_POLICY)")
    resume.add_argument("--json", action="store_true")
    resume.set_defaults(func=_cmd_resume)

    verify = sub.add_parser("verify", help="verify the ledger hash chain")
    verify.add_argument("--ledger", help="ledger path (default: $ROJA_LEDGER)")
    verify.add_argument("--json", action="store_true")
    verify.set_defaults(func=_cmd_verify)

    lint = sub.add_parser("policy-lint", help="validate a policy file")
    lint.add_argument("--policy", help="policy JSON (default: $ROJA_POLICY)")
    lint.add_argument("--json", action="store_true")
    lint.set_defaults(func=_cmd_lint)

    return parser


def _cmd_check(args: argparse.Namespace) -> int:
    policy_path = _policy_path(args)
    if not policy_path:
        return _fail("policy path required (--policy or ROJA_POLICY)")
    try:
        loaded = policy_mod.load_policy(policy_path)
    except policy_mod.PolicyError as exc:
        return _fail(str(exc))

    taint_path = args.taint_file or os.environ.get("ROJA_TAINT")
    store = taint_mod.TaintStore(taint_path) if taint_path else None
    verdict = engine.check(
        loaded,
        domain=args.domain,
        action=args.action,
        account=args.account,
        external=args.external,
        source_id=args.source_id,
        content_sha256=args.content_sha256,
        taint_store=store,
    )

    ledger_path = _ledger_path(args)
    if ledger_path:
        detail = ledger_mod.canonical_json(
            {
                "domain": args.domain,
                "action": args.action,
                "account": args.account,
                "external": bool(args.external),
                "source_id": args.source_id,
                "stance": verdict["stance"],
                "reason": verdict["reason"],
                "rule_id": verdict["rule_id"],
            }
        )
        try:
            ledger_mod.Ledger(ledger_path).append(
                account=args.account or "",
                action=f"{args.domain}:{args.action}",
                detail=detail,
                result=verdict["stance"],
            )
        except (OSError, ledger_mod.LedgerError) as exc:
            return _fail(f"cannot append to ledger: {exc}")

    if args.json:
        print(json.dumps(verdict, sort_keys=True))
    else:
        rule = verdict["rule_id"] or "-"
        print(
            f"{verdict['stance'].upper()} domain={args.domain} action={args.action} "
            f"rule={rule} reason={verdict['reason']}"
        )
    return _STANCE_EXIT.get(verdict["stance"], EXIT_ERROR)


def _cmd_audit(args: argparse.Namespace) -> int:
    ledger_path = _ledger_path(args)
    if not ledger_path:
        return _fail("ledger path required (--ledger or ROJA_LEDGER)")
    try:
        records = ledger_mod.Ledger(ledger_path).records(strict=True)
    except FileNotFoundError:
        return _fail(f"ledger not found: {ledger_path}")
    except (OSError, ledger_mod.LedgerError) as exc:
        return _fail(f"cannot read ledger: {exc}")

    if args.limit and args.limit > 0:
        records = records[-args.limit :]

    if args.json:
        print(
            json.dumps(
                {"path": str(ledger_path), "count": len(records), "records": records},
                sort_keys=True,
            )
        )
        return EXIT_ALLOW

    if not records:
        print("ledger is empty")
        return EXIT_ALLOW
    for record in records:
        print(
            f"{record.get('seq')}\t{record.get('ts')}\t{record.get('account')}\t"
            f"{record.get('action')}\t{record.get('result')}\t{record.get('detail')}"
        )
    return EXIT_ALLOW


def _cmd_halt(args: argparse.Namespace) -> int:
    return _set_halt(args, halted=True)


def _cmd_resume(args: argparse.Namespace) -> int:
    return _set_halt(args, halted=False)


def _set_halt(args: argparse.Namespace, *, halted: bool) -> int:
    policy_path = _policy_path(args)
    if not policy_path:
        return _fail("policy path required (--policy or ROJA_POLICY)")
    try:
        data = policy_mod.set_halted(
            policy_path, halted, reason=getattr(args, "reason", None)
        )
    except policy_mod.PolicyError as exc:
        return _fail(str(exc))
    except OSError as exc:
        return _fail(f"cannot write policy {policy_path}: {exc}")

    payload: dict[str, Any] = {
        "policy": str(policy_path),
        "halted": data.get("halted", False),
        "halt_reason": data.get("halt_reason"),
    }
    if args.json:
        print(json.dumps(payload, sort_keys=True))
    elif halted:
        suffix = f" ({payload['halt_reason']})" if payload["halt_reason"] else ""
        print(f"halted {policy_path}{suffix}")
    else:
        print(f"resumed {policy_path}")
    return EXIT_ALLOW


def _cmd_verify(args: argparse.Namespace) -> int:
    ledger_path = _ledger_path(args)
    if not ledger_path:
        return _fail("ledger path required (--ledger or ROJA_LEDGER)")
    try:
        ok, first_bad = ledger_mod.verify(ledger_path)
    except FileNotFoundError:
        return _fail(f"ledger not found: {ledger_path}")
    except OSError as exc:
        return _fail(f"cannot read ledger: {exc}")

    payload = {"path": str(ledger_path), "ok": ok, "first_bad_seq": first_bad}
    if args.json:
        print(json.dumps(payload, sort_keys=True))
    elif ok:
        print(f"ledger ok: {ledger_path}")
    else:
        print(f"ledger BROKEN at seq {first_bad}: {ledger_path}", file=sys.stderr)
    return EXIT_ALLOW if ok else EXIT_DENY


def _cmd_lint(args: argparse.Namespace) -> int:
    policy_path = _policy_path(args)
    if not policy_path:
        return _fail("policy path required (--policy or ROJA_POLICY)")
    try:
        data = policy_mod.read_policy_dict(policy_path)
    except policy_mod.PolicyError as exc:
        return _fail(str(exc))
    issues = policy_mod.lint_policy(data)

    if args.json:
        print(json.dumps({"path": str(policy_path), "ok": not issues, "issues": issues}))
    elif issues:
        for issue in issues:
            print(issue, file=sys.stderr)
    else:
        print(f"policy ok: {policy_path}")
    return EXIT_ALLOW if not issues else EXIT_DENY


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
