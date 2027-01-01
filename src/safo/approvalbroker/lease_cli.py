# SPDX-License-Identifier: Apache-2.0
"""Lease operations on the existing safo approve command."""

import argparse
import json
import re
import sys
import time
from typing import Any

from safo import askgate, output
from safo.context import LocalContext
from safo.errors import ConfigError

COMMANDS = ("grant", "list", "revoke", "verify", "consume")
_GRANT = {"scope", "issues", "ttl", "budget_usd", "max_calls"}
_USE = {"scope", "issue"}
_FLAGS = _GRANT | _USE | {"note", "cost_usd", "json", "estimate", "all"}


def key_command_or_id(value: str) -> str:
    if value in {"list", "add", "revoke", "remove", "key", "token", "setup"} or re.fullmatch("[0-9a-f]{32}", value):
        return value
    raise argparse.ArgumentTypeError("expected a key command or lease ID")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group(
        "leases", "grant [--key NAME_OR_PATH] | list [--json] | revoke [ID | --all] | verify ID | consume ID"
    )
    group.add_argument("--all", action="store_true", default=None, help="revoke every active lease")
    group.add_argument("--scope", action="append", help="one action, repeatable for grant")
    group.add_argument("--issues", help="comma-separated owner/repo#number references for grant")
    group.add_argument("--ttl", help="grant duration, e.g. 30m or 2h")
    group.add_argument("--budget-usd")
    group.add_argument("--max-calls", type=int)
    group.add_argument("--note")
    group.add_argument("--issue", help="one owner/repo#number for verify or consume")
    group.add_argument("--cost-usd", help="cost for verify or consume, default 0")
    group.add_argument("--json", action="store_true", default=None)
    group.add_argument(
        "--estimate",
        action="store_true",
        default=None,
        help="print pre-lease cost and balance headroom report without signing or granting",
    )


def _validate_record(record: object) -> dict[str, Any]:
    """Require all fields used in preflight, revocation and display."""
    from safo.approvalbroker.leases import LeaseError

    integers = ("calls_used", "max_calls", "budget_usd_spent", "budget_usd_cap", "expires_at")
    if (
        not isinstance(record, dict)
        or not isinstance(record.get("lease_id"), str)
        or not re.fullmatch("[0-9a-f]{32}", record["lease_id"])
        or any(
            not isinstance(record.get(field), list) or not all(isinstance(item, str) for item in record[field])
            for field in ("scope", "issues")
        )
        or any(type(record.get(field)) is not int for field in integers)
        or "revoked_at" not in record
        or (record["revoked_at"] is not None and type(record["revoked_at"]) is not int)
    ):
        raise LeaseError("invalid lease record")
    return record


def _lease_list(*, raw: bool = False) -> list[dict[str, Any]]:
    from safo.approvalbroker import client
    from safo.approvalbroker.leases import LeaseError

    records = client.lease_request("lease_list")
    if not isinstance(records, list):
        raise LeaseError("invalid lease list")
    if not raw:
        for record in records:
            _validate_record(record)
    return records


def _summary(record: dict[str, Any]) -> str:
    return output.line(
        f"{record['lease_id']} scope={','.join(record['scope'])} issues={','.join(record['issues'])} "
        f"calls={record['calls_used']}/{record['max_calls']} "
        f"microdollars={record['budget_usd_spent']}/{record['budget_usd_cap']} "
        f"expires_at={record['expires_at']} revoked_at={record['revoked_at']}"
    )


def _revoke_targets(ctx: LocalContext, args: argparse.Namespace) -> list[str]:
    if args.key_command:
        return [args.key_command]
    records = _lease_list()
    now = int(time.time())
    active = [r for r in records if r["revoked_at"] is None and now < r["expires_at"]]
    if not active:
        ctx.say("No active leases to revoke.")
        return []
    ids = [record["lease_id"] for record in active]
    if args.all:
        return ids

    stdin = ctx.stdin or sys.stdin
    askgate.require_interactive(
        ctx.env,
        action="revoke lease (pass a lease ID or --all for non-interactive use)",
        owner_command="safo approve revoke",
        non_interactive=args.non_interactive,
        stdin=stdin,
        stdout=ctx.out,
    )
    if len(active) == 1:
        ctx.say(_summary(active[0]))
        ctx.say("Revoke this lease? [Y/n]")
    else:
        for number, record in enumerate(active, 1):
            ctx.say(f"{number}. {_summary(record)}")
        ctx.say("Enter a lease number or 'all' to revoke all active leases.")
    ctx.out.flush()
    line = askgate.read_line_bounded(stdin, env=ctx.env, action="revoke lease")
    if not line.endswith("\n"):
        raise ConfigError("Incomplete input. No leases revoked.")
    answer = line.strip().lower()
    if len(active) == 1:
        if answer in {"", "y", "yes"}:
            return ids
        if answer in {"n", "no"}:
            ctx.say("No leases revoked.")
            return []
    elif answer == "all":
        return ids
    else:
        for number, ident in enumerate(ids, 1):
            if answer == str(number):
                return [ident]
    raise ConfigError("Invalid choice. No leases revoked.")


def dispatch(ctx: LocalContext, args: argparse.Namespace) -> int | None:
    command = args.challenge
    supplied = {name for name in _FLAGS if getattr(args, name, None) is not None}
    if command not in COMMANDS:
        if supplied:
            raise ConfigError("lease options require an approve lease command")
        return None

    from safo.approvalbroker import client, lease_preflight, leases
    from safo.approvalbroker.lease_signer import HardwareSigner
    from safo.approvalbroker.leases import LeaseError
    from safo.modes.budgets import account_home

    if ctx.dry_run:
        raise ConfigError("lease commands cannot run in dry-run mode")
    legacy = (
        "key_label list latest label check accept_weaker allow_unlocked_replace file floor print_script bootstrap "
        "accept_passwordless_sudo i_understand_lockout gui no_gui agents agents_local"
    )
    if any(getattr(args, name) for name in legacy.split()) or (args.key is not None and command != "grant"):
        raise ConfigError("lease commands cannot be combined with model or key options")
    ident = args.key_command
    if ident and (command not in {"revoke", "verify", "consume"} or not re.fullmatch("[0-9a-f]{32}", ident)):
        raise ConfigError("only revoke, verify and consume take a lease ID")
    if command == "grant":
        if supplied - {"note", "estimate"} != _GRANT:
            raise ConfigError(
                "use approve grant --scope ACTION --issues REFS --ttl TIME --budget-usd USD --max-calls N"
            )
        if not args.estimate:
            askgate.require_interactive(
                ctx.env,
                action="grant lease",
                owner_command="safo approve grant --help",
                non_interactive=args.non_interactive,
                stdin=ctx.stdin or sys.stdin,
                stdout=ctx.out,
            )
    elif command == "revoke":
        if supplied - {"all"} or (ident and args.all):
            raise ConfigError("use approve revoke [ID | --all]")
    elif command in {"verify", "consume"}:
        if not ident or supplied - {"cost_usd"} != _USE or len(args.scope) != 1:
            raise ConfigError(f"use approve {command} ID --scope ACTION --issue REF [--cost-usd USD]")
    elif supplied and (command != "list" or supplied != {"json"}):
        raise ConfigError(f"unexpected options for approve {command}")

    try:
        if command == "list":
            records = _lease_list(raw=bool(args.json))
            if args.json:
                ctx.say(json.dumps(records, sort_keys=True))
            elif not records:
                ctx.say("No leases.")
            else:
                for record in records:
                    ctx.say(_summary(record))
            return 0
        if command == "grant":
            leases._issues(args.issues.split(","))
            active_leases: list[dict[str, Any]] | None = None
            active_warning: str | None = None
            try:
                active_leases = _lease_list()
            except LeaseError:
                if not args.estimate:
                    raise
                active_warning = "active leases unavailable. Stacked commitment excludes existing leases."
            home = account_home()
            report = lease_preflight.build_preflight_report(
                scopes=args.scope,
                ttl=args.ttl,
                budget_usd=args.budget_usd,
                max_calls=args.max_calls,
                active_leases=active_leases,
                config_dir=home / ".config" / "safo",
                balance_cache_path=lease_preflight.default_balance_cache_path(home, ctx.env),
                fallback_balance_cache_path=home / ".cache" / "safo" / "api-balance.json",
                active_leases_warning=active_warning,
            )
            for line in lease_preflight.format_preflight_report(report):
                ctx.say(line)
            if args.estimate:
                ctx.out.flush()
                return 0
            ctx.say("Grant lease " + json.dumps({name: getattr(args, name) for name in sorted(supplied)}))
            ctx.out.flush()
            signed = leases.signed_grant(
                HardwareSigner(key=args.key, ctx=ctx),
                scope=args.scope,
                issues=args.issues.split(","),
                ttl=args.ttl,
                budget_usd=args.budget_usd,
                max_calls=args.max_calls,
                note=args.note,
            )
            result = client.lease_request("lease_grant", record=signed)
        elif command == "revoke":
            for target in _revoke_targets(ctx, args):
                revoked = client.lease_request("lease_revoke", lease_id=target)
                ctx.say(_summary(_validate_record(revoked)))
            return 0
        elif command == "verify":
            result = client.lease_request(
                "lease_verify",
                lease_id=ident,
                scope=args.scope[0],
                issue=args.issue,
                cost_usd="0" if args.cost_usd is None else args.cost_usd,
            )
        else:
            result = client.authorize_brokered_action(
                args.scope[0],
                args.issue,
                "0" if args.cost_usd is None else args.cost_usd,
                lease_id=ident,
            )
        ctx.say(_summary(_validate_record(result)))
        if command == "grant":
            ctx.out.flush()
            note = "Lease active. No manual verification needed. To end it early, run safo approve revoke."
            if ctx.err is None:
                ctx.say(note)
            else:
                ctx.warn(note)
        return 0
    except LeaseError as exc:
        raise ConfigError(f"lease {command} refused ({exc})") from None
