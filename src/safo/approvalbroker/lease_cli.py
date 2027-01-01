# SPDX-License-Identifier: Apache-2.0
"""Lease operations on the existing safo approve command."""

import argparse
import json
import re
import sys
from typing import Any

from safo import askgate
from safo.context import LocalContext
from safo.errors import ConfigError

COMMANDS = ("grant", "list", "revoke", "verify", "consume")
_GRANT = {"scope", "issues", "ttl", "budget_usd", "max_calls"}
_USE = {"scope", "issue"}
_FLAGS = _GRANT | _USE | {"note", "cost_usd", "json", "estimate"}


def key_command_or_id(value: str) -> str:
    if value in {"list", "add", "revoke", "remove", "key", "token"} or re.fullmatch("[0-9a-f]{32}", value):
        return value
    raise argparse.ArgumentTypeError("expected a key command or lease ID")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("leases", "grant | list [--json] | revoke ID | verify ID | consume ID")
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


def _summary(record: dict[str, Any]) -> str:
    return (
        f"{record['lease_id']} scope={','.join(record['scope'])} issues={','.join(record['issues'])} "
        f"calls={record['calls_used']}/{record['max_calls']} "
        f"microdollars={record['budget_usd_spent']}/{record['budget_usd_cap']} "
        f"expires_at={record['expires_at']} revoked_at={record['revoked_at']}"
    )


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
        "accept_passwordless_sudo key i_understand_lockout gui no_gui agents agents_local"
    )
    if any(getattr(args, name) for name in legacy.split()):
        raise ConfigError("lease commands cannot be combined with model or key options")
    ident = args.key_command
    needs_id = command in {"revoke", "verify", "consume"}
    if needs_id != bool(ident) or (ident and not re.fullmatch("[0-9a-f]{32}", ident)):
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
    elif command in {"verify", "consume"}:
        if supplied - {"cost_usd"} != _USE or len(args.scope) != 1:
            raise ConfigError(f"use approve {command} ID --scope ACTION --issue REF [--cost-usd USD]")
    elif supplied and (command != "list" or supplied != {"json"}):
        raise ConfigError(f"unexpected options for approve {command}")

    try:
        if command == "list":
            records = client.lease_request("lease_list")
            if not isinstance(records, list):
                raise LeaseError("invalid lease list")
            if args.json:
                ctx.say(json.dumps(records, sort_keys=True))
            else:
                for record in records:
                    ctx.say(_summary(record))
            return 0
        if command == "grant":
            leases._issues(args.issues.split(","))
            active_leases: list[dict[str, Any]] | None = None
            active_warning: str | None = None
            try:
                listed = client.lease_request("lease_list")
                if isinstance(listed, list):
                    active_leases = listed
                else:
                    active_warning = (
                        "active leases unavailable (invalid broker list); stacked commitment excludes existing leases"
                    )
            except LeaseError:
                active_warning = (
                    "active leases unavailable (broker unreachable); stacked commitment excludes existing leases"
                )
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
                HardwareSigner(),
                scope=args.scope,
                issues=args.issues.split(","),
                ttl=args.ttl,
                budget_usd=args.budget_usd,
                max_calls=args.max_calls,
                note=args.note,
            )
            result = client.lease_request("lease_grant", record=signed)
        elif command == "revoke":
            result = client.lease_request("lease_revoke", lease_id=ident)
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
        if not isinstance(result, dict):
            raise LeaseError("invalid lease response")
        ctx.say(_summary(result))
        return 0
    except LeaseError as exc:
        raise ConfigError(f"lease {command} refused ({exc})") from None
