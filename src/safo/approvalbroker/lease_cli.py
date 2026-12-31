# SPDX-License-Identifier: Apache-2.0
"""Lease operations on the existing safo approve command."""

import argparse
import json
import re
import sys
from typing import Any

from safo import askgate, guardlog
from safo.context import LocalContext
from safo.errors import ConfigError

COMMANDS = ("grant", "list", "revoke", "verify", "consume")
_GRANT = {"scope", "issues", "ttl", "budget_usd", "max_calls"}
_USE = {"scope", "issue"}
_FLAGS = _GRANT | _USE | {"note", "cost_usd", "json"}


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

    from safo.approvalbroker.lease_signer import HardwareSigner
    from safo.approvalbroker.leases import LeaseError, LeaseStore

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
        if supplied - {"note"} != _GRANT:
            raise ConfigError(
                "use approve grant --scope ACTION --issues REFS --ttl TIME --budget-usd USD --max-calls N"
            )
        askgate.require_interactive(
            ctx.env,
            action="grant lease",
            owner_command="safo approve grant --help",
            non_interactive=args.non_interactive,
            stdin=ctx.stdin or sys.stdin,
            stdout=ctx.out,
        )
        ctx.say("Grant lease " + json.dumps({name: getattr(args, name) for name in sorted(supplied)}))
        ctx.out.flush()
    elif command in {"verify", "consume"}:
        if supplied - {"cost_usd"} != _USE or len(args.scope) != 1:
            raise ConfigError(f"use approve {command} ID --scope ACTION --issue REF [--cost-usd USD]")
    elif supplied and (command != "list" or supplied != {"json"}):
        raise ConfigError(f"unexpected options for approve {command}")

    state = guardlog.state_dir(ctx.env)
    if state is None:
        raise ConfigError("cannot locate lease state directory")
    try:
        store = LeaseStore(state.parent / "leases", HardwareSigner())
        if command == "list":
            records = store.list()
            if args.json:
                ctx.say(json.dumps(records, sort_keys=True))
            else:
                for record in records:
                    ctx.say(_summary(record))
            return 0
        if command == "grant":
            result = store.grant(
                scope=args.scope,
                issues=args.issues.split(","),
                ttl=args.ttl,
                budget_usd=args.budget_usd,
                max_calls=args.max_calls,
                note=args.note,
            )
        elif command == "revoke":
            result = store.revoke(ident)
        else:
            use = store.verify if command == "verify" else store.consume_lease
            result = use(ident, args.scope[0], args.issue, "0" if args.cost_usd is None else args.cost_usd)
        ctx.say(_summary(result))
        return 0
    except LeaseError as exc:
        raise ConfigError(f"lease {command} refused ({exc})") from None
