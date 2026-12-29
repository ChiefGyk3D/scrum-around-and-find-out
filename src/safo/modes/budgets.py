# SPDX-License-Identifier: Apache-2.0
"""`safo budgets`: per-task and per-swarm budget circuit breakers for OWASP ASI08/ASI10 (Gap 27, #1305)."""

from __future__ import annotations

import argparse
import json
import os
import pwd
from pathlib import Path
from typing import Any

from safo import budgets
from safo.context import LocalContext
from safo.errors import ConfigError
from safo.modes import LocalMode, register_local


def account_home() -> Path:
    """Return the effective user's home directory from passwd; tests may override."""
    return Path(pwd.getpwuid(os.geteuid()).pw_dir)


def default_state_dir(env: dict[str, str] | Any) -> Path:
    xdg = str(env.get("XDG_STATE_HOME", "")).strip()
    if xdg and Path(xdg).is_absolute():
        return Path(xdg) / "safo" / "budgets"
    return account_home() / ".local" / "state" / "safo" / "budgets"


def _emit_json(ctx: LocalContext, payload: dict[str, Any]) -> None:
    # Encode `::` as valid JSON unicode escape so safo.output.line never rewrites it into invalid `\x3a`.
    ctx.say(json.dumps(payload, sort_keys=True).replace("::", ":\\u003a"))


def _add_common_args(sub: argparse.ArgumentParser) -> None:
    sub.add_argument("--scope", required=True, choices=budgets.SCOPES, help="budget scope: task or swarm")
    sub.add_argument("--id", required=True, dest="budget_id", help="task or swarm identifier")
    sub.add_argument("--state-dir", default="", help="override private 0700 budget state directory")
    sub.add_argument("--json", action="store_true", help="emit a single JSON object")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = (
        "Per-task and per-swarm budget circuit breakers (OWASP ASI08/ASI10). "
        "Tracks max_tokens, max_wall_seconds, max_tool_calls, max_subagents, max_retries, and max_turns "
        "in atomic 0600 SHA-256-verified state files."
    )
    sub = parser.add_subparsers(dest="budget_action", required=True)

    p_init = sub.add_parser("init", help="initialize a new task or swarm budget")
    _add_common_args(p_init)
    p_init.add_argument("--max-tokens", type=int, default=None, help="hard token ceiling")
    p_init.add_argument("--max-wall-seconds", type=int, default=None, help="hard wall-clock ceiling in seconds")
    p_init.add_argument("--max-tool-calls", type=int, default=None, help="hard tool-call ceiling")
    p_init.add_argument("--max-subagents", type=int, default=None, help="hard spawned-subagent ceiling")
    p_init.add_argument("--max-retries", type=int, default=None, help="hard retry ceiling")
    p_init.add_argument("--max-turns", type=int, default=None, help="optional hard turn ceiling")
    p_init.add_argument(
        "--soft-warn-pct",
        type=int,
        default=budgets.DEFAULT_SOFT_WARN_PCT,
        help=f"soft warning threshold percentage (1-99; default {budgets.DEFAULT_SOFT_WARN_PCT})",
    )
    p_init.add_argument(
        "--overwrite",
        action="store_true",
        help="overwrite an existing verified untripped budget (requires --reason; preserves reset_count)",
    )
    p_init.add_argument("--reason", default="", help="audit reason (required with --overwrite on existing budget)")

    p_record = sub.add_parser("record", help="record usage increments and evaluate the circuit breaker")
    _add_common_args(p_record)
    p_record.add_argument("--tokens", type=int, default=0, help="tokens to add (default 0)")
    p_record.add_argument("--wall-seconds", type=int, default=0, help="wall-clock seconds to add (default 0)")
    p_record.add_argument("--tool-calls", type=int, default=0, help="tool calls to add (default 0)")
    p_record.add_argument("--subagents", type=int, default=0, help="subagents spawned to add (default 0)")
    p_record.add_argument("--retries", type=int, default=0, help="retries to add (default 0)")
    p_record.add_argument("--turns", type=int, default=0, help="turns to add (default 0)")
    p_record.add_argument("--swarm-id", default="", help="optional parent swarm id to update and check atomically")

    p_check = sub.add_parser("check", help="evaluate current budget state (including elapsed wall time)")
    _add_common_args(p_check)
    p_check.add_argument("--swarm-id", default="", help="optional parent swarm id to evaluate alongside task")

    p_status = sub.add_parser("status", help="read-only inspection of current budget counters and verdict")
    _add_common_args(p_status)
    p_status.add_argument("--swarm-id", default="", help="optional parent swarm id to inspect alongside task")

    p_reset = sub.add_parser("reset", help="auditably reset counters and clear a tripped budget")
    _add_common_args(p_reset)
    p_reset.add_argument("--reason", required=True, help="human-readable audit reason for the reset")


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir) if args.state_dir else default_state_dir(ctx.env)
    now_ts = ctx.now.timestamp()
    action = str(args.budget_action)

    if action == "init":
        limits = budgets.BudgetLimits(
            max_tokens=args.max_tokens,
            max_wall_seconds=args.max_wall_seconds,
            max_tool_calls=args.max_tool_calls,
            max_subagents=args.max_subagents,
            max_retries=args.max_retries,
            max_turns=args.max_turns,
            soft_warn_pct=args.soft_warn_pct,
        )
        verdict = budgets.init_budget(
            state_dir,
            scope=args.scope,
            budget_id=args.budget_id,
            limits=limits,
            overwrite=bool(args.overwrite),
            reason=str(args.reason),
            now=now_ts,
        )
    elif action == "record":
        delta = budgets.BudgetDelta(
            tokens=args.tokens,
            wall_seconds=args.wall_seconds,
            tool_calls=args.tool_calls,
            subagents=args.subagents,
            retries=args.retries,
            turns=args.turns,
        )
        verdict = budgets.record_usage(
            state_dir,
            scope=args.scope,
            budget_id=args.budget_id,
            delta=delta,
            swarm_id=args.swarm_id or None,
            now=now_ts,
        )
    elif action in ("check", "status"):
        verdict = budgets.check_budget(
            state_dir,
            scope=args.scope,
            budget_id=args.budget_id,
            swarm_id=args.swarm_id or None,
            persist_wall_trip=(action == "check"),
            now=now_ts,
        )
    elif action == "reset":
        verdict = budgets.reset_budget(
            state_dir,
            scope=args.scope,
            budget_id=args.budget_id,
            reason=args.reason,
            now=now_ts,
        )
    else:
        raise ConfigError(f"unsupported budgets action: {action}")

    if args.json:
        _emit_json(ctx, verdict.to_dict())
    else:
        for line in verdict.lines():
            ctx.say(line)
    return verdict.exit_code


register_local(
    LocalMode(
        "budgets",
        "per-task and per-swarm budget circuit breakers (OWASP ASI08/ASI10)",
        add_arguments,
        run,
    )
)
