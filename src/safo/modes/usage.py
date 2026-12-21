# SPDX-License-Identifier: Apache-2.0
"""usage: what each agent has used and has left, from local meters only. Also reset saved usage maxima."""

from __future__ import annotations

import argparse
import datetime as dt
import json
from typing import Any

from safo import highwater, outcomes
from safo.agentsfile import Endpoint
from safo.bounded import month as valid_month
from safo.context import LocalContext
from safo.errors import EXIT_OK, ConfigError
from safo.localfiles import add_agents_arguments, agents_path, load_agents_for, outcomes_path
from safo.meters import Meters, as_json, collect
from safo.meters.codex import CodexUsage
from safo.modes import LocalMode, register_local

_REPORT_DEFAULTS = {
    "days": 7.0,
    "month": "",
    "log": "",
    "agents": "",
    "agents_local": "",
    "json": False,
    "billing": False,
    "no_local": False,
    "report": False,
}


def _reset(epoch: int | None) -> str:
    return dt.datetime.fromtimestamp(epoch, dt.UTC).strftime("%a %H:%M UTC") if epoch else "?"


def _pct(value: float | None) -> str:
    return f"{value:g}%" if value is not None else "unknown"


def codex_lines(c: CodexUsage) -> list[str]:
    if not c.found:
        return ["Codex: no session files found"]
    lines = [
        f"Codex ({c.plan or '?'} plan): weekly {_pct(c.weekly_percent)}"
        + (
            f" ({c.weekly_reason or 'unknown reason'})"
            if c.weekly_percent is None
            else f" (resets {_reset(c.weekly_resets_at)})"
        ),
        f"  {len(c.sessions)} sessions in the window, {c.input_tokens:,} input tokens",
    ]
    lines += [f"  {s.name[:24]:<24} {s.cwd:<24} in {s.input_tokens:,} out {s.output_tokens:,}" for s in c.sessions]
    return lines


def text(m: Meters, days: float, month: str) -> list[str]:
    lines = codex_lines(m.codex)
    if not m.claude.found:
        lines.append("Claude Code: no transcripts found")
    else:
        lines.append(f"Claude Code, last {days:g} days ({m.claude.files} transcripts, subagents included):")
        for u in m.claude.by_family.values():
            lines.append(
                f"  {u.family:<7} {u.messages:>5} messages  in {u.input_tokens:,}  out {u.output_tokens:,}  "
                f"cache read {u.cache_read_tokens:,}  cache write {u.cache_creation_tokens:,}"
            )
    c = m.copilot
    if not c.available:
        lines.append("Copilot: gh is not available")
    else:
        sessions = "unknown" if c.sessions is None else str(c.sessions)
        scope = month if c.sessions_exact else "all listed (the listing carries no dates)"
        used = (
            "unknown (pass --billing if your token may read it)"
            if c.premium_requests is None
            else f"{c.premium_requests:g}"
        )
        lines.append(
            f"Copilot: {sessions} sessions in {scope}; premium requests {used}; month {_pct(c.monthly_percent)}"
        )
    for p in m.ollama:
        state = "unreachable" if not p.reachable else f"reachable, loaded: {', '.join(p.loaded) or 'nothing'}"
        lines.append(f"Local LLM {p.endpoint_id}: {state}")
    return lines


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    if args.usage_action == "reset-highwater":
        if ctx.dry_run:
            raise ConfigError("reset-highwater does not support --dry-run")
        for name in _REPORT_DEFAULTS:
            if getattr(args, name) is not None:
                raise ConfigError(f"reset-highwater does not support --{name.replace('_', '-')}")
        if args.pool and len(args.pool) > 1:
            raise ConfigError("reset-highwater accepts --pool only once")
        try:
            removed = highwater.reset_highwater(
                highwater.default_path(ctx.env).parent,
                pool=args.pool[0] if args.pool else None,
                window=args.window,
                all_pools=args.all,
            )
        except (OSError, ValueError, ConfigError) as exc:
            raise ConfigError(f"cannot reset usage history: {exc}") from exc
        ctx.say(f"{removed} removed from usage high-water history")
        return EXIT_OK
    for name, default in _REPORT_DEFAULTS.items():
        if getattr(args, name) is None:
            setattr(args, name, default)
    month = args.month or ctx.now.strftime("%Y-%m")
    try:
        valid_month(month)
    except ValueError:
        raise ConfigError("month: expected YYYY-MM") from None
    allowance = None
    endpoints: tuple[Endpoint, ...] = ()
    if args.report:
        return report(ctx, args, month)
    if agents_path(ctx, args).is_file():
        doc = load_agents_for(ctx, args)
        allowance = doc.monthly_allowance()
        endpoints = () if args.no_local else tuple(e for a in doc.agents for e in a.endpoints)
    meters = collect(ctx, days=args.days, billing=args.billing, allowance=allowance, month=month, endpoints=endpoints)
    if args.json:
        document = {"generated": ctx.now.isoformat(), "days": args.days, "month": month, **as_json(meters)}
        # one line, ASCII only; `::` is written as a JSON escape so no value can start a workflow command
        ctx.say(json.dumps(document, separators=(",", ":")).replace("::", ":\\u003a"))
    else:
        for line in text(meters, args.days, month):
            ctx.say(line)
    return EXIT_OK


def report(ctx: LocalContext, args: argparse.Namespace, month: str) -> int:
    path = outcomes_path(ctx, args)
    if not path.is_file():
        raise ConfigError(f"no outcomes log at {path.name}; record one with `safo outcome add`")
    loaded = outcomes.load(path)
    rows = outcomes.summarise(loaded, month)
    model_rows = outcomes.summarise_models(loaded, month)
    abandoned = outcomes.count_abandoned(loaded, month)
    if args.json:
        data: list[dict[str, Any]] = [s.__dict__ for s in rows]
        models: list[dict[str, Any]] = [m.__dict__ for m in model_rows]
        # one line, ASCII only; `::` is written as a JSON escape so no value can start a workflow command
        ctx.say(
            json.dumps(
                {"month": month, "agents": data, "models": models, "abandoned": abandoned}, separators=(",", ":")
            ).replace("::", ":\\u003a")
        )
        return EXIT_OK
    ctx.say(f"Outcomes for {month} ({path.name})")
    if not rows:
        ctx.say("  nothing recorded")
    for s in rows:
        findings = ", ".join(f"{k} {v}" for k, v in sorted(s.findings.items())) or "none"
        ctx.say(
            f"  {s.agent:<14} {s.tasks} tasks, {s.needed_fixes} needed fixes, {s.review_rounds} review rounds, "
            f"findings: {findings}, tokens {s.tokens:,}, requests {s.requests:,}"
        )
    if abandoned:
        ctx.say("  abandoned: " + ", ".join(f"{a} {n}" for a, n in abandoned.items()) + " (not counted above)")
    if model_rows:
        ctx.say("By agent and model (credit averages count only runs with credits recorded)")
    for m in model_rows:
        findings = ", ".join(f"{k} {v}" for k, v in sorted(m.findings.items())) or "none"
        ctx.say(
            f"  {m.agent:<14} {m.model:<20} {m.runs} runs, {m.rounds_per_run:.2f} rounds/run, "
            f"{m.fix_share:.0%} needed fixes, findings: {findings}, credits {m.credits_total:,} "
            f"(per run {_avg(m.credits_per_run)}, clean {_avg(m.credits_per_clean_run)}, "
            f"fixed {_avg(m.credits_per_fixed_run)})"
        )
    return EXIT_OK


def _avg(value: float | None) -> str:
    return "unknown" if value is None else f"{value:g}"


def add_arguments(parser: argparse.ArgumentParser) -> None:
    reset = parser.add_subparsers(dest="usage_action").add_parser(
        "reset-highwater", allow_abbrev=False, help="clear saved usage maxima for a pool or all pools"
    )
    scope = reset.add_mutually_exclusive_group(required=True)
    scope.add_argument("--pool", action="append", help="exact pool name (once)")
    scope.add_argument("--all", action="store_true", help="clear every pool and window")
    reset.add_argument("--window", choices=("weekly", "five_hour"), help="limit --pool to one window")
    add_agents_arguments(parser)
    parser.add_argument("--days", type=float, help="the window for Codex sessions and Claude transcripts")
    parser.add_argument("--month", help="YYYY-MM for Copilot and --report (default: this month)")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument(
        "--billing", action="store_true", help="also try the billing read for exact Copilot premium requests"
    )
    parser.add_argument("--no-local", action="store_true", help="do not probe the local LLM endpoints")
    parser.add_argument("--report", action="store_true", help="summarise the outcomes log for the month instead")
    parser.add_argument(
        "--log", help="the outcomes log (default: $SAFO_OUTCOMES, else ~/.local/state/safo/outcomes.jsonl)"
    )
    # Distinguish omitted options from explicit defaults such as --days 7 before a reset.
    parser.set_defaults(**dict.fromkeys(_REPORT_DEFAULTS))


register_local(LocalMode("usage", "what each agent has used and has left (local)", add_arguments, run))
