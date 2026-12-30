# SPDX-License-Identifier: Apache-2.0
"""trace: stitch disconnected local JSONL ledgers into one deterministic hierarchical execution tree (#1307)."""

from __future__ import annotations

import argparse

from safo import trace
from safo.context import LocalContext
from safo.errors import EXIT_OK
from safo.modes import LocalMode, register_local


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = (
        "Build a deterministic hierarchical execution tree from local JSONL ledgers "
        "(hooks, codex-runs, agy-runs, claude-runs, outcomes, egress). 100% offline Tier-0 baseline."
    )
    parser.add_argument(
        "--since",
        default="",
        help="only include events at or after this window (e.g. 24h, 7d, 2w, or ISO-8601 timestamp)",
    )
    parser.add_argument(
        "--issue",
        default="",
        help="filter events matching this issue ref (e.g. owner/repo#1307 or #1307)",
    )
    parser.add_argument(
        "--session",
        default="",
        help="filter events matching this session id",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=trace.DEFAULT_TRACE_LIMIT,
        help=f"maximum number of events to stitch (1..{trace.MAX_TRACE_LIMIT}, default {trace.DEFAULT_TRACE_LIMIT})",
    )
    parser.add_argument(
        "--state-dir",
        default="",
        help="override the SAFO state directory (default: $XDG_STATE_HOME/safo or ~/.local/state/safo)",
    )
    parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="emit one uniform ASCII JSON object line",
    )


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    root = trace.resolve_state_root(ctx.env, args.state_dir)
    bundle = trace.load_ledgers(root)
    report = trace.build_trace(
        bundle,
        now=ctx.now,
        since=args.since,
        issue=args.issue,
        session=args.session,
        limit=args.limit,
    )
    if args.as_json:
        ctx.say(trace.format_json_payload("safo trace", report, now=ctx.now, ok=True))
    else:
        for line in trace.render_trace_text(report):
            ctx.say(line)
    return EXIT_OK


register_local(
    LocalMode(
        "trace",
        "stitch local JSONL ledgers into a deterministic hierarchical execution tree",
        add_arguments,
        run,
    )
)
