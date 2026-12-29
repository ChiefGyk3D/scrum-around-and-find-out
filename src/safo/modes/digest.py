# SPDX-License-Identifier: Apache-2.0
"""digest: deterministic Tier-0 anomaly and friction digest over local SAFO JSONL ledgers (#1307)."""

from __future__ import annotations

import argparse

from safo import trace
from safo.context import LocalContext
from safo.errors import EXIT_DRIFT, EXIT_OK
from safo.modes import LocalMode, register_local


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = (
        "Deterministic anomaly and friction digest over local JSONL ledgers. All counting, grouping, "
        "threshold detection, and rule attribution run 100% in code with zero GPU or network assumptions."
    )
    parser.add_argument(
        "--anomalies",
        action="store_true",
        help="detect client lockouts, rule denial spikes, retry loops, pace spikes, rework spikes, and context bloat",
    )
    parser.add_argument(
        "--since",
        default="7d",
        help="window to inspect (e.g. 24h, 7d, 2w, or ISO-8601 timestamp; default: 7d)",
    )
    parser.add_argument(
        "--prose",
        action="store_true",
        help="request optional local-LLM prose over code-grouped counts (never routes private logs to cloud)",
    )
    parser.add_argument(
        "--on-unavailable",
        choices=trace.ON_UNAVAILABLE_POLICIES,
        default="degrade_to_deterministic",
        help="policy when --prose is requested but local LLM is unavailable (default: degrade_to_deterministic)",
    )
    parser.add_argument(
        "--fail-on-anomalies",
        action="store_true",
        help="exit 1 when one or more anomalies are detected",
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
    if not args.anomalies:
        raise trace.ObservabilityError("pass --anomalies to run the deterministic anomaly and friction digest")
    root = trace.resolve_state_root(ctx.env, args.state_dir)
    bundle = trace.load_ledgers(root)
    report = trace.detect_anomalies(
        bundle,
        now=ctx.now,
        since=args.since,
        want_prose=bool(args.prose),
        on_unavailable=args.on_unavailable,
    )
    has_anomalies = report["counts"]["anomaly_count"] > 0
    exit_code = EXIT_DRIFT if (args.fail_on_anomalies and has_anomalies) else EXIT_OK
    if args.as_json:
        ctx.say(trace.format_json_payload("safo digest", report, now=ctx.now, ok=exit_code == EXIT_OK))
    else:
        for line in trace.render_anomalies_text(report):
            ctx.say(line)
    return exit_code


register_local(
    LocalMode(
        "digest",
        "deterministic anomaly and friction digest over local JSONL ledgers",
        add_arguments,
        run,
    )
)
