# SPDX-License-Identifier: Apache-2.0
"""query: read-only ephemeral in-memory SQLite query CLI over local SAFO JSONL ledgers (#1307)."""

from __future__ import annotations

import argparse

from safo import ledger_query, trace
from safo.context import LocalContext
from safo.errors import EXIT_OK
from safo.modes import LocalMode, register_local


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = (
        "Run one strictly read-only SQLite SELECT query over local JSONL ledgers in an ephemeral in-memory database. "
        "Writes, ATTACH, PRAGMA, load_extension, and recursive CTEs are denied."
    )
    parser.add_argument(
        "sql",
        nargs="?",
        default="",
        help="read-only SELECT (or non-recursive WITH) query to execute",
    )
    parser.add_argument(
        "--tables",
        action="store_true",
        help="list available virtual ledger tables and their columns instead of running SQL",
    )
    parser.add_argument(
        "--since",
        default="",
        help="pre-filter ledger rows at or after this window (e.g. 24h, 7d, ISO-8601)",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=ledger_query.DEFAULT_QUERY_LIMIT,
        help=f"maximum rows returned (1..{ledger_query.MAX_QUERY_ROWS}, default {ledger_query.DEFAULT_QUERY_LIMIT})",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=ledger_query.DEFAULT_QUERY_TIMEOUT_S,
        help=(
            f"execution timeout in seconds (0.05..{ledger_query.MAX_QUERY_TIMEOUT_S:g}, "
            f"default {ledger_query.DEFAULT_QUERY_TIMEOUT_S:g})"
        ),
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
    if args.tables:
        tables = ledger_query.describe_tables()
        if args.as_json:
            ctx.say(trace.format_json_payload("safo query", {"tables": tables}, now=ctx.now, ok=True))
        else:
            for item in tables:
                cols = ", ".join(f"{c['name']}:{c['type']}" for c in item["columns"])
                ctx.say(f"{item['table']}: {cols}")
        return EXIT_OK

    if not args.sql:
        raise ledger_query.QueryRefusedError("provide a SELECT query or pass --tables")

    root = trace.resolve_state_root(ctx.env, args.state_dir)
    bundle = trace.load_ledgers(root)
    result = ledger_query.execute_query(
        bundle,
        args.sql,
        now=ctx.now,
        since=args.since,
        limit=args.limit,
        timeout_s=args.timeout,
    )
    if args.as_json:
        ctx.say(
            trace.format_json_payload(
                "safo query",
                {
                    **result.to_dict(),
                    "sources": bundle.summary_by_source(),
                },
                now=ctx.now,
                ok=True,
            )
        )
    else:
        for line in ledger_query.render_query_text(result):
            ctx.say(line)
    return EXIT_OK


register_local(
    LocalMode(
        "query",
        "run read-only SQLite SELECT queries over local JSONL ledgers in memory",
        add_arguments,
        run,
    )
)
