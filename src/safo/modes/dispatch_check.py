# SPDX-License-Identifier: Apache-2.0
"""`safo dispatch-check --client codex|agy|claude --brief-file FILE`: the dispatch brief rules for a worker that does
not start through the Agent tool (#1102). Exit 0 allows; exit 2 denies, with the reasons on standard error; any error
denies. The rules are the guard's own (`safo.dispatchcheck` reuses `hooks.check_dispatch`)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from safo import dispatchcheck, output
from safo.bounded import read_bounded
from safo.context import LocalContext
from safo.localfiles import add_agents_arguments
from safo.modes import LocalMode, register_local

EXIT_ALLOW = 0
EXIT_DENY = 2
MAX_BRIEF_BYTES = 512 * 1024


def _deny(ctx: LocalContext, reason: str) -> int:
    line = f"dispatch-check: denied: {reason}"
    if ctx.err is not None:
        ctx.warn(line)
    else:
        output.write(sys.stderr, line)
    return EXIT_DENY


def read_brief(path: str) -> str:
    raw = read_bounded(Path(path), MAX_BRIEF_BYTES + 1)
    if len(raw) > MAX_BRIEF_BYTES:
        raise ValueError("too large")
    return raw.decode("utf-8")


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    try:
        text = read_brief(args.brief_file)
    except (OSError, ValueError):  # UnicodeError is a ValueError
        return _deny(ctx, "the brief file cannot be read (missing, not a plain file, too large or not UTF-8)")
    result = dispatchcheck.check_brief(ctx, args, args.client, args.model, text)
    if not result.allowed:
        return _deny(ctx, "; ".join(result.reasons) or "no reason given")
    for reason in result.reasons:  # a warn-only finding: allowed, and said
        ctx.warn(f"dispatch-check: warning: {reason}")
    ctx.say(f"dispatch-check: allowed ({args.client})")
    return EXIT_ALLOW


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--client", required=True, choices=dispatchcheck.CLIENTS, help="the worker about to start")
    parser.add_argument("--brief-file", required=True, help="the brief, as the worker will receive it")
    parser.add_argument("--model", default="", help="the model the worker will run (required: no model is a deny)")
    add_agents_arguments(parser)


register_local(
    LocalMode(
        "dispatch-check",
        "check a brief with the dispatch rules before a codex, agy or claude -p worker",
        add_arguments,
        run,
    )
)
