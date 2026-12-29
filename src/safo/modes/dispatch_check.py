# SPDX-License-Identifier: Apache-2.0
"""`safo dispatch-check --client codex|agy|claude --model M --brief-file FILE|-`: the dispatch brief rules for a worker
that does not start through the Agent tool (#1102). Exit 0 allows; exit 2 denies, with the reasons on standard error;
any error denies. The rules are the guard's own (`safo.dispatchcheck` reuses `hooks.check_dispatch`). `--brief-file -`
reads the brief from standard input.

On allow, standard output is exactly one line: `dispatch-check: allowed client=C model=M sha256=H`, H being the sha256
of the exact brief bytes that were checked. The check alone is not a gate: a launcher must launch with exactly model M
and bytes whose sha256 is H, or not at all. A launcher that starts the worker with another model, or with a brief that
changed after the check, has bypassed the rules.

The issue lookup runs with the fixed PATH `safo-codex-run` uses, never the caller's, so a planted lookup tool on the
caller's PATH cannot answer it."""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import sys
from pathlib import Path

from safo import dispatchcheck, output
from safo.agentsfile import DATA_CLASSES
from safo.bounded import read_bounded
from safo.codexrun import account_home, dispatch_env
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


def read_brief(ctx: LocalContext, path: str) -> bytes:
    """The brief's exact bytes, at most MAX_BRIEF_BYTES. `-` is standard input."""
    if path == "-":
        stream = ctx.stdin if ctx.stdin is not None else sys.stdin
        buffer = getattr(stream, "buffer", None)
        if buffer is not None:
            raw = bytes(buffer.read(MAX_BRIEF_BYTES + 1))
        else:
            raw = stream.read(MAX_BRIEF_BYTES + 1).encode("utf-8")
    else:
        raw = read_bounded(Path(path), MAX_BRIEF_BYTES + 1)
    if len(raw) > MAX_BRIEF_BYTES:
        raise ValueError("too large")
    return raw


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    try:
        raw = read_brief(ctx, args.brief_file)
        text = raw.decode("utf-8")
    except (OSError, ValueError):  # UnicodeError is a ValueError
        return _deny(ctx, "the brief file cannot be read (missing, not a plain file, too large or not UTF-8)")
    # Nothing of the caller's environment reaches the issue lookup (PATH, GH_HOST, GH_REPO, ...): the account's home
    # and the fixed PATH only, built as safo-codex-run builds it.
    try:
        safe = dataclasses.replace(ctx, env=dispatch_env(account_home()))
    except Exception:  # no account home: fail closed
        return _deny(ctx, "the account's home directory cannot be found")
    result = dispatchcheck.check_brief(safe, args, args.client, args.model, text)
    if not result.allowed:
        return _deny(ctx, "; ".join(result.reasons) or "no reason given")
    for reason in result.reasons:  # a warn-only finding: allowed, and said
        ctx.warn(f"dispatch-check: warning: {reason}")
    digest = hashlib.sha256(raw).hexdigest()
    ctx.say(f"dispatch-check: allowed client={args.client} model={args.model.strip()} sha256={digest}")
    return EXIT_ALLOW


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--client", required=True, choices=dispatchcheck.CLIENTS, help="the worker about to start")
    parser.add_argument(
        "--brief-file", required=True, help="the brief, as the worker will receive it; - reads standard input"
    )
    parser.add_argument("--model", default="", help="the model the worker will run (required: no model is a deny)")
    parser.add_argument(
        "--data-class",
        choices=DATA_CLASSES,
        default=None,
        help="trusted data classification at the dispatch boundary (default: unset, fails closed to policy default)",
    )
    add_agents_arguments(parser)


register_local(
    LocalMode(
        "dispatch-check",
        "check a brief with the dispatch rules before a codex, agy or claude -p worker",
        add_arguments,
        run,
    )
)
