# SPDX-License-Identifier: Apache-2.0
"""List which client write tools SAFO can read, and test one tool call against the no-weakening reader."""

import argparse

from safo import bounded, writesurface
from safo.context import LocalContext
from safo.errors import EXIT_DRIFT, EXIT_OK
from safo.modes import LocalMode, register_local


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = __doc__
    parser.add_argument(
        "--check",
        nargs=2,
        metavar=("CLIENT", "TOOL"),
        help="test one tool call (JSON from --input) instead of listing; exit 1 when flagged or unsupported",
    )
    parser.add_argument("--input", default="{}", help="the tool input as JSON, with --check")


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    if not args.check:
        ctx.say(writesurface.report_text(writesurface.coverage()))
        return EXIT_OK
    try:
        tool_input = bounded.loads(args.input)
    except ValueError as exc:  # duplicate keys, size, depth, NaN and bad JSON alike: never read as clean
        ctx.say(f"unsupported: --input refused ({exc})")
        return EXIT_DRIFT
    client, tool = args.check
    verdict = writesurface.check(client, tool, tool_input)
    ctx.say(f"{verdict.status}: {verdict.detail}")
    return EXIT_OK if verdict.status == "clean" else EXIT_DRIFT


register_local(LocalMode("write-surface", "List client write tools SAFO can and cannot read", add_arguments, run))
