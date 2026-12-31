# SPDX-License-Identifier: Apache-2.0
"""Explicit paid overflow. No automatic fallback from dispatch."""

import argparse

from safo.context import LocalContext
from safo.modes import LocalMode, register_local


def add_arguments(parser: argparse.ArgumentParser) -> None:
    from safo.kimi_overflow import add_arguments as kimi_arguments

    sub = parser.add_subparsers(dest="provider", required=True)
    kimi_arguments(sub.add_parser("kimi", allow_abbrev=False, help="run one lease-backed chat request from stdin"))


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    from safo.kimi_overflow import run as run_kimi

    return run_kimi(ctx, args)


register_local(LocalMode("overflow", "explicit paid overflow with broker approval", add_arguments, run))
