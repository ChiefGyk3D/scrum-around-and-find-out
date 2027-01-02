# SPDX-License-Identifier: Apache-2.0
"""Explicit paid overflow. No automatic fallback from dispatch."""

import argparse

from safo.context import LocalContext
from safo.modes import LocalMode, register_local


def add_arguments(parser: argparse.ArgumentParser) -> None:
    from safo.kimi_balance import add_arguments as balance_arguments
    from safo.kimi_overflow import add_arguments as kimi_arguments
    from safo.openrouter_balance import add_arguments as openrouter_balance_arguments
    from safo.openrouter_overflow import add_arguments as openrouter_arguments
    from safo.subq_overflow import add_arguments as subq_arguments

    sub = parser.add_subparsers(dest="provider", required=True)
    kimi_arguments(sub.add_parser("kimi", allow_abbrev=False, help="run one lease-backed chat request from stdin"))
    balance_arguments(
        sub.add_parser("kimi-balance", allow_abbrev=False, help="fetch Moonshot API balance into local cache")
    )
    openrouter_arguments(
        sub.add_parser(
            "openrouter", allow_abbrev=False, help="run one public-only lease-backed OpenRouter chat request from stdin"
        )
    )
    openrouter_balance_arguments(
        sub.add_parser("openrouter-balance", allow_abbrev=False, help="fetch OpenRouter API balance into local cache")
    )
    subq_arguments(
        sub.add_parser("subq", allow_abbrev=False, help="run one public-only lease-backed SubQ chat request from stdin")
    )


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    if args.provider == "kimi-balance":
        from safo.kimi_balance import run as run_balance

        return run_balance(ctx, args)
    if args.provider == "openrouter":
        from safo.openrouter_overflow import run as run_openrouter

        return run_openrouter(ctx, args)
    if args.provider == "openrouter-balance":
        from safo.openrouter_balance import run as run_openrouter_balance

        return run_openrouter_balance(ctx, args)
    if args.provider == "subq":
        from safo.subq_overflow import run as run_subq

        return run_subq(ctx, args)
    from safo.kimi_overflow import run as run_kimi

    return run_kimi(ctx, args)


register_local(LocalMode("overflow", "explicit paid overflow with broker approval", add_arguments, run))
