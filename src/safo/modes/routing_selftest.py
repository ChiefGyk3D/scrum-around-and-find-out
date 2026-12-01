# SPDX-License-Identifier: Apache-2.0
"""Run the offline routing guard self-test."""

import argparse

from safo import routing_selftest
from safo.context import LocalContext
from safo.errors import EXIT_DRIFT, EXIT_OK
from safo.modes import LocalMode, register_local


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = __doc__


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    failures = routing_selftest.run_selftest()
    names = [case.name for case in routing_selftest.CASES] + list(routing_selftest.EXTRA_NAMES)
    for name in names:
        failure = next((f for f in failures if f.startswith(name + ":")), None)
        ctx.say(f"FAIL {failure}" if failure else f"PASS {name}")
    for failure in failures:
        if not any(failure.startswith(name + ":") for name in names):
            ctx.say(f"FAIL {failure}")
    count = len(names)
    ctx.say(
        f"ROUTING SELFTEST: FAIL ({len(failures)} of {count})"
        if failures
        else f"ROUTING SELFTEST: PASS ({count} cases)"
    )
    return EXIT_DRIFT if failures else EXIT_OK


register_local(LocalMode("routing-selftest", "Test routing decisions offline", add_arguments, run))
