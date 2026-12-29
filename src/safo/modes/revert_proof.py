# SPDX-License-Identifier: Apache-2.0
"""revert-proof: automated revert-proof verification in an isolated throwaway worktree (#1304)."""

from __future__ import annotations

import argparse
import json
import os
import pwd
import re
from pathlib import Path

from safo import revertproof
from safo.context import LocalContext
from safo.modes import LocalMode, register_local

DIGITS = re.compile(r"[0-9]{1,6}")


def timeout_seconds(text: str) -> int:
    if not DIGITS.fullmatch(text):
        raise argparse.ArgumentTypeError(
            f"expected whole seconds from {revertproof.MIN_TIMEOUT} to {revertproof.MAX_TIMEOUT}"
        )
    value = int(text)
    if not revertproof.MIN_TIMEOUT <= value <= revertproof.MAX_TIMEOUT:
        raise argparse.ArgumentTypeError(
            f"expected whole seconds from {revertproof.MIN_TIMEOUT} to {revertproof.MAX_TIMEOUT}"
        )
    return value


def account_home() -> Path:
    """The account's home directory from the password database; tests may override."""
    return Path(pwd.getpwuid(os.geteuid()).pw_dir)


def default_worktree_root() -> Path:
    return account_home() / ".local" / "share" / "safo-dev" / "revert-proof"


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = (
        "Prove tests fail when production code changes are reverted, using a clean throwaway git worktree "
        "(never mutating the caller's checkout). See docs/revert-proof.md."
    )
    parser.add_argument(
        "--repo",
        default=".",
        help="path to the git repository or worktree to verify (default: current directory)",
    )
    parser.add_argument(
        "--base",
        default="origin/main",
        help="base git ref to revert production files against (default: origin/main)",
    )
    parser.add_argument(
        "--head",
        default="HEAD",
        help="head git ref containing both the fix and the tests (default: HEAD)",
    )
    parser.add_argument(
        "--commit",
        default="",
        help="optional specific commit SHA whose production changes are reverted against its parent",
    )
    parser.add_argument(
        "--target",
        action="append",
        default=[],
        help="relative production file path to revert (repeatable; default: all non-test changed files)",
    )
    parser.add_argument(
        "--pytest",
        dest="test_targets",
        action="append",
        required=True,
        help="pytest (or unittest) target file or nodeid to run (repeatable, required)",
    )
    parser.add_argument(
        "--runner",
        choices=revertproof.TEST_RUNNERS,
        default="pytest",
        help="test runner module (default: pytest)",
    )
    parser.add_argument(
        "--skip-baseline",
        action="store_true",
        help="skip the initial with-fix baseline test run (not recommended)",
    )
    parser.add_argument(
        "--timeout",
        type=timeout_seconds,
        default=revertproof.DEFAULT_TIMEOUT,
        help=(
            f"per-run test timeout in seconds "
            f"({revertproof.MIN_TIMEOUT} to {revertproof.MAX_TIMEOUT}; default {revertproof.DEFAULT_TIMEOUT})"
        ),
    )
    parser.add_argument(
        "--worktree-root",
        default="",
        help=(
            "directory where the temporary throwaway worktree is created "
            "(default: ~/.local/share/safo-dev/revert-proof)"
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit a single JSON receipt instead of human-readable lines",
    )


def run_with(
    ctx: LocalContext,
    args: argparse.Namespace,
    *,
    test_runner: revertproof.TestRunner = revertproof.run_test_command,
    python_exe: str | None = None,
) -> int:
    root = Path(args.worktree_root) if args.worktree_root else default_worktree_root()
    report = revertproof.run_revert_proof(
        Path(args.repo),
        base_ref=args.base,
        head_ref=args.head,
        commit_ref=args.commit,
        targets=tuple(args.target),
        test_targets=tuple(args.test_targets),
        runner=args.runner,
        skip_baseline=bool(args.skip_baseline),
        timeout=args.timeout,
        worktree_root=root,
        env=ctx.env,
        python_exe=python_exe,
        test_runner=test_runner,
        now=ctx.now,
    )
    if args.json:
        # Encode `::` as valid JSON unicode escape so safo.output.line never rewrites it into invalid `\x3a`.
        ctx.say(json.dumps(report.to_dict(), sort_keys=True).replace("::", ":\\u003a"))
    else:
        for line in report.lines():
            ctx.say(line)
    return report.code


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    return run_with(ctx, args)


register_local(
    LocalMode(
        "revert-proof",
        "verify tests fail when production changes are reverted in an isolated throwaway worktree",
        add_arguments,
        run,
    )
)
