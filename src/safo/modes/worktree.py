# SPDX-License-Identifier: Apache-2.0
"""Local agent worktree creation."""

from __future__ import annotations

from typing import TYPE_CHECKING

from safo import worktree
from safo.context import LocalContext
from safo.modes import LocalMode, register_local

if TYPE_CHECKING:
    import argparse


def add_arguments(parser: argparse.ArgumentParser) -> None:
    add = parser.add_subparsers(required=True).add_parser("add", allow_abbrev=False)
    add.add_argument("--repo", default=".", help="main checkout root (default current directory)")
    add.add_argument("--project", required=True, help="project name without the -dev suffix")
    add.add_argument("--branch", required=True, help="new branch to create from HEAD")
    add.add_argument("name", help="new agent directory name")


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    ctx.say(str(worktree.add(args.repo, args.project, args.name, args.branch)))
    return 0


register_local(LocalMode("worktree", "Create a private Git worktree for an agent", add_arguments, run))
