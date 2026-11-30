# SPDX-License-Identifier: Apache-2.0
"""merge: the lead's head-pinned merge (#762). See `safo.leadmerge` for the gates and the exit codes."""

from __future__ import annotations

import argparse
import json
import re
import time
from collections.abc import Callable
from pathlib import Path

from safo import credentials, leadmerge
from safo.agentsfile import RepoSetting
from safo.context import LocalContext
from safo.errors import ConfigError
from safo.localfiles import add_agents_arguments, agents_path, load_agents_for
from safo.modes import LocalMode, register_local
from safo.threads import Gh

DIGITS = re.compile(r"[0-9]{1,9}")


def count(text: str) -> int:
    if not DIGITS.fullmatch(text) or int(text) < 1:
        raise argparse.ArgumentTypeError("expected a positive whole number")
    return int(text)


def seconds(text: str) -> int:
    if not DIGITS.fullmatch(text) or int(text) > leadmerge.MAX_WAIT:
        raise argparse.ArgumentTypeError(f"expected whole seconds from 0 to {leadmerge.MAX_WAIT}")
    return int(text)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = (
        "Merge one pull request, squash, only when every gate holds on the pinned head commit. Development repos only: "
        "a repo not marked `stage: development` in agents.yaml refuses. See docs/merge.md."
    )
    add_agents_arguments(parser)
    parser.add_argument("pr", type=count, help="the pull request number")
    parser.add_argument("--repo", required=True, help="owner/name")
    parser.add_argument("--head", required=True, help="the 40-character commit the pull request head must be")
    parser.add_argument(
        "--wait",
        type=seconds,
        default=0,
        help=f"poll for at most this many seconds while the gate is pending (0 to {leadmerge.MAX_WAIT}; default 0)",
    )
    parser.add_argument("--delete-branch", action="store_true", help="also delete the head branch after the merge")
    parser.add_argument("--json", action="store_true", help="one JSON object instead of the one-line result")


def gh_environment(ctx: LocalContext) -> dict[str, str]:
    """The child's environment: the caller's, minus every ambient token or host, plus the one credential safo uses."""
    creds = credentials.from_env(ctx.env) or credentials.from_gh(ctx.env, ctx.env.get("SAFO_GH_USER", "").strip())
    if creds is None:
        raise credentials.NoTokenError("no token: set SAFO_TOKEN, or log in with `gh auth login`")
    env = {k: v for k, v in ctx.env.items() if k not in credentials.AMBIENT_GH_VARIABLES}
    env["GH_TOKEN"] = creds.token
    env["GH_PROMPT_DISABLED"] = "1"
    return env


def setting_for(ctx: LocalContext, args: argparse.Namespace, repo: str) -> RepoSetting:
    """The repo's stage setting. No agents file at all is production for every repo: the command fails closed."""
    path: Path = agents_path(ctx, args)
    if not path.is_file():
        return RepoSetting(repo)
    return load_agents_for(ctx, args).repo_setting(repo)


def run_with(
    ctx: LocalContext,
    args: argparse.Namespace,
    *,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> int:
    if not leadmerge.SLUG.fullmatch(args.repo) or ".." in args.repo:
        raise ConfigError("--repo must be owner/name")
    if not leadmerge.SHA.fullmatch(args.head):
        raise ConfigError("--head must be the full 40-character lower-case commit sha")
    setting = setting_for(ctx, args, args.repo)
    if setting.stage == "development" and setting.gate_app_id is None:
        ctx.warn(
            f"warning: the gate `{setting.gate}` is not pinned to an app: any app that can write checks could post it "
            "(set gate_app_id for this repo in agents.yaml; see docs/merge.md)"
        )
    if setting.stage == "development":  # production never reads a token, a gh, or the network
        gh_path = ctx.which("gh")
        if gh_path is None:
            raise ConfigError("gh must be on PATH")
        gh = Gh(gh_path, gh_environment(ctx), ctx.run)
    else:
        gh = Gh("", {}, ctx.run)
    outcome = leadmerge.merge(
        gh, setting, args.pr, args.head, wait=args.wait, delete_branch=args.delete_branch, clock=clock, sleep=sleep
    )
    if args.json:
        ctx.say(
            json.dumps(
                {
                    "result": outcome.result,
                    "reason": outcome.reason,
                    "repo": args.repo,
                    "pr": args.pr,
                    "head": args.head,
                    "stage": setting.stage,
                    "gate": setting.gate,
                    "gate_app_id": setting.gate_app_id,
                    "merge_commit": outcome.merge_commit,
                    "detail": outcome.detail,
                    "exit": outcome.code,
                },
                sort_keys=True,
            )
        )
    else:
        ctx.say(outcome.line(args.repo, args.pr))
    return outcome.code


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    return run_with(ctx, args)


register_local(
    LocalMode(
        "merge",
        "merge a pull request at a pinned head when every gate holds (development repos only)",
        add_arguments,
        run,
    )
)
