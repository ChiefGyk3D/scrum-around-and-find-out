# SPDX-License-Identifier: Apache-2.0
"""merge-queue: sequential multi-PR rebase/verify/handoff queue (#1304). See `safo.mergequeue`."""

from __future__ import annotations

import argparse
import json
import os
import pwd
import re
import time
from collections.abc import Callable
from pathlib import Path

from safo import credentials, leadmerge, mergequeue, trust
from safo.agentsfile import RepoSetting, load_agents_merged
from safo.context import LocalContext
from safo.errors import ConfigError
from safo.modes import LocalMode, register_local
from safo.modes import merge as merge_mode
from safo.threads import Gh

DIGITS = re.compile(r"[0-9]{1,9}")
POLICY_ENV_OVERRIDES = (
    "SAFO_AGENTS",
    "SAFO_AGENTS_LOCAL",
    "SAFO_REVIEW_RECEIPTS_DIR",
    "SAFO_CODEX_RUNS_LEDGER",
    "SAFO_REVIEW_GATE_BROKER",
)


def pr_number(text: str) -> int:
    if not DIGITS.fullmatch(text) or int(text) < 1:
        raise argparse.ArgumentTypeError("expected a positive pull request number")
    return int(text)


def queue_limit(text: str) -> int:
    if not DIGITS.fullmatch(text) or not 1 <= int(text) <= mergequeue.MAX_QUEUE_PRS:
        raise argparse.ArgumentTypeError(f"expected whole number from 1 to {mergequeue.MAX_QUEUE_PRS}")
    return int(text)


def account_home() -> Path:
    """The account's home directory from the password database; tests may override."""
    return Path(pwd.getpwuid(os.geteuid()).pw_dir)


def override_refusal(ctx: LocalContext, args: argparse.Namespace) -> str | None:
    """Refuse any attempt to redirect policy or review-gate evidence via flags, env vars, or HOME."""
    for option, value in (("--agents", args.agents), ("--agents-local", args.agents_local)):
        if value is not None:
            return f"{option} is not accepted: policy is read only from the owner's fixed files"
    for name in POLICY_ENV_OVERRIDES:
        if name in ctx.env:
            return f"${name} is not accepted: policy and review receipts are read only from fixed owner paths"
    home = ctx.env.get("HOME")
    if home is not None:
        try:
            same = os.path.realpath(home) == os.path.realpath(account_home())
        except (OSError, KeyError, ValueError):
            same = False
        if not same:
            return "HOME is not the account's home directory: policy is read only from the owner's fixed files"
    return None


def setting_for(repo: str) -> RepoSetting:
    """Read repo stage/gate/data_class strictly from the owner's fixed ~/.config/safo/agents*.yaml."""
    config = account_home() / ".config" / "safo"
    base, local = config / "agents.yaml", config / "agents.local.yaml"
    if not os.path.lexists(base):
        return RepoSetting(repo)
    return load_agents_merged(base, local, trusted=True).repo_setting(repo)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = (
        "Sequential multi-PR merge-queue orchestrator: checks MERGEABLE + CLEAN + CI green + 0 unresolved threads "
        "+ safo-review-gate, optionally updates behind branches, and prints exact head-pinned merge commands. "
        "Never auto-merges public or production repositories. See docs/merge-queue.md."
    )
    parser.add_argument("--agents", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--agents-local", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--repo", required=True, help="owner/name")
    parser.add_argument(
        "prs",
        nargs="*",
        type=pr_number,
        help="ordered pull request numbers to process (omit only when using --discover)",
    )
    parser.add_argument(
        "--discover",
        action="store_true",
        help="discover open non-draft pull requests targeting the default branch (oldest first)",
    )
    parser.add_argument(
        "--limit",
        type=queue_limit,
        default=mergequeue.DEFAULT_DISCOVER_LIMIT,
        help=f"maximum discovered PRs (1 to {mergequeue.MAX_QUEUE_PRS}; default {mergequeue.DEFAULT_DISCOVER_LIMIT})",
    )
    parser.add_argument(
        "--update-behind",
        action="store_true",
        help="update a behind head PR via non-force `gh pr update-branch` (at most once per PR)",
    )
    parser.add_argument(
        "--wait",
        type=merge_mode.seconds,
        default=0,
        help=f"poll for at most this many seconds while CI or mergeability is pending (0 to {leadmerge.MAX_WAIT})",
    )
    parser.add_argument(
        "--merge-dev",
        action="store_true",
        help="auto-merge verified PRs ONLY on private repositories marked stage: development in agents.yaml",
    )
    parser.add_argument(
        "--delete-branch",
        action="store_true",
        help="with --merge-dev, also delete the head branch after merging",
    )
    parser.add_argument("--json", action="store_true", help="emit one JSON object instead of human-readable lines")


def emit(ctx: LocalContext, args: argparse.Namespace, report: mergequeue.QueueReport) -> int:
    if args.json:
        # Encode `::` as valid JSON unicode escape so safo.output.line never rewrites it into invalid `\x3a`.
        ctx.say(json.dumps(report.to_dict(), sort_keys=True).replace("::", ":\\u003a"))
    else:
        for line in report.lines():
            ctx.say(line)
    return report.code


def gh_environment(ctx: LocalContext, gh_path: str) -> dict[str, str]:
    """Build a minimal child environment with the account home and the selected credential."""
    creds = credentials.from_env(ctx.env) or credentials.from_gh(
        {**ctx.env, "PATH": os.pathsep.join(trust.SYSTEM_EXECUTABLE_DIRS)},
        ctx.env.get("SAFO_GH_USER", "").strip(),
        executable=gh_path,
    )
    if creds is None:
        raise credentials.NoTokenError("no token: set SAFO_TOKEN, or log in with `gh auth login`")
    env = {k: v for k, v in ctx.env.items() if k in {"LANG", "TMPDIR"} or k.startswith("LC_")}
    env["PATH"] = os.pathsep.join(trust.SYSTEM_EXECUTABLE_DIRS)
    env["HOME"] = str(account_home())
    env["GH_TOKEN"] = creds.token
    env["GH_PROMPT_DISABLED"] = "1"
    return env


def run_with(
    ctx: LocalContext,
    args: argparse.Namespace,
    *,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> int:
    why = override_refusal(ctx, args)
    if why is not None:
        report = mergequeue.QueueReport(
            code=mergequeue.EXIT["policy-override"],
            result="refused",
            reason="policy-override",
            detail=why,
            repo=args.repo,
            stage="production",
            gate=RepoSetting(args.repo).gate,
            gate_app_id=None,
            merge_dev=bool(args.merge_dev),
            items=(),
        )
        return emit(ctx, args, report)

    if not leadmerge.SLUG.fullmatch(args.repo) or ".." in args.repo:
        raise ConfigError("--repo must be owner/name")
    if args.discover and args.prs:
        raise ConfigError("pass either explicit PR numbers or --discover, not both")
    if not args.discover and not args.prs:
        raise ConfigError("pass one or more PR numbers or --discover")
    if len(args.prs) > mergequeue.MAX_QUEUE_PRS:
        raise ConfigError(f"at most {mergequeue.MAX_QUEUE_PRS} pull requests may be queued at once")
    if args.delete_branch and not args.merge_dev:
        raise ConfigError("--delete-branch requires --merge-dev")

    setting = setting_for(args.repo)
    if args.merge_dev and setting.stage != "development":
        where = "production" if setting.listed else "not listed, so production"
        report = mergequeue.QueueReport(
            code=mergequeue.EXIT["production"],
            result="refused",
            reason="production",
            detail=f"{setting.repo} is {where}; --merge-dev is only allowed on private development repos",
            repo=setting.repo,
            stage=setting.stage,
            gate=setting.gate,
            gate_app_id=setting.gate_app_id,
            merge_dev=True,
            items=(),
        )
        return emit(ctx, args, report)

    if setting.gate_app_id is None:
        ctx.warn(
            f"warning: the gate `{setting.gate}` is not pinned to an app "
            "(set gate_app_id for this repo in agents.yaml; see docs/merge.md)"
        )

    gh_path = trust.trusted_executable("gh")
    if gh_path is None:
        raise ConfigError(
            f"gh not found in trusted system directories: {os.pathsep.join(trust.SYSTEM_EXECUTABLE_DIRS)}; "
            "install gh in a system directory"
        )
    gh = Gh(gh_path, gh_environment(ctx, gh_path), ctx.run)

    state_root = account_home() / ".local" / "state" / "safo"
    report = mergequeue.run_queue(
        gh,
        setting,
        args.prs,
        discover=bool(args.discover),
        limit=args.limit,
        update_behind=bool(args.update_behind),
        wait=args.wait,
        merge_dev=bool(args.merge_dev),
        delete_branch=bool(args.delete_branch),
        receipts_dir=state_root / "review-receipts",
        ledger_path=state_root / "codex-runs.jsonl",
        clock=clock,
        sleep=sleep,
    )
    return emit(ctx, args, report)


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    return run_with(ctx, args)


register_local(
    LocalMode(
        "merge-queue",
        "verify and orchestrate a sequential multi-PR merge queue with head-pinned handoff commands",
        add_arguments,
        run,
    )
)
