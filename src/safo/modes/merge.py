# SPDX-License-Identifier: Apache-2.0
"""merge: the lead's head-pinned merge (#762). See `safo.leadmerge` for the gates and the exit codes."""

from __future__ import annotations

import argparse
import json
import os
import pwd
import re
import sys
import time
from collections.abc import Callable
from pathlib import Path

from safo import askgate, credentials, leadmerge, trust
from safo.agentsfile import RepoSetting, load_agents_merged
from safo.context import LocalContext
from safo.errors import ConfigError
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
    # Declared only so that a use of them is a named refusal and not a silent ignore (see `override_refusal`).
    parser.add_argument("--agents", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--agents-local", default=None, help=argparse.SUPPRESS)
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
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="fail fast with a structured handoff on any interactive or owner-gated merge without blocking",
    )
    parser.add_argument(
        "--confirm",
        action="store_true",
        help="require an explicit interactive owner confirmation prompt before merging (bounded timeout)",
    )
    parser.add_argument("--json", action="store_true", help="one JSON object instead of the one-line result")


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


def account_home() -> Path:
    """The user's home from the password database, never from the environment. A test replaces this function."""
    return Path(pwd.getpwuid(os.geteuid()).pw_dir)


def override_refusal(ctx: LocalContext, args: argparse.Namespace) -> str | None:
    """Why the policy location was tried to be moved, or None. The stage policy of this command is read only from the
    owner's fixed files; whatever an agent can set (an option, an environment variable, HOME) must not choose it."""
    for option, value in (("--agents", args.agents), ("--agents-local", args.agents_local)):
        if value is not None:
            return f"{option} is not accepted: the stage policy is read only from the owner's fixed agents files"
    for name in ("SAFO_AGENTS", "SAFO_AGENTS_LOCAL"):
        if name in ctx.env:
            return f"${name} is not accepted: the stage policy is read only from the owner's fixed agents files"
    home = ctx.env.get("HOME")
    if home is not None:
        try:
            same = os.path.realpath(home) == os.path.realpath(account_home())
        except (OSError, KeyError, ValueError):
            same = False
        if not same:
            return (
                "HOME is not the account's home directory: the stage policy is read only from the owner's fixed files"
            )
    return None


def setting_for(repo: str) -> RepoSetting:
    """The repo's stage setting from ~/.config/safo/agents.yaml (account home) plus agents.local.yaml beside it, loaded
    with the trust checks (owner, no group or other write, safe directories). No agents file at all is production for
    every repo; a file that exists but fails any check is an error, never a default."""
    config = account_home() / ".config" / "safo"
    base, local = config / "agents.yaml", config / "agents.local.yaml"
    if not os.path.lexists(base):
        return RepoSetting(repo)
    return load_agents_merged(base, local, trusted=True).repo_setting(repo)


def emit(
    ctx: LocalContext,
    args: argparse.Namespace,
    outcome: leadmerge.Outcome,
    setting: RepoSetting,
    *,
    handoff: askgate.HandoffNotice | None = None,
) -> int:
    if args.json:
        payload: dict[str, object] = {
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
        }
        if handoff is not None:
            payload["handoff"] = handoff.to_dict()
        ctx.say(json.dumps(payload, sort_keys=True))
    else:
        ctx.say(outcome.line(args.repo, args.pr))
    return outcome.code


def _owner_command(args: argparse.Namespace) -> str:
    return leadmerge.owner_merge_command(args.repo, args.pr, args.head, delete_branch=bool(args.delete_branch))


def _confirm_interactive_merge(ctx: LocalContext, args: argparse.Namespace, setting: RepoSetting) -> int | None:
    """Enforce unattended fail-fast handoff and bounded interactive confirmation when `--confirm` is requested."""
    stream = ctx.stdin if ctx.stdin is not None else sys.stdin
    owner_cmd = _owner_command(args)
    state = askgate.detect_unattended(
        ctx.env,
        non_interactive=bool(getattr(args, "non_interactive", False)),
        stdin=stream,
        stdout=ctx.out,
    )
    if state.unattended:
        notice = askgate.HandoffNotice(
            action=f"safo merge {args.pr} --repo {args.repo} --head {args.head[:12]}",
            owner_command=owner_cmd,
            reason=state.reason,
            source=state.source,
        )
        return emit(ctx, args, leadmerge.refuse("unattended", notice.format_text()), setting, handoff=notice)
    ctx.say(f"Confirm squash merge of {args.repo}#{args.pr} at {args.head[:12]}? [y/N]")
    try:
        answer = askgate.read_line_bounded(
            stream,
            env=ctx.env,
            action=f"safo merge {args.pr} --repo {args.repo} --head {args.head[:12]}",
            owner_command=owner_cmd,
        )
    except (askgate.AskGateHandoffError, askgate.PromptTimeoutError) as err:
        return emit(ctx, args, leadmerge.refuse("unattended", str(err)), setting)
    if answer.strip().lower() not in ("y", "yes"):
        return emit(ctx, args, leadmerge.refuse("blocked", "merge confirmation declined by owner"), setting)
    return None


def run_with(
    ctx: LocalContext,
    args: argparse.Namespace,
    *,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> int:
    why = override_refusal(ctx, args)
    if why is not None:
        return emit(ctx, args, leadmerge.refuse("policy-override", why), RepoSetting(args.repo))
    if not leadmerge.SLUG.fullmatch(args.repo) or ".." in args.repo:
        raise ConfigError("--repo must be owner/name")
    if not leadmerge.SHA.fullmatch(args.head):
        raise ConfigError("--head must be the full 40-character lower-case commit sha")
    setting = setting_for(args.repo)
    unattended_env = askgate.detect_unattended(
        ctx.env,
        non_interactive=bool(getattr(args, "non_interactive", False)),
        check_streams=False,
    )
    if setting.stage != "development":
        owner_cmd = _owner_command(args)
        where = "production" if setting.listed else "not listed, so production"
        notice = askgate.HandoffNotice(
            action=f"safo merge {args.pr} --repo {args.repo} --head {args.head[:12]}",
            owner_command=owner_cmd,
            reason=unattended_env.reason if unattended_env.unattended else f"{setting.repo} is {where}",
            source=unattended_env.source if unattended_env.unattended else "production-gate",
        )
        detail = (
            f"{setting.repo} is {where}; an owner merge is needed; {notice.format_text()}"
            if unattended_env.unattended
            else f"{setting.repo} is {where}; an owner merge is needed; run: {owner_cmd}"
        )
        return emit(ctx, args, leadmerge.refuse("production", detail), setting, handoff=notice)
    if getattr(args, "confirm", False):
        denied = _confirm_interactive_merge(ctx, args, setting)
        if denied is not None:
            return denied
    if setting.stage == "development" and setting.gate_app_id is None:
        ctx.warn(
            f"warning: the gate `{setting.gate}` is not pinned to an app: any app that can write checks could post it "
            "(set gate_app_id for this repo in agents.yaml; see docs/merge.md)"
        )
    gh_path = trust.trusted_executable("gh")
    if gh_path is None:
        raise ConfigError(
            f"gh not found in trusted system directories: {os.pathsep.join(trust.SYSTEM_EXECUTABLE_DIRS)}; "
            "install gh in a system directory"
        )
    gh = Gh(gh_path, gh_environment(ctx, gh_path), ctx.run)
    outcome = leadmerge.merge(
        gh, setting, args.pr, args.head, wait=args.wait, delete_branch=args.delete_branch, clock=clock, sleep=sleep
    )
    return emit(ctx, args, outcome, setting)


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
