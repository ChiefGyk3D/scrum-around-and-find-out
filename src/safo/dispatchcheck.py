# SPDX-License-Identifier: Apache-2.0
"""The dispatch brief check as a library for workers that are not started through the Agent tool (#1102, epic #1100).

The Agent-tool guard (`safo hooks guard`) checks a brief only when Claude Code starts a subagent. A `codex exec`, an
`agy -p` or a `claude -p` launched by a wrapper never reaches it. This module runs the same rules,
`hooks.check_dispatch` (shared with the guard), over a brief read from a file, and answers allow or
deny with the reasons.

Fail closed: any error at all (an unreadable agents file, a lookup that raises, a client that is not named) is a deny.
The reasons never contain the brief text.

Treat the local model as reachable. Require a local step or a specific local-llm: n/a - <reason> line.
Non-sensitive quality and mechanical work can go directly to cloud. Private or sensitive material stays local.
A wrapper has no session state to confirm an outage. The guard's paid-service and issue checks still apply.
"""

from __future__ import annotations

import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from safo import hooks, tracking
from safo.localfiles import load_agents_for

if TYPE_CHECKING:
    import argparse

    from safo.context import LocalContext

CLIENTS = ("codex", "agy", "claude")
# The model is always given by the caller (the real model the worker will run, never a stand-in), so the guard's model
# and approval rules judge the model that will actually run.
CHECK_SECONDS = 30.0  # the whole check, lookups included


@dataclass(frozen=True)
class Result:
    allowed: bool
    reasons: tuple[str, ...]


def make_resolver(ctx: LocalContext) -> tracking.Resolver:
    """How the brief's issue is looked up: the context's own lookup (tests), else `gh`, as the guard does."""
    if ctx.issue_lookup is not None:
        return ctx.issue_lookup
    end = time.monotonic() + CHECK_SECONDS
    return tracking.gh_resolver(ctx.run, ctx.which, ctx.env, lambda: end - time.monotonic())


def no_session_repo() -> str | None:
    """The repository a non-Agent launch belongs to: none. A wrapper or command-line launch has no trusted session
    binding (the working directory and its origin remote are the caller's to choose), so `hooks.tracking_exempt_repos`
    never applies to it and every brief needs an issue line. Fail closed."""
    return None


def check_brief(
    ctx: LocalContext,
    args: argparse.Namespace,
    client: str,
    model: str,
    text: str,
    *,
    data_class: str | None = None,
    target_paths: Sequence[str] = (),
    repo_root: Path | None = None,
    repo: str | None = None,
) -> Result:
    """Run the dispatch rules over `text` for `client`. Never raises: a failure of any kind is a deny."""
    try:
        if client not in CLIENTS:
            return Result(False, (f"unknown client (known: {', '.join(CLIENTS)})",))
        if not text.strip():
            return Result(False, ("the brief is empty",))
        model = model.strip()
        if not model:
            return Result(False, ("no model given: name the model the worker will run (--model); denied",))
        from safo.modes import hooks as guard_mode  # lazy: the guard module is large and a caller may never need it

        doc = load_agents_for(ctx, args)
        dispatch_client = hooks.ANTIGRAVITY_CLIENT if client == "agy" else "claude-code"
        effective_data_class = data_class if data_class is not None else getattr(args, "data_class", None)
        verdict = hooks.check_dispatch(
            doc,
            {"prompt": text, "model": model},
            reachable=True,
            resolve=make_resolver(ctx),
            repo=no_session_repo,
            approval_check=guard_mode.approval_checker(ctx),
            terms=guard_mode.dispatch_private_terms_provider,
            deadline=time.monotonic() + CHECK_SECONDS,
            client=dispatch_client,
            data_class=effective_data_class,
            target_paths=target_paths,
            repo_root=repo_root,
            path_repo=repo,
        )
        decision = hooks.decide(verdict, "block")
        return Result(decision != "deny", tuple(verdict.reasons))
    except Exception as err:  # fail closed on anything, naming the kind and never the text
        return Result(False, (f"the dispatch check could not run ({type(err).__name__}); treated as a deny",))
