# SPDX-License-Identifier: Apache-2.0
"""The dispatch brief check as a library for workers that are not started through the Agent tool (#1102, epic #1100).

The Agent-tool guard (`safo hooks guard`) checks a brief only when Claude Code starts a subagent. A `codex exec`, an
`agy -p` or a `claude -p` launched by a wrapper never reaches it. This module runs the same rules,
`hooks.check_dispatch` (frozen; reused, never copied or changed), over a brief read from a file, and answers allow or
deny with the reasons.

Fail closed: any error at all (an unreadable agents file, a lookup that raises, a client that is not named) is a deny.
The reasons never contain the brief text.

Assumptions, stated: the local model is treated as reachable, so a brief must name a local step or give the `local-llm:
n/a - <reason>` line (the strict reading; an outage exception needs the guard's session state, which a wrapper does not
have). The paid-service rules apply as in the guard: no paid step passes. The issue lookup is `gh`, as in the guard.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

from safo import hooks, tracking
from safo.localfiles import load_agents_for

if TYPE_CHECKING:
    import argparse

    from safo.agentsfile import AgentsFile
    from safo.context import LocalContext

CLIENTS = ("codex", "agy", "claude")
# The model of a codex worker is fixed by its wrapper, not named in the brief. The guard knows a model only as an agent
# in agents.yaml, so with no --model the check stands in the first agent of the client's kind that has a model and
# needs no approval (codex-cyber in the shipped file). No such agent: the model is empty and the guard's own no-model
# rule denies. A claude or agy worker must be given --model.
KIND_OF_CLIENT = {"codex": "codex"}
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


def stand_in_model(doc: AgentsFile, client: str) -> str:
    kind = KIND_OF_CLIENT.get(client)
    for agent in doc.agents:
        if kind and agent.kind == kind and agent.model and not agent.approval_required:
            return agent.model
    return ""


def check_brief(ctx: LocalContext, args: argparse.Namespace, client: str, model: str, text: str) -> Result:
    """Run the dispatch rules over `text` for `client`. Never raises: a failure of any kind is a deny."""
    try:
        if client not in CLIENTS:
            return Result(False, (f"unknown client (known: {', '.join(CLIENTS)})",))
        if not text.strip():
            return Result(False, ("the brief is empty",))
        from safo.modes import hooks as guard_mode  # lazy: the guard module is large and a caller may never need it

        doc = load_agents_for(ctx, args)
        model = model.strip() or stand_in_model(doc, client)
        verdict = hooks.check_dispatch(
            doc,
            {"prompt": text, "model": model},
            True,
            make_resolver(ctx),
            lambda: None,
            approval_check=guard_mode.approval_checker(ctx),
            terms=guard_mode.private_terms_provider,
            deadline=time.monotonic() + CHECK_SECONDS,
        )
        decision = hooks.decide(verdict, "block")
        return Result(decision != "deny", tuple(verdict.reasons))
    except Exception as err:  # fail closed on anything, naming the kind and never the text
        return Result(False, (f"the dispatch check could not run ({type(err).__name__}); treated as a deny",))
