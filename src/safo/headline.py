# SPDX-License-Identifier: Apache-2.0
"""An optional approved prose clause for a status update. It sees four counts and nothing else.

`safo status --post` groups and counts the cards in code. Here a local model (the `status-headline` shape in
agents.yaml) is asked for a single sentence over those counts. It is given no card titles, so a title cannot steer
it, and the caller uses the line only if it is an exact member of the closed prose list. Configuration, transport,
decoding and response-validation failures return None. Programmer defects such as
AssertionError are not hidden. Code always renders the count sentence; only a fixed, validated prose clause may follow.
"""

from __future__ import annotations

import argparse
import datetime as dt
import io
from collections.abc import Mapping
from enum import StrEnum

from safo.context import LocalContext
from safo.errors import SafoError
from safo.localfiles import load_agents_for
from safo.modelout import ModelOutputRejected, closed_label
from safo.ollama import build_guarded_prompt, generate, guard_context, probe
from safo.routing import model_matches, probes_by_id, resolve_endpoint
from safo.statusgroups import PROSE_CLAUSES, Groups

SHAPE = "status-headline"
TIMEOUT_SECONDS = 30.0


class Headline(StrEnum):
    STEADY = "A steady week."
    QUIET = "A quiet week."
    CONTINUES = "Work continues."


def headline_decision(label: Headline | None) -> str | None:
    """Return only a validated closed-set label for the status actor."""
    return label.value if label is not None else None


def prompt_for(groups: Groups, loaded_ctx: int) -> str:
    c = groups.counts()
    instructions = (
        "Reply with exactly one of: A steady week. | A quiet week. | Work continues. "
        "Use the exact spelling and punctuation, or reply with nothing."
    )
    data = (
        f"Cards done since {groups.since.isoformat()}: {c['done']}. In progress: {c['progress']}. "
        f"Waiting on the maintainer: {c['waiting']}. Next: {c['next']}."
    )
    return build_guarded_prompt(instructions, data, loaded_ctx)


def local_headline(env: Mapping[str, str], args: argparse.Namespace, groups: Groups) -> str | None:
    """A validated prose clause, or None for defined operational failures."""
    if env.get("GITHUB_ACTIONS") == "true":
        return None  # a runner has no local model, and an agents file there could only have come from the checkout
    try:
        ctx = LocalContext(io.StringIO(), env, dt.datetime.now(dt.UTC))  # for the shared agents.yaml path rules
        doc = load_agents_for(ctx, args)
        shape = doc.shape(SHAPE)
        agent = next((doc.agent(a) for a in shape.chain if doc.agent(a).kind == "ollama"), None)
        if agent is None:
            return None
        probes = probes_by_id([probe(e) for e in agent.endpoints])
        endpoint, model, _ = resolve_endpoint(agent, shape, probes)
        if endpoint is None:
            return None
        num_ctx = endpoint.ctx_for(model)
        live_ctx = probes[endpoint.id].context_for(model)
        loaded_ctx = guard_context(live_ctx, num_ctx)
        answer = generate(
            endpoint,
            model,
            prompt_for(groups, loaded_ctx),
            think=False,
            num_ctx=num_ctx,
            live_ctx=live_ctx,
            timeout=endpoint.timeout_seconds or TIMEOUT_SECONDS,
            keep_alive=endpoint.keep_alive_for(model),
        )
    except (SafoError, OSError, TimeoutError, UnicodeError, ValueError):
        return None
    if not model_matches(endpoint, model, answer.model):
        return None
    # Validate the entire response. Embedded CR/LF, quoting and Markdown are not removed.
    try:
        text = closed_label(answer.response.strip(" "), PROSE_CLAUSES)
    except ModelOutputRejected:
        return None
    return headline_decision(Headline(text))
