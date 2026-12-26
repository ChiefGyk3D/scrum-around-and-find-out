# SPDX-License-Identifier: Apache-2.0
"""local unload: explicitly release dedicated models.

local run: send one prompt to the local LLM that routing picks, print the answer, log the outcome.

Routing decides first (`resolve_endpoint`): a reachable endpoint, an allowed model, a context size under the cap, and
never a model that could evict a protected one. If nothing fits, or the endpoint goes away mid-request, nothing is sent
elsewhere: it names the fallback so the lead can hand the work to it. The answer is a draft; a Claude model reviews it
before anything lands.
"""

from __future__ import annotations

import argparse
import math
from pathlib import Path
from typing import Any

from safo import ollama, outcomes, output
from safo.agentsfile import AgentsFile
from safo.bounded import read_bounded
from safo.context import LocalContext
from safo.errors import EXIT_DRIFT, EXIT_OK, ConfigError
from safo.localfiles import add_agents_arguments, load_agents_for, outcomes_is_default, outcomes_path
from safo.modes import LocalMode, local_report, register_local
from safo.ollama import EndpointUnreachableError, build_guarded_prompt, generate, guard_context, probe
from safo.routing import model_matches, probes_by_id, resolve_endpoint

DEFAULT_TIMEOUT_SECONDS = 120.0
MAX_PROMPT_BYTES = 1_048_576
LOCAL_INSTRUCTIONS = "Complete the requested local-model task using only the data block."


def fallback_of(doc: AgentsFile, shape_name: str) -> str:
    chain = doc.shape(shape_name).chain
    return next((a for a in chain if doc.agent(a).kind != "ollama"), "the lead")


EXIT_MODEL_MISMATCH = 3  # the endpoint reported a different model than routing chose, or none: nothing is logged
MAX_SHOWN = 80  # characters of a model name echoed in a message


def _unload(ctx: LocalContext, args: argparse.Namespace, doc: AgentsFile) -> int:
    if args.shape or args.prompt_file or args.num_ctx is not None or args.think is not None or args.card or args.log:
        raise ConfigError("generation and outcome options are invalid for local unload")
    endpoints = [e for agent in doc.agents for e in agent.endpoints]
    targets = [e for e in endpoints if e.id == args.endpoint]
    if not args.endpoint or len(targets) != 1:
        raise ConfigError("local unload requires --endpoint naming one configured endpoint")
    endpoint = targets[0]
    if any(e.url == endpoint.url and (e.shared_with_production or e.protected_models) for e in endpoints):
        raise ConfigError("cannot unload a shared or protected endpoint")
    if endpoint.backend == "ollama":
        if args.model not in endpoint.models:
            raise ConfigError("Ollama unload requires --model naming an allowed model")
    elif endpoint.backend == "llama-swap":
        if args.model:
            raise ConfigError("llama-swap unload affects all models on the endpoint, omit --model")
    else:
        raise ConfigError("this backend does not support unload")
    target = f"{args.model or 'all models'} on {endpoint.id}"
    if ctx.dry_run:
        ctx.say(f"dry run: would request unload of {target}")
        return EXIT_OK
    ollama.unload(endpoint, args.model, timeout=args.timeout or endpoint.timeout_seconds or DEFAULT_TIMEOUT_SECONDS)
    ctx.say(f"requested unload of {target}")
    return EXIT_OK


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    if args.action == "report":
        return local_report.run(ctx, args)
    if args.days is not None or args.json:
        raise ConfigError("--days and --json belong to `local report`")
    if args.timeout is not None and (not math.isfinite(args.timeout) or args.timeout <= 0):
        raise ConfigError("--timeout must be finite and positive")
    doc = load_agents_for(ctx, args)
    for warning in doc.warnings:
        ctx.say(f"warning: {warning}")
    if args.action == "unload":
        return _unload(ctx, args, doc)
    shape = doc.shape(args.shape)
    if shape.local_role == "embedding":
        raise ConfigError("local run supports generation only; embedding/search needs a separate executor")
    agent = next((doc.agent(a) for a in shape.chain if doc.agent(a).kind == "ollama"), None)
    if agent is None:
        raise ConfigError(f"shape {shape.name!r} has no local agent in its chain; see `safo route --list`")
    path = Path(args.prompt_file)
    try:  # no symlink followed, no FIFO waited on, never more than the cap plus one byte
        prompt = read_bounded(path, MAX_PROMPT_BYTES + 1)
    except OSError as err:
        raise ConfigError(f"cannot read the prompt file {path}: {err.strerror}") from None
    if len(prompt) > MAX_PROMPT_BYTES:
        raise ConfigError(f"the prompt file is larger than {MAX_PROMPT_BYTES} bytes; summarise it first")
    log = outcomes_path(ctx, args)  # refused here, before anything is sent, if it is not somewhere we may write
    outcomes.check_appendable(log)  # and if its last line is torn: the append would refuse after the answer
    if ctx.dry_run:
        ctx.say("dry run: prompt validated; no probes, generation or outcome writes")
        return EXIT_OK
    probes = probes_by_id([probe(e) for e in agent.endpoints])
    endpoint, model, skipped = resolve_endpoint(
        agent, shape, probes, model=args.model, num_ctx=args.num_ctx, endpoint_id=args.endpoint
    )
    fallback = fallback_of(doc, shape.name)
    if endpoint is None:
        for line in skipped:
            ctx.say(f"skipped: {line}")
        ctx.say(f"no local endpoint can take this: hand it to {fallback} instead (nothing was sent)")
        return EXIT_DRIFT
    if not outcomes.valid_model(model):  # decided before sending: an outcome without its model reads as unknown
        raise ConfigError(
            f"the routed model name {output.line(model)[:MAX_SHOWN]!r} cannot be recorded as a model label "
            f"(letters, digits, . _ : - and single /; at most {outcomes.MAX_MODEL}): nothing was sent or recorded"
        )
    label = model
    think = endpoint.think if args.think is None else args.think
    num_ctx = args.num_ctx or endpoint.ctx_for(model)
    loaded_ctx = guard_context(probes[endpoint.id].context_for(model), num_ctx)
    guarded_prompt = build_guarded_prompt(LOCAL_INSTRUCTIONS, prompt.decode("utf-8", "replace"), loaded_ctx=loaded_ctx)
    try:
        result = generate(
            endpoint,
            model,
            guarded_prompt,
            think=think,
            num_ctx=num_ctx,
            timeout=args.timeout or endpoint.timeout_seconds or DEFAULT_TIMEOUT_SECONDS,
            keep_alive=endpoint.keep_alive_for(model),
        )
    except EndpointUnreachableError as err:
        ctx.say(f"{err}: hand it to {fallback} instead")
        return EXIT_DRIFT
    if not model_matches(endpoint, model, result.model):
        reported = result.model[:MAX_SHOWN] + ("..." if len(result.model) > MAX_SHOWN else "")
        ctx.say(
            f"model mismatch: asked for {model[:MAX_SHOWN]!r}, the endpoint reported "
            f"{reported!r}: the answer is dropped and no outcome was written"
            if result.model
            else f"the endpoint reported no model (asked for {model[:MAX_SHOWN]!r}): "
            "the answer is dropped and no outcome was written"
        )
        return EXIT_MODEL_MISMATCH
    output.block(ctx.out, result.response.rstrip("\n").split("\n"))  # untrusted text: inside a stop-commands block
    speed = f"{result.tokens_per_second:g} tok/s" if result.tokens_per_second else "speed unknown"
    shown = output.line(model)[:MAX_SHOWN]  # the routed name in the note: escaped and capped
    note = (
        f"{endpoint.id} {shown} think={str(think).lower()} num_ctx={num_ctx}: "
        f"{result.eval_count} eval tokens, {speed}; "
        "a draft until a Claude model reviews it"
    )
    outcomes.append(
        log,
        outcomes.Outcome(
            ctx.now.date().isoformat(),
            args.card or None,
            agent.id,
            shape.name,
            0,
            {},
            result.eval_count + result.prompt_eval_count,
            1,
            note,
            label,
        ),
        check_dir=outcomes_is_default(ctx, args),
    )
    ctx.say(f"-- {note}")
    return EXIT_OK


class ActionAction(argparse.Action):
    """Only run requires --shape and --prompt-file."""

    def __call__(self, parser: argparse.ArgumentParser, namespace: argparse.Namespace, values: Any, *rest: Any) -> None:
        setattr(namespace, self.dest, values)
        if values in ("report", "unload"):
            for action in parser._actions:
                action.required = False


def add_arguments(parser: argparse.ArgumentParser) -> None:
    add_agents_arguments(parser)
    parser.add_argument(
        "action",
        choices=["run", "report", "unload"],
        action=ActionAction,
        help="run a prompt, report use or unload a model (all models on llama-swap)",
    )
    parser.add_argument("--shape", required=True, help="run only, a local task shape from agents.yaml")
    parser.add_argument("--prompt-file", required=True, help="run only, prompt text file")
    parser.add_argument("--endpoint", default="", help="select one endpoint id (required for unload)")
    parser.add_argument(
        "--model", default="", help="an allowed model (required for Ollama unload, omit for llama-swap unload)"
    )
    parser.add_argument("--num-ctx", type=int, default=None, help="exactly the num_ctx the model is loaded with")
    parser.add_argument(
        "--think", action=argparse.BooleanOptionalAction, default=None, help="default: the endpoint's setting"
    )
    parser.add_argument("--timeout", type=float, help="seconds, defaults to endpoint timeout or 120")
    parser.add_argument("--card", default="", help="the issue or pull request URL, for the outcomes log")
    parser.add_argument(
        "--log", default="", help="the outcomes log (default: $SAFO_OUTCOMES, else ~/.local/state/safo/outcomes.jsonl)"
    )
    parser.add_argument(
        "--days",
        type=int,
        default=None,
        help=f"report: days to count, ending today (default {local_report.DEFAULT_DAYS})",
    )
    parser.add_argument("--json", action="store_true", help="report: one JSON document instead of text")


register_local(LocalMode("local", "run, report on or unload local models", add_arguments, run))
