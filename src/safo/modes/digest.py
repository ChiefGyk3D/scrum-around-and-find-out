# SPDX-License-Identifier: Apache-2.0
"""digest: deterministic Tier-0 anomaly and friction digest over local SAFO JSONL ledgers (#1307)."""

from __future__ import annotations

import argparse
import json
from collections.abc import Mapping
from typing import Any

from safo import ollama, trace
from safo.context import LocalContext
from safo.errors import EXIT_DRIFT, EXIT_OK, ApiError, ConfigError
from safo.localfiles import add_agents_arguments, load_agents_for
from safo.modes import LocalMode, register_local

_PROSE_INSTRUCTIONS = (
    "Write a concise 2 to 4 sentence operational summary of these aggregate anomaly counts. "
    "Use only the numbers and anomaly kinds provided; do not invent facts or recommendations."
)


def _local_prose_provider(
    ctx: LocalContext,
    args: argparse.Namespace,
) -> trace.ProseProvider:
    """Hardware-agnostic local-only prose provider bound to configured agents.yaml local endpoints.

    Never hardcodes hosts or models, never routes private logs to cloud, and sends only aggregate counts.
    """

    def _provider(payload: Mapping[str, Any]) -> tuple[trace.AvailabilityState, str | None]:
        try:
            doc = load_agents_for(ctx, args)
        except (ConfigError, OSError):
            return "unconfigured", None

        endpoints = [ep for ag in doc.agents if ag.kind == "ollama" for ep in ag.endpoints]
        if not endpoints:
            return "unconfigured", None

        sanitized = {
            "counts": payload.get("counts", {}),
            "anomalies": [
                {
                    "kind": item.get("kind"),
                    "severity": item.get("severity"),
                    "count": item.get("count"),
                }
                for item in payload.get("anomalies", [])
                if isinstance(item, Mapping)
            ][:32],
        }
        untrusted_json = json.dumps(sanitized, sort_keys=True, separators=(",", ":"), ensure_ascii=True)

        saw_busy = False
        for endpoint in endpoints:
            probed = ollama.probe(endpoint)
            if not probed.reachable:
                continue
            loaded_allowed = [m for m in probed.loaded if m in endpoint.models]
            candidates = loaded_allowed if endpoint.protected_models else (loaded_allowed or list(endpoint.models))
            if not candidates:
                continue
            model = candidates[0]
            live_ctx = probed.context_for(model)
            num_ctx = endpoint.ctx_for(model)
            guarded_ctx = ollama.guard_context(live_ctx, num_ctx)
            req_timeout = min(30.0, float(endpoint.timeout_seconds)) if endpoint.timeout_seconds > 0 else 30.0
            try:
                prompt = ollama.build_guarded_prompt(_PROSE_INSTRUCTIONS, untrusted_json, guarded_ctx)
                gen = ollama.generate(
                    endpoint,
                    model,
                    prompt,
                    think=False,
                    num_ctx=num_ctx,
                    timeout=req_timeout,
                    live_ctx=live_ctx,
                )
                return "ready", gen.response
            except ollama.EndpointUnreachableError:
                continue
            except (ollama.PromptTooLargeError, ApiError) as exc:
                if "429" in str(exc) or "503" in str(exc):
                    saw_busy = True
                continue
        return ("busy" if saw_busy else "unavailable"), None

    return _provider


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = (
        "Deterministic anomaly and friction digest over local JSONL ledgers. All counting, grouping, "
        "threshold detection, and rule attribution run 100% in code with zero GPU or network assumptions."
    )
    add_agents_arguments(parser)
    parser.add_argument(
        "--anomalies",
        action="store_true",
        help="detect client lockouts, rule denial spikes, retry loops, pace spikes, rework spikes, and context bloat",
    )
    parser.add_argument(
        "--since",
        default="7d",
        help="window to inspect (e.g. 24h, 7d, 2w, or ISO-8601 timestamp; default: 7d)",
    )
    parser.add_argument(
        "--prose",
        action="store_true",
        help="request optional local-LLM prose over code-grouped counts (never routes private logs to cloud)",
    )
    parser.add_argument(
        "--on-unavailable",
        choices=trace.ON_UNAVAILABLE_POLICIES,
        default="degrade_to_deterministic",
        help="policy when --prose is requested but local LLM is unavailable (default: degrade_to_deterministic)",
    )
    parser.add_argument(
        "--fail-on-anomalies",
        action="store_true",
        help="exit 1 when one or more anomalies are detected",
    )
    parser.add_argument(
        "--state-dir",
        default="",
        help="override the SAFO state directory (default: $XDG_STATE_HOME/safo or ~/.local/state/safo)",
    )
    parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="emit one uniform ASCII JSON object line",
    )


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    if not args.anomalies:
        raise trace.ObservabilityError("pass --anomalies to run the deterministic anomaly and friction digest")
    root = trace.resolve_state_root(ctx.env, args.state_dir)
    bundle = trace.load_ledgers(root)
    provider = _local_prose_provider(ctx, args) if args.prose else None
    report = trace.detect_anomalies(
        bundle,
        now=ctx.now,
        since=args.since,
        want_prose=bool(args.prose),
        on_unavailable=args.on_unavailable,
        prose_provider=provider,
    )
    has_anomalies = report["counts"]["anomaly_count"] > 0
    exit_code = EXIT_DRIFT if (args.fail_on_anomalies and has_anomalies) else EXIT_OK
    if args.as_json:
        ctx.say(trace.format_json_payload("safo digest", report, now=ctx.now, ok=exit_code == EXIT_OK))
    else:
        for line in trace.render_anomalies_text(report):
            ctx.say(line)
    return exit_code


register_local(
    LocalMode(
        "digest",
        "deterministic anomaly and friction digest over local JSONL ledgers",
        add_arguments,
        run,
    )
)
