# SPDX-License-Identifier: Apache-2.0
"""Native dispatch admission after the existing Antigravity guard has allowed the call."""

import ast
import contextlib
import re
from collections.abc import Mapping
from typing import Any

from safo import multipool, router, router_activity, router_telemetry
from safo.envelope import Action, positive_int
from safo.envelope_adapters import antigravity


def third_party(model: str) -> bool:
    return any(part in model.lower() for part in ("sonnet", "haiku"))


def _high(model: str) -> bool:
    name = model.lower().strip()
    return ("neon" in name or "sonnet" in name) and name.endswith(("-high", "-xhigh", "(high)", "(xhigh)"))


def _models(act: Action, args: Mapping[str, Any], host: str) -> list[str]:
    models = list(act.extra_models)
    if act.extra_models and isinstance(args.get("Script"), str):
        # The workflow's dispatch_model identifies the lead. Count it only for implicit children.
        for node in ast.walk(ast.parse(args["Script"])):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in ("agent", "invoke_subagent", "swarm")
                and not any(keyword.arg in ("Model", "model") for keyword in node.keywords)
            ):
                models.append(act.dispatch_model or "")
    else:
        models.insert(0, act.dispatch_model or "")
    if isinstance(args.get("extra_models"), list):
        models.extend(m for m in args["extra_models"] if isinstance(m, str))
    # The adapter reduces inherited Claude IDs to a family. Keep effort for the routing check.
    if "sonnet" in models and "sonnet" in host.lower():
        models[models.index("sonnet")] = host
    return models


def admit(payload: dict[str, Any], env: Mapping[str, str]) -> str:
    envelope = antigravity.build(payload, env)
    act = antigravity.action(payload, envelope.model)
    if act.kind not in ("dispatch", "model_switch"):
        return ""
    args = payload["toolCall"]["args"]
    models = _models(act, args, envelope.model or "")
    brief = act.dispatch_prompt or ""
    config = router.settings()
    try:
        marker = multipool.parse_class_marker(brief)
    except multipool.ClassMarkerError:
        return "Invalid or conflicting dispatch class markers."
    task = env.get("SAFO_TASK_CLASS") or marker or "implementer"
    attempt = positive_int(env.get("SAFO_ATTEMPT")) or 1
    route = router.route_task(
        task,
        effort=env.get("SAFO_TASK_EFFORT", ""),
        labels=env.get("SAFO_TASK_LABELS", "").split(","),
        target_paths=env.get("SAFO_TASK_PATHS", "").splitlines(),
        file_count=positive_int(env.get("SAFO_TASK_FILE_COUNT")) or 0,
        diff_lines=positive_int(env.get("SAFO_TASK_DIFF_LINES")) or 0,
        round_number=attempt,
        escalation_proof=env.get("SAFO_ESCALATION_PROOF", ""),
        config=config,
    )
    if route.pool == "codex":
        return "This task class requires the designated Codex tier."
    if not route.escalated and any(_high(m) and (third_party(m) or route.tier in router.TIERS[:3]) for m in models):
        return f"{route.tier} dispatch requires escalation proof for Neon High or Sonnet High."
    workers = sum(map(third_party, models))
    if workers:
        if payload["toolCall"]["name"] == "swarm":
            workers = max(workers, args.get("n", 1), len(args.get("tasks", [])))
        if any(
            "review" in str(key).lower() for key in (task, act.dispatch_agent_type, args.get("Role"), args.get("name"))
        ):
            prs = set(re.findall(r"(?i)\b(?:PR\s*#?\s*|pull/)([0-9]+)\b", brief))
            if len(prs) > 1 or "fork" in args:
                return "Use a fresh third-party reviewer for one PR per dispatch."
        reading = multipool.read_antigravity_usage()["agy-sonnet-3p"]
        reason = router_activity.reserve(
            envelope.session_id or "", workers, lambda active: router.third_party_denial(reading, active, config)
        )
        if reason:
            return reason
    if act.kind == "dispatch":
        with contextlib.suppress(Exception):
            router_telemetry.record(
                deterministic_tier=route.tier,
                model=models[0],
                effort=route.effort,
                escalated=route.escalated,
            )
    return ""
