# SPDX-License-Identifier: Apache-2.0
"""Native dispatch admission after the existing Antigravity guard has allowed the call."""

import ast
import contextlib
import re
from collections.abc import Mapping
from typing import Any

from safo import agy_quota, multipool, router, router_activity, router_telemetry
from safo.envelope import Action, positive_int
from safo.envelope_adapters import antigravity


def third_party(model: str) -> bool:
    return any(part in model.lower() for part in ("sonnet", "haiku"))


def _high(model: str) -> bool:
    name = model.lower().strip()
    return ("neon" in name or "sonnet" in name) and name.endswith(("-high", "-xhigh", "(high)", "(xhigh)"))


_CHILD_CALLS = ("agent", "invoke_subagent", "swarm")
# Every comprehension, including a generator expression, contains an ast.comprehension.
_REPEATABLE = (
    ast.While,
    ast.For,
    ast.AsyncFor,
    ast.comprehension,
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.Lambda,
    ast.ClassDef,
)


def _direct_child(node: ast.expr) -> bool:
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _CHILD_CALLS


def _workflow_models(act: Action, args: Mapping[str, Any]) -> list[str] | None:
    # The adapter already validated the exact source, including ScriptPath. Never reopen the file.
    source = act.dispatch_prompt or ""
    if args.get("Description"):
        source = source.removeprefix(f"{args['Description']}\n")
    lead = act.dispatch_model or ""
    models = list(act.extra_models)
    dynamic = False
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, _REPEATABLE):
            dynamic = True
        if not isinstance(node, ast.Call):
            continue
        # Restrict calls to the adapter's known operations. Indirect calls can hide additional jobs.
        if not isinstance(node.func, ast.Name):
            if not isinstance(node.func, ast.Attribute) or node.func.attr not in antigravity._SAFE_SCRIPT_METHODS:
                dynamic = True
            continue
        if _direct_child(node):
            # Explicit and inherited literals are already in extra_models, once per occurrence.
            if not any(keyword.arg in ("Model", "model") for keyword in node.keywords):
                models.append(lead)
            if any(isinstance(arg, ast.Starred) for arg in node.args) or any(
                keyword.arg in (None, "n", "tasks") for keyword in node.keywords
            ):
                dynamic = True
        elif node.func.id in ("parallel", "pipeline"):
            # Only inline calls have a one-to-one correspondence with the jobs in this batch.
            for arg in node.args:
                jobs = arg.elts if isinstance(arg, (ast.List, ast.Tuple)) else [arg]
                if not all(_direct_child(job) for job in jobs):
                    dynamic = True
            if node.keywords:
                dynamic = True
        elif node.func.id not in antigravity._SAFE_SCRIPT_BUILTINS and node.func.id not in ("print", "dict", "phase"):
            dynamic = True
    if dynamic and (third_party(lead) or any(map(third_party, models))):
        return None
    return models


def _models(act: Action, args: Mapping[str, Any], host: str, *, workflow: bool) -> list[str] | None:
    if workflow:
        models = _workflow_models(act, args)
        if models is None:
            return None
    else:
        models = [act.dispatch_model or "", *act.extra_models]
    if isinstance(args.get("extra_models"), list):
        models.extend(m for m in args["extra_models"] if isinstance(m, str))
    # The adapter reduces inherited Claude IDs to a family. Keep effort for the routing check.
    if "sonnet" in models and "sonnet" in host.lower():
        models[models.index("sonnet")] = host
    return models


def _scope_paths(act: Action, args: Mapping[str, Any]) -> list[str]:
    paths = list(act.paths)
    for key in ("TargetPaths", "target_paths", "Paths", "paths", "Files", "files", "Scope", "scope"):
        value = args.get(key)
        if isinstance(value, list):
            paths.extend(item for item in value if isinstance(item, str))
        elif isinstance(value, str):
            paths.extend(value.splitlines())
    # Include inline filenames and repository paths even when the launcher supplied a narrower scope.
    for token in re.findall(r"[\w./-]+", act.dispatch_prompt or ""):
        path = token.removeprefix("./").strip("/").rstrip(".")
        if ("/" in path or "." in path.strip(".")) and not {"", ".", ".."}.intersection(path.split("/")):
            paths.append(path)
    return paths


def admit(payload: dict[str, Any], env: Mapping[str, str]) -> str:
    envelope = antigravity.build(payload, env)
    act = antigravity.action(payload, envelope.model)
    if act.kind not in ("dispatch", "model_switch"):
        return ""
    args = payload["toolCall"]["args"]
    models = _models(act, args, envelope.model or "", workflow=payload["toolCall"]["name"] == "run_workflow")
    if models is None:
        return "Third-party workflow concurrency must be statically bounded. Use explicit child calls."
    brief = act.dispatch_prompt or ""
    config = router.settings()
    try:
        marker = multipool.parse_class_marker(brief)
    except multipool.ClassMarkerError:
        return (
            "Invalid or conflicting dispatch class markers. "
            "Use implementer-specified, implementer-network, or implementer-security instead of bare implementer."
        )
    launcher = env.get("SAFO_TASK_CLASS", "").strip().lower().replace("_", "-")
    if (
        "SAFO_TASK_CLASS" in env
        and launcher not in agy_quota.VALID_AGY_TASK_CLASSES
        and launcher not in router._MECHANICAL | router._COMPLEX | {"small", "review-wrapper"}
        and not router.security_class(launcher)
    ):
        return "Invalid or conflicting dispatch class attestations."
    declared = launcher or marker
    agent = act.dispatch_agent_type or ""
    if (launcher and marker and launcher != marker) or (
        router.security_class(agent) and declared and not router.security_class(declared)
    ):
        return "Invalid or conflicting dispatch class attestations."
    task = declared or (agent if router.security_class(agent) else "implementer")
    attempt = positive_int(env.get("SAFO_ATTEMPT")) or 1
    trusted_paths = env.get("SAFO_TASK_PATHS", "").splitlines()
    paths = list(dict.fromkeys([*trusted_paths, *_scope_paths(act, args)]))

    def score(targets: list[str]) -> router.Route:
        return router.route_task(
            task,
            effort=env.get("SAFO_TASK_EFFORT", ""),
            labels=env.get("SAFO_TASK_LABELS", "").split(","),
            target_paths=targets,
            file_count=positive_int(env.get("SAFO_TASK_FILE_COUNT")) or 0,
            diff_lines=positive_int(env.get("SAFO_TASK_DIFF_LINES")) or 0,
            round_number=attempt,
            escalation_proof=env.get("SAFO_ESCALATION_PROOF", ""),
            config=config,
        )

    route = score(paths)
    if route.pool == "codex":
        return "This task class requires the designated Codex tier."
    # Brief paths can raise the floor, but cannot authorize high effort.
    trusted = score(trusted_paths) if paths != trusted_paths and any(map(_high, models)) else route
    if not trusted.escalated and any(_high(m) and (third_party(m) or trusted.tier in router.TIERS[:3]) for m in models):
        return f"{trusted.tier} dispatch requires escalation proof for Neon High or Sonnet High."
    workers = sum(map(third_party, models))
    switch = act.kind == "model_switch"
    worker = None
    numbered = False
    if payload["toolCall"]["name"] == "swarm":
        if (switch or workers) and not envelope.session_id:
            return "Swarm reservations require a valid session."
        if workers:
            workers = max(workers, args.get("n", 1), len(args.get("tasks", [])))
        worker = str(args.get("name") or "").strip()
        numbered = not switch and "tasks" in args
        if switch and worker.casefold() in ("coordinator", "self", "lead", "root"):
            worker = ""
    if switch and not workers:
        return router_activity.reserve(envelope.session_id or "", 0, lambda _: "", worker=worker, switch=True)
    if workers:
        if any(
            "review" in str(key).lower() for key in (task, act.dispatch_agent_type, args.get("Role"), args.get("name"))
        ):
            prs = set(re.findall(r"(?i)\b(?:PR\s*#?\s*|pull/)([0-9]+)\b", brief))
            if len(prs) > 1 or "fork" in args:
                return "Use a fresh third-party reviewer for one PR per dispatch."
        reading = multipool.read_antigravity_usage()["agy-sonnet-3p"]
        reason = router_activity.reserve(
            envelope.session_id or "",
            workers,
            lambda active: router.third_party_denial(reading, active, config),
            worker=worker,
            switch=switch,
            numbered=numbered,
        )
        if reason:
            return reason
    if act.kind == "dispatch":
        with contextlib.suppress(Exception):
            router_telemetry.record(
                session=envelope.session_id if len(models) == 1 else None,
                deterministic_tier=route.tier,
                model=models[0],
                effort=route.effort,
                escalated=route.escalated,
            )
    return ""
