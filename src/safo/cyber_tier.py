# SPDX-License-Identifier: Apache-2.0
"""The cyber tier is for security work and its reports (#721, epic #682).

Owner rule 2026-11-29: the cyber-tier model (the Daybreak tier) and the cyber program flag are used for security
review, adversarial review and the reports that come out of that work (findings reports, review tables, suggestions
and remediation advice for a reviewed change, handoffs about that work). They are never used for general writing that
is not security work (docs, issue and pull request text unrelated to a security review, copy, voice, drafts,
summaries, design text) or for code implementation. The test is the PURPOSE of the class, not the verb.

`CYBER_CLASSES` is the only list. A class not in it is refused: a new class defaults to NOT allowed. The checks that
use it: config load (`agentsfile.parse_agents`), the routing resolver (`routing.recommend`), the Codex command builder
(`codexrun.build_argv`) and the pace route (`pace.route`). SHIT port: the configurable version is SHIT #117.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Mapping
from typing import Any

from safo.errors import ConfigError

# Class names from the three vocabularies in the code: codexrun classes (`security`, `security-report`, ...), the pace
# route class (`security-review`) and agents.yaml shapes (`adversarial-review`). Exact, case-sensitive matches only.
CYBER_CLASSES: frozenset[str] = frozenset(
    {
        "security",
        "security-review",
        "adversarial-review",
        "security-report",  # a findings report or review table about a security review
        "security-handoff",  # a handoff about that security work
        "security-remediation",  # suggestions or remediation advice for a reviewed change
    }
)

# The one approved cyber-tier model. A security class resolves to an agent with exactly this model (exact,
# case-sensitive equality; only the deny direction folds spelling), never to a general agent or an agent with no model.
CYBER_MODEL = "gpt-6-sol"
CYBER_FLAGS = ("--cyber-access-program", "daybreak_blue", "-c", "daybreak=true")

# What names the tier once a value is lowercased and stripped of everything but letters and digits.
_MARKERS = ("daybreak", "cyberaccess", "cyberprogram", "cybertier")
_MAX_NODES = 5000
_MAX_DEPTH = 40
_ROUTING_ENV_PREFIXES = ("SAFO_", "CODEX_")


class CyberTierError(ConfigError):
    """A class that is not security work asked for the cyber tier. Names the class, never the config."""


def may_use_cyber_tier(task_class: object) -> bool:
    return isinstance(task_class, str) and task_class in CYBER_CLASSES


def _fold(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", unicodedata.normalize("NFKC", text).lower())


def names_cyber_tier(value: object) -> bool:
    """True when any string, key or nested item of `value` names the cyber-tier model, tier or program flag. Too deep
    or too large to inspect counts as a hit: the check fails closed."""
    stack: list[tuple[object, int]] = [(value, 0)]
    seen = 0
    while stack:
        item, depth = stack.pop()
        seen += 1
        if seen > _MAX_NODES or depth > _MAX_DEPTH:
            return True
        if isinstance(item, str):
            folded = _fold(item)
            if any(m in folded for m in _MARKERS):
                return True
        elif isinstance(item, Mapping):
            for k, v in item.items():
                stack.append((k, depth + 1))
                stack.append((v, depth + 1))
        elif isinstance(item, list | tuple | set | frozenset):
            stack.extend((x, depth + 1) for x in item)
    return False


def is_cyber_model(model: object, argv: Iterable[str] = ()) -> bool:
    """Identify the approved model only when both explicit tier flags accompany it."""
    args = list(argv)
    args = args[: args.index("--")] if "--" in args else args
    # Codex accepts these two flag pairs in either order.
    programs = [args[i + 1] for i, arg in enumerate(args[:-1]) if arg == "--cyber-access-program"]
    settings = [args[i + 1] for i, arg in enumerate(args[:-1]) if arg == "-c"]
    daybreak = [setting for setting in settings if setting.partition("=")[0] == "daybreak"]
    return (
        model == CYBER_MODEL
        and args.count("--cyber-access-program") == 1
        and programs == ["daybreak_blue"]
        and not any(arg.startswith("--cyber-access-program=") for arg in args)
        and daybreak == ["daybreak=true"]
    )


def _declared_flags(limits: Mapping[str, Any]) -> list[str]:
    value = limits.get("cyber_argv")
    return value if isinstance(value, list) and all(isinstance(item, str) for item in value) else []


def _canonical_declaration(limits: Mapping[str, Any]) -> bool:
    flags = _declared_flags(limits)
    return flags in (list(CYBER_FLAGS), list(CYBER_FLAGS[2:] + CYBER_FLAGS[:2]))


def _label(task_class: object) -> str:
    text = task_class if isinstance(task_class, str) else type(task_class).__name__
    return repr("".join(c for c in text[:60] if c.isprintable()))


def refuse(task_class: object, where: str) -> CyberTierError:
    return CyberTierError(
        f"class {_label(task_class)} is not security work, so it may not use the cyber tier ({where}); "
        "only security review, adversarial review and their reports may"
    )


def refuse_positive(task_class: object, where: str) -> CyberTierError:
    return CyberTierError(
        f"class {_label(task_class)} is security work and must run on the cyber tier only ({where}); "
        "every agent it can reach must be on the cyber tier, and it needs at least one"
    )


def refuse_env_override(task_class: str, env: Mapping[str, str]) -> None:
    """A routing environment variable (SAFO_* or CODEX_*) that names the cyber tier is refused for a non-security
    class. Other variables (PATH, HOME) are not routing and are not inspected."""
    if may_use_cyber_tier(task_class):
        return
    for key, value in env.items():
        if key.upper().startswith(_ROUTING_ENV_PREFIXES) and names_cyber_tier([key, value]):
            raise refuse(task_class, "an environment override")


# -- config load ------------------------------------------------------------------------------------------------------

_AGENT_PROSE = {"name", "role", "strengths", "constraints", "profile"}
_SHAPE_PROSE = {"description", "note"}


def _ids(value: object) -> list[str]:
    return [x for x in value if isinstance(x, str)] if isinstance(value, list) else []


_MAX_REACH = 500  # agents one shape may reach through pace lists; a bigger graph is refused, not walked


def reach(roots: Iterable[str], edges: Mapping[str, set[str]]) -> set[str] | None:
    """Every agent reachable from `roots` through pace-list edges (agent -> targets), to a fixpoint. Iterative, with a
    visited set (cycles end) and a node bound: None means the graph is too large and the caller must refuse."""
    seen: set[str] = set()
    stack = list(roots)
    while stack:
        node = stack.pop()
        if node in seen:
            continue
        seen.add(node)
        if len(seen) > _MAX_REACH:
            return None
        stack.extend(edges.get(node, ()))
    return seen


def pace_edges(thresholds: Iterable[tuple[object, object]]) -> dict[str, set[str]]:
    edges: dict[str, set[str]] = {}
    for agent, then in thresholds:
        edges.setdefault(str(agent), set()).add(str(then))
    return edges


def _raw_agent_on_tier(raw: Mapping[str, Any]) -> bool:
    """The declared model is the approved one and so is every model an endpoint of the agent can serve: routing may
    pick any of them, so a declared model alone does not say what runs."""
    endpoints = raw.get("endpoints")
    served = [
        m
        for e in (endpoints if isinstance(endpoints, list) else [])
        if isinstance(e, Mapping)
        for m in _ids(e.get("models"))
    ]
    limits = raw.get("limits", {})
    flags = _declared_flags(limits if isinstance(limits, Mapping) else {})
    return (
        raw.get("kind") == "codex"
        and not endpoints
        and _canonical_declaration(limits if isinstance(limits, Mapping) else {})
        and is_cyber_model(raw.get("model"), flags)
        and all(is_cyber_model(m, flags) for m in served)
    )


def check_agents_document(top: Mapping[str, Any]) -> None:
    """Refuse a raw agents document in which a non-security shape names the cyber tier, directly or through an agent
    (by model, endpoint, or an id that names it), a reviewer, or a pace-list `then` target. Runs before the schema
    check so a hidden value is refused by class name, not echoed in a schema error. Prose is not inspected."""
    agents = top.get("agents")
    shapes = top.get("shapes")
    if not isinstance(shapes, Mapping):
        return
    bearing: set[str] = set()
    if isinstance(agents, Mapping):
        for agent_id, raw in agents.items():
            functional = {k: v for k, v in raw.items() if k not in _AGENT_PROSE} if isinstance(raw, Mapping) else raw
            if names_cyber_tier([agent_id, functional]):
                bearing.add(str(agent_id))
    on_tier: set[str] = set()
    if isinstance(agents, Mapping):
        on_tier = {str(i) for i, raw in agents.items() if isinstance(raw, Mapping) and _raw_agent_on_tier(raw)}
    thresholds = top.get("thresholds")
    edges = pace_edges(
        (t.get("agent"), t.get("then"))
        for t in (thresholds if isinstance(thresholds, list) else [])
        if isinstance(t, Mapping)
    )
    for name, raw in shapes.items():
        if not isinstance(raw, Mapping):
            continue
        refs = set(_ids(raw.get("prefer")) + _ids(raw.get("fallback")) + _ids(raw.get("reviewer")))
        reachable = reach(refs, edges)  # shape references, then pace-list targets, repeatedly
        secure = may_use_cyber_tier(name)
        if reachable is None:
            raise (refuse_positive if secure else refuse)(name, "agents.yaml shape reaches too many agents to check")
        if secure:
            # the other direction: a security shape reaches the cyber tier, at any depth, and nothing else
            if not _ids(raw.get("prefer")) or reachable - on_tier or raw.get("local"):
                raise refuse_positive(name, "agents.yaml shape or a pace list reaches an agent not on the cyber tier")
            continue
        functional = {k: v for k, v in raw.items() if k not in _SHAPE_PROSE}
        if names_cyber_tier([name, functional]):
            raise refuse(name, "agents.yaml shape")
        if reachable & bearing:
            raise refuse(name, "agents.yaml shape or a pace list reaches an agent on the cyber tier")


# -- the routing resolver ---------------------------------------------------------------------------------------------


def agent_on_cyber_tier(agent: Any) -> bool:
    """True when an agent (or an endpoint of it) is configured with the cyber-tier model, tier or flag."""
    return names_cyber_tier(
        [
            agent.id,
            agent.model,
            agent.limits,
            [(e.id, e.models, e.on_demand_models, e.protected_models) for e in agent.endpoints],
        ]
    )


def check_agent_for_shape(shape_name: str, agent: Any) -> None:
    if may_use_cyber_tier(shape_name):
        if not (
            agent.kind == "codex"
            and not agent.endpoints
            and _canonical_declaration(dict(agent.limits))
            and is_cyber_model(agent.model, _declared_flags(dict(agent.limits)))
        ):
            raise refuse_positive(shape_name, "routing")
    elif agent_on_cyber_tier(agent):
        raise refuse(shape_name, "routing")


def check_shape_request(doc: Any, shape: Any, model: str = "") -> None:
    """The resolver's entry check, both directions. A non-security shape may not carry a model override, a local model
    or a reviewer on the cyber tier. A security shape may reach ONLY agents on the cyber tier (prefer, fallback,
    reviewers and the pace-list targets of its chain), may carry no local model, and a model override must be the
    approved model."""
    if not may_use_cyber_tier(shape.name):
        if names_cyber_tier([shape.name, model, shape.local_model]):
            raise refuse(shape.name, "routing")
        for agent_id in reachable_agents(doc, shape):
            check_agent_for_shape(shape.name, doc.agent(agent_id))
        return
    if (model and model != CYBER_MODEL) or shape.local_model or shape.local_role or not shape.prefer:
        raise refuse_positive(shape.name, "routing")
    for agent_id in reachable_agents(doc, shape):
        check_agent_for_shape(shape.name, doc.agent(agent_id))


def reachable_agents(doc: Any, shape: Any) -> set[str]:
    """The shape's references (prefer, fallback, reviewers) and every pace-list target reachable from them, to a
    fixpoint: the same graph the loader checks, so load and resolve agree."""
    found = reach((*shape.chain, *shape.reviewer), pace_edges((t.agent, t.then) for t in doc.thresholds))
    if found is None:
        raise (refuse_positive if may_use_cyber_tier(shape.name) else refuse)(
            shape.name, "routing reaches too many agents"
        )
    return found
