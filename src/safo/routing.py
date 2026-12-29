# SPDX-License-Identifier: Apache-2.0
"""Rules plus live headroom: which agent a task shape should go to, and why.

Pure functions. `safo route` prints the answer for the lead to put on the card's Agent field; nothing here
dispatches anything. A local agent is used only when its endpoint is reachable and the request cannot
evict a protected model.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from safo import dlp_policy
from safo.agentsfile import DATA_CLASSES, Agent, AgentsFile, Endpoint, Shape, Threshold
from safo.cyber_tier import (
    check_agent_for_shape,
    check_shape_request,
    may_use_cyber_tier,
)
from safo.errors import ApiError, ConfigError
from safo.ollama import Probe, chat_context

CARD_LABELS = {
    "claude": "Claude",
    "codex": "Codex",
    "copilot": "Copilot",
    "chatgpt": "ChatGPT",
    "ollama": "Ollama",
    "rag": "RAG",
    "gemini": "Gemini",
    "human": "You",
}
METER_NAMES = {
    "five_hour": "the 5-hour window",  # kept: a custom agents file may still carry a threshold on it
    "weekly": "the weekly window",
    "monthly_percent": "the month's AI credits",
}


@dataclass(frozen=True)
class ReviewGate:
    reviewer: str
    available: bool
    reason: str


@dataclass(frozen=True)
class Recommendation:
    shape: str
    agent: str | None
    why: str
    skipped: tuple[str, ...] = ()
    reviewer: str | None = None
    reviewer_why: str = ""
    needs_approval: bool = False
    unknown: tuple[str, ...] = ()
    endpoint: str = ""
    model: str = ""
    note: str = ""
    card_label: str = ""
    fallback_chain: tuple[str, ...] = field(default_factory=tuple)
    reviews: tuple[ReviewGate, ...] = ()
    local_role: str = ""


def _is_public_only_agent(agent: Agent) -> bool:
    """Return True when an agent is restricted to public material only (free-tier Gemini)."""
    return agent.id == "gemini" or (agent.kind == "gemini" and agent.limit("free_tier") is not None)


def _agent_provider(agent: Agent) -> str | None:
    return dlp_policy.provider_for_agent(agent.id, agent.kind, free_tier=_is_public_only_agent(agent))


def _agent_allowed_for_class(doc: AgentsFile, agent: Agent, data_class: str) -> bool:
    return doc.dlp.provider_allowed(data_class, _agent_provider(agent))


def tripped(doc: AgentsFile, agent_id: str, headroom: Mapping[str, float | None]) -> Threshold | None:
    for t in doc.thresholds:
        value = headroom.get(t.meter)
        if t.agent == agent_id and value is not None and value > t.above:
            return t
    return None


def unknown_meters(doc: AgentsFile, agent_id: str, headroom: Mapping[str, float | None]) -> list[str]:
    return [t.meter for t in doc.thresholds if t.agent == agent_id and headroom.get(t.meter) is None]


def model_matches(endpoint: Endpoint, requested: str, reported: str) -> bool:
    """Only Ollama treats an omitted tag as :latest."""
    if not reported:
        return False
    if endpoint.backend == "ollama":
        return requested.removesuffix(":latest") == reported.removesuffix(":latest")
    return requested == reported


def resolve_endpoint(
    agent: Agent,
    shape: Shape,
    probes: Mapping[str, Probe],
    *,
    model: str = "",
    num_ctx: int | None = None,
    endpoint_id: str = "",
) -> tuple[Endpoint | None, str, list[str]]:
    """The endpoint and model a request may use, or why none can. Endpoints not shared with production come first."""
    role = shape.local_role or "general"
    wanted = model or shape.local_model
    skipped: list[str] = []
    for e in sorted(agent.endpoints, key=lambda x: x.shared_with_production):
        if endpoint_id and e.id != endpoint_id:
            continue
        if role not in e.roles:
            skipped.append(f"{e.id}: not a {role} endpoint")
            continue
        state = probes.get(e.id)
        if state is None or not state.reachable:
            skipped.append(f"{e.id}: unreachable")
            continue
        chosen = wanted or (e.models[0] if role == "general" else "")
        if not chosen:
            skipped.append(f"{e.id}: this shape needs a model named (an embedding model)")
            continue
        if may_use_cyber_tier(shape.name):
            # Local endpoints cannot apply the Codex wrapper flags.
            skipped.append(f"{e.id}: endpoints cannot run on the cyber tier")
            continue
        if chosen not in e.models:
            why = (
                "it would load a model that could evict a protected one"
                if e.protected_models
                else "it is not an allowed model"
            )
            skipped.append(f"{e.id}: {chosen} is not allowed here: {why}")
            continue
        if "guard" in e.roles and chosen in e.protected_models:
            skipped.append(f"{e.id}: {chosen} is a guard model for a production service and is never routed to")
            continue
        if e.backend != "ollama" and chosen not in state.available:
            skipped.append(f"{e.id}: {chosen} is not advertised by the endpoint")
            continue
        if e.backend != "ollama":
            try:
                chat_context(e, chosen, state.context_for(chosen))
            except ApiError as err:
                skipped.append(str(err))
                continue
        loaded = e.loaded_ctx(chosen)
        if num_ctx is not None and loaded is not None and num_ctx != loaded:
            skipped.append(
                f"{e.id}: num_ctx {num_ctx} is not the {loaded} {chosen} is loaded with; "
                "any other value reloads it and can evict another resident"
            )
            continue
        if (num_ctx or loaded or e.num_ctx_max) > e.num_ctx_max:
            skipped.append(f"{e.id}: num_ctx {num_ctx} is above the cap of {e.num_ctx_max}")
            continue
        if e.protected_models and chosen not in state.loaded and chosen not in e.on_demand_models:
            skipped.append(f"{e.id}: {chosen} is not resident now, and loading it could evict a protected model")
            continue
        return e, chosen, skipped
    return None, "", skipped


def recommend(
    doc: AgentsFile,
    shape_name: str,
    headroom: Mapping[str, float | None],
    probes: Mapping[str, Probe] | None = None,
    *,
    model: str = "",
    num_ctx: int | None = None,
    data_class: str | None = None,
) -> Recommendation:
    shape = doc.shape(shape_name)
    check_shape_request(doc, shape, model)  # #721: refuse, never fall through to the cyber tier
    if data_class is not None and (type(data_class) is not str or data_class not in DATA_CLASSES):
        raise ConfigError(f"unknown data class {data_class!r} (expected: {', '.join(DATA_CLASSES)})")
    local_shape = bool(shape.local_role) or any(doc.agent(a).kind in {"ollama", "rag"} for a in shape.prefer)
    fallback_class = doc.dlp.default_data_class if local_shape else "public"
    effective_class = data_class if data_class is not None else fallback_class
    local_only = doc.dlp.allowed_providers(effective_class) == ("local",)
    probes = probes or {}
    order = list(shape.chain)
    seen: set[str] = set()
    skipped: list[str] = []
    blocked_provider = False
    blocked_other = False
    chosen: Agent | None = None
    endpoint: Endpoint | None = None
    chosen_model = ""
    index = 0
    while index < len(order):
        agent = doc.agent(order[index])
        index += 1
        check_agent_for_shape(shape.name, agent)  # a then-target from a pace list is checked too
        if agent.id in seen:
            continue
        seen.add(agent.id)
        if not _agent_allowed_for_class(doc, agent, effective_class):
            blocked_provider = True
            if _is_public_only_agent(agent) and effective_class != "public":
                skipped.append(
                    f"{agent.id}: {effective_class} material cannot use Gemini free tier (public material only)"
                )
            elif local_only:
                skipped.append(
                    f"{agent.id}: {effective_class} material stays local "
                    "(pass --data-class public or internal only for non-sensitive data)"
                )
            else:
                skipped.append(
                    f"{agent.id}: provider {_agent_provider(agent) or 'unknown'} is not allowed for {effective_class}"
                )
            continue
        trip = tripped(doc, agent.id, headroom)
        if trip:
            blocked_other = True
            used = headroom[trip.meter]
            skipped.append(f"{agent.id}: {METER_NAMES[trip.meter]} is at {used:g}%, above {trip.above:g}%")
            if trip.then not in order[index:]:
                order.insert(index, trip.then)
            continue
        if agent.kind == "ollama":
            endpoint, chosen_model, why_not = resolve_endpoint(agent, shape, probes, model=model, num_ctx=num_ctx)
            if endpoint is None:
                blocked_other = True
                skipped += [f"{agent.id} ({x})" for x in why_not] or [f"{agent.id}: no endpoint fits"]
                continue
        chosen = agent
        break
    chain = tuple(dict.fromkeys(order))
    if chosen is None:
        if local_only:
            why_none = (
                "private or sensitive material stays local and no local endpoint is available: "
                "wait for Ollama or pass --data-class public for non-sensitive work"
            )
        elif blocked_provider and not blocked_other:
            why_none = (
                f"no agent in the chain is allowed by dlp.provider_allowlist for {effective_class}: "
                "adjust dlp.provider_allowlist or use an allowed provider"
            )
        else:
            why_none = "every agent in the chain is short of headroom: wait for a reset or ask the maintainer"
        return Recommendation(
            shape.name,
            None,
            why_none,
            tuple(skipped),
            fallback_chain=chain,
            note=shape.note,
        )
    why = f"first in the chain with headroom ({', '.join(chain)})" if not skipped else "; ".join(skipped)
    reviewer, reviewer_why = _reviewer(doc, shape, chosen, headroom, local_only=local_only, data_class=effective_class)
    return Recommendation(
        shape.name,
        chosen.id,
        why,
        tuple(skipped),
        reviewer,
        reviewer_why,
        chosen.approval_required,
        tuple(m for m in unknown_meters(doc, chosen.id, headroom)),
        endpoint.id if endpoint else "",
        chosen_model,
        shape.note,
        CARD_LABELS[chosen.kind],
        chain,
        tuple(
            _review_gate(doc, candidate, chosen, headroom, local_only=local_only, data_class=effective_class)
            for candidate in shape.reviewer
        ),
        shape.local_role,
    )


def _review_gate(
    doc: AgentsFile,
    candidate: str,
    author: Agent,
    headroom: Mapping[str, float | None],
    *,
    local_only: bool = False,
    data_class: str = "public",
) -> ReviewGate:
    if candidate == author.id:
        return ReviewGate(candidate, False, "same as the author")
    agent = doc.agent(candidate)
    if not _agent_allowed_for_class(doc, agent, data_class):
        if _is_public_only_agent(agent) and data_class != "public":
            return ReviewGate(
                candidate,
                False,
                f"{data_class} material cannot use Gemini free tier (public material only)",
            )
        if local_only:
            return ReviewGate(
                candidate,
                False,
                f"{data_class} material stays local (pass --data-class public or internal for cloud review)",
            )
        return ReviewGate(
            candidate,
            False,
            f"provider {_agent_provider(agent) or 'unknown'} is not allowed for {data_class}",
        )
    if tripped(doc, candidate, headroom):
        return ReviewGate(candidate, False, "short of headroom: wait for a reset")
    return ReviewGate(candidate, True, "independent reviewer")


def _reviewer(
    doc: AgentsFile,
    shape: Shape,
    author: Agent,
    headroom: Mapping[str, float | None],
    *,
    local_only: bool = False,
    data_class: str = "public",
) -> tuple[str | None, str]:
    """A different agent from the author, eligible for the data class, and not short of headroom."""
    blocked_cloud = False
    blocked_public_only = False
    blocked_provider = False
    for candidate in shape.reviewer:
        if candidate == author.id:
            continue
        agent = doc.agent(candidate)
        if not _agent_allowed_for_class(doc, agent, data_class):
            if _is_public_only_agent(agent) and data_class != "public":
                blocked_public_only = True
            elif local_only:
                blocked_cloud = True
            else:
                blocked_provider = True
            continue
        if tripped(doc, candidate, headroom):
            continue
        return candidate, "a fresh reviewer: not the author, with headroom"
    if not shape.reviewer:
        return None, "no review is defined for this shape"
    if blocked_cloud:
        return (
            None,
            f"{data_class} material stays local: review locally or pass --data-class public for non-sensitive work",
        )
    if blocked_public_only:
        return (
            None,
            f"{data_class} material cannot use Gemini free tier (public material only)",
        )
    if blocked_provider:
        return (
            None,
            f"no configured reviewer is allowed by dlp.provider_allowlist for {data_class}",
        )
    if all(candidate == author.id for candidate in shape.reviewer):
        return None, "every configured reviewer is the author"
    return None, "no other reviewer has headroom: ask the maintainer or wait for a reset"


def probes_by_id(probes: Sequence[Probe]) -> dict[str, Probe]:
    return {p.endpoint_id: p for p in probes}
