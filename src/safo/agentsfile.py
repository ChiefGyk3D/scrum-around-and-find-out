# SPDX-License-Identifier: Apache-2.0
"""agents.yaml: who does what, how much room each has, and which agent a task shape goes to.

Validated like board.yaml (every error names the key) and read with `yaml.safe_load` only. `docs/routing.md` is
generated from it by `scripts/gen_routing.py`, and `safo route` reads it with the live headroom.
"""

from __future__ import annotations

import datetime as dt
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from safo import dlp_policy, guardcapture, netguard, router, tracking
from safo.cyber_tier import check_agents_document
from safo.errors import ConfigError
from safo.leadwait import MAX_SLEEP_THRESHOLD_SECONDS, MIN_REASON_ALNUM, MIN_REASON_CHARS, real_reason
from safo.profile import Budget, Profile, check_profiles, parse_profile, template_path_problem
from safo.schema import Reader, _safe_load
from safo.trust import TooLargeError, read_trusted_regular_file

KINDS = ("claude", "codex", "copilot", "chatgpt", "ollama", "rag", "gemini", "human")
ROLES = ("general", "embedding", "guard")
BACKENDS = ("ollama", "llama-cpp", "llama-swap")
MAX_ENDPOINT_TIMEOUT_SECONDS = 3600
DEFAULT_CHAT_TEMPLATE_KWARGS = (("enable_thinking", False),)
METERS = ("five_hour", "weekly", "monthly_percent")

# The agents that may go without a profile while profiles are rolled out, and the day that stops. Both live here, in
# code, and not in agents.yaml: the file's `profile_migration` list can only shrink to a subset of this cohort, so it
# can neither be widened nor outlive the migration. Changing them takes a pull request to this file (spec 1.7).
MIGRATION_COHORT = ("claude-lead", "claude-sonnet", "claude-opus")
MIGRATION_UNTIL = dt.date(2026, 12, 31)
STAGES = ("development", "production")  # the per-repo stage marker (#762, #767); an unlisted repo is production
DATA_CLASSES = ("public", "internal", "private", "sensitive")  # fail-closed default for unlisted repos is private
CLOUD_DATA_CLASSES = frozenset({"public", "internal"})
DEFAULT_GATE = "CI green"  # the check run the lead merge requires, unless a repo names another
REPO_SLUG = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}")
PROMOTION_BOUNDS = {"min_outcomes": (3, 1000), "min_distinct_dates": (1, 30), "window_days": (30, 730)}


@dataclass(frozen=True)
class Endpoint:
    """One local inference server. Its URL lives in a git-ignored local file."""

    id: str
    url: str = field(repr=False)
    roles: tuple[str, ...]
    models: tuple[str, ...]  # the only models safo will ever ask this endpoint for
    num_ctx_max: int
    think: bool  # the default for a request; cheap tasks send false
    protected_models: tuple[str, ...] = ()  # resident for other services: never evicted
    shared_with_production: bool = False
    note: str = ""
    # the num_ctx each resident model is loaded with: send exactly this
    loaded_num_ctx: tuple[tuple[str, int], ...] = ()
    # allowed beside the protected residents, loaded when asked for and unloaded after keep_alive; never resident
    on_demand_models: tuple[str, ...] = ()
    keep_alive: str = ""
    backend: str = "ollama"
    unload_path: str = "/unload"
    chat_template_kwargs: tuple[tuple[str, bool], ...] = DEFAULT_CHAT_TEMPLATE_KWARGS
    reasoning_effort: str = ""
    timeout_seconds: int = 0

    def loaded_ctx(self, model: str) -> int | None:
        return next((n for name, n in self.loaded_num_ctx if name == model), None)

    def keep_alive_for(self, model: str) -> str:
        return self.keep_alive if model in self.on_demand_models else ""

    def ctx_for(self, model: str) -> int:
        """The num_ctx to send: a resident model's loaded value, else the endpoint's cap."""
        return self.loaded_ctx(model) or self.num_ctx_max


@dataclass(frozen=True)
class Agent:
    id: str
    name: str
    kind: str
    role: str
    model: str = ""
    approval_required: bool = False
    limits: tuple[tuple[str, Any], ...] = ()
    strengths: tuple[str, ...] = ()
    constraints: tuple[str, ...] = ()
    endpoints: tuple[Endpoint, ...] = ()
    profile: Profile | None = None  # how to brief this agent, each claim tied to a pointer to evidence

    def limit(self, key: str) -> Any:
        return next((v for k, v in self.limits if k == key), None)


@dataclass(frozen=True)
class Shape:
    name: str
    description: str
    prefer: tuple[str, ...]
    fallback: tuple[str, ...]
    reviewer: tuple[str, ...]
    note: str = ""
    local_role: str = ""  # for a shape the local agent can take: which kind of endpoint
    local_model: str = ""  # optional: a specific model (an embedding model, say)

    @property
    def chain(self) -> tuple[str, ...]:
        return self.prefer + self.fallback


@dataclass(frozen=True)
class Threshold:
    agent: str
    meter: str
    above: float
    then: str


LEAD_WAIT_MODES = ("follow", "off", "warn", "block")


@dataclass(frozen=True)
class LeadWaitExemption:
    """A repository whose lead sessions may wait in the foreground, and the reason it is allowed to. Never silent."""

    repo: str  # owner/name
    reason: str


@dataclass(frozen=True)
class LeadWait:
    """The lead-never-waits rule of the Bash guard (docs/hooks.md)."""

    mode: str = "follow"  # follow: use the guard mode (`safo hooks mode`); off, warn, block: this rule alone
    sleep_threshold_seconds: int = 10  # a sleep, or the sleeps of one command added, at or above this is a wait
    exempt_repos: tuple[LeadWaitExemption, ...] = ()


DEFAULT_RESEARCH_KEYWORDS = (
    "find what",
    "says about",
    "say about",
    "vendor page",
    "vendor's",
    "check against",
    "verify the claim",
    "verify what",
    "verify against",
    "verify that the vendor",
    "advisory",
    "press release",
    "official doc",
    "look up",
    "web search",
    # longer real words the plain substring match used to catch (#765); each is now a phrase of its own
    "find whatever",
    "verify whatever",
    "official document",
    "official documentation",
    "web searching",
)
# Agent types that carry WebSearch and WebFetch (or reach a host that does). implementer, reviewer, adversarial-reviewer
# and transcriber do not. Compared without case.
DEFAULT_SEARCH_TYPES = (
    "general-purpose",
    "claude",
    "Explore",
    "Plan",
    "claude-code-guide",
    "web-fetch",
    "codex:codex-rescue",
    "ollama:ollama-rescue",
)
# Antigravity built-in subagent types that carry web/search capabilities (client-scoped, never granted to Claude Code).
ANTIGRAVITY_DEFAULT_SEARCH_TYPES = ("self", "research")
DEFAULT_SEARCH_TYPES_BY_CLIENT: dict[str, tuple[str, ...]] = {
    "claude-code": DEFAULT_SEARCH_TYPES,
    "antigravity-cli": (*DEFAULT_SEARCH_TYPES, *ANTIGRAVITY_DEFAULT_SEARCH_TYPES),
}


def default_search_types(client: str = "claude-code") -> tuple[str, ...]:
    """Client-scoped built-in search subagent types (lowercased); unknown clients get the conservative base set."""
    return tuple(kind.lower() for kind in DEFAULT_SEARCH_TYPES_BY_CLIENT.get(client, DEFAULT_SEARCH_TYPES))


# Lead-side check (#84, `safo hooks stop`): phrases that relay a negative or deferred result about an external fact.
# Plain text compared without case; a `*` stands for a few words (`ask * in writing`).
DEFAULT_LEAD_PHRASES = (
    "not found",
    "no statement found",
    "could not find",
    "couldn't find",
    "could not verify",
    "couldn't verify",
    "unverified",
    "unable to confirm",
    "needs your decision",
    "ask * in writing",
    "found no source",
    "no source found",
)
# Tool names that count as a search in the turn. Compared without case; a trailing `*` is a prefix match.
DEFAULT_SEARCH_TOOLS = (
    "WebSearch",
    "WebFetch",
    "mcp__cloudflare-docs__*",
    "mcp__plugin_cloudflare_cloudflare__docs",
    "mcp__plugin_cloudflare_cloudflare__search",
    "mcp__claude_ai_Vercel__search_vercel_documentation",
)


@dataclass(frozen=True)
class Research:
    """The research-discipline rules of the dispatch guard (#353, docs/look-before-instructing.md). Warn only."""

    route: bool = True  # research-route: a research brief goes to a type that can search
    ladder: bool = True  # research-ladder: a research brief carries a `research:` line
    report_not_found: bool = True  # report-not-found: `safo handoff shape` checks a report's shape
    intent_keywords: tuple[str, ...] = DEFAULT_RESEARCH_KEYWORDS  # any one in the brief (no case) marks it research
    search_types: tuple[str, ...] = DEFAULT_SEARCH_TYPES
    na_marker: str = "research: n/a -"  # followed by a reason, it says why the brief needs no research route or ladder
    lead_check: bool = True  # research-lead: the Stop hook checks the final message of a turn (warn only)
    lead_phrases: tuple[str, ...] = DEFAULT_LEAD_PHRASES
    search_tools: tuple[str, ...] = tuple(x.lower() for x in DEFAULT_SEARCH_TOOLS)
    custom_search_types: bool = False

    def effective_search_types(self, client: str = "claude-code") -> tuple[str, ...]:
        """Operator-configured search_types when explicitly set, else client-scoped built-in defaults."""
        if self.custom_search_types:
            return tuple(x.lower() for x in self.search_types)
        return default_search_types(client)


@dataclass(frozen=True)
class RepoSetting:
    """What agents.yaml says about one repository. `listed` is False for the fail-closed default of an unlisted repo."""

    repo: str
    stage: str = "production"
    gate: str = DEFAULT_GATE
    listed: bool = False
    gate_app_id: int | None = None  # when set, the gate check run must come from this GitHub App
    data_class: str = "private"  # fail-closed default: unlisted or omitted repos stay local
    data_class_explicit: bool = False  # True when `data_class:` was explicitly set in agents.yaml
    paths: dlp_policy.PathPolicy = field(default_factory=dlp_policy.PathPolicy)


@dataclass(frozen=True)
class Hooks:
    """What the Claude Code hooks (`safo hooks`) enforce. All of it is configuration; nothing here is a secret."""

    # a brief for an approval_required model must contain this marker, which is typed by hand and is not a credential
    approval_token: str = "OPUS-APPROVED"  # noqa: S105
    approval_method: str | None = None
    approval_key_file: str = ""
    max_state_age_seconds: int = 300  # how long a probe is trusted; past it the guard re-probes lazily, bounded
    local_step_markers: tuple[str, ...] = ("safo local run", "llm-local")  # any one names the brief's local step
    na_marker: str = "local-llm: n/a -"  # followed by a reason, it says why the brief has no local step
    # owner/name of repositories whose sessions need no `issue:` line in a brief; nothing is exempt by default
    tracking_exempt_repos: tuple[str, ...] = ()
    # owner/name of repositories whose issues a brief may cite, besides the session's own repository (its origin remote)
    tracking_repos: tuple[str, ...] = ()
    # Exact-case subset of built-in mechanically read-only subagent types (`Explore`, `research`) eligible for
    # `read_only_issue_marker`. None uses the client-scoped built-in defaults (`Explore` in Claude Code, `research`
    # in Antigravity). Config may only narrow this cohort (or set `[]` to disable); it can never widen it.
    read_only_subagent_types: tuple[str, ...] | None = None
    # Audited own-line marker prefix (followed by a substantive reason) required on read-only dispatches.
    read_only_issue_marker: str = tracking.DEFAULT_READ_ONLY_ISSUE_MARKER
    lead_wait: LeadWait = field(default_factory=LeadWait)
    research: Research = field(default_factory=Research)


@dataclass(frozen=True)
class Promotion:
    """When an agent has enough recorded outcomes to count as measured. Nothing in selection reads this yet."""

    min_outcomes: int = 10
    min_distinct_dates: int = 3
    window_days: int = 180


@dataclass(frozen=True)
class EvidenceSources:
    """Where the evidence pointers of the profiles are resolved: paths relative to the directory of agents.yaml."""

    lessons: str = "docs/lessons.md"
    outcomes: str = ""  # empty: no outcomes source, so an `outcomes:` pointer cannot resolve


@dataclass(frozen=True)
class AgentsFile:
    agents: tuple[Agent, ...]
    shapes: tuple[Shape, ...]
    thresholds: tuple[Threshold, ...]
    rules_of_thumb: tuple[str, ...]
    warnings: tuple[str, ...] = ()  # a problem that falls back instead of failing
    hooks: Hooks = field(default_factory=Hooks)
    promotion: Promotion = field(default_factory=Promotion)
    profile_migration: tuple[str, ...] = ()  # the cohort members still allowed to have no profile
    evidence_sources: EvidenceSources = field(default_factory=EvidenceSources)
    guard_capture: guardcapture.Config = field(default_factory=guardcapture.Config)
    repos: tuple[RepoSetting, ...] = ()  # the per-repo stage marker; a repo not listed is production
    dlp: dlp_policy.DlpPolicy = field(default_factory=dlp_policy.DlpPolicy)
    router: Mapping[str, Any] = field(default_factory=dict, hash=False)

    def repo_setting(self, repo: str) -> RepoSetting:
        """The setting of `owner/name` (no case); a repo that is not listed is production with the default gate."""
        wanted = repo.lower()
        found = next((s for s in self.repos if s.repo.lower() == wanted), None)
        return found if found is not None else RepoSetting(repo, data_class=self.dlp.default_data_class)

    def agent(self, agent_id: str) -> Agent:
        found = next((a for a in self.agents if a.id == agent_id), None)
        if found is None:
            raise ConfigError(f"agents.yaml has no agent {agent_id!r} (agents: {', '.join(a.id for a in self.agents)})")
        return found

    def shape(self, name: str) -> Shape:
        found = next((s for s in self.shapes if s.name == name), None)
        if found is None:
            raise ConfigError(f"agents.yaml has no shape {name!r} (shapes: {', '.join(s.name for s in self.shapes)})")
        return found

    def monthly_allowance(self) -> int | None:
        for a in self.agents:
            raw = a.limit("monthly_ai_credits")
            if a.kind == "copilot" and raw and raw.isdigit():
                return int(raw)
        return None


MAX_KEEP_ALIVE_SECONDS = 600  # an on-demand model must not linger on a shared GPU


def _short_duration(text: str) -> bool:
    match = re.fullmatch(r"([1-9][0-9]{0,5})([sm])", text)
    if match is None:
        return False
    return int(match[1]) * (60 if match[2] == "m" else 1) <= MAX_KEEP_ALIVE_SECONDS


def _strings(r: Reader, value: object, path: str) -> tuple[str, ...]:
    return tuple(r.string(x, f"{path}[{i}]") for i, x in enumerate(r.seq(value if value is not None else [], path)))


def valid_unload_path(value: object) -> bool:
    """Only plain path segments under the configured endpoint, with no URL escapes or traversal."""
    return isinstance(value, str) and len(value) <= 256 and re.fullmatch(r"(/[A-Za-z0-9_-]+)+", value) is not None


def _endpoints(r: Reader, value: object, path: str) -> tuple[Endpoint, ...]:
    out: list[Endpoint] = []
    for i, raw in enumerate(r.seq(value if value is not None else [], path)):
        p = f"{path}[{i}]"
        m = r.mapping(
            raw,
            p,
            {
                "id",
                "url",
                "roles",
                "models",
                "protected_models",
                "num_ctx_max",
                "loaded_num_ctx",
                "on_demand_models",
                "keep_alive",
                "think",
                "shared_with_production",
                "backend",
                "unload_path",
                "chat_template_kwargs",
                "reasoning_effort",
                "timeout_seconds",
                "note",
            },
            {"id", "url", "roles", "models", "num_ctx_max"},
        )
        backend = r.choice_bounded(m.get("backend", "ollama"), f"{p}.backend", BACKENDS)
        if "unload_path" in m and backend != "llama-swap":
            raise r.fail(f"{p}.unload_path", "only llama-swap supports an unload path")
        unload_path = m.get("unload_path", "/unload")
        if not valid_unload_path(unload_path):
            raise r.fail(f"{p}.unload_path", "expected a plain path such as /unload")
        unsupported = (
            ("chat_template_kwargs", "reasoning_effort") if backend == "ollama" else ("on_demand_models", "keep_alive")
        )
        for key in unsupported:
            if key in m:
                raise r.fail(f"{p}.{key}", f"unsupported for {backend}")
        kwargs = r.mapping(
            m.get("chat_template_kwargs", dict(DEFAULT_CHAT_TEMPLATE_KWARGS)),
            f"{p}.chat_template_kwargs",
            {"enable_thinking", "thinking"},
            bounded=True,
        )
        for key, flag in kwargs.items():
            if not isinstance(flag, bool):
                raise r.fail(f"{p}.chat_template_kwargs.{key}", "expected true or false")
        if len(set(kwargs.values())) > 1:
            raise r.fail(f"{p}.chat_template_kwargs", "thinking flags must agree")
        effort = ""
        if "reasoning_effort" in m:
            effort = r.choice_bounded(m["reasoning_effort"], f"{p}.reasoning_effort", ("none", "low", "medium", "high"))
        timeout = 0
        if "timeout_seconds" in m:
            timeout = r.integer(m["timeout_seconds"], f"{p}.timeout_seconds", minimum=1)
            if timeout > MAX_ENDPOINT_TIMEOUT_SECONDS:
                raise r.fail(f"{p}.timeout_seconds", f"expected at most {MAX_ENDPOINT_TIMEOUT_SECONDS} seconds")
        url = r.string(m["url"], f"{p}.url")
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            raise r.fail(f"{p}.url", "expected http(s)://host:port with no credentials in it") from None
        if (
            parts.scheme not in ("http", "https")
            or not parts.hostname
            or port == 0
            or parts.username
            or parts.password
            or parts.query
            or parts.fragment
        ):
            raise r.fail(f"{p}.url", "expected http(s)://host:port with no credentials in it")
        if netguard.literal_blocked(parts.hostname, local_only=True):
            raise r.fail(
                f"{p}.url",
                "expected a loopback, private LAN, ULA, or CGNAT overlay address, "
                "not a public, link-local, unspecified, or metadata address",
            )
        roles = _strings(r, m["roles"], f"{p}.roles")
        for j, role in enumerate(roles):
            r.choice(role, f"{p}.roles[{j}]", ROLES)
        models = _strings(r, m["models"], f"{p}.models")
        protected = _strings(r, m.get("protected_models"), f"{p}.protected_models")
        if backend == "llama-swap" and protected:
            raise r.fail(f"{p}.protected_models", "automatic model swaps can evict protected models")
        if not models:
            raise r.fail(f"{p}.models", "needs at least one model")
        on_demand = _strings(r, m.get("on_demand_models"), f"{p}.on_demand_models")
        for name in on_demand:
            if name not in models:
                raise r.fail(f"{p}.on_demand_models", f"{name!r} is not an allowed model")
            if name in protected:
                raise r.fail(f"{p}.on_demand_models", f"{name!r} is also protected; a model is resident or on demand")
        keep_alive = r.string(m.get("keep_alive", ""), f"{p}.keep_alive", empty=True)
        if (on_demand or keep_alive) and not _short_duration(keep_alive):
            raise r.fail(f"{p}.keep_alive", "expected a short duration such as 30s or 5m (at most 10 minutes)")
        evicting = [x for x in models if protected and x not in protected and x not in on_demand]
        if evicting:
            raise r.fail(
                f"{p}.models",
                f"{evicting[0]!r} is not a protected model; loading it on an endpoint with protected models "
                "would evict one",
            )
        raw_ctx = m.get("loaded_num_ctx") or {}
        loaded_raw = r.mapping(raw_ctx, f"{p}.loaded_num_ctx", set(raw_ctx))
        loaded = tuple((str(k), r.integer(v, f"{p}.loaded_num_ctx.{k}", minimum=256)) for k, v in loaded_raw.items())
        cap = r.integer(m["num_ctx_max"], f"{p}.num_ctx_max", minimum=256)
        if any(n > cap for _, n in loaded):
            raise r.fail(f"{p}.loaded_num_ctx", "loaded context exceeds num_ctx_max")
        for name, _ in loaded:
            if name not in models:
                raise r.fail(f"{p}.loaded_num_ctx", f"{name!r} is not an allowed model")
        unpinned = [x for x in models if protected and x not in dict(loaded)]
        if unpinned:
            raise r.fail(
                f"{p}.loaded_num_ctx",
                f"{unpinned[0]!r} is on an endpoint with protected models, so it needs the num_ctx it is loaded "
                "with: any other value reloads it and can evict a resident",
            )
        flags = {}
        for key, default in (("think", any(kwargs.values())), ("shared_with_production", False)):
            flags[key] = m.get(key, default)
            if not isinstance(flags[key], bool):
                raise r.fail(f"{p}.{key}", "expected true or false")
        if backend == "llama-swap" and flags["shared_with_production"]:
            raise r.fail(f"{p}.shared_with_production", "automatic model swaps require a dedicated endpoint")
        out.append(
            Endpoint(
                r.string(m["id"], f"{p}.id"),
                url.rstrip("/"),
                roles,
                models,
                r.integer(m["num_ctx_max"], f"{p}.num_ctx_max", minimum=256),
                flags["think"],
                protected,
                flags["shared_with_production"],
                r.string(m.get("note", ""), f"{p}.note", empty=True),
                loaded,
                on_demand,
                keep_alive,
                backend=backend,
                unload_path=unload_path,
                chat_template_kwargs=tuple(kwargs.items()),
                reasoning_effort=effort,
                timeout_seconds=timeout,
            )
        )
    ids = [e.id for e in out]
    if len(set(ids)) != len(ids):
        raise r.fail(path, "endpoint ids must be unique")
    return tuple(out)


def _hooks(r: Reader, value: object) -> Hooks:
    default = Hooks()
    m = r.mapping(
        value if value is not None else {},
        "hooks",
        {
            "approval_token",
            "approval_method",
            "approval_key_file",
            "max_state_age_seconds",
            "local_step_markers",
            "na_marker",
            "tracking_exempt_repos",
            "tracking_repos",
            "read_only_subagent_types",
            "read_only_issue_marker",
            "lead_wait",
            "research",
        },
    )
    token = r.string(m.get("approval_token", default.approval_token), "hooks.approval_token")
    if len(token) < 8 or token != token.strip() or any(c.isspace() for c in token):
        raise r.fail("hooks.approval_token", "expected at least 8 characters with no whitespace")
    method = r.string(m["approval_method"], "hooks.approval_method") if "approval_method" in m else None
    if method not in (None, "key", "token", "broker"):
        raise r.fail("hooks.approval_method", "expected key, token, or broker")
    key_file = m.get("approval_key_file", default.approval_key_file)
    if type(key_file) is not str or (key_file and (not key_file.startswith("/") or "\x00" in key_file)):
        raise r.fail("hooks.approval_key_file", "expected an absolute path")
    age = r.integer(
        m.get("max_state_age_seconds", default.max_state_age_seconds), "hooks.max_state_age_seconds", minimum=60
    )
    if age > 7 * 86400:
        raise r.fail("hooks.max_state_age_seconds", "expected at most a week (604800)")
    markers = _strings(r, m.get("local_step_markers", list(default.local_step_markers)), "hooks.local_step_markers")
    if not markers:
        raise r.fail("hooks.local_step_markers", "needs at least one marker")
    na = r.string(m.get("na_marker", default.na_marker), "hooks.na_marker")
    named: dict[str, tuple[str, ...]] = {}
    for key in ("tracking_exempt_repos", "tracking_repos"):
        names = _strings(r, m.get(key, []), f"hooks.{key}")
        for i, name in enumerate(names):
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}", name):
                raise r.fail(f"hooks.{key}[{i}]", "expected owner/name")
        named[key] = tuple(names)
    ro_types: tuple[str, ...] | None = None
    if "read_only_subagent_types" in m:
        raw_ro = _strings(r, m["read_only_subagent_types"], "hooks.read_only_subagent_types")
        seen_ro: set[str] = set()
        allowed_cohort = ", ".join(tracking.DEFAULT_READ_ONLY_SUBAGENT_TYPES)
        for i, name in enumerate(raw_ro):
            if not name.isascii() or name not in tracking.DEFAULT_READ_ONLY_SUBAGENT_TYPES:
                raise r.fail(
                    f"hooks.read_only_subagent_types[{i}]",
                    f"{name!r} is not a built-in host-enforced read-only subagent type (allowed: {allowed_cohort})",
                )
            if name in seen_ro:
                raise r.fail(f"hooks.read_only_subagent_types[{i}]", f"{name!r} is listed twice")
            seen_ro.add(name)
        ro_types = raw_ro
    ro_marker_raw = r.string(
        m.get("read_only_issue_marker", default.read_only_issue_marker), "hooks.read_only_issue_marker"
    )
    if not tracking.valid_read_only_marker(ro_marker_raw):
        raise r.fail(
            "hooks.read_only_issue_marker",
            "expected a single-line ASCII marker starting with `issue:` (e.g. `issue: n/a -`)",
        )
    ro_marker = " ".join(ro_marker_raw.split()).lower()
    return Hooks(
        token,
        method,
        key_file,
        age,
        tuple(x.lower() for x in markers),
        na.strip().lower(),
        named["tracking_exempt_repos"],
        named["tracking_repos"],
        ro_types,
        ro_marker,
        _lead_wait(r, m.get("lead_wait")),
        _research(r, m.get("research")),
    )


def _research(r: Reader, value: object) -> Research:
    default = Research()
    m = r.mapping(
        value if value is not None else {},
        "hooks.research",
        {
            "route",
            "ladder",
            "report_not_found",
            "intent_keywords",
            "search_types",
            "na_marker",
            "lead_check",
            "lead_phrases",
            "search_tools",
        },
    )
    flags: dict[str, bool] = {}
    for key in ("route", "ladder", "report_not_found", "lead_check"):
        flag = m.get(key, getattr(default, key))
        if not isinstance(flag, bool):
            raise r.fail(f"hooks.research.{key}", "expected true or false")
        flags[key] = flag
    keywords = _strings(r, m.get("intent_keywords", list(default.intent_keywords)), "hooks.research.intent_keywords")
    if not keywords or any(not keyword.strip() for keyword in keywords):
        raise r.fail("hooks.research.intent_keywords", "needs at least one non-empty keyword and no empty keywords")
    types = _strings(r, m.get("search_types", list(default.search_types)), "hooks.research.search_types")
    na = r.string(m.get("na_marker", default.na_marker), "hooks.research.na_marker")
    phrases = _strings(r, m.get("lead_phrases", list(default.lead_phrases)), "hooks.research.lead_phrases")
    if not phrases or any(not x.strip() for x in phrases):
        raise r.fail("hooks.research.lead_phrases", "needs at least one non-empty phrase")
    tools = _strings(r, m.get("search_tools", list(default.search_tools)), "hooks.research.search_tools")
    return Research(
        flags["route"],
        flags["ladder"],
        flags["report_not_found"],
        tuple(x.strip().lower() for x in keywords),
        tuple(x.strip().lower() for x in types),
        na.strip().lower(),
        flags["lead_check"],
        tuple(x.strip().lower() for x in phrases),
        tuple(x.strip().lower() for x in tools),
        custom_search_types="search_types" in m,
    )


def _lead_wait(r: Reader, value: object) -> LeadWait:
    default = LeadWait()
    m = r.mapping(
        value if value is not None else {}, "hooks.lead_wait", {"mode", "sleep_threshold_seconds", "exempt_repos"}
    )
    mode = r.choice(m.get("mode", default.mode), "hooks.lead_wait.mode", LEAD_WAIT_MODES)
    seconds = r.integer(
        m.get("sleep_threshold_seconds", default.sleep_threshold_seconds),
        "hooks.lead_wait.sleep_threshold_seconds",
        minimum=1,
    )
    if seconds > MAX_SLEEP_THRESHOLD_SECONDS:
        raise r.fail("hooks.lead_wait.sleep_threshold_seconds", f"expected at most {MAX_SLEEP_THRESHOLD_SECONDS}")
    exemptions: list[LeadWaitExemption] = []
    for i, raw in enumerate(r.seq(m.get("exempt_repos", []), "hooks.lead_wait.exempt_repos")):
        path = f"hooks.lead_wait.exempt_repos[{i}]"
        item = r.mapping(raw, path, {"repo", "reason"})
        repo = r.string(item.get("repo"), f"{path}.repo")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}", repo):
            raise r.fail(f"{path}.repo", "expected owner/name")
        reason = item.get("reason")
        if not isinstance(reason, str) or not real_reason(reason):
            raise r.fail(
                f"{path}.reason",
                f"an exemption needs a stated reason: at least {MIN_REASON_CHARS} characters, "
                f"{MIN_REASON_ALNUM} of them letters or digits",
            )
        exemptions.append(LeadWaitExemption(repo, reason.strip()))
    return LeadWait(mode, seconds, tuple(exemptions))


def _today() -> dt.date:
    return dt.date.today()


def _promotion(r: Reader, value: object) -> Promotion:
    m = r.mapping(value if value is not None else {}, "promotion", set(PROMOTION_BOUNDS))
    out: dict[str, int] = {}
    for key, (low, high) in PROMOTION_BOUNDS.items():
        if key not in m:
            continue
        out[key] = r.integer(m[key], f"promotion.{key}", minimum=low)
        if out[key] > high:
            raise r.fail(f"promotion.{key}", f"expected an integer from {low} to {high}")
    return Promotion(**out)


def _evidence_sources(r: Reader, value: object) -> EvidenceSources:
    m = r.mapping(value if value is not None else {}, "evidence_sources", {"lessons", "outcomes"})
    out: dict[str, str] = {}
    for key in m:
        problem = template_path_problem(m[key])
        if problem:
            raise r.fail(f"evidence_sources.{key}", problem)
        out[key] = m[key]
    return EvidenceSources(**out)


def _repos(r: Reader, value: object, default_data_class: str = "private") -> tuple[RepoSetting, ...]:
    """`repos:` maps owner/name to {stage, gate, data_class, *_paths}. A stage is required; nothing is guessed."""
    if value is None:
        return ()
    if not isinstance(value, dict):
        raise r.fail("repos", f"expected a mapping of owner/name, got {type(value).__name__}")
    out: list[RepoSetting] = []
    seen: set[str] = set()
    for name, raw in value.items():
        if not isinstance(name, str) or not REPO_SLUG.fullmatch(name):
            raise r.fail("repos", "every key must be owner/name")
        path = f"repos.{name}"
        if name.lower() in seen:
            raise r.fail(path, "the repository is listed twice (names match without regard to case)")
        seen.add(name.lower())
        m = r.mapping(
            raw,
            path,
            {"stage", "gate", "gate_app_id", "data_class", "private_paths", "sensitive_paths", "public_paths"},
            {"stage"},
        )
        stage = r.choice(m["stage"], f"{path}.stage", STAGES)
        gate = r.string(m.get("gate", DEFAULT_GATE), f"{path}.gate")
        if gate != gate.strip() or len(gate) > 100 or not gate.isprintable():
            raise r.fail(f"{path}.gate", "expected one printable line of at most 100 characters, no edge spaces")
        app_id = None
        if "gate_app_id" in m:
            app_id = r.integer(m["gate_app_id"], f"{path}.gate_app_id", minimum=1)
        data_class_explicit = "data_class" in m
        data_class = r.choice(m.get("data_class", default_data_class), f"{path}.data_class", DATA_CLASSES)
        paths = dlp_policy.parse_repo_paths(r, m, path, data_class)
        out.append(RepoSetting(name, stage, gate, True, app_id, data_class, data_class_explicit, paths))
    return tuple(out)


def _guard_capture(r: Reader, value: object) -> guardcapture.Config:
    default = guardcapture.Config()
    m = r.mapping(
        value if value is not None else {},
        "guard_capture",
        {"enabled", "max_bytes", "retention_days", "directory"},
    )
    enabled = m.get("enabled", default.enabled)
    if not isinstance(enabled, bool):
        raise r.fail("guard_capture.enabled", "expected true or false")
    max_bytes = r.integer(m.get("max_bytes", default.max_bytes), "guard_capture.max_bytes", minimum=1024)
    if max_bytes > 1024 * 1024 * 1024:
        raise r.fail("guard_capture.max_bytes", "expected at most 1073741824")
    days = r.integer(m.get("retention_days", default.retention_days), "guard_capture.retention_days", minimum=1)
    if days > 365:
        raise r.fail("guard_capture.retention_days", "expected at most 365")
    directory = Path(r.string(m.get("directory", str(default.directory)), "guard_capture.directory"))
    if not directory.is_absolute():
        raise r.fail("guard_capture.directory", "expected an absolute path")
    return guardcapture.Config(enabled, max_bytes, days, directory)


def _migration(r: Reader, value: object, today: dt.date) -> tuple[str, ...]:
    m = r.mapping(value, "profile_migration", {"agents"}, {"agents"})
    listed: list[str] = []
    for i, item in enumerate(r.seq(m["agents"], "profile_migration.agents")):
        name = r.string(item, f"profile_migration.agents[{i}]")
        if name not in MIGRATION_COHORT:
            raise r.fail(f"profile_migration.agents[{i}]", f"{name!r} is not in the migration cohort")
        if name in listed:
            raise r.fail(f"profile_migration.agents[{i}]", f"{name!r} is listed twice")
        listed.append(name)
    if listed and today > MIGRATION_UNTIL:
        raise r.fail("profile_migration", "migration expired: profile these agents or mark them unmeasured")
    return tuple(listed)


def parse_agents(
    data: object, source: str = "agents.yaml", *, base_dir: Path | None = None, today: dt.date | None = None
) -> AgentsFile:
    """Validate a loaded document. With a `base_dir`, profile templates and personas are read from under it."""
    r = Reader(source)
    top = r.mapping(
        data,
        "",
        {
            "version",
            "agents",
            "shapes",
            "thresholds",
            "rules_of_thumb",
            "hooks",
            "profile_migration",
            "promotion",
            "evidence_sources",
            "guard_capture",
            "repos",
            "dlp",
            "router",
        },
        {"version", "agents", "shapes"},
    )
    check_agents_document(top)  # #721: the cyber tier is for security work only
    budget = Budget(r)
    if top["version"] != 1:
        raise r.fail("version", "only version 1 is supported")

    agents: list[Agent] = []
    for agent_id, raw in r.mapping(top["agents"], "agents", set(top["agents"] or {})).items():
        path = f"agents.{agent_id}"
        m = r.mapping(
            raw,
            path,
            {
                "name",
                "kind",
                "role",
                "model",
                "approval_required",
                "limits",
                "strengths",
                "constraints",
                "endpoints",
                "profile",
            },
            {"name", "kind", "role"},
        )
        limits_raw = r.mapping(m.get("limits", {}), f"{path}.limits", set(m.get("limits") or {}))
        approval = m.get("approval_required", False)
        if not isinstance(approval, bool):
            raise r.fail(f"{path}.approval_required", "expected true or false")
        endpoints = _endpoints(r, m.get("endpoints"), f"{path}.endpoints")
        kind = r.choice(m["kind"], f"{path}.kind", KINDS)
        if kind != "codex" and "cyber_argv" in limits_raw:
            raise r.fail(f"{path}.limits.cyber_argv", "only a Codex wrapper agent may declare cyber_argv")
        if kind == "ollama" and not endpoints:
            raise r.fail(f"{path}.endpoints", "an ollama agent needs at least one endpoint")
        if kind != "ollama" and endpoints:
            raise r.fail(f"{path}.endpoints", "only an ollama agent has endpoints")
        agents.append(
            Agent(
                str(agent_id),
                r.string(m["name"], f"{path}.name"),
                kind,
                r.string(m["role"], f"{path}.role"),
                r.string(m.get("model", ""), f"{path}.model", empty=True),
                approval,
                tuple((str(k), v if k == "cyber_argv" else str(v)) for k, v in limits_raw.items()),
                _strings(r, m.get("strengths"), f"{path}.strengths"),
                _strings(r, m.get("constraints"), f"{path}.constraints"),
                endpoints,
                parse_profile(r, m["profile"], f"{path}.profile", kind=kind, base_dir=base_dir, budget=budget)
                if "profile" in m
                else None,
            )
        )
    known = {a.id for a in agents}
    migrating: tuple[str, ...] = ()
    if "profile_migration" in top:
        migrating = _migration(r, top["profile_migration"], today or _today())
    # unconditional: dropping every profile and the migration list does not switch the rule off
    for a in agents:
        if a.profile is None and a.kind != "human" and a.id not in migrating:
            where = (
                "needs a profile, or a place in profile_migration.agents"
                if a.id in MIGRATION_COHORT
                else f"needs a profile; only {', '.join(MIGRATION_COHORT)} may be unprofiled"
            )
            raise r.fail(f"agents.{a.id}", where)

    def agent_ids(value: object, path: str) -> tuple[str, ...]:
        ids = _strings(r, value, path)
        for i, x in enumerate(ids):
            if x not in known:
                raise r.fail(f"{path}[{i}]", f"{x!r} is not an agent in agents (agents: {', '.join(sorted(known))})")
        return ids

    warnings: list[str] = []
    shapes: list[Shape] = []
    for name, raw in r.mapping(top["shapes"], "shapes", set(top["shapes"] or {})).items():
        path = f"shapes.{name}"
        m = r.mapping(
            raw, path, {"description", "prefer", "fallback", "reviewer", "note", "local"}, {"description", "prefer"}
        )
        prefer = agent_ids(m["prefer"], f"{path}.prefer")
        if not prefer:
            raise r.fail(f"{path}.prefer", "needs at least one agent")
        fallback = agent_ids(m.get("fallback"), f"{path}.fallback")
        local = r.mapping(m.get("local", {}), f"{path}.local", {"role", "model"})
        local_role = r.choice(local.get("role", "general"), f"{path}.local.role", ROLES) if m.get("local") else ""
        local_agent = next((a for a in agents if a.kind == "ollama" and a.id in prefer + fallback), None)
        if local_role and local_agent is None:
            raise r.fail(f"{path}.local", "names a local endpoint role, but no ollama agent is in prefer or fallback")
        local_model = r.string(local.get("model", ""), f"{path}.local.model", empty=True)
        if local_agent and local_model:
            hosts = [e for e in local_agent.endpoints if local_role in e.roles]
            if not any(local_model in e.models for e in hosts):
                warnings.append(
                    f"{path}.local.model: {local_model!r} is not an allowed model of any {local_role} endpoint; "
                    "falling back to the endpoint's first allowed model"
                )
                local_model = ""
        reviewers = agent_ids(m.get("reviewer"), f"{path}.reviewer")
        shapes.append(
            Shape(
                str(name),
                r.string(m["description"], f"{path}.description"),
                prefer,
                fallback,
                reviewers,
                r.string(m.get("note", ""), f"{path}.note", empty=True),
                local_role,
                local_model,
            )
        )

    thresholds: list[Threshold] = []
    for i, raw in enumerate(r.seq(top.get("thresholds", []), "thresholds")):
        path = f"thresholds[{i}]"
        m = r.mapping(raw, path, {"agent", "meter", "above", "then"}, {"agent", "meter", "above", "then"})
        above = m["above"]
        if isinstance(above, bool) or not isinstance(above, int | float) or not 0 <= above <= 100:
            raise r.fail(f"{path}.above", "expected a percentage from 0 to 100")
        thresholds.append(
            Threshold(
                agent_ids([m["agent"]], f"{path}.agent")[0],
                r.choice(m["meter"], f"{path}.meter", METERS),
                float(above),
                agent_ids([m["then"]], f"{path}.then")[0],
            )
        )
    # recommend() can also select the then target of a threshold that trips, and that target's own then, so every
    # agent reachable from prefer and fallback through thresholds needs a distinct reviewer (any meter may trip)
    then_of: dict[str, list[str]] = {}
    for t in thresholds:
        then_of.setdefault(t.agent, []).append(t.then)
    for shape in shapes:
        if not shape.reviewer:
            continue
        reachable = list(dict.fromkeys(shape.prefer + shape.fallback))
        for author in reachable:  # the list grows while it is walked, so chains are followed
            reachable.extend(x for x in then_of.get(author, ()) if x not in reachable)
        for author in reachable:
            if not any(reviewer != author for reviewer in shape.reviewer):
                raise r.fail(f"shapes.{shape.name}.reviewer", f"{author} has no distinct reviewer")
    check_profiles(r, tuple(agents), tuple(shapes), warnings)
    known_ollama_endpoints = frozenset(ep.id for a in agents if a.kind == "ollama" for ep in a.endpoints)
    dlp = dlp_policy.parse_dlp(r, top.get("dlp"), known_ollama_endpoints=known_ollama_endpoints)
    return AgentsFile(
        tuple(agents),
        tuple(shapes),
        tuple(thresholds),
        _strings(r, top.get("rules_of_thumb"), "rules_of_thumb"),
        tuple(warnings),
        _hooks(r, top.get("hooks")),
        _promotion(r, top.get("promotion")),
        migrating,
        _evidence_sources(r, top.get("evidence_sources")),
        _guard_capture(r, top.get("guard_capture")),
        _repos(r, top.get("repos"), dlp.default_data_class),
        dlp,
        router.parse_settings(r, top.get("router", {})),
    )


def load_agents(path: str | Path) -> AgentsFile:
    """Load one agents file. A repository checkout goes through here: its files belong to the runner, so no ownership
    check is meaningful and the control is review (spec 7.2, rule 1). Local private files use `load_agents_merged`."""
    p = Path(path)
    return parse_agents(_read_yaml(p), str(p), base_dir=p.parent)


def merge(base: Any, over: Any) -> Any:
    """Mappings merge key by key; anything else (a list, a string) in `over` replaces the base value."""
    if isinstance(base, dict) and isinstance(over, dict):
        return {**base, **{k: merge(base[k], v) if k in base else v for k, v in over.items()}}
    return over


LOCAL_FORBIDDEN = "the local override may not carry profile, profile_migration, promotion or evidence_sources"


def _carries_profile(data: Any) -> bool:
    if not isinstance(data, dict):
        return False
    agents = data.get("agents")
    return (
        "profile_migration" in data
        or "evidence_sources" in data
        or (isinstance(agents, dict) and any(isinstance(a, dict) and "profile" in a for a in agents.values()))
    )


def load_agents_merged(path: str | Path, local: str | Path | None, *, trusted: bool = True) -> AgentsFile:
    """agents.yaml with an optional local file merged over it: where real endpoints live, git-ignored.

    This is the path for a person's private files (route, hooks, usage, local run). Every file read here, the base and
    the override, must pass `trusted_regular_file` (spec 7.2, rule 2), whatever it carries. A profile never
    comes from the local override: it would change what is rendered without a reviewed diff. `trusted=False` is for a
    repository checkout read through this function (a test of the shipped file), where review is the control.
    """
    return load_with_base(path, local, trusted=trusted)[0]


def load_with_base(
    path: str | Path,
    local: str | Path | None,
    *,
    trusted: bool = True,
    candidate: tuple[Path, bytes] | None = None,
) -> tuple[AgentsFile, Any]:
    """The merged document, and the base file's own data (never the merge) for `config:` evidence pointers."""
    base = Path(path)
    base_data = _read_yaml(
        base, trusted=trusted, raw_override=candidate[1] if candidate and candidate[0] == base else None
    )
    data = base_data
    source = str(base)
    # a trusted overlay that is there in any form (a dangling link too) is read, and refused if it fails the checks
    if local is not None and (
        (candidate is not None and candidate[0] == Path(local))
        or (os.path.lexists(local) if trusted else Path(local).exists())
    ):
        over = _read_yaml(
            Path(local),
            trusted=trusted,
            local=True,
            raw_override=candidate[1] if candidate and candidate[0] == Path(local) else None,
        )
        if isinstance(over, dict) and ("promotion" in over or _carries_profile(over)):
            raise ConfigError(f"{Path(local).name}: {LOCAL_FORBIDDEN}")
        data = merge(base_data, over)
        source = f"{base} (merged with {Path(local).name})"
    return parse_agents(data, source, base_dir=base.parent), base_data


def approval_method_source(path: Path, local: Path) -> Path | None:
    """Identify the winning explicit method using the same trusted YAML reader as the merge."""
    for candidate, is_local in ((local, True), (path, False)):
        if not os.path.lexists(candidate):
            continue
        data = _read_yaml(candidate, trusted=True, local=is_local)
        hooks = data.get("hooks") if isinstance(data, dict) else None
        if isinstance(hooks, dict) and "approval_method" in hooks:
            return candidate
    return None


def _read_yaml(p: Path, *, trusted: bool = False, local: bool = False, raw_override: bytes | None = None) -> Any:
    try:
        from safo.guardlog import bounded_read

        if raw_override is not None:
            raw = raw_override
            if len(raw) > 1_048_576:
                raise ConfigError("agents file exceeds maximum size")
        elif trusted:
            # one checked open (no link, regular file, ours, not group- or world-writable, size cap); the bytes parsed
            # are the bytes of that descriptor, and nothing looks at the path again
            try:
                raw = read_trusted_regular_file(p, 1_048_576)
            except TooLargeError:
                raise ConfigError("agents file exceeds maximum size") from None
            except ConfigError as exc:
                label = "agents local file" if local else "agents file"
                raise ConfigError(f"{label}: {exc}") from exc
        else:
            try:
                raw = bounded_read(p)
            except ValueError:
                raise ConfigError("agents file exceeds maximum size or is not regular") from None
            if len(raw) > 1_048_576:
                raise ConfigError("agents file exceeds maximum size")
        text = raw.decode("utf-8")
        # Inspect events before construction so alias and merge refusals have distinct diagnostics.
        for event in yaml.parse(text):
            if isinstance(event, yaml.events.AliasEvent):
                raise ConfigError("agents file: aliases are not allowed")
            if isinstance(event, yaml.events.ScalarEvent) and event.value == "<<":
                raise ConfigError("agents file: merge keys (<<) are not allowed")
        data = _safe_load(text, "agents file")
        return data
    except yaml.YAMLError:
        raise ConfigError("agents file: not valid YAML") from None
    except (OSError, UnicodeError, ValueError):
        raise ConfigError("cannot read the agents file") from None
