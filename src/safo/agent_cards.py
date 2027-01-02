# SPDX-License-Identifier: Apache-2.0
"""Typed Capability Manifests ("Agent Cards") with default-deny enforcement.

Loads agent capability manifests through SAFO's trusted file reader and strict YAML loader,
rejecting symlinks, FIFOs, duplicate keys, anchors, aliases, merge keys, unknown fields,
and bool-as-int values. Capability checks fail closed on every axis including the
data-class hierarchy (public < internal < private < sensitive).
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safo.errors import ConfigError
from safo.schema import LOGIN, REPO_NAME, Reader, _safe_load, clip, show
from safo.trust import read_trusted_regular_file

AGENT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,63}$")

VALID_ROLES: tuple[str, ...] = ("lead", "implementer", "reviewer", "research", "security", "watcher")
VALID_DATA_CLASSES: tuple[str, ...] = ("public", "internal", "private", "sensitive")
DATA_CLASS_RANK: Mapping[str, int] = {name: idx for idx, name in enumerate(VALID_DATA_CLASSES)}
VALID_MODALITIES: tuple[str, ...] = ("text", "code", "image", "audio", "document")
VALID_AUTH_SCHEMES: tuple[str, ...] = ("none", "fido2_lease", "short_lived_token", "egress_uds")

MAX_CARDS_FILE_BYTES = 256 * 1024  # 256 KiB
MAX_CARDS = 128
MAX_CARD_LIST_ITEMS = 128

_TOP_ALLOWED = frozenset({"version", "cards"})
_TOP_REQUIRED = frozenset({"version", "cards"})
_CARD_ALLOWED = frozenset(
    {
        "agent_id",
        "role",
        "allowed_tools",
        "allowed_repos",
        "max_data_class",
        "modalities",
        "auth_schemes",
        "supports_async_suspend",
    }
)
_CARD_REQUIRED = frozenset(
    {
        "agent_id",
        "role",
        "allowed_tools",
        "max_data_class",
        "modalities",
        "auth_schemes",
    }
)


def _valid_repo_target(repo: str) -> bool:
    """Validate an exact `owner/repo` target (never a wildcard or dot segment)."""
    if not isinstance(repo, str) or "/" not in repo:
        return False
    owner, sep, name = repo.partition("/")
    if not sep or "/" in name or name in (".", ".."):
        return False
    return bool(LOGIN.fullmatch(owner) and REPO_NAME.fullmatch(name))


def _valid_repo_pattern(pattern: str) -> bool:
    """Validate an `owner/repo` or `owner/*` allowlist pattern (never `*/*` or dot segment)."""
    if not isinstance(pattern, str) or "/" not in pattern:
        return False
    owner, sep, name = pattern.partition("/")
    if not sep or "/" in name or not LOGIN.fullmatch(owner) or name in (".", ".."):
        return False
    if name == "*":
        return True
    return bool(REPO_NAME.fullmatch(name))


def _repo_matches_pattern(repo: str, pattern: str) -> bool:
    """Case-insensitive match of a validated `owner/repo` against an `owner/repo` or `owner/*` pattern."""
    repo_owner, _, repo_name = repo.partition("/")
    pat_owner, _, pat_name = pattern.partition("/")
    if repo_owner.lower() != pat_owner.lower():
        return False
    if pat_name == "*":
        return True
    return repo_name.lower() == pat_name.lower()


@dataclass(frozen=True)
class AgentCard:
    """Immutable typed capability manifest for a single agent."""

    agent_id: str
    role: str
    allowed_tools: frozenset[str]
    max_data_class: str
    modalities: frozenset[str]
    auth_schemes: frozenset[str]
    allowed_repos: frozenset[str] = frozenset()
    supports_async_suspend: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.agent_id, str) or not AGENT_ID_RE.fullmatch(self.agent_id):
            raise ConfigError(f"agent_id: {show(self.agent_id)} must match ^[a-z0-9][a-z0-9._-]{{0,63}}$")
        if not isinstance(self.role, str) or self.role not in VALID_ROLES:
            raise ConfigError(f"role: {show(self.role)} is not one of {', '.join(VALID_ROLES)}")
        if not isinstance(self.allowed_tools, frozenset):
            raise ConfigError("allowed_tools: expected a frozenset of tool names")
        for tool in self.allowed_tools:
            if not isinstance(tool, str) or not TOOL_NAME_RE.fullmatch(tool):
                raise ConfigError(f"allowed_tools: invalid tool name {show(tool)}")
        if not isinstance(self.allowed_repos, frozenset):
            raise ConfigError("allowed_repos: expected a frozenset of owner/repo patterns")
        for pattern in self.allowed_repos:
            if not _valid_repo_pattern(pattern):
                raise ConfigError(f"allowed_repos: invalid owner/repo pattern {show(pattern)}")
        if not isinstance(self.max_data_class, str) or self.max_data_class not in VALID_DATA_CLASSES:
            raise ConfigError(
                f"max_data_class: {show(self.max_data_class)} is not one of {', '.join(VALID_DATA_CLASSES)}"
            )
        if not isinstance(self.modalities, frozenset) or not self.modalities:
            raise ConfigError("modalities: expected a non-empty frozenset")
        for mod in self.modalities:
            if not isinstance(mod, str) or mod not in VALID_MODALITIES:
                raise ConfigError(f"modalities: {show(mod)} is not one of {', '.join(VALID_MODALITIES)}")
        if not isinstance(self.auth_schemes, frozenset) or not self.auth_schemes:
            raise ConfigError("auth_schemes: expected a non-empty frozenset")
        for scheme in self.auth_schemes:
            if not isinstance(scheme, str) or scheme not in VALID_AUTH_SCHEMES:
                raise ConfigError(f"auth_schemes: {show(scheme)} is not one of {', '.join(VALID_AUTH_SCHEMES)}")
        if not isinstance(self.supports_async_suspend, bool):
            raise ConfigError("supports_async_suspend: expected a boolean")


@dataclass(frozen=True)
class AgentCardRegistry:
    """Immutable registry of validated agent capability manifests."""

    cards: tuple[AgentCard, ...] = ()

    def __post_init__(self) -> None:
        if isinstance(self.cards, (str, bytes)):
            raise ConfigError("cards: expected a sequence of AgentCard")
        try:
            cards_tuple = tuple(self.cards)
        except TypeError:
            raise ConfigError("cards: expected a sequence of AgentCard") from None
        object.__setattr__(self, "cards", cards_tuple)
        seen: set[str] = set()
        for card in self.cards:
            if not isinstance(card, AgentCard):
                raise ConfigError("cards: every entry must be an AgentCard")
            if card.agent_id in seen:
                raise ConfigError(f"cards: duplicate agent_id {show(card.agent_id)}")
            seen.add(card.agent_id)

    def get(self, agent_id: str) -> AgentCard | None:
        """Return the card for `agent_id`, or None if absent."""
        for card in self.cards:
            if card.agent_id == agent_id:
                return card
        return None

    def require(self, agent_id: str) -> AgentCard:
        """Return the card for `agent_id` or raise ConfigError."""
        card = self.get(agent_id)
        if card is None:
            raise ConfigError(f"unknown agent_id {show(agent_id)}")
        return card

    def agent_ids(self) -> frozenset[str]:
        """Return all registered agent IDs."""
        return frozenset(card.agent_id for card in self.cards)

    def __len__(self) -> int:
        return len(self.cards)

    def __contains__(self, agent_id: object) -> bool:
        return isinstance(agent_id, str) and self.get(agent_id) is not None

    def __iter__(self) -> Iterator[AgentCard]:
        return iter(self.cards)


@dataclass(frozen=True)
class CapabilityDecision:
    """Result of a mechanical capability check."""

    allowed: bool
    reason: str


def _parse_string_set(
    reader: Reader,
    raw: object,
    path: str,
    *,
    allow_empty: bool = False,
    choices: tuple[str, ...] | None = None,
) -> frozenset[str]:
    items = reader.seq(raw, path)
    if len(items) > MAX_CARD_LIST_ITEMS:
        raise reader.fail(path, f"at most {MAX_CARD_LIST_ITEMS} entries")
    if not allow_empty and not items:
        raise reader.fail(path, "expected at least one entry")
    result: set[str] = set()
    for idx, item in enumerate(items):
        entry_path = f"{path}[{idx}]"
        if choices is not None:
            val = reader.choice_bounded(item, entry_path, choices)
        else:
            val = reader.string(item, entry_path)
        if val in result:
            raise reader.fail(entry_path, f"duplicate entry {show(val)}")
        result.add(val)
    return frozenset(result)


def _parse_card(reader: Reader, raw: object, path: str) -> AgentCard:
    mapping = reader.mapping(raw, path, set(_CARD_ALLOWED), set(_CARD_REQUIRED), bounded=True)

    agent_id = reader.string(mapping["agent_id"], f"{path}.agent_id")
    if not AGENT_ID_RE.fullmatch(agent_id):
        raise reader.fail(f"{path}.agent_id", f"{show(agent_id)} must match ^[a-z0-9][a-z0-9._-]{{0,63}}$")

    role = reader.choice_bounded(mapping["role"], f"{path}.role", VALID_ROLES)

    allowed_tools = _parse_string_set(reader, mapping["allowed_tools"], f"{path}.allowed_tools", allow_empty=True)
    for tool in allowed_tools:
        if not TOOL_NAME_RE.fullmatch(tool):
            raise reader.fail(f"{path}.allowed_tools", f"invalid tool name {show(tool)}")

    if "allowed_repos" in mapping:
        allowed_repos = _parse_string_set(reader, mapping["allowed_repos"], f"{path}.allowed_repos", allow_empty=True)
        for pattern in allowed_repos:
            if not _valid_repo_pattern(pattern):
                raise reader.fail(f"{path}.allowed_repos", f"invalid owner/repo pattern {show(pattern)}")
    else:
        allowed_repos = frozenset()

    max_data_class = reader.choice_bounded(mapping["max_data_class"], f"{path}.max_data_class", VALID_DATA_CLASSES)
    modalities = _parse_string_set(reader, mapping["modalities"], f"{path}.modalities", choices=VALID_MODALITIES)
    auth_schemes = _parse_string_set(
        reader, mapping["auth_schemes"], f"{path}.auth_schemes", choices=VALID_AUTH_SCHEMES
    )

    supports_async_suspend = mapping.get("supports_async_suspend", False)
    if not isinstance(supports_async_suspend, bool):
        raise reader.fail(f"{path}.supports_async_suspend", "expected true or false")

    return AgentCard(
        agent_id=agent_id,
        role=role,
        allowed_tools=allowed_tools,
        allowed_repos=allowed_repos,
        max_data_class=max_data_class,
        modalities=modalities,
        auth_schemes=auth_schemes,
        supports_async_suspend=supports_async_suspend,
    )


def parse_agent_cards(data: object, source: str = "agent-cards.yaml") -> AgentCardRegistry:
    """Validate a parsed YAML/JSON document into an `AgentCardRegistry`."""
    reader = Reader(source)
    top = reader.mapping(data, "", set(_TOP_ALLOWED), set(_TOP_REQUIRED), bounded=True)

    version_val = top["version"]
    if isinstance(version_val, bool) or not isinstance(version_val, int) or version_val != 1:
        raise reader.fail("version", "only version 1 is supported")

    raw_cards = reader.seq(top["cards"], "cards")
    if len(raw_cards) > MAX_CARDS:
        raise reader.fail("cards", f"at most {MAX_CARDS} agent cards")

    cards: list[AgentCard] = []
    seen_ids: set[str] = set()
    for idx, raw_card in enumerate(raw_cards):
        card = _parse_card(reader, raw_card, f"cards[{idx}]")
        if card.agent_id in seen_ids:
            raise reader.fail(f"cards[{idx}].agent_id", f"duplicate agent_id {clip(card.agent_id)}")
        seen_ids.add(card.agent_id)
        cards.append(card)
    return AgentCardRegistry(tuple(cards))


def load_agent_cards(path: Path, *, limit: int = MAX_CARDS_FILE_BYTES) -> AgentCardRegistry:
    """Load and validate an agent-cards manifest from a trusted regular file."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_CARDS_FILE_BYTES:
        raise ConfigError(f"limit must be an integer between 1 and {MAX_CARDS_FILE_BYTES}")
    raw_bytes = read_trusted_regular_file(path, limit)
    source = path.name or "agent-cards.yaml"
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise ConfigError(f"{source}: file is not valid UTF-8") from None
    parsed: Any = _safe_load(text, source=source)
    return parse_agent_cards(parsed, source=source)


def check_card_capability(
    card: AgentCard,
    *,
    tool: str,
    repo: str,
    data_class: str,
    modality: str,
    auth_scheme: str = "none",
) -> CapabilityDecision:
    """Default-deny mechanical capability check against an `AgentCard`."""
    if not isinstance(card, AgentCard):
        return CapabilityDecision(False, "denied: invalid agent card")

    if not isinstance(tool, str) or not TOOL_NAME_RE.fullmatch(tool):
        return CapabilityDecision(False, f"denied: invalid tool {show(tool)}")
    if tool not in card.allowed_tools:
        return CapabilityDecision(False, f"denied: tool {show(tool)} not in allowed_tools")

    if not _valid_repo_target(repo):
        return CapabilityDecision(False, f"denied: invalid repo {show(repo)}")
    if not card.allowed_repos or not any(_repo_matches_pattern(repo, pat) for pat in card.allowed_repos):
        return CapabilityDecision(False, f"denied: repo {show(repo)} not in allowed_repos")

    if not isinstance(data_class, str) or data_class not in DATA_CLASS_RANK:
        return CapabilityDecision(False, f"denied: unknown data_class {show(data_class)}")
    if DATA_CLASS_RANK[data_class] > DATA_CLASS_RANK[card.max_data_class]:
        return CapabilityDecision(
            False,
            f"denied: data_class {show(data_class)} exceeds max_data_class {show(card.max_data_class)}",
        )

    if not isinstance(modality, str) or modality not in VALID_MODALITIES:
        return CapabilityDecision(False, f"denied: unknown modality {show(modality)}")
    if modality not in card.modalities:
        return CapabilityDecision(False, f"denied: modality {show(modality)} not in card modalities")

    if not isinstance(auth_scheme, str) or auth_scheme not in VALID_AUTH_SCHEMES:
        return CapabilityDecision(False, f"denied: unknown auth_scheme {show(auth_scheme)}")
    if auth_scheme not in card.auth_schemes:
        return CapabilityDecision(False, f"denied: auth_scheme {show(auth_scheme)} not in card auth_schemes")

    return CapabilityDecision(True, "allowed")
