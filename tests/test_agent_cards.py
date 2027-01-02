# SPDX-License-Identifier: Apache-2.0
"""Tests for typed capability manifests (Agent Cards) and default-deny enforcement."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any

import pytest

from safo.agent_cards import (
    DATA_CLASS_RANK,
    VALID_AUTH_SCHEMES,
    VALID_DATA_CLASSES,
    VALID_MODALITIES,
    VALID_ROLES,
    AgentCard,
    AgentCardRegistry,
    check_card_capability,
    load_agent_cards,
    parse_agent_cards,
)
from safo.errors import ConfigError

_OWNER_DIR = stat.S_IRWXU
_OWNER_FILE = stat.S_IRUSR | stat.S_IWUSR
_WORLD_WRITABLE_FILE = stat.S_IRUSR | stat.S_IWUSR | stat.S_IWOTH


def _trusted_yaml(tmp_path: Path, name: str, content: str) -> Path:
    parent = tmp_path / "cards"
    parent.mkdir(mode=_OWNER_DIR, exist_ok=True)
    parent.chmod(_OWNER_DIR)
    target = parent / name
    target.write_text(content, encoding="utf-8")
    target.chmod(_OWNER_FILE)
    return target


def _valid_yaml() -> str:
    return (
        "version: 1\n"
        "cards:\n"
        "  - agent_id: impl-public\n"
        "    role: implementer\n"
        "    allowed_tools:\n"
        "      - read_file\n"
        "      - edit_file\n"
        "    allowed_repos:\n"
        "      - ChiefGyk3D/scrum-around-and-find-out\n"
        "    max_data_class: public\n"
        "    modalities:\n"
        "      - text\n"
        "      - code\n"
        "    auth_schemes:\n"
        "      - short_lived_token\n"
        "    supports_async_suspend: true\n"
        "  - agent_id: sec-reviewer\n"
        "    role: security\n"
        "    allowed_tools:\n"
        "      - read_file\n"
        "    allowed_repos:\n"
        "      - ChiefGyk3D/*\n"
        "    max_data_class: sensitive\n"
        "    modalities:\n"
        "      - text\n"
        "      - code\n"
        "      - document\n"
        "    auth_schemes:\n"
        "      - fido2_lease\n"
        "      - egress_uds\n"
    )


def test_load_agent_cards_valid_manifest(tmp_path: Path) -> None:
    path = _trusted_yaml(tmp_path, "cards.yaml", _valid_yaml())
    registry = load_agent_cards(path)

    assert len(registry) == 2
    assert "impl-public" in registry
    assert "missing-agent" not in registry
    assert registry.agent_ids() == frozenset({"impl-public", "sec-reviewer"})

    impl = registry.require("impl-public")
    assert impl.role == "implementer"
    assert impl.allowed_tools == frozenset({"read_file", "edit_file"})
    assert impl.allowed_repos == frozenset({"ChiefGyk3D/scrum-around-and-find-out"})
    assert impl.max_data_class == "public"
    assert impl.modalities == frozenset({"text", "code"})
    assert impl.auth_schemes == frozenset({"short_lived_token"})
    assert impl.supports_async_suspend is True

    sec = registry.require("sec-reviewer")
    assert sec.supports_async_suspend is False
    assert sec.max_data_class == "sensitive"


def test_data_class_hierarchy_fails_closed(tmp_path: Path) -> None:
    path = _trusted_yaml(tmp_path, "cards.yaml", _valid_yaml())
    registry = load_agent_cards(path)
    public_card = registry.require("impl-public")

    assert DATA_CLASS_RANK["public"] < DATA_CLASS_RANK["internal"]
    assert DATA_CLASS_RANK["internal"] < DATA_CLASS_RANK["private"]
    assert DATA_CLASS_RANK["private"] < DATA_CLASS_RANK["sensitive"]

    allow_pub = check_card_capability(
        public_card,
        tool="read_file",
        repo="ChiefGyk3D/scrum-around-and-find-out",
        data_class="public",
        modality="code",
        auth_scheme="short_lived_token",
    )
    assert allow_pub.allowed is True
    assert allow_pub.reason == "allowed"

    # Revert-proof: omitting auth_scheme defaults to "none" and MUST fail closed for token-only cards.
    no_scheme = check_card_capability(
        public_card,
        tool="read_file",
        repo="ChiefGyk3D/scrum-around-and-find-out",
        data_class="public",
        modality="code",
    )
    assert no_scheme.allowed is False
    assert "auth_scheme" in no_scheme.reason

    # Revert-proof: a public card MUST deny internal, private, sensitive, and unknown data classes.
    for denied_class in ("internal", "private", "sensitive", "secret", ""):
        decision = check_card_capability(
            public_card,
            tool="read_file",
            repo="ChiefGyk3D/scrum-around-and-find-out",
            data_class=denied_class,
            modality="code",
            auth_scheme="short_lived_token",
        )
        assert decision.allowed is False, f"expected deny for data_class={denied_class!r}"
        assert decision.reason.startswith("denied:")


def test_check_card_capability_default_deny_all_axes() -> None:
    card = AgentCard(
        agent_id="worker-1",
        role="implementer",
        allowed_tools=frozenset({"read_file"}),
        allowed_repos=frozenset({"ChiefGyk3D/scrum-around-and-find-out"}),
        max_data_class="internal",
        modalities=frozenset({"text", "code"}),
        auth_schemes=frozenset({"short_lived_token"}),
    )

    # Exact allow (case-insensitive repo match).
    ok = check_card_capability(
        card,
        tool="read_file",
        repo="chiefgyk3d/scrum-around-and-find-out",
        data_class="internal",
        modality="text",
        auth_scheme="short_lived_token",
    )
    assert ok.allowed is True

    # Denied tool.
    assert not check_card_capability(
        card,
        tool="run_command",
        repo="ChiefGyk3D/scrum-around-and-find-out",
        data_class="public",
        modality="text",
    ).allowed

    # Denied repo (different repo, wildcard target, traversal).
    for bad_repo in ("ChiefGyk3D/other-repo", "ChiefGyk3D/*", "../etc/passwd", ""):
        assert not check_card_capability(
            card,
            tool="read_file",
            repo=bad_repo,
            data_class="public",
            modality="text",
        ).allowed

    # Denied modality.
    assert not check_card_capability(
        card,
        tool="read_file",
        repo="ChiefGyk3D/scrum-around-and-find-out",
        data_class="public",
        modality="audio",
    ).allowed

    # Denied auth_scheme.
    assert not check_card_capability(
        card,
        tool="read_file",
        repo="ChiefGyk3D/scrum-around-and-find-out",
        data_class="public",
        modality="text",
        auth_scheme="fido2_lease",
    ).allowed


def test_default_empty_allowed_repos_fails_closed(tmp_path: Path) -> None:
    content = (
        "version: 1\n"
        "cards:\n"
        "  - agent_id: no-repo-agent\n"
        "    role: research\n"
        "    allowed_tools: [read_file]\n"
        "    max_data_class: public\n"
        "    modalities: [text]\n"
        "    auth_schemes: [none]\n"
    )
    path = _trusted_yaml(tmp_path, "empty-repos.yaml", content)
    registry = load_agent_cards(path)
    card = registry.require("no-repo-agent")
    assert card.allowed_repos == frozenset()

    # Revert-proof: omitted allowed_repos must fail closed for every repo.
    decision = check_card_capability(
        card,
        tool="read_file",
        repo="ChiefGyk3D/scrum-around-and-find-out",
        data_class="public",
        modality="text",
    )
    assert decision.allowed is False
    assert "allowed_repos" in decision.reason


def test_owner_wildcard_repo_pattern_matches_only_same_owner(tmp_path: Path) -> None:
    path = _trusted_yaml(tmp_path, "cards.yaml", _valid_yaml())
    sec = load_agent_cards(path).require("sec-reviewer")

    assert check_card_capability(
        sec,
        tool="read_file",
        repo="ChiefGyk3D/any-repo",
        data_class="sensitive",
        modality="document",
        auth_scheme="fido2_lease",
    ).allowed

    assert not check_card_capability(
        sec,
        tool="read_file",
        repo="OtherOwner/any-repo",
        data_class="public",
        modality="text",
    ).allowed


@pytest.mark.parametrize(
    "bad_yaml,match",
    [
        ("version: true\ncards: []\n", "version"),
        ("version: 2\ncards: []\n", "version"),
        ("version: 1\ncards: []\nextra_key: 1\n", "unknown key"),
        (
            "version: 1\ncards:\n  - agent_id: BadUpper\n    role: lead\n"
            "    allowed_tools: []\n    max_data_class: public\n"
            "    modalities: [text]\n    auth_schemes: [none]\n",
            "agent_id",
        ),
        (
            "version: 1\ncards:\n  - agent_id: a1\n    role: admin\n"
            "    allowed_tools: []\n    max_data_class: public\n"
            "    modalities: [text]\n    auth_schemes: [none]\n",
            "role",
        ),
        (
            "version: 1\ncards:\n  - agent_id: a1\n    role: lead\n"
            "    allowed_tools: []\n    allowed_repos: ['*/*']\n"
            "    max_data_class: public\n    modalities: [text]\n    auth_schemes: [none]\n",
            "allowed_repos",
        ),
        (
            "version: 1\ncards:\n  - agent_id: a1\n    role: lead\n"
            "    allowed_tools: []\n    max_data_class: public\n"
            "    modalities: [text]\n    auth_schemes: [none]\n"
            "    supports_async_suspend: 1\n",
            "supports_async_suspend",
        ),
        (
            "version: 1\ncards:\n  - agent_id: a1\n    role: lead\n"
            "    allowed_tools: []\n    max_data_class: public\n"
            "    modalities: [text]\n    auth_schemes: [none]\n"
            "    unknown_field: nope\n",
            "unknown key",
        ),
        (
            "version: 1\nversion: 1\ncards: []\n",
            "duplicate key",
        ),
        (
            "version: 1\ncards:\n  - &base\n    agent_id: a1\n    role: lead\n"
            "    allowed_tools: []\n    max_data_class: public\n"
            "    modalities: [text]\n    auth_schemes: [none]\n",
            "anchors are not allowed",
        ),
        (
            "version: 1\ncards:\n  - agent_id: a1\n    role: lead\n"
            "    allowed_tools: []\n    max_data_class: public\n"
            "    modalities: [text]\n    auth_schemes: [none]\n"
            "    <<: {}\n",
            "not valid YAML|merge keys",
        ),
        (
            "version: 1\ncards:\n  - agent_id: a1\n    role: lead\n"
            "    allowed_tools: []\n    max_data_class: public\n"
            "    modalities: [text]\n    auth_schemes: [none]\n"
            "    '<<': {}\n",
            "merge keys",
        ),
        (
            "version: 1\n123: bad\ncards: []\n",
            "mapping key must be a string",
        ),
    ],
)
def test_load_agent_cards_rejects_hostile_yaml(tmp_path: Path, bad_yaml: str, match: str) -> None:
    path = _trusted_yaml(tmp_path, "bad.yaml", bad_yaml)
    with pytest.raises(ConfigError, match=match):
        load_agent_cards(path)


def test_load_agent_cards_rejects_symlink_fifo_and_world_writable(tmp_path: Path) -> None:
    real = _trusted_yaml(tmp_path, "real.yaml", _valid_yaml())
    link = real.parent / "link.yaml"
    link.symlink_to(real)
    with pytest.raises(ConfigError, match="symbolic link"):
        load_agent_cards(link)

    fifo = real.parent / "cards.fifo"
    os.mkfifo(fifo, _OWNER_FILE)
    with pytest.raises(ConfigError, match="regular file"):
        load_agent_cards(fifo)

    real.chmod(_WORLD_WRITABLE_FILE)
    with pytest.raises(ConfigError, match="writable"):
        load_agent_cards(real)


def test_duplicate_agent_ids_rejected() -> None:
    raw: dict[str, Any] = {
        "version": 1,
        "cards": [
            {
                "agent_id": "dup-worker",
                "role": "implementer",
                "allowed_tools": ["read_file"],
                "max_data_class": "public",
                "modalities": ["text"],
                "auth_schemes": ["none"],
            },
            {
                "agent_id": "dup-worker",
                "role": "reviewer",
                "allowed_tools": ["read_file"],
                "max_data_class": "public",
                "modalities": ["text"],
                "auth_schemes": ["none"],
            },
        ],
    }
    with pytest.raises(ConfigError, match="duplicate agent_id"):
        parse_agent_cards(raw)


def test_direct_dataclass_validation_and_registry_constants() -> None:
    assert set(VALID_ROLES) == {"lead", "implementer", "reviewer", "research", "security", "watcher"}
    assert VALID_DATA_CLASSES == ("public", "internal", "private", "sensitive")
    assert set(VALID_MODALITIES) == {"text", "code", "image", "audio", "document"}
    assert set(VALID_AUTH_SCHEMES) == {"none", "fido2_lease", "short_lived_token", "egress_uds"}

    card = AgentCard(
        agent_id="lead-1",
        role="lead",
        allowed_tools=frozenset({"read_file"}),
        max_data_class="private",
        modalities=frozenset({"text"}),
        auth_schemes=frozenset({"fido2_lease"}),
    )
    registry = AgentCardRegistry((card,))
    assert list(registry) == [card]
    with pytest.raises(ConfigError, match="duplicate agent_id"):
        AgentCardRegistry((card, card))
    with pytest.raises(ConfigError, match="unknown agent_id"):
        registry.require("nope")


def test_registry_copies_caller_list_to_immutable_tuple_and_rejects_dot_repos() -> None:
    card = AgentCard(
        agent_id="lead-1",
        role="lead",
        allowed_tools=frozenset({"read_file"}),
        allowed_repos=frozenset({"ChiefGyk3D/*"}),
        max_data_class="private",
        modalities=frozenset({"text"}),
        auth_schemes=frozenset({"none"}),
    )
    caller_list: Any = [card]
    registry = AgentCardRegistry(caller_list)
    caller_list.clear()
    caller_list.append("mutated")

    assert isinstance(registry.cards, tuple)
    assert registry.cards == (card,)

    for dot_repo in ("ChiefGyk3D/.", "ChiefGyk3D/.."):
        with pytest.raises(ConfigError, match="allowed_repos"):
            AgentCard(
                agent_id="dot-test",
                role="lead",
                allowed_tools=frozenset({"read_file"}),
                allowed_repos=frozenset({dot_repo}),
                max_data_class="public",
                modalities=frozenset({"text"}),
                auth_schemes=frozenset({"none"}),
            )
        assert not check_card_capability(
            card, tool="read_file", repo=dot_repo, data_class="public", modality="text"
        ).allowed
