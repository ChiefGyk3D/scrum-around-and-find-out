# SPDX-License-Identifier: Apache-2.0
"""Agent sandbox policy (#666, epic #657): least privilege per role, provider neutral."""

from __future__ import annotations

import dataclasses
import re
from typing import Any

import pytest

from safo import agentpolicy, codexrun

ROLES = ("reader", "reviewer", "implementer", "lead")


def test_table_has_exactly_the_four_roles() -> None:
    assert tuple(agentpolicy.POLICY) == ROLES


def test_only_the_implementer_may_write_the_workspace() -> None:
    writers = [r for r, p in agentpolicy.POLICY.items() if p.access == "workspace-write"]
    assert writers == ["implementer"]
    assert agentpolicy.POLICY["reader"].access == "read-only"
    assert agentpolicy.POLICY["reviewer"].access == "read-only"


def test_no_role_has_network_or_secrets_and_untrusted_text_is_delimited() -> None:
    for role, pol in agentpolicy.POLICY.items():
        assert pol.network is False, role
        assert pol.secrets is False, role
        assert pol.external_writer == "lead", role
        assert pol.untrusted_in_data_block is True, role


def test_unknown_role_is_refused() -> None:
    with pytest.raises(agentpolicy.PolicyError):
        agentpolicy.policy_for("admin")


@pytest.mark.parametrize(
    "change",
    [
        {"network": True},
        {"secrets": True},
        {"external_writer": "agent"},
        {"untrusted_in_data_block": False},
        {"access": "danger-full-access"},
    ],
)
@pytest.mark.parametrize("role", ["reader", "reviewer", "implementer"])
def test_any_widening_is_refused(role: str, change: dict[str, Any]) -> None:
    widened = dataclasses.replace(agentpolicy.POLICY[role], **change)
    with pytest.raises(agentpolicy.PolicyError):
        agentpolicy.check(role, widened)


def test_write_for_a_reader_or_reviewer_is_a_widening() -> None:
    for role in ("reader", "reviewer"):
        with pytest.raises(agentpolicy.PolicyError):
            agentpolicy.check(role, dataclasses.replace(agentpolicy.POLICY[role], access="workspace-write"))


def test_the_policy_names_no_provider_or_model() -> None:
    text = repr(agentpolicy.POLICY).lower()
    assert not re.search(r"codex|claude|openai|gpt|anthropic|sonnet|opus", text)


def test_every_codex_class_maps_to_a_role_and_matches_its_sandbox() -> None:
    assert set(codexrun.SPECS) == set(agentpolicy.CODEX_CLASS_ROLE)
    for cls, spec in codexrun.SPECS.items():
        role = agentpolicy.CODEX_CLASS_ROLE[cls]
        assert spec.sandbox == agentpolicy.CODEX_SANDBOX[agentpolicy.POLICY[role].access], cls
        assert spec.network_off is (spec.sandbox == "workspace-write"), cls


def test_build_argv_refuses_a_widened_class(monkeypatch: pytest.MonkeyPatch) -> None:
    wide = dict(codexrun.SPECS)
    wide["review"] = dataclasses.replace(wide["review"], sandbox="workspace-write", network_off=True)
    monkeypatch.setattr(codexrun, "SPECS", wide)
    with pytest.raises(agentpolicy.PolicyError):
        codexrun.build_argv("/x/codex", "review", "/w", "/o")


def test_build_argv_refuses_an_implementer_with_network(monkeypatch: pytest.MonkeyPatch) -> None:
    wide = dict(codexrun.SPECS)
    wide["implementer"] = dataclasses.replace(wide["implementer"], network_off=False)
    monkeypatch.setattr(codexrun, "SPECS", wide)
    with pytest.raises(agentpolicy.PolicyError):
        codexrun.build_argv("/x/codex", "implementer", "/w", "/o")


def test_build_argv_refuses_an_unknown_class() -> None:
    with pytest.raises(agentpolicy.PolicyError):
        codexrun.build_argv("/x/codex", "admin", "/w", "/o")


def test_child_env_carries_no_secret_shaped_name() -> None:
    env = codexrun.child_env("/home/u", "/x/codex", None, "/home/u/.codex", "/tmp/s")
    bad = [k for k in env if re.search(r"TOKEN|SECRET|PASSWORD|API_?KEY|CREDENTIAL", k, re.I)]
    assert bad == []
