# SPDX-License-Identifier: Apache-2.0
"""Agent sandbox policy (#666, epic #657): least privilege per role, provider neutral."""

from __future__ import annotations

import dataclasses
import re
from pathlib import Path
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


def test_only_the_implementer_has_network_and_only_allowlisted_hosts_over_https() -> None:
    for role, pol in agentpolicy.POLICY.items():
        if role == "implementer":
            assert pol.network_https_only is True
            assert pol.network_hosts == agentpolicy.DEFAULT_IMPLEMENTER_HOSTS
        else:
            assert pol.network_hosts == (), role


def test_the_default_allowlist_is_github_only() -> None:
    assert agentpolicy.DEFAULT_IMPLEMENTER_HOSTS == ("github.com", "api.github.com")


@pytest.mark.parametrize(
    "bad",
    [
        "*", "*.github.com", "https://github.com", "github.com:443", "github.com/x", "127.0.0.1", "10.0.0.1",
        "[::1]", "::1", "", "-a.com", "a..com", "localhost", "a_b.com", "x" * 300, "user@github.com", "0x7f000001",
        "github.com.", 1, None,
    ],
)  # fmt: skip
def test_hosts_refuse_wildcards_schemes_ports_paths_and_ip_literals(bad: object) -> None:
    with pytest.raises(agentpolicy.PolicyError):
        agentpolicy.validate_hosts([bad])


def test_hosts_validation_normalizes_and_rejects_non_lists() -> None:
    assert agentpolicy.validate_hosts(["GitHub.com", "example.org", "github.com"]) == ("github.com", "example.org")
    for bad in ("github.com", {"a": 1}, ["a.com"] * 100):
        with pytest.raises(agentpolicy.PolicyError):
            agentpolicy.validate_hosts(bad)


def test_an_operator_list_is_accepted_by_check_and_an_open_one_is_not() -> None:
    mine = dataclasses.replace(agentpolicy.POLICY["implementer"], network_hosts=("example.org",))
    agentpolicy.check("implementer", mine)
    for hosts in (("*",), ("https://github.com",), ("1.2.3.4",)):
        with pytest.raises(agentpolicy.PolicyError):
            agentpolicy.check("implementer", dataclasses.replace(mine, network_hosts=hosts))
    with pytest.raises(agentpolicy.PolicyError):
        agentpolicy.check("implementer", dataclasses.replace(mine, network_https_only=False))


@pytest.mark.parametrize("role", ["reader", "reviewer", "lead"])
def test_any_network_host_for_another_role_is_refused(role: str) -> None:
    with pytest.raises(agentpolicy.PolicyError):
        agentpolicy.check(role, dataclasses.replace(agentpolicy.POLICY[role], network_hosts=("github.com",)))


def test_the_configured_allowlist_is_read_validated_and_default_is_github(tmp_path: Path) -> None:
    from codexrundata import make_world

    world = make_world(tmp_path)
    assert codexrun.configured_binaries(str(world.home)).network_hosts == agentpolicy.DEFAULT_IMPLEMENTER_HOSTS
    world.configure(network_hosts=["example.org"])
    assert codexrun.configured_binaries(str(world.home)).network_hosts == ("example.org",)
    world.configure(network_hosts=["*"])
    with pytest.raises(agentpolicy.PolicyError):
        codexrun.configured_binaries(str(world.home))


def test_the_sandbox_stays_offline_even_with_an_allowlist(monkeypatch: pytest.MonkeyPatch) -> None:
    # Codex host filtering is not verified (docs/agent-sandbox-policy.md): the argv never turns network on.
    argv = codexrun.build_argv("/x/codex", "implementer", "/w", "/o")
    assert "sandbox_workspace_write.network_access=false" in argv
    assert not any("network_access=true" in a or "allowed_domains" in a for a in argv)


def test_no_role_has_secrets_and_untrusted_text_is_delimited() -> None:
    for role, pol in agentpolicy.POLICY.items():
        assert pol.secrets is False, role
        assert pol.external_writer == "lead", role
        assert pol.untrusted_in_data_block is True, role


def test_unknown_role_is_refused() -> None:
    with pytest.raises(agentpolicy.PolicyError):
        agentpolicy.policy_for("admin")


@pytest.mark.parametrize(
    "change",
    [
        {"network_hosts": ("*",)},
        {"network_https_only": False},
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
