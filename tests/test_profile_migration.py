# SPDX-License-Identifier: Apache-2.0
"""Spec test 20: the migration cohort and deadline are pinned in code; the file can only shrink the list."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest

from profiledata import COHORT, migrating_doc, rejects
from safo import agentsfile
from safo.agentsfile import MIGRATION_COHORT, MIGRATION_UNTIL, load_agents, parse_agents


def test_the_cohort_and_the_deadline_are_the_values_the_maintainer_approved() -> None:
    assert MIGRATION_COHORT == ("claude-lead", "claude-sonnet", "claude-opus")
    assert dt.date(2026, 12, 31) == MIGRATION_UNTIL


def test_the_shipped_file_loads_after_the_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agentsfile, "_today", lambda: dt.date(2027, 1, 1))
    shipped = load_agents(Path(__file__).parent.parent / "agents.yaml")
    assert shipped.profile_migration == ()


def test_the_file_list_is_exposed_in_file_order_as_a_tuple() -> None:
    d = migrating_doc()
    d["profile_migration"]["agents"] = ["claude-opus", "claude-lead", "claude-sonnet"]
    assert parse_agents(d, today=MIGRATION_UNTIL).profile_migration == ("claude-opus", "claude-lead", "claude-sonnet")


def test_an_agent_outside_the_cohort_without_a_profile_fails_even_when_added_to_the_list() -> None:
    d = migrating_doc()
    d["agents"]["new-agent"] = {"name": "New", "kind": "codex", "role": "Something new."}
    rejects(
        d,
        r"agents\.new-agent: needs a profile; only claude-lead, claude-sonnet, claude-opus may be unprofiled",
        today=MIGRATION_UNTIL,
    )
    d["profile_migration"]["agents"].append("new-agent")
    rejects(d, r"profile_migration\.agents\[3\]: 'new-agent' is not in the migration cohort", today=MIGRATION_UNTIL)


def test_a_swapped_id_fails() -> None:
    d = migrating_doc()
    d["profile_migration"]["agents"] = ["claude-lead", "claude-sonnet", "codex"]
    rejects(d, r"profile_migration\.agents\[2\]: 'codex' is not in the migration cohort", today=MIGRATION_UNTIL)
    d = migrating_doc()
    d["profile_migration"]["agents"] = ["claude-lead", "claude-sonnet", "claude-haiku"]
    rejects(d, r"profile_migration\.agents\[2\]: 'claude-haiku' is not in the migration cohort", today=MIGRATION_UNTIL)


def test_a_cohort_agent_missing_from_the_list_must_have_a_profile() -> None:
    d = migrating_doc()
    d["profile_migration"]["agents"] = ["claude-lead", "claude-sonnet"]
    rejects(d, r"agents\.claude-opus: needs a profile", today=MIGRATION_UNTIL)
    d["agents"]["claude-opus"]["profile"] = {"status": "unmeasured", "persona": "reviewer"}
    parse_agents(d, today=MIGRATION_UNTIL)


def test_the_list_shrunk_to_a_subset_loads() -> None:
    d = migrating_doc()
    d["agents"]["claude-sonnet"]["profile"] = {"status": "unmeasured", "persona": "reviewer"}
    for subset in (["claude-lead", "claude-opus"], ["claude-opus"], []):
        d["agents"]["claude-lead"].pop("profile", None)
        d["agents"]["claude-opus"].pop("profile", None)
        for gone in set(COHORT) - set(subset) - {"claude-sonnet"}:
            d["agents"][gone]["profile"] = {"status": "unmeasured", "persona": "reviewer"}
        d["profile_migration"]["agents"] = subset
        assert parse_agents(d, today=MIGRATION_UNTIL).profile_migration == tuple(subset)


def test_a_duplicate_or_non_string_entry_and_a_wrong_shape_are_refused() -> None:
    d = migrating_doc()
    d["profile_migration"]["agents"] = ["claude-lead", "claude-lead", "claude-sonnet", "claude-opus"]
    rejects(d, r"profile_migration\.agents\[1\]: 'claude-lead' is listed twice", today=MIGRATION_UNTIL)
    d["profile_migration"]["agents"] = [3]
    rejects(d, r"profile_migration\.agents\[0\]: expected a non-empty string", today=MIGRATION_UNTIL)
    d["profile_migration"] = ["claude-lead"]
    rejects(d, r"profile_migration: expected a mapping", today=MIGRATION_UNTIL)
    d["profile_migration"] = {"agents": "claude-lead"}
    rejects(d, r"profile_migration\.agents: expected a list", today=MIGRATION_UNTIL)
    d["profile_migration"] = {"agents": [], "until": "2099-01-01"}
    rejects(d, r"profile_migration\.until: unknown key", today=MIGRATION_UNTIL)
    d["profile_migration"] = {}
    rejects(d, r"profile_migration\.agents: required", today=MIGRATION_UNTIL)


def test_an_expired_deadline_fails_with_the_injected_clock() -> None:
    d = migrating_doc()
    parse_agents(d, today=dt.date(2026, 12, 31))  # the last day is still inside
    rejects(
        d,
        r"profile_migration: migration expired: profile these agents or mark them unmeasured",
        today=dt.date(2027, 1, 1),
    )
    rejects(d, r"migration expired", today=dt.date(2030, 6, 1))


def test_an_expired_deadline_does_not_matter_once_the_list_is_empty() -> None:
    d = migrating_doc()
    for agent_id in COHORT:
        d["agents"][agent_id]["profile"] = {"status": "unmeasured", "persona": "reviewer"}
    d["profile_migration"]["agents"] = []
    parse_agents(d, today=dt.date(2030, 1, 1))


def test_the_default_clock_is_the_real_date(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agentsfile, "_today", lambda: dt.date(2027, 3, 1))
    rejects(migrating_doc(), r"migration expired")


def test_an_agent_listed_and_profiled_loads_because_the_list_is_only_an_exemption() -> None:
    d = migrating_doc()
    d["agents"]["claude-sonnet"]["profile"] = {"status": "unmeasured", "persona": "reviewer"}
    assert parse_agents(d, today=MIGRATION_UNTIL).agent("claude-sonnet").profile is not None


def test_a_profile_bearing_file_with_an_unprofiled_codex_agent_is_refused() -> None:
    d = migrating_doc()
    del d["agents"]["codex"]["profile"]
    rejects(d, r"agents\.codex: needs a profile", today=MIGRATION_UNTIL)
    d = migrating_doc()
    del d["agents"]["ollama"]["profile"]
    rejects(d, r"agents\.ollama: needs a profile", today=MIGRATION_UNTIL)
    d = migrating_doc()
    del d["agents"]["copilot"]["profile"]
    rejects(d, r"agents\.copilot: needs a profile", today=MIGRATION_UNTIL)


def test_a_human_needs_no_profile_and_is_never_in_the_cohort() -> None:
    parse_agents(migrating_doc(), today=MIGRATION_UNTIL)  # maintainer has none
    d = migrating_doc()
    d["profile_migration"]["agents"].append("maintainer")
    rejects(d, r"profile_migration\.agents\[3\]: 'maintainer' is not in the migration cohort", today=MIGRATION_UNTIL)


def test_removing_every_profile_and_the_migration_list_does_not_disable_the_rule() -> None:
    d = migrating_doc()
    for agent in d["agents"].values():
        agent.pop("profile", None)
    d.pop("profile_migration")
    rejects(d, r"agents\.claude-lead: needs a profile", today=MIGRATION_UNTIL)


def test_a_promotion_only_file_is_held_to_the_rule_too() -> None:
    d = migrating_doc()
    for agent in d["agents"].values():
        agent.pop("profile", None)
    d.pop("profile_migration")
    d["promotion"] = {"min_outcomes": 10}
    rejects(d, r"needs a profile", today=MIGRATION_UNTIL)


def test_a_cohort_agent_with_no_profile_must_be_listed() -> None:
    d = migrating_doc()
    d["profile_migration"]["agents"] = ["claude-lead", "claude-sonnet"]
    rejects(d, r"agents\.claude-opus: needs a profile, or a place in profile_migration", today=MIGRATION_UNTIL)


def test_without_the_migration_list_the_cohort_needs_profiles_too() -> None:
    d = migrating_doc()
    del d["profile_migration"]
    rejects(d, r"agents\.claude-lead: needs a profile", today=MIGRATION_UNTIL)
