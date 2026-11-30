# SPDX-License-Identifier: Apache-2.0
"""The per-repo stage marker in agents.yaml (#762, #767): development or production; unlisted is production."""

from __future__ import annotations

from typing import Any

import pytest

from agentsdata import agents_dict
from safo.agentsfile import DEFAULT_GATE, STAGES, parse_agents
from safo.errors import ConfigError


def doc(repos: Any) -> dict[str, Any]:
    data = agents_dict()
    data["repos"] = repos
    return data


def test_a_repo_that_is_not_listed_is_production_with_the_default_gate() -> None:
    agents = parse_agents(agents_dict())
    setting = agents.repo_setting("o/unlisted")
    assert (setting.stage, setting.gate, setting.listed) == ("production", DEFAULT_GATE, False)
    assert agents.repos == ()


def test_a_listed_repo_carries_its_stage_and_gate_and_matches_without_regard_to_case() -> None:
    agents = parse_agents(
        doc({"Own/Dev": {"stage": "development", "gate": "ci-ok"}, "own/prod": {"stage": "production"}})
    )
    dev = agents.repo_setting("own/dev")
    assert (dev.stage, dev.gate, dev.listed) == ("development", "ci-ok", True)
    prod = agents.repo_setting("OWN/PROD")
    assert (prod.stage, prod.gate) == ("production", DEFAULT_GATE)
    assert STAGES == ("development", "production")


@pytest.mark.parametrize(
    "repos",
    [
        {"o/r": {"stage": "staging"}},  # unknown stage
        {"o/r": {"stage": "Development"}},  # no case folding
        {"o/r": {"stage": True}},
        {"o/r": {}},  # a stage is required: no silent default for a listed repo
        {"o/r": {"stage": "development", "mode": "lead"}},  # unknown key
        {"o/r": {"stage": "development", "gate": ""}},
        {"o/r": {"stage": "development", "gate": "x\ny"}},
        {"o/r": {"stage": "development", "gate": 5}},
        {"o/r": "development"},
        {"not-a-slug": {"stage": "development"}},
        {"o/r": {"stage": "development"}, "O/R": {"stage": "production"}},  # the same repo twice
        ["o/r"],
        {"o/r": {"stage": "development", "gate_app_id": "15368"}},
        {"o/r": {"stage": "development", "gate_app_id": 0}},
        {"o/r": {"stage": "development", "gate_app_id": -5}},
        {"o/r": {"stage": "development", "gate_app_id": True}},
        {"o/r": {"stage": "development", "gate_app_id": 1.5}},
        {"o/r": {"stage": "development", "gate_app_id": 15368.0}},
        {"o/r": {"stage": "development", "gate_app_id": None}},
        {"o/r": {"stage": "development", "gate_app_id": [15368]}},
    ],
)
def test_the_loader_rejects_what_it_does_not_know(repos: Any) -> None:
    with pytest.raises(ConfigError):
        parse_agents(doc(repos))


def test_gate_app_id_is_read_and_defaults_to_unset() -> None:
    agents = parse_agents(
        doc({"o/pinned": {"stage": "development", "gate_app_id": 15368}, "o/open": {"stage": "development"}})
    )
    assert agents.repo_setting("o/pinned").gate_app_id == 15368
    assert agents.repo_setting("o/open").gate_app_id is None
    assert agents.repo_setting("o/unlisted").gate_app_id is None
