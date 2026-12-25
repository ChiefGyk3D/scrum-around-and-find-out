# SPDX-License-Identifier: Apache-2.0
"""The shipped agents.yaml names every model safo-codex-run runs, so its dispatch check allows each class (#1102)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from agentsdata import agents_dict
from safo import codexrun, dispatchcheck
from test_dispatch_check import BRIEF_OK, write_tracked_agents


def test_the_codex_agent_carries_the_general_model() -> None:
    assert agents_dict()["agents"]["codex"]["model"] == codexrun.GENERAL_MODEL


def test_every_class_model_is_named_by_a_shipped_agent() -> None:
    named = {agent.get("model") for agent in agents_dict()["agents"].values()}
    assert {spec.model for spec in codexrun.SPECS.values()} <= named


@pytest.mark.parametrize("cls", sorted(codexrun.SPECS))
def test_a_valid_brief_is_allowed_for_every_class(cls: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = tmp_path / ".config" / "safo"
    folder.mkdir(parents=True)
    write_tracked_agents(folder / "agents.yaml")  # the shipped routing only: no extra agent
    monkeypatch.setattr(dispatchcheck, "make_resolver", lambda ctx: lambda ref: "open")
    data = BRIEF_OK.encode()
    codexrun.require_dispatch_ok(
        codexrun.Prompt(data, hashlib.sha256(data).hexdigest()), cls, str(tmp_path), data_class="public"
    )
