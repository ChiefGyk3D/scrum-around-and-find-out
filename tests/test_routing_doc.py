# SPDX-License-Identifier: Apache-2.0
"""docs/routing.md is generated from agents.yaml, and a test keeps the two from drifting."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

from safo.agentsfile import load_agents
from safo.routing_doc import render_routing

ROOT = Path(__file__).parent.parent


def test_cyber_routing_documents_declaration_and_option_boundary() -> None:
    text = render_routing(load_agents(ROOT / "agents.yaml"))
    assert "Only Codex wrapper agents may declare `cyber_argv`" in text
    assert "exactly the two canonical flag pairs" in text
    assert "local endpoints cannot run on the cyber tier" in text
    assert "The wrapper checks options only before the first `--`." in text


def load_script() -> object:
    spec = importlib.util.spec_from_file_location("gen_routing", ROOT / "scripts" / "gen_routing.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["gen_routing"] = module
    spec.loader.exec_module(module)
    return module


def test_the_page_in_the_repository_is_what_agents_yaml_renders() -> None:
    expected = render_routing(load_agents(ROOT / "agents.yaml"))
    assert (ROOT / "docs" / "routing.md").read_text() == expected, "run: python scripts/gen_routing.py --write"


def test_the_check_flag_passes_now_and_fails_on_a_hand_edit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    script = load_script()
    assert script.main(["--check"]) == 0  # type: ignore[attr-defined]
    edited = tmp_path / "routing.md"
    edited.write_text("# Routing\n\nhand edited\n")
    monkeypatch.setattr(script, "PAGE", edited)
    assert script.main(["--check"]) == 1  # type: ignore[attr-defined]
    assert "stale" in capsys.readouterr().err


def test_the_rendering_names_shapes_agents_thresholds_and_says_it_is_generated() -> None:
    text = render_routing(load_agents(ROOT / "agents.yaml"))
    assert "Generated from `agents.yaml`" in text
    assert "| `research` |" in text and "Codex" in text
    assert "5-hour" not in text
    assert "weekly pace" in text
    assert (
        "Copilot (pull request review) above 70% of the month's AI credits: use Antigravity (Gemini) instead." in text
    )
    assert "send exactly the loaded num_ctx (small-4b-agent=8192)" in text
    assert "resident-safety" not in text and "11435" not in text
    assert "Routing order 1:" in text and "Routing order 5:" in text
    assert "cannot commit inside a git worktree" in text
    assert "Needs the maintainer's OK before it is used." in text
    assert "\u2014" not in text


def test_the_final_routing_table_keeps_every_task_class_and_evidence_caveat() -> None:
    text = render_routing(load_agents(ROOT / "agents.yaml"))
    for task_class in (
        "Public voice copy",
        "Internal text (issue/PR bodies, triage, digests, status)",
        "Implementer code, well-specified",
        "Implementer code, integration or ambiguous",
        "Code review (non-security)",
        "Adversarial security review",
        "Design and judgment (design, threat model, decisions)",
        "Lead and coordination",
        "Cheap mechanical edits",
        "Text-in/text-out local work",
    ):
        assert f"| {task_class} |" in text
    assert "MEASURED (screening), non-separating" in text
    assert "MEASURED (screening) but ceiling effect" in text
    assert "## Model coverage notes" in text and "## Still thin after the bake-off" in text
    assert "Opus and Fable cells not run" in text


def test_a_custom_five_hour_threshold_renders_instead_of_raising() -> None:
    from agentsdata import agents_dict
    from safo.agentsfile import parse_agents

    data = agents_dict()
    data["thresholds"].append({"agent": "codex", "meter": "five_hour", "above": 80, "then": "claude-sonnet"})
    text = render_routing(parse_agents(data))
    assert "Codex above 80% of the 5-hour window: use Claude Sonnet instead." in text


def test_the_pace_rule_uses_the_settled_0_9x_threshold_and_says_route_does_not_read_pace() -> None:
    text = render_routing(load_agents(ROOT / "agents.yaml"))
    assert "above 1.0x pace" not in text and "(above 1.0x)" not in text
    assert "0.9x or higher" in text
    assert "manual lead policy" in text and "`safo route` does not read Claude pace" in text
