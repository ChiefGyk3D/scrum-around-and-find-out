# SPDX-License-Identifier: Apache-2.0
"""Pace routing at the dispatch guard boundary."""

from pathlib import Path
from typing import Any

import pytest

from agentsdata import agents_dict
from safo import hooks, pace, paceroute
from safo.agentsfile import parse_agents


@pytest.mark.parametrize(
    ("mode", "prompt", "model", "fires"),
    [
        ("hard", "class: implementer-specified", "sonnet", True),
        ("hard", "class: implementer-specified\nroute-override: justified reason\nOPUS-APPROVED", "sonnet", False),
        ("hard", "class: design-judgment", "sonnet", False),
        ("hard", "nothing", "sonnet", True),
        ("normal", "nothing", "sonnet", False),
        ("unknown", "class: implementer-specified", "sonnet", True),
        ("hard", "class: implementer-specified", "codex", False),
        ("hard", "class: implementer-specified", None, True),
    ],
)
def test_dispatch(monkeypatch: pytest.MonkeyPatch, mode: str, prompt: str, model: str | None, fires: bool) -> None:
    monkeypatch.setattr(hooks, "_pace_mode", lambda: mode)
    doc = parse_agents(agents_dict())
    # A configured Codex model, rather than an unrecognised model.
    from dataclasses import replace

    doc = replace(doc, agents=(*doc.agents, replace(doc.agents[0], id="codex-test", kind="codex", model="codex")))
    verdict = hooks.check_dispatch(doc, {"prompt": prompt, "model": model, "subagent_type": "fork"}, False)
    assert (paceroute.PACE_ROUTE in verdict.rules) is fires
    if fires:
        assert hooks.decide(verdict, "block") == "deny"
        if "implementer" in prompt:
            assert "safo-codex-run" in " ".join(verdict.reasons)
    if "override" in prompt:
        assert verdict.pace_override == "justified reason"


def test_rule_modes() -> None:
    verdict = hooks.Verdict((paceroute.PACE_ROUTE,), ("reason",), "sonnet", False, False)
    assert paceroute.PACE_ROUTE not in hooks.ALWAYS_BLOCK + hooks.WARN_ONLY
    assert hooks.decide(verdict, "block") == "deny"
    assert hooks.decide(verdict, "warn") == "warn"


def test_failure_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hooks, "_pace_mode", lambda: "hard")

    def broken(*args: Any) -> None:
        raise RuntimeError

    monkeypatch.setattr(paceroute, "route_findings", broken)
    verdict = hooks.check_dispatch(parse_agents(agents_dict()), {"model": "sonnet", "prompt": "x"}, False)
    assert hooks.decide(verdict, "block") == "deny"
    assert "pace-route: the routing check failed, so the brief is blocked" in verdict.reasons


@pytest.mark.real_pace
def test_pace_mode_exception(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(pace, "default_cache_path", lambda: tmp_path / "missing")
    monkeypatch.setattr(pace, "read_json_reason", lambda path: (_ for _ in ()).throw(OSError()))
    assert hooks._pace_mode() == "unknown"


def test_garbage_mode_missing_class() -> None:
    assert paceroute.route_findings("nothing", True, "garbage") == [(paceroute.PACE_ROUTE, paceroute.MISSING_TEXT)]


def test_shared_pace_decision_and_cli(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache = tmp_path / "missing-cache"
    assert pace.read_decision(cache, no_state=True).mode == "unknown"
    assert pace.run(["--cache", str(cache), "--no-state"]) == 0
    assert "mode=unknown" in capsys.readouterr().out


def test_rule_is_valid_in_log() -> None:
    from safo.guardlog import RULE_IDS

    assert paceroute.PACE_ROUTE in RULE_IDS


def test_outage_requires_confirmed_probe() -> None:
    doc = parse_agents(agents_dict())
    line = "class: text-local\nlocal-llm: n/a - outage 2026-12-06T12:00:00Z"
    unknown = hooks.check_dispatch(doc, {"model": "sonnet", "prompt": line}, False, data_class="public")
    assert "no-local-step" not in unknown.rules and not unknown.outage_exception
    unknown_empty = hooks.check_dispatch(
        doc, {"model": "sonnet", "prompt": "class: text-local"}, False, data_class="public"
    )
    assert "no-local-step" not in unknown_empty.rules and not unknown_empty.outage_exception
    missing = hooks.check_dispatch(
        doc, {"model": "sonnet", "prompt": "class: text-local"}, False, confirmed_outage=True, data_class="public"
    )
    assert "no-local-step" in missing.rules
    accepted = hooks.check_dispatch(
        doc, {"model": "sonnet", "prompt": line}, False, confirmed_outage=True, data_class="public"
    )
    assert "no-local-step" not in accepted.rules
    assert hooks.log_record("2026-12-06T12:00:00Z", "allow", "block", accepted, False)["outage_exception"] is True
