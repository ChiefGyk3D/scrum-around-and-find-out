# SPDX-License-Identifier: Apache-2.0
"""Web reads stay on Claude and only eligible agents may declare them."""

import pytest

from safo import pace, paceroute, routing_selftest
from safo.cyber_tier import may_use_cyber_tier


@pytest.mark.parametrize("mode", [*pace.MODES, "unknown"])
def test_web_fetch_web_read(mode: str) -> None:
    assert not paceroute.route_findings("class: web-read", True, mode, subagent_type="web-fetch")
    assert pace.route("web-read", mode) == "C"
    assert not may_use_cyber_tier("web-read")


@pytest.mark.parametrize("agent", ["implementer", "generalist", "reviewer", "general-purpose"])
def test_web_read_denied_to_other_types(agent: str) -> None:
    assert (
        "may not declare class web-read"
        in paceroute.route_findings("class: web-read", True, "normal", subagent_type=agent)[0][1]
    )


def test_existing_web_fetch_behavior_and_hint() -> None:
    assert "llm-local" in paceroute.route_findings("class: text-local", True, "normal", subagent_type="web-fetch")[0][1]
    denied = paceroute.route_findings("class: mechanical", True, "normal", subagent_type="web-fetch")
    assert "may not declare class mechanical" in denied[0][1]
    assert "for reading a web page use class: web-read" in denied[0][1]
    assert not paceroute.route_findings(
        "class: mechanical\nroute-override: justified reason", True, "normal", approved=True, subagent_type="web-fetch"
    )


def test_selftest_pins_web_read_row(monkeypatch: pytest.MonkeyPatch) -> None:
    assert not routing_selftest.run_selftest()
    monkeypatch.setitem(pace._ROUTES, "web-read", ("C", "C", "C", "C", "D"))
    assert any("route-table" in failure for failure in routing_selftest.run_selftest())
