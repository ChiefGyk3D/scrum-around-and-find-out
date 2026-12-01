# SPDX-License-Identifier: Apache-2.0
"""Pins for existing routing behavior, plus the self-test's failure paths."""

import pytest

from safo import hooks, pace, paceroute, routing_selftest
from safo.cli import main


def test_selftest_passes():
    assert routing_selftest.run_selftest() == []


@pytest.mark.parametrize("case", routing_selftest.CASES, ids=lambda c: c.name)
def test_case(case):
    assert routing_selftest.check_case(case) == []


def test_command(monkeypatch, capsys):
    assert main(["routing-selftest"]) == 0
    output = capsys.readouterr().out
    assert "PASS " in output and "ROUTING SELFTEST: PASS" in output
    monkeypatch.setattr(routing_selftest, "run_selftest", lambda: ["example: broken"])
    assert main(["routing-selftest"]) != 0
    assert "FAIL example: broken" in capsys.readouterr().out


def test_mutations(monkeypatch):
    original = pace._ROUTES["implementer-specified"]
    monkeypatch.setitem(pace._ROUTES, "implementer-specified", (*original[:3], "C", original[4]))
    assert routing_selftest.run_selftest()
    assert main(["routing-selftest"]) != 0


def test_unknown_mutation(monkeypatch):
    original = pace.route
    monkeypatch.setattr(pace, "route", lambda cls, mode: original(cls, "normal" if mode == "unknown" else mode))
    assert routing_selftest.run_selftest()


def test_missing_rule(monkeypatch):
    monkeypatch.setattr(hooks, "RULES", tuple(x for x in hooks.RULES if x != "pace-route"))
    assert routing_selftest.run_selftest()


def test_missing_findings(monkeypatch):
    monkeypatch.setattr(paceroute, "route_findings", lambda *args: [])
    assert routing_selftest.run_selftest()


def test_broken_stub():
    assert routing_selftest._broken_stub_failures()


def test_doctor_failure(monkeypatch, tmp_path):
    import io

    from safo import routing_health

    monkeypatch.setattr(routing_health, "current_routing_status", lambda: (True, "Routing: PASS"))
    monkeypatch.setattr(routing_selftest, "run_selftest", lambda: ["example: broken"])
    out = io.StringIO()
    code = main(["doctor"], env={"HOME": str(tmp_path), "PATH": ""}, out=out, err=io.StringIO())
    assert code != 0
    assert "FAIL: routing selftest: example: broken" in out.getvalue()
