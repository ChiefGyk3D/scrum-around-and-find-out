# SPDX-License-Identifier: Apache-2.0
"""Review tier parsing and output."""

import pytest

from safo.modes import handoff
from test_handoff_check import A


def entries(html: str) -> list[handoff.Entry]:
    return handoff.report_entries(handoff.report_lines(html))


def header(extra: str = "") -> str:
    return f"<p>ROLE: reviewer<br>HEAD: {A}<br>{extra}</p>"


@pytest.mark.parametrize("wrapper", ["pre", "blockquote", "ul", "details"])
def test_tier_in_unreadable_forms_is_ignored(wrapper: str) -> None:
    html = header() + f"<{wrapper}><p>TIER: direct-read</p></{wrapper}>"
    assert entries(html) == [("reviewer", A, None, None)]


def test_tier_is_confined_to_header_paragraph_and_window() -> None:
    assert entries(header() + "<p>TIER: direct-read</p>")[0][3] is None
    assert entries(header("<br>".join(["other"] * 12 + ["TIER: direct-read"])))[0][3] is None


@pytest.mark.parametrize("value", ["unknown", "direct-read unexpected", "sealed-scan<br>TIER: direct-read"])
def test_invalid_or_conflicting_tiers_are_absent(value: str) -> None:
    assert entries(header("TIER: " + value))[0][3] is None


def check(monkeypatch: pytest.MonkeyPatch, reports: list[handoff.Entry]) -> tuple[str, str]:
    monkeypatch.setattr(handoff, "read_pull", lambda *_: (A, "", ("main", A)))
    monkeypatch.setattr(handoff, "read_comments", lambda *_: ("2026-10-20T10:00:00Z", reports))
    monkeypatch.setattr(handoff, "resolve", lambda _client, _variables, sha: sha)
    monkeypatch.setattr(handoff, "read_timeline", lambda *_: ("2026-10-19T10:00:00Z", None, ()))
    return handoff.verdict(None, {}, ("reviewer",))  # type: ignore[arg-type]


@pytest.mark.parametrize("tier", ["sealed-scan", "direct-read", "none"])
def test_allowed_tier_is_printed(monkeypatch: pytest.MonkeyPatch, tier: str) -> None:
    parsed = entries(header(f"VERDICT: SHIP<br>TIER: {tier}"))
    state, out = check(monkeypatch, parsed)
    assert state == "FRESH" and f"VERDICT SHIP tier {tier}" in out


def test_absent_tier_leaves_output_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    state, out = check(monkeypatch, entries(header("VERDICT: SHIP")))
    assert (state, out) == ("FRESH", "reviewer report VERDICT SHIP names the current head aaaaaaa")


def test_different_tiers_in_same_time_reports_are_ambiguous(monkeypatch: pytest.MonkeyPatch) -> None:
    parsed = entries(header("TIER: sealed-scan") + header("TIER: direct-read"))
    with pytest.raises(handoff.Unknown, match="ambiguous"):
        check(monkeypatch, parsed)
