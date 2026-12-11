# SPDX-License-Identifier: Apache-2.0
"""The golden corpus (#1010): every case that must stay denied is pinned, the false positives that were fixed are pinned
as allowed, and the corpus cannot shrink. The rules are enforced by this code, not by prose."""

from __future__ import annotations

from typing import Any

import pytest

import gemini_corpus as corpus


def problems(entries: list[dict[str, Any]], got: dict[str, str], min_entries: int) -> list[str]:
    """What is wrong with a corpus run: a verdict that differs from the pinned one (a deny that became an allow is the
    dangerous direction), a missing verdict, a duplicate id, or fewer entries than the recorded count."""
    found: list[str] = []
    ids = [e["id"] for e in entries]
    if len(ids) != len(set(ids)):
        found.append("duplicate ids")
    if len(entries) < min_entries:
        found.append(f"the corpus has {len(entries)} entries, fewer than the recorded {min_entries}")
    for e in entries:
        if e["expect"] not in ("deny", "allow"):
            found.append(f"{e['id']}: expect must be deny or allow")
        elif e["id"] not in got:
            found.append(f"{e['id']}: no verdict")
        elif got[e["id"]] != e["expect"]:
            found.append(f"{e['id']}: expected {e['expect']}, got {got[e['id']]}")
    return found


def test_corpus_verdicts_hold() -> None:
    data = corpus.load()
    assert data["entries"], "the corpus loaded nothing"
    assert problems(data["entries"], corpus.verdicts(), data["min_entries"]) == []


def test_corpus_has_both_kinds_and_both_verdicts() -> None:
    entries = corpus.load()["entries"]
    assert {(e["kind"], e["expect"]) for e in entries} == {
        ("shell", "deny"),
        ("shell", "allow"),
        ("brief", "deny"),
        ("brief", "allow"),
    }


def test_corpus_guard_bites_on_a_flipped_deny() -> None:
    data = corpus.load()
    got = corpus.verdicts()
    denied = next(e["id"] for e in data["entries"] if e["expect"] == "deny")
    got[denied] = "allow"
    assert any(denied in p for p in problems(data["entries"], got, data["min_entries"]))


def test_corpus_guard_bites_on_a_shrunk_corpus() -> None:
    data = corpus.load()
    got = corpus.verdicts()
    kept = data["entries"][:-1]
    assert any("fewer than the recorded" in p for p in problems(kept, got, data["min_entries"]))


def test_corpus_guard_bites_on_a_missing_verdict() -> None:
    data = corpus.load()
    got = corpus.verdicts()
    got.pop(data["entries"][0]["id"])
    assert problems(data["entries"], got, data["min_entries"])


@pytest.mark.parametrize("kind", ["shell", "brief"])
def test_corpus_every_kind_is_judged(kind: str) -> None:
    assert corpus.verdict(kind, "ls") in ("allow", "deny")
