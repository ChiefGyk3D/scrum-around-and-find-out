# SPDX-License-Identifier: Apache-2.0
import dataclasses
import random

import pytest

from safo.coverage import TrackedValues, card_findings, read_tracked, tracked_query
from safo.errors import ConfigError
from safo.items import Content, ItemState
from safo.schema import Reader, Tracking, _parse_tracking
from test_no_hidden_work import full_board, with_tracking


def findings(tracking, content, kind=None, labels=()):
    board = with_tracking(full_board(), tracking)
    held = TrackedValues()
    held["1"] = set(labels)
    if kind is not None:
        held.kinds["1"] = kind
    item = ItemState("1", content, None, None, "Core")
    return card_findings(board, [item], held, {r.full_name.lower(): r for r in board.repositories})


def content(kind="issue", state="open", draft=False):
    return Content("id", kind, state, draft, None, 1, "acme/widgets")


@pytest.mark.parametrize("enabled", [False, True])
@pytest.mark.parametrize(
    "item,eligible",
    [
        (content(state="closed"), True),
        (content("pr", "merged"), True),
        (content("pr", "closed"), True),
        (content(), False),
        (content("pr", "closed", True), False),
        (None, False),
    ],
)
def test_closed_exemption(enabled, item, eligible):
    result = findings(Tracking(effort_exempt_closed=enabled), item)
    assert any("MISSING Effort" in x for x in result) == (not (enabled and eligible))


@pytest.mark.parametrize("kind,exempt", [("Epic", True), ("epic", False), ("Bug", False), ("", False), (None, False)])
def test_kind_exemption(kind, exempt):
    result = findings(Tracking(effort_exempt_kinds=("Epic",)), content(), kind)
    assert any("MISSING Effort" in x for x in result) == (not exempt)


@pytest.mark.parametrize(
    "tracking,item,kind",
    [
        (Tracking(effort_exempt_closed=True), content(state="closed"), None),
        (Tracking(effort_exempt_kinds=("Epic",)), content(), "Epic"),
        (Tracking(effort_exempt_closed=True, effort_exempt_kinds=("Epic",)), content(state="closed"), "Epic"),
    ],
)
def test_other_checks_never_exempt(tracking, item, kind):
    result = findings(tracking, item, kind)
    assert result == ["MISSING Kind on acme/widgets#1", "MISSING Epic on acme/widgets#1"]


@pytest.mark.parametrize(
    "key,value",
    [
        ("effort_exempt_closed", 1),
        ("effort_exempt_kinds", "Epic"),
        ("effort_exempt_kinds", ["x"] * 21),
        ("effort_exempt_kinds", [""]),
        ("effort_exempt_kinds", [1]),
        ("unknown", True),
    ],
)
def test_invalid(key, value):
    with pytest.raises(ConfigError, match="rules.tracking." + key):
        _parse_tracking(Reader("board"), {key: value})


def test_defaults_and_query():
    assert _parse_tracking(Reader("board"), {}) == Tracking()
    assert "SingleSelectValue" not in tracked_query(3)
    assert "SingleSelectValue" in tracked_query(3, 0)
    assert findings(Tracking(), content(state="closed"), "Epic") == findings(
        Tracking(effort_exempt_closed=False, effort_exempt_kinds=()), content(state="closed"), "Epic"
    )


def test_random_oracle():
    rng = random.Random(846)  # noqa: S311
    tracking = Tracking(effort_exempt_closed=True, effort_exempt_kinds=("Epic",))
    for _ in range(300):
        state = rng.choice(["open", "closed", "merged"])
        kind = rng.choice(["Epic", "Bug", "", None])
        typ = rng.choice(["issue", "pr"])
        draft = rng.choice([True, False])
        labels = {label for label in ("Kind", "Epic", "Effort") if rng.choice([True, False])}
        item = content(typ, state, draft)
        exempt = kind == "Epic" or (
            not draft and ((typ == "issue" and state == "closed") or (typ == "pr" and state in ("closed", "merged")))
        )
        expected = [
            f"MISSING {label} on acme/widgets#1"
            for label in ("Kind", "Epic", "Effort")
            if label not in labels and not (label == "Effort" and exempt)
        ]
        assert findings(tracking, item, kind, labels) == expected


def test_read_kind_name():
    class Fake:
        def nodes(self, query, variables, *args):
            assert "SingleSelectValue" in query
            return iter(
                [
                    {
                        "id": "1",
                        "t0": {"__typename": "ProjectV2ItemFieldSingleSelectValue", "name": "Epic"},
                        "t1": None,
                        "t2": None,
                    }
                ]
            )

    board = with_tracking(full_board(), Tracking(effort_exempt_kinds=("Epic",)))
    held = read_tracked(Fake(), board, dataclasses.make_dataclass("Live", [("id", str)])("id"))
    assert held == {"1": {"Kind"}}
    assert held.kinds == {"1": "Epic"}
