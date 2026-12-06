# SPDX-License-Identifier: Apache-2.0
"""Untrusted issue body tracking hints."""

import random

import pytest

from safo.reconcile_body import tracking_hints


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("Kind: Task\nEpic: #2", ("Task", ("acme/widgets", 2))),
        ("Epic: #2", (None, ("acme/widgets", 2))),
        ("Kind: Unknown", (None, None)),
        ("Epic: #2\nEpic: #3", (None, None)),
        ("Epic: other/repo#4", (None, ("other/repo", 4))),
        ("Epic: #\uff11\uff12\nKind: \x1b[31mTask", (None, None)),
        ("x" * 10_000_000, (None, None)),
    ],
)
def test_tracking_hints(body: str, expected: tuple[str | None, tuple[str, int] | None]) -> None:
    assert tracking_hints(body, "acme/widgets", {"Task"}) == expected


def test_seeded_bodies_against_oracle() -> None:
    rng = random.Random(828)  # noqa: S311
    lines = ["Kind: Task", "Kind: Unknown", "Epic: #2", "Epic: other/repo#3", "noise"]
    for _ in range(300):
        chosen = rng.choices(lines, k=rng.randrange(8))
        kinds = [s[6:] for s in chosen if s.startswith("Kind: ")]
        epics = [s[6:] for s in chosen if s.startswith("Epic: ")]
        kind = "Task" if kinds == ["Task"] else None
        epic = None
        if len(epics) == 1:
            name, number = epics[0].split("#")
            epic = (name or "acme/widgets", int(number))
        assert tracking_hints("\n".join(chosen), "acme/widgets", {"Task"}) == (kind, epic)
