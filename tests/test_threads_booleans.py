# SPDX-License-Identifier: Apache-2.0
"""isResolved and isOutdated must be real booleans; anything else is an unreadable answer, never "resolved" (#762)."""

from __future__ import annotations

import json
import subprocess
from typing import Any

import pytest

from safo.threads import EXIT_READ, Gh, ThreadsError, fetch_threads, fetch_unresolved_thread_ids


def node(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": "PRRT_1",
        "isResolved": False,
        "isOutdated": False,
        "path": "a.py",
        "line": 3,
        "comments": {
            "pageInfo": {"hasNextPage": False},
            "nodes": [{"databaseId": 1, "author": {"login": "rev"}, "body": "fix"}],
        },
    }
    base.update(over)
    return base


def gh_with(nodes: list[dict[str, Any]]) -> Gh:
    block = {"nodes": nodes, "pageInfo": {"hasNextPage": False, "endCursor": ""}}
    body = json.dumps({"data": {"repository": {"pullRequest": {"reviewThreads": block}}}})
    return Gh("/fake/gh", {}, lambda argv, **kw: subprocess.CompletedProcess(argv, 0, body, ""))


BAD = ["false", "true", "", 0, 1, None, [], {}, "False"]


@pytest.mark.parametrize("value", BAD)
def test_a_non_boolean_is_resolved_is_unreadable(value: Any) -> None:
    with pytest.raises(ThreadsError) as caught:
        fetch_threads(gh_with([node(isResolved=value)]), "o/r", 1)
    assert caught.value.code == EXIT_READ


@pytest.mark.parametrize("value", BAD)
def test_a_non_boolean_is_outdated_is_unreadable(value: Any) -> None:
    with pytest.raises(ThreadsError):
        fetch_threads(gh_with([node(isOutdated=value)]), "o/r", 1)


@pytest.mark.parametrize("key", ["isResolved", "isOutdated"])
def test_a_missing_key_is_unreadable(key: str) -> None:
    n = node()
    del n[key]
    with pytest.raises(ThreadsError):
        fetch_threads(gh_with([n]), "o/r", 1)


def test_a_resolved_thread_with_a_malformed_outdated_flag_is_still_unreadable() -> None:
    with pytest.raises(ThreadsError):
        fetch_threads(gh_with([node(isResolved=True, isOutdated="no")]), "o/r", 1)


def test_real_booleans_still_work() -> None:
    found = fetch_threads(
        gh_with([node(), node(id="PRRT_2", isResolved=True), node(id="PRRT_3", isOutdated=True)]), "o/r", 1
    )
    assert [t.thread_id for t in found] == ["PRRT_1", "PRRT_3"] and found[1].outdated is True


@pytest.mark.parametrize("value", BAD)
def test_status_fetch_rejects_non_boolean_flags(value: Any) -> None:
    for field in ("isResolved", "isOutdated"):
        with pytest.raises(ThreadsError) as caught:
            fetch_unresolved_thread_ids(gh_with([node(**{field: value})]), "o/r", 1)
        assert caught.value.code == EXIT_READ


def test_status_fetch_rejects_resolved_thread_with_malformed_outdated_flag() -> None:
    with pytest.raises(ThreadsError) as caught:
        fetch_unresolved_thread_ids(gh_with([node(isResolved=True, isOutdated="no")]), "o/r", 1)
    assert caught.value.code == EXIT_READ
