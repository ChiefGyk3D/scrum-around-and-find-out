# SPDX-License-Identifier: Apache-2.0
"""Reconcile tracking hints through an in-process GitHub transport."""

import argparse
import dataclasses
import json
from collections.abc import Mapping
from typing import Any, cast

import pytest

from fakegh import FakeGitHub
from fakegh.item_ops import _item
from safo.errors import ApiError
from safo.graphql import Client, operation_name
from safo.modes.reconcile import run
from safo.schema import Field, Option
from world import build_world, load_test_board, make_context


class LocalClient(Client):
    def __init__(self, fake: FakeGitHub) -> None:
        super().__init__(fake.token, "https://example.invalid/graphql")
        self.fake = fake

    def execute(
        self, document: str, variables: Mapping[str, Any] | None = None, *, dry_result: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        op = operation_name(document)
        status, _, payload, _ = self.fake.respond(
            {"query": document, "variables": variables or {}, "operationName": op}, f"Bearer {self.fake.token}"
        )
        data = json.loads(payload)
        if status != 200 or data.get("errors"):
            raise ApiError("fake read failed")
        return cast(dict[str, Any], data["data"])


def scenario(
    body: str, *, state: str = "OPEN", fail_body: bool = False, fail_epic: bool = False, held: bool = False
) -> tuple[int, str, str | None, str | None]:
    fake = FakeGitHub()
    board = load_test_board()
    board = dataclasses.replace(
        board, fields=(*board.fields, Field("Kind", "single_select", (Option("Task"),)), Field("Epic", "text"))
    )
    _, project = build_world(fake, board)
    content = fake.add_content("acme/widgets", "Issue", 1)
    fake.handlers["ReconcileBody"] = lambda f, v: {"node": {"body": body}}
    fake.handlers["ReconcileTracking"] = lambda f, v: {
        "node": {"kind": {"__typename": "Value"} if held else None, "epic": None}
    }
    fake.handlers["ReconcileEpic"] = lambda f, v: {"repository": {"issue": {"state": state}}}
    if fail_body:
        fake.handlers["ReconcileBody"] = lambda f, v: (_ for _ in ()).throw(OSError("secret"))
    if fail_epic:
        fake.handlers["ReconcileEpic"] = lambda f, v: (_ for _ in ()).throw(OSError("secret"))

    def set_text(f: FakeGitHub, v: dict[str, Any]) -> dict[str, Any]:
        _, item = _item(f, v)
        item.values[v["fieldId"]] = v["text"]
        return {"updateProjectV2ItemFieldValue": {"projectV2Item": {"id": item.id}}}

    fake.handlers["SetText"] = set_text
    ctx, out = make_context(fake, board, LocalClient(fake))
    code = run(ctx, argparse.Namespace())
    item = next(i for i in project.items if i.content_id == content.id)
    return code, out.getvalue(), fake.value(project, item, "Kind"), fake.value(project, item, "Epic")


def test_both_present() -> None:
    code, text, kind, epic = scenario("Kind: Task\nEpic: #42")
    assert (code, kind, epic) == (0, "Task", "acme/widgets#42"), text


@pytest.mark.parametrize(
    ("body", "state", "kind", "epic"),
    [
        ("Epic: #42", "OPEN", None, "acme/widgets#42"),
        ("Kind: Unknown\nEpic: #42", "OPEN", None, "acme/widgets#42"),
        ("Kind: Task\nEpic: #42", "CLOSED", "Task", None),
        ("Kind: Task\nEpic: #42\nEpic: #43", "OPEN", "Task", None),
        ("Kind: Task\nEpic: acme/manuals#42", "OPEN", "Task", "acme/manuals#42"),
    ],
)
def test_hints(body: str, state: str, kind: str | None, epic: str | None) -> None:
    code, text, actual_kind, actual_epic = scenario(body, state=state)
    assert (actual_kind, actual_epic) == (kind, epic), text
    assert code == (0 if kind and epic else 1), text


def test_closed_epic() -> None:
    code, text, kind, epic = scenario("Kind: Task\nEpic: #42", state="CLOSED")
    assert (code, kind, epic) == (1, "Task", None), text
    assert "HUMAN MISSING Epic" in text


def test_epic_failure_keeps_kind() -> None:
    code, text, kind, epic = scenario("Kind: Task\nEpic: #42", fail_epic=True)
    assert (code, kind, epic) == (1, "Task", None), text


def test_body_failure() -> None:
    code, text, kind, epic = scenario("", fail_body=True)
    assert (code, kind, epic) == (1, None, None), text
    assert "secret" not in text


def test_already_set() -> None:
    code, text, kind, epic = scenario("Kind: Task\nEpic: #42", held=True)
    assert kind is None and epic == "acme/widgets#42", text
    assert code == 1


def test_hostile_body_not_echoed() -> None:
    body = "SECRET\x1b[31m" + "x" * 10_000_000 + "\nEpic: #\uff11\uff12"
    code, text, kind, epic = scenario(body)
    assert (code, kind, epic) == (1, None, None)
    assert "SECRET" not in text and "\x1b" not in text
