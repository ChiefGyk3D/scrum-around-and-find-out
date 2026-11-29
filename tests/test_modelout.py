# SPDX-License-Identifier: Apache-2.0
"""Fail-closed validation for text returned by an untrusted model."""

from __future__ import annotations

from typing import Any

import pytest

from safo.modelout import (
    Field,
    ModelOutputRejected,
    RejectionCounter,
    Schema,
    bounded_text,
    closed_label,
    parse_json_reply,
)

OBJECT = Schema((Field("result", "label", allowed=("accept", "reject")),))


@pytest.mark.parametrize(
    ("reply", "want"),
    [
        ('{"result":"accept"}', {"result": "accept"}),
        ('```json\n{"result":"reject"}\n```', {"result": "reject"}),
        ('```\n{"result":"accept"}\n```', {"result": "accept"}),
    ],
)
def test_json_reply_accepts_strict_json_or_one_outer_fence(reply: str, want: dict[str, str]) -> None:
    assert parse_json_reply(reply, schema=OBJECT, max_bytes=100) == want


# The hostile-reply fixtures are not on this branch, so these required cases are inline.
@pytest.mark.parametrize(
    ("reply", "reason"),
    [
        ('```json\n```json\n{"result":"accept"}\n```\n```', "invalid_json"),
        ('Here is the answer: {"result":"accept"}', "invalid_json"),
        ('{"result":"accept"', "invalid_json"),
        ('{"result":"accept","result":"reject"}', "duplicate_key"),
        ('{"result":NaN}', "nonfinite_number"),
        ('["accept"]', "wrong_top_level"),
        ('{"result":"maybe"}', "label_not_allowed"),
        ('{"result":"accept","extra":1}', "unexpected_field"),
    ],
)
def test_hostile_json_replies_are_rejected(reply: str, reason: str) -> None:
    with pytest.raises(ModelOutputRejected) as caught:
        parse_json_reply(reply, schema=OBJECT, max_bytes=200)
    assert caught.value.reason == reason and reply not in str(caught.value)


def test_rejection_exception_chain_never_retains_the_raw_reply() -> None:
    raw = '{"unique-private-sentinel":'
    with pytest.raises(ModelOutputRejected) as caught:
        parse_json_reply(raw, schema=OBJECT, max_bytes=100)
    assert caught.value.__cause__ is None and caught.value.__context__ is None
    assert "unique-private-sentinel" not in repr(caught.value)


def test_json_size_is_checked_in_bytes_before_the_parser(monkeypatch: pytest.MonkeyPatch) -> None:
    import safo.modelout as modelout

    def must_not_parse(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("parser reached")

    monkeypatch.setattr(vars(modelout)["json"], "loads", must_not_parse)
    with pytest.raises(ModelOutputRejected, match="too_large"):
        parse_json_reply('{"result":"' + "é" * 20 + '"}', schema=OBJECT, max_bytes=20)


def test_deep_json_is_rejected_before_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    import safo.modelout as modelout

    def must_not_parse(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("parser reached")

    monkeypatch.setattr(vars(modelout)["json"], "loads", must_not_parse)
    with pytest.raises(ModelOutputRejected, match="too_deep"):
        parse_json_reply('{"result":' + "[" * 65 + "0" + "]" * 65 + "}", schema=OBJECT, max_bytes=1000)


def test_schema_can_explicitly_allow_a_non_object_top_level() -> None:
    assert parse_json_reply('["ok"]', schema=Schema((), top_kind="array"), max_bytes=20) == ["ok"]


@pytest.mark.parametrize("value", ["maybe", 1, None])
def test_closed_label_rejects_values_outside_the_exact_string_list(value: object) -> None:
    with pytest.raises(ModelOutputRejected, match="label_not_allowed"):
        closed_label(value, ("yes", "no"))


@pytest.mark.parametrize(
    "text",
    [
        "https://example.com/x",
        "mailto:person@example.com",
        "www.example.com",
        "example.com/path",
        "hxxp://example.invalid",
        "example[.]com",
        "[label](https://example.com)",
        "<https://example.com>",
    ],
)
def test_bounded_text_rejects_links_and_common_defanging(text: str) -> None:
    with pytest.raises(ModelOutputRejected, match="link"):
        bounded_text(text, 200)


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("<b>bold</b>", "markup"),
        ("![alt](image.png)", "markup"),
        ("**bold**", "markup"),
        ("run `id`", "shell_construct"),
        ("run $(id)", "shell_construct"),
        ("use ${TOKEN}", "shell_construct"),
        ("words | sh", "shell_construct"),
        ("words | cat", "shell_construct"),
        ("words|cat", "shell_construct"),
        ("first; second", "shell_construct"),
        ("first && second", "shell_construct"),
        ("first || second", "shell_construct"),
        ("command > output", "shell_construct"),
        ("two\nlines", "control_character"),
        ("safe\u202etxt", "bidi_override"),
    ],
)
def test_bounded_text_rejects_rendering_shell_and_invisible_controls(text: str, reason: str) -> None:
    with pytest.raises(ModelOutputRejected) as caught:
        bounded_text(text, 200)
    assert caught.value.reason == reason and text not in str(caught.value)


@pytest.mark.parametrize(
    "text",
    [
        "see --!> here",
        "<!-- note --!>",
        "<img src=x",
        "</b",
        "<!DOCTYPE",
        "<?xml",
    ],
)
def test_bounded_text_rejects_every_html_comment_and_tag_form(text: str) -> None:
    with pytest.raises(ModelOutputRejected) as caught:
        bounded_text(text, 200)
    assert caught.value.reason == "markup" and text not in str(caught.value)


def test_bounded_text_accepts_clearly_plain_text_and_honors_length() -> None:
    assert bounded_text("A quiet week.", 20) == "A quiet week."
    assert bounded_text("Q&A and R&D notes, plain.", 40) == "Q&A and R&D notes, plain."
    with pytest.raises(ModelOutputRejected, match="text_too_long"):
        bounded_text("plain words", 5)


def test_markup_and_links_need_separate_explicit_permissions() -> None:
    assert bounded_text("See https://example.com", 100, allow_links=True) == "See https://example.com"
    assert bounded_text("**plain emphasis**", 100, allow_markup=True) == "**plain emphasis**"


def test_rejection_counter_records_reason_codes_only() -> None:
    counter = RejectionCounter()
    for text in ("https://example.com/secret", "another.example/path"):
        try:
            bounded_text(text, 100)
        except ModelOutputRejected as exc:
            counter.add(exc)
    assert counter.counts == {"link": 2} and "secret" not in repr(counter)


def test_draft_s4_can_validate_plain_title_and_body_without_wiring_the_caller() -> None:
    title = Field("title", "text", max_chars=80)
    body = Field("body", "text", max_chars=500)
    parsed = parse_json_reply(
        '{"title":"A bounded title","body":"A plain draft body."}',
        schema=Schema((title, body)),
        max_bytes=1000,
    )
    assert parsed == {"title": "A bounded title", "body": "A plain draft body."}
