# SPDX-License-Identifier: Apache-2.0
"""Canonical approval requests reject ambiguous input."""

import pytest

from safo.approvalbroker.canonical import Refusal, _parse_value


@pytest.mark.parametrize(
    ("body", "accepted"),
    [
        (b'{"a":1,"b":2}', True),
        (rb'{"a":"\/"}', False),
        (rb'{"a":"\u000A"}', False),
        (rb'{"a":"\u000a"}', False),
        ('{"a":"😀"}'.encode(), True),
        (rb'{"a":"\ud83d\ude00"}', False),
        (rb'{"a":"e\u0301"}', False),
        (rb'{"a":"\u202e"}', False),
        (rb'{"a":"\u200b"}', False),
        (b'{"a":{"b":1,"a":2}}', False),
        (b'{"a":9007199254740992}', True),
        (b'{"a":-9007199254740992}', True),
        (b'{"a":9007199254740993}', False),
        (b'{"a":01}', False),
        (b'{"a":{"b":1,"b":2}}', False),
        (b'{"a":-0}', False),
    ],
)
def test_vectors(body: bytes, accepted: bool) -> None:
    if accepted:
        _parse_value(body)
    else:
        with pytest.raises(Refusal):
            _parse_value(body)


def test_version_one_request_schema_refuses_missing_and_unknown_fields() -> None:
    from safo.approvalbroker.canonical import validate_schema

    request = {
        "version": 1,
        "model": "m",
        "route": "r",
        "system": "",
        "messages": [{"content": "", "role": "user"}],
        "tools": [],
        "attachments": [],
        "sampling": {"temperature_milli": 0, "top_p_milli": 0},
        "output_max_tokens": 1,
        "caller": {"client": "c", "issue": "", "task": ""},
        "created": "2026-12-10T00:00:00Z",
        "expires": "2026-12-10T00:00:01Z",
    }
    validate_schema(request)
    for key in request:
        with pytest.raises(Refusal):
            validate_schema({k: v for k, v in request.items() if k != key})
    with pytest.raises(Refusal):
        validate_schema({**request, "unknown": 1})


def test_schema_boundaries_and_types() -> None:
    import copy

    from safo.approvalbroker.canonical import validate_schema

    base = {
        "version": 1,
        "model": "m",
        "route": "r",
        "system": "",
        "messages": [{"content": "", "role": "user"}],
        "tools": [],
        "attachments": [],
        "sampling": {"temperature_milli": 0, "top_p_milli": 0},
        "output_max_tokens": 1,
        "caller": {"client": "c", "issue": "", "task": ""},
        "created": "2026-12-10T00:00:00Z",
        "expires": "2026-12-10T00:00:01Z",
    }
    for key in base:
        bad = copy.deepcopy(base)
        bad[key] = None
        with pytest.raises(Refusal):
            validate_schema(bad)
    cases = [
        ("model", "a" * 128, "a" * 129),
        ("route", "a" * 64, "a" * 65),
        ("system", "é" * 32768, "é" * 32769),
        ("messages", [{"content": "", "role": "user"}] * 64, [{"content": "", "role": "user"}] * 65),
        ("output_max_tokens", 200000, 200001),
        ("expires", "2026-12-10T00:15:00Z", "2026-12-10T00:15:01Z"),
    ]
    for key, good, bad_value in cases:
        validate_schema({**base, key: good})
        with pytest.raises(Refusal):
            validate_schema({**base, key: bad_value})
    for changes in [
        {"model": "Upper"},
        {"attachments": [1]},
        {"expires": base["created"]},
        {"sampling": {"temperature_milli": 1.0, "top_p_milli": 0}},
        {"tools": [{"name": "x", "description": "", "schema": {}}] * 2},
        {"messages": []},
        {"output_max_tokens": 0},
    ]:
        with pytest.raises(Refusal):
            validate_schema({**base, **changes})


def test_nested_schema_limits() -> None:
    from safo.approvalbroker.canonical import validate_schema

    base = {
        "version": 1,
        "model": "m",
        "route": "r",
        "system": "",
        "messages": [{"content": "", "role": "user"}],
        "tools": [],
        "attachments": [],
        "sampling": {"temperature_milli": 0, "top_p_milli": 0},
        "output_max_tokens": 1,
        "caller": {"client": "c", "issue": "", "task": ""},
        "created": "2026-12-10T00:00:00Z",
        "expires": "2026-12-10T00:00:01Z",
    }
    tool = {"name": "x", "description": "", "schema": {}}
    for field, good, bad in [
        ("name", "x" * 64, "x" * 65),
        ("description", "é" * 2048, "é" * 2049),
        ("schema", {str(i): 0 for i in range(256)}, {str(i): 0 for i in range(257)}),
        ("schema", {"x": [[[[[[[]]]]]]]}, {"x": [[[[[[[[]]]]]]]]}),
    ]:
        validate_schema({**base, "tools": [{**tool, field: good}]})
        with pytest.raises(Refusal):
            validate_schema({**base, "tools": [{**tool, field: bad}]})
    validate_schema({**base, "tools": [{**tool, "name": str(i)} for i in range(16)]})
    with pytest.raises(Refusal):
        validate_schema({**base, "tools": [{**tool, "name": str(i)} for i in range(17)]})
    for key, maximum in [("temperature_milli", 2000), ("top_p_milli", 1000)]:
        validate_schema({**base, "sampling": {**base["sampling"], key: maximum}})
        for value in (-1, maximum + 1, True, None):
            with pytest.raises(Refusal):
                validate_schema({**base, "sampling": {**base["sampling"], key: value}})
    for key, maximum in [("client", 64), ("issue", 200), ("task", 128)]:
        validate_schema({**base, "caller": {**base["caller"], key: "a" * maximum}})
        with pytest.raises(Refusal):
            validate_schema({**base, "caller": {**base["caller"], key: "a" * (maximum + 1)}})
    for key, obj in [
        ("caller", base["caller"]),
        ("sampling", base["sampling"]),
        ("messages", base["messages"][0]),
        ("tools", tool),
    ]:
        for subkey in obj:
            for changed in ({k: v for k, v in obj.items() if k != subkey}, {**obj, subkey: None}, {**obj, "extra": 1}):
                with pytest.raises(Refusal):
                    validate_schema({**base, key: [changed] if key in ("messages", "tools") else changed})


def test_request_parsing_requires_canonical_and_schema() -> None:
    from safo.approvalbroker.canonical import MAX_REQUEST_BYTES, parse_request

    with pytest.raises(Refusal, match="schema"):
        parse_request(b"{}")
    with pytest.raises(Refusal, match="too_large"):
        parse_request(b" " * (MAX_REQUEST_BYTES + 1))
