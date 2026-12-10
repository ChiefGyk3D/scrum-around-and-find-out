# SPDX-License-Identifier: Apache-2.0
"""Canonical approval requests reject ambiguous input."""

from typing import Any

import pytest

from safo.approvalbroker.canonical import Refusal, _parse_value


def valid_request() -> dict[str, Any]:
    return {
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


@pytest.mark.parametrize(
    ("body", "code"),
    [
        (b'{"a":1,"b":2}', "ok"),
        (
            b'{"attachments":[],"caller":{"client":"c","issue":"","task":""},"created":"2026-12-10T00:00:00Z","expires":"2026-12-10T00:00:01Z","messages":[{"content":"","role":"user"}],"model":"m","output_max_tokens":1,"route":"r","sampling":{"temperature_milli":0,"top_p_milli":0},"system":"","tools":[{"description":"","name":"Foo","schema":{}},{"description":"","name":"foo","schema":{}}],"version":1}',
            "request_schema",
        ),
        (rb'{"a":"\/"}', "noncanonical"),
        (rb'{"a":"\u000A"}', "noncanonical"),
        (rb'{"a":"\u000a"}', "noncanonical"),
        ('{"a":"😀"}'.encode(), "ok"),
        (rb'{"a":"\ud83d\ude00"}', "noncanonical"),
        (rb'{"a":"e\u0301"}', "unicode"),
        (rb'{"a":"\u202e"}', "unicode"),
        (rb'{"a":"\u200b"}', "unicode"),
        (rb'{"a":"\udb40\udc01"}', "unicode"),
        (rb'{"a":"\ufe0f"}', "unicode"),
        (b'{"a":{"b":1,"a":2}}', "noncanonical"),
        (b'{"a":9007199254740992}', "ok"),
        (b'{"a":-9007199254740992}', "ok"),
        (b'{"a":9007199254740993}', "number"),
        (b'{"a":01}', "bad_json"),
        (b'{"a":{"b":1,"b":2}}', "duplicate"),
        (b'{"a":-0}', "number"),
        (b'{"time":"2026-12-10T12:34:56Z"}', "timestamp_ok"),
        (b'{"time":"2026-12-10T12:34:56.000Z"}', "timestamp_bad"),
    ],
)
def test_vectors(body: bytes, code: str) -> None:
    from safo.approvalbroker.canonical import validate_schema

    if code == "request_schema":
        from safo.approvalbroker.canonical import parse_request

        with pytest.raises(Refusal, match=r"^schema$"):
            parse_request(body)
    elif code.startswith("timestamp_"):
        value = _parse_value(body)
        request = valid_request()
        request["created"] = value["time"]
        request["expires"] = "2026-12-10T12:35:00Z"
        if code == "timestamp_ok":
            validate_schema(request)
        else:
            with pytest.raises(Refusal, match=r"^schema$"):
                validate_schema(request)
    elif code == "ok":
        _parse_value(body)
    else:
        with pytest.raises(Refusal) as exc:
            _parse_value(body)
        assert exc.value.code == code


def test_version_one_request_schema_refuses_missing_and_unknown_fields() -> None:
    from safo.approvalbroker.canonical import validate_schema

    request = valid_request()
    validate_schema(request)
    for key in request:
        with pytest.raises(Refusal):
            validate_schema({k: v for k, v in request.items() if k != key})
    with pytest.raises(Refusal):
        validate_schema({**request, "unknown": 1})


def test_schema_boundaries_and_types() -> None:
    import copy

    from safo.approvalbroker.canonical import validate_schema

    base = valid_request()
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
    changes_list: list[dict[str, Any]] = [
        {"model": "Upper"},
        {"attachments": [1]},
        {"expires": base["created"]},
        {"sampling": {"temperature_milli": 1.0, "top_p_milli": 0}},
        {"tools": [{"name": "x", "description": "", "schema": {}}] * 2},
        {"messages": []},
        {"output_max_tokens": 0},
    ]
    for changes in changes_list:
        with pytest.raises(Refusal):
            validate_schema({**base, **changes})


def test_nested_schema_limits() -> None:
    from safo.approvalbroker.canonical import validate_schema

    base = valid_request()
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


@pytest.mark.parametrize("key", sorted(valid_request()))
@pytest.mark.parametrize("missing", [True, False])
def test_each_request_key_required_and_typed(key: str, missing: bool) -> None:
    from safo.approvalbroker.canonical import validate_schema

    request = valid_request()
    if missing:
        del request[key]
    else:
        request[key] = None
    with pytest.raises(Refusal, match=r"^schema$"):
        validate_schema(request)


@pytest.mark.parametrize(
    ("key", "value", "accepted"),
    [
        ("version", 2, False),
        ("model", "A", False),
        ("model", "", False),
        ("model", "a" * 129, False),
        ("route", "", False),
        ("route", "a" * 65, False),
        ("system", "é" * 32768, True),
        ("system", "é" * 32768 + "a", False),
        ("messages", [], False),
        *[("messages", [{"content": "", "role": "user"}] * n, n <= 64) for n in (1, 64, 65)],
        ("messages", [{"content": "", "role": "system"}], False),
        *[("messages", [{"content": "a" * n, "role": "user"}], n <= 65536) for n in (65536, 65537)],
        ("attachments", [1], False),
        *[("output_max_tokens", n, 1 <= n <= 200000) for n in (0, 1, 200000, 200001)],
        ("created", "2026-12-10", False),
        ("expires", "2026-12-10T00:00:01.000Z", False),
        ("expires", "2026-12-10T00:00:00Z", False),
        ("expires", "2026-12-10T00:15:00Z", True),
        ("expires", "2026-12-10T00:15:01Z", False),
    ],
)
def test_request_boundaries(key: str, value: Any, accepted: bool) -> None:
    from safo.approvalbroker.canonical import validate_schema

    request = valid_request()
    request[key] = value
    if accepted:
        validate_schema(request)
    else:
        with pytest.raises(Refusal, match=r"^schema$"):
            validate_schema(request)


@pytest.mark.parametrize(
    ("group", "key", "value", "accepted"),
    [
        *[("sampling", "temperature_milli", n, n <= 2000) for n in (0, 2000, 2001)],
        ("sampling", "temperature_milli", 1.0, False),
        *[("sampling", "top_p_milli", n, n <= 1000) for n in (0, 1000, 1001)],
        ("caller", "client", "Bad", False),
        *[("caller", "issue", "a" * n, n <= 200) for n in (200, 201)],
        *[("caller", "task", "a" * n, n <= 128) for n in (128, 129)],
    ],
)
def test_nested_boundaries(group: str, key: str, value: Any, accepted: bool) -> None:
    from safo.approvalbroker.canonical import validate_schema

    request = valid_request()
    request[group][key] = value
    if accepted:
        validate_schema(request)
    else:
        with pytest.raises(Refusal, match=r"^schema$"):
            validate_schema(request)


@pytest.mark.parametrize("size", [262144, 262145])
def test_total_size_boundary(size: int) -> None:
    import json

    from safo.approvalbroker.canonical import parse_request

    request = valid_request()
    request["messages"] = [{"content": "", "role": "user"} for _ in range(4)]
    baseline = len(json.dumps(request, sort_keys=True, separators=(",", ":")).encode())
    remaining = size - baseline
    for message in request["messages"]:
        count = min(remaining, 65536)
        message["content"] = "a" * count
        remaining -= count
    body = json.dumps(request, sort_keys=True, separators=(",", ":")).encode()
    assert len(body) == size
    if size == 262144:
        parse_request(body)
    else:
        with pytest.raises(Refusal, match=r"^too_large$"):
            parse_request(body)


@pytest.mark.parametrize(
    ("tools", "accepted"),
    [
        *[([{"name": str(i), "description": "", "schema": {}} for i in range(n)], n == 16) for n in (16, 17)],
        ([{"name": "x", "description": "", "schema": {}}] * 2, False),
        *[
            ([{"name": name, "description": "", "schema": {}} for name in pair], accepted)
            for pair, accepted in [(("Foo", "foo"), False), (("Foo", "Bar"), True), (("FOO", "foo"), False)]
        ],
        ([{"name": "bad name", "description": "", "schema": {}}], False),
        *[([{"name": "x", "description": "a" * n, "schema": {}}], n == 4096) for n in (4096, 4097)],
        ([{"name": "x", "description": "", "schema": {"x": [[[[[[[]]]]]]]}}], True),
        ([{"name": "x", "description": "", "schema": {"x": [[[[[[[[]]]]]]]]}}], False),
        *[([{"name": "x", "description": "", "schema": {str(i): 0 for i in range(n)}}], n == 256) for n in (256, 257)],
    ],
)
def test_tool_boundaries(tools: list[dict[str, Any]], accepted: bool) -> None:
    from safo.approvalbroker.canonical import validate_schema

    request = valid_request()
    request["tools"] = tools
    if accepted:
        validate_schema(request)
    else:
        with pytest.raises(Refusal, match=r"^schema$"):
            validate_schema(request)


@pytest.mark.parametrize(
    "char",
    [
        "\U000e0001",
        "\ufe0f",
        "\u034f",
        "\u180e",
        "\u200d",
        "\u00a0",
        "\u3000",
        "\u2028",
        "\u2029",
        "\ufeff",
        "\u0378",
        "\ue000",
        "\x01",
        "\u115f",
        "\ufff0",
    ],
)
@pytest.mark.parametrize("key", [False, True])
@pytest.mark.parametrize("escaped", [False, True])
def test_forbidden_unicode_in_keys_and_values(char: str, key: bool, escaped: bool) -> None:
    import json

    obj = {char: "x"} if key else {"x": char}
    body = json.dumps(obj, ensure_ascii=escaped, separators=(",", ":")).encode()
    with pytest.raises(Refusal, match=r"^unicode$"):
        _parse_value(body)


def test_surrogate_escape_refused() -> None:
    with pytest.raises(Refusal, match=r"^unicode$"):
        _parse_value(rb'{"x":"\ud800"}')


def test_allowed_unicode_and_whitespace() -> None:
    import json

    value = {"é 漢": "é 漢 \t\n"}
    assert _parse_value(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()) == value


def test_display_lines_is_distinct_and_printable() -> None:
    from safo.approvalbroker.canonical import display_lines

    requests = [
        {**valid_request(), "system": value}
        for value in ("A", "Aé", "A\\u{00E9}", "A\n", "A\\n", "A\t", "A😀", "A\ufe0f", "A\U000e0001")
    ]
    displays = [display_lines(request) for request in requests]
    assert len({tuple(lines) for lines in displays}) == len(requests)
    assert all(32 <= ord(char) <= 126 for lines in displays for line in lines for char in line)
    assert any(r"\u{00E9}" in line for line in displays[1])
    assert any(r"\n" in line for line in displays[3])
    assert len(displays[0]) == len(valid_request())
    assert displays[0][0].startswith('"attachments":')
