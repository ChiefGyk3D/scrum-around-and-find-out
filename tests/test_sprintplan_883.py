# SPDX-License-Identifier: Apache-2.0
import json
import random
from dataclasses import replace
from typing import Any

import pytest

from safo.sprintplan import CapacityEstimate, Plan, parse_manifest, plan_digest


def manifest(deps: list[str] | None = None) -> dict[str, Any]:
    return {"a/b#1": {"dependencies": deps or [], "gates": None, "costs": None}}


def encode(data: object) -> bytes:
    return json.dumps(data).encode()


def plan(data: bytes) -> Plan:
    return Plan("s", "d", (), (), (), CapacityEstimate(None, None), (), (), (), parse_manifest(data))


def test_valid_and_digest() -> None:
    data = manifest()
    p = plan(encode(data))
    assert p.manifest[0].gates is None
    assert plan_digest(p) == plan_digest(plan(json.dumps(data, sort_keys=True).encode()))
    assert plan_digest(p) != plan_digest(replace(p, sprint="other"))
    row = data["a/b#1"]
    assert isinstance(row, dict)
    row["gates"] = []
    assert plan_digest(p) != plan_digest(plan(encode(data)))
    row["costs"] = []
    assert plan_digest(p) != plan_digest(plan(encode(data)))
    data["a/b#2"] = {"dependencies": [], "gates": None, "costs": None}
    row["dependencies"] = ["a/b#2"]
    assert plan_digest(p) != plan_digest(plan(encode(data)))


def test_rejections() -> None:
    samples = [
        b"{}" + b" " * (1024 * 1024),
        b'{"x":1,"x":2}',
        b"[" * 65 + b"]" * 65,
        encode({"a/b#1": {"dependencies": [], "gates": None, "costs": None, "extra": 1}}),
        encode(manifest(["a/b#2"])),
        encode(manifest(["a/b#1"])),
        encode({"a/b#1": {"dependencies": [], "gates": [{"kind": "x" * 4097, "reference": None}], "costs": None}}),
    ]
    for raw in samples:
        with pytest.raises(ValueError):
            parse_manifest(raw)


def test_random_graphs() -> None:
    rng = random.Random(883)  # noqa: S311 -- deterministic graph fixtures
    for _ in range(100):
        graph = [[rng.randrange(4) == 0 for _ in range(4)] for _ in range(4)]
        reach = [row[:] for row in graph]
        for k in range(4):
            for i in range(4):
                for j in range(4):
                    reach[i][j] |= reach[i][k] and reach[k][j]
        data = {
            f"a/b#{i + 1}": {
                "dependencies": [f"a/b#{j + 1}" for j in range(4) if graph[i][j]],
                "gates": None,
                "costs": None,
            }
            for i in range(4)
        }
        cyclic = any(reach[i][i] for i in range(4))
        if cyclic:
            with pytest.raises(ValueError):
                parse_manifest(encode(data))
        else:
            assert len(parse_manifest(encode(data))) == 4


def test_hostile_text_is_data() -> None:
    data = manifest()
    row = data["a/b#1"]
    assert isinstance(row, dict)
    row["gates"] = [{"kind": "$(touch /tmp/no)", "reference": "\u001b[31m"}]
    result = parse_manifest(encode(data))
    assert result[0].gates is not None
    assert result[0].gates[0].kind == "$(touch /tmp/no)"


def test_item_bytes_boundary() -> None:
    row = b'{"dependencies":[],"gates":null,"costs":null}'
    prefix = b'{"a/b#1":'
    at_limit = prefix + row[:-1] + b" " * (65536 - len(row)) + b"}}"
    assert len(parse_manifest(at_limit)) == 1
    with pytest.raises(ValueError):
        parse_manifest(at_limit[:-2] + b" " + at_limit[-2:])


def test_item_count_boundary() -> None:
    data: dict[str, Any] = {f"a/b#{i}": {"dependencies": [], "gates": None, "costs": None} for i in range(1, 502)}
    last = data.pop("a/b#501")
    assert len(parse_manifest(encode(data))) == 500
    data["a/b#501"] = last
    with pytest.raises(ValueError):
        parse_manifest(encode(data))


def test_edge_count_boundary() -> None:
    data: dict[str, Any] = {f"a/b#{i}": {"dependencies": [], "gates": None, "costs": None} for i in range(1, 407)}
    for i in range(401, 406):
        data[f"a/b#{i}"]["dependencies"] = [f"a/b#{j}" for j in range(1, 401)]
    assert len(parse_manifest(encode(data))) == 406
    data["a/b#406"]["dependencies"] = ["a/b#1"]
    with pytest.raises(ValueError):
        parse_manifest(encode(data))


def test_unknown_gate_and_cost_remain_unknown() -> None:
    item = parse_manifest(encode(manifest()))[0]
    assert item.gates is None
    assert item.costs is None
    data = manifest()
    data["a/b#1"]["costs"] = [
        {"category": "fee", "amount": None, "unit": None, "payer": None, "cap": None, "evidence": None}
    ]
    cost = parse_manifest(encode(data))[0].costs
    assert cost is not None and cost[0].amount is None


def test_digest_key_order_and_whitespace() -> None:
    raw = b'{"a/b#1":{"dependencies":[],"gates":null,"costs":null}}'
    other = b'{ "a/b#1" : { "costs": null, "gates": null, "dependencies": [] } }'
    assert plan_digest(plan(raw)) == plan_digest(plan(other))


@pytest.mark.parametrize("field", ["kind", "reference"])
def test_digest_gate_fields(field: str) -> None:
    data = manifest()
    gate = {"kind": "owner", "reference": "ref"}
    data["a/b#1"]["gates"] = [gate]
    before = plan_digest(plan(encode(data)))
    gate[field] = "changed"
    assert before != plan_digest(plan(encode(data)))


@pytest.mark.parametrize("field", ["category", "amount", "unit", "payer", "cap", "evidence"])
def test_digest_cost_fields(field: str) -> None:
    data = manifest()
    cost = {"category": "fee", "amount": "1", "unit": "USD", "payer": "owner", "cap": "2", "evidence": "ref"}
    data["a/b#1"]["costs"] = [cost]
    before = plan_digest(plan(encode(data)))
    cost[field] = "changed"
    assert before != plan_digest(plan(encode(data)))


@pytest.mark.parametrize("field", ["maximum", "evidence"])
def test_digest_capacity_fields(field: str) -> None:
    original = plan(encode(manifest()))
    changed = (
        replace(original.capacity, maximum=1) if field == "maximum" else replace(original.capacity, evidence="ref")
    )
    assert plan_digest(original) != plan_digest(replace(original, capacity=changed))


def test_digest_dependency() -> None:
    data = manifest()
    data["a/b#2"] = {"dependencies": [], "gates": None, "costs": None}
    before = plan_digest(plan(encode(data)))
    data["a/b#1"]["dependencies"] = ["a/b#2"]
    assert before != plan_digest(plan(encode(data)))


def test_digest_wave_order() -> None:
    from safo.sprintplan import Wave

    original = replace(plan(encode(manifest())), waves=(Wave("a", ("a/b#1",)), Wave("b", ("a/b#2",))))
    assert plan_digest(original) != plan_digest(replace(original, waves=original.waves[::-1]))


def test_manifest_bytes_boundary() -> None:
    raw = b"{}" + b" " * (1024 * 1024 - 2)
    assert parse_manifest(raw) == ()
    with pytest.raises(ValueError):
        parse_manifest(raw + b" ")


def test_text_bytes_boundary() -> None:
    data = manifest()
    data["a/b#1"]["gates"] = [{"kind": "x" * 4096, "reference": None}]
    assert parse_manifest(encode(data))[0].gates is not None
    data["a/b#1"]["gates"][0]["kind"] += "x"
    with pytest.raises(ValueError):
        parse_manifest(encode(data))


def test_item_size_checked_before_json(monkeypatch: pytest.MonkeyPatch) -> None:
    from safo import bounded

    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("JSON parser called before size check")

    monkeypatch.setattr(bounded, "loads", forbidden)
    with pytest.raises(ValueError):
        parse_manifest(b'{"a/b#1":{' + b" " * 65536 + b"}}")


def test_selected_count_boundary() -> None:
    original = plan(encode(manifest()))
    selected = tuple(f"a/b#{i}" for i in range(1, 102))
    assert len(replace(original, selected=selected[:100]).selected) == 100
    with pytest.raises(ValueError):
        replace(original, selected=selected)
