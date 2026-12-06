# SPDX-License-Identifier: Apache-2.0
"""Offline, bounded sprint planning metadata and immutable proposal models."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path

from safo import bounded

MAX_BYTES = 1024 * 1024
MAX_ITEM_BYTES = 64 * 1024
MAX_ITEMS = 500
MAX_EDGES = 2000
MAX_SELECTED = 100
MAX_TEXT = 4096
_ID = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#[1-9][0-9]*\Z", re.ASCII)


@dataclass(frozen=True)
class CostGate:
    category: str
    amount: str | None
    unit: str | None
    payer: str | None
    cap: str | None
    evidence: str | None


@dataclass(frozen=True)
class OwnerGate:
    kind: str
    reference: str | None


@dataclass(frozen=True)
class CapacityEstimate:
    maximum: int | None
    evidence: str | None


@dataclass(frozen=True)
class Wave:
    epic: str
    items: tuple[str, ...]


@dataclass(frozen=True)
class Item:
    identifier: str
    dependencies: tuple[str, ...]
    gates: tuple[OwnerGate, ...] | None
    costs: tuple[CostGate, ...] | None


@dataclass(frozen=True)
class Plan:
    sprint: str
    snapshot_digest: str
    waves: tuple[Wave, ...]
    cost_gates: tuple[CostGate, ...]
    owner_batch: tuple[OwnerGate, ...]
    capacity: CapacityEstimate
    excluded: tuple[str, ...]
    selected: tuple[str, ...]
    warnings: tuple[str, ...]
    manifest: tuple[Item, ...]

    def __post_init__(self) -> None:
        if len(self.selected) > MAX_SELECTED:
            raise ValueError("too many selected items")


def _text(value: object, *, nullable: bool = False) -> str | None:
    if value is None and nullable:
        return None
    if not isinstance(value, str) or not value or len(value.encode("utf-8")) > MAX_TEXT:
        raise ValueError("invalid or oversized text")
    return value


def _object(value: object, keys: set[str]) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != keys:
        raise ValueError("invalid fields")
    return value


def _identifier(value: object) -> str:
    text = _text(value)
    if text is None or not _ID.fullmatch(text):
        raise ValueError("invalid identifier")
    return text


def _check_item_sizes(raw: bytes) -> None:
    """Bound each top-level value's raw JSON bytes before JSON parsing."""
    depth = 0
    quoted = escaped = False
    start: int | None = None
    for index, char in enumerate(raw):
        if quoted:
            if escaped:
                escaped = False
            elif char == 92:
                escaped = True
            elif char == 34:
                quoted = False
        elif char == 34:
            quoted = True
        elif char == 58 and depth == 1 and start is None:
            start = index + 1
        elif char in (123, 91):
            depth += 1
        elif char in (125, 93):
            if depth == 1 and start is not None:
                if len(raw[start:index].strip()) > MAX_ITEM_BYTES:
                    raise ValueError("item metadata exceeds size limit")
                start = None
            depth -= 1
        elif char == 44 and depth == 1 and start is not None:
            if len(raw[start:index].strip()) > MAX_ITEM_BYTES:
                raise ValueError("item metadata exceeds size limit")
            start = None


def parse_manifest(raw: bytes) -> tuple[Item, ...]:
    """Parse a JSON object keyed by issue ID; null gates and costs mean unknown."""
    try:
        if len(raw) > MAX_BYTES:
            raise ValueError("manifest exceeds size limit")
        _check_item_sizes(raw)
        data = bounded.loads(raw, MAX_BYTES)
        if not isinstance(data, dict) or len(data) > MAX_ITEMS:
            raise ValueError("invalid manifest")
        items: list[Item] = []
        edges = 0
        for key, value in data.items():
            identifier = _identifier(key)
            row = _object(value, {"dependencies", "gates", "costs"})
            deps = row["dependencies"]
            if not isinstance(deps, list):
                raise ValueError("invalid dependencies")
            dependencies = tuple(sorted(_identifier(dep) for dep in deps))
            if len(set(dependencies)) != len(dependencies):
                raise ValueError("duplicate dependency")
            edges += len(dependencies)
            if edges > MAX_EDGES:
                raise ValueError("too many dependencies")
            gates_data = row["gates"]
            gates = None
            if gates_data is not None:
                if not isinstance(gates_data, list) or len(gates_data) > MAX_ITEMS:
                    raise ValueError("invalid gates")
                gate_list = []
                for gate in gates_data:
                    g = _object(gate, {"kind", "reference"})
                    kind = _text(g["kind"])
                    if kind is None:
                        raise ValueError("invalid gate")
                    gate_list.append(OwnerGate(kind, _text(g["reference"], nullable=True)))
                gates = tuple(sorted(gate_list, key=lambda g: (g.kind, g.reference or "")))
            costs_data = row["costs"]
            costs = None
            if costs_data is not None:
                if not isinstance(costs_data, list) or len(costs_data) > MAX_ITEMS:
                    raise ValueError("invalid costs")
                cost_list = []
                for cost in costs_data:
                    c = _object(cost, {"category", "amount", "unit", "payer", "cap", "evidence"})
                    category = _text(c["category"])
                    if category is None:
                        raise ValueError("invalid cost")
                    cost_list.append(
                        CostGate(
                            category,
                            *(_text(c[k], nullable=True) for k in ("amount", "unit", "payer", "cap", "evidence")),
                        )
                    )
                costs = tuple(sorted(cost_list, key=lambda c: json.dumps(asdict(c), sort_keys=True)))
            items.append(Item(identifier, dependencies, gates, costs))
        by_id = {item.identifier: item for item in items}
        remaining = {item.identifier: set(item.dependencies) for item in items}
        if any(dep not in by_id for deps in remaining.values() for dep in deps):
            raise ValueError("unknown dependency")
        while remaining:
            ready = {key for key, deps in remaining.items() if not deps}
            if not ready:
                raise ValueError("dependency cycle")
            remaining = {key: deps - ready for key, deps in remaining.items() if key not in ready}
        return tuple(sorted(items, key=lambda item: item.identifier))
    except (ValueError, UnicodeError, RecursionError):
        raise ValueError("invalid planning manifest") from None


def load_manifest(path: Path) -> tuple[Item, ...]:
    return parse_manifest(bounded.read_bounded(path, MAX_BYTES + 1))


def plan_digest(plan: Plan) -> str:
    """Hash deterministic JSON including the complete manifest and proposal."""
    encoded = json.dumps(asdict(plan), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()
