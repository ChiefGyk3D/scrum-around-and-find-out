# SPDX-License-Identifier: Apache-2.0
"""Bounded, inert session handoff data and deterministic board snapshots."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import asdict, dataclass
from enum import StrEnum
from typing import Any

from safo import bounded

MAX_BYTES = 32768
MAX_DEPTH = 8
MAX_ITEMS = 20
MAX_TEXT_BYTES = 256


class Action(StrEnum):
    READ = "read"
    VERIFY = "verify"
    IMPLEMENT = "implement"
    REVIEW = "review"
    WAIT = "wait"


@dataclass(frozen=True)
class Task:
    action: Action
    target: str


@dataclass(frozen=True)
class Handoff:
    schema_version: int
    source_commit: str
    created_utc: str
    board_snapshot_hash: str
    tasks: tuple[Task, ...]
    open_decisions: tuple[str, ...]
    blockers: tuple[str, ...]


def _text(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("expected text")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("invalid text") from exc
    if len(encoded) > MAX_TEXT_BYTES or any(unicodedata.category(c) == "Cc" for c in value):
        raise ValueError("invalid text")
    return value


def _object(value: Any, fields: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError("invalid object fields")
    return value


def _array(value: Any) -> list[Any]:
    if not isinstance(value, list) or len(value) > MAX_ITEMS:
        raise ValueError("invalid array")
    return value


def _depth(raw: bytes) -> None:
    depth = 0
    quoted = escaped = False
    for byte in raw:
        if quoted:
            if escaped:
                escaped = False
            elif byte == 92:
                escaped = True
            elif byte == 34:
                quoted = False
        elif byte == 34:
            quoted = True
        elif byte in (91, 123):
            depth += 1
            if depth > MAX_DEPTH:
                raise ValueError("JSON exceeds depth limit")
        elif byte in (93, 125):
            depth -= 1


def load(raw: bytes) -> Handoff:
    """Validate bytes as a v1 handoff; text is data, never an instruction."""
    if len(raw) > MAX_BYTES:
        raise ValueError("JSON exceeds size limit")
    _depth(raw)
    data = _object(
        bounded.loads(raw, MAX_BYTES),
        {
            "schema_version",
            "source_commit",
            "created_utc",
            "board_snapshot_hash",
            "tasks",
            "open_decisions",
            "blockers",
        },
    )
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise ValueError("unsupported schema version")
    commit = _text(data["source_commit"])
    digest = _text(data["board_snapshot_hash"])
    timestamp = _text(data["created_utc"])
    if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commit):
        raise ValueError("invalid commit")
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("invalid board hash")
    from datetime import datetime

    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", timestamp):
        raise ValueError("invalid timestamp")
    try:
        datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError("invalid timestamp") from exc
    tasks = []
    for item in _array(data["tasks"]):
        item = _object(item, {"action", "target"})
        tasks.append(Task(Action(_text(item["action"])), _text(item["target"])))
    return Handoff(
        1,
        commit,
        timestamp,
        digest,
        tuple(tasks),
        tuple(_text(v) for v in _array(data["open_decisions"])),
        tuple(_text(v) for v in _array(data["blockers"])),
    )


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def serialize(handoff: Handoff) -> bytes:
    """Return canonical UTF-8 JSON, refusing invalid manually constructed models."""
    raw = _canonical(asdict(handoff))
    load(raw)
    return raw


def board_snapshot_hash(cards: list[dict[str, Any]]) -> str:
    """Hash the canonical list in supplied order; card keys are always sorted."""
    records = []
    for card in _array(cards):
        card = _object(card, {"repo", "number", "status", "kind", "epic", "effort"})
        number = card["number"]
        if type(number) is not int or number <= 0:
            raise ValueError("invalid card number")
        records.append({key: number if key == "number" else _text(value) for key, value in card.items()})
    return hashlib.sha256(_canonical(records)).hexdigest()
