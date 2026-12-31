# SPDX-License-Identifier: Apache-2.0
"""Bounded, prompt-free local dispatch and outcome measurements."""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from collections import defaultdict
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from safo import agy_quota, highwater

_LIMIT = 4 * 1024 * 1024


def _path() -> Path:
    return highwater.default_path().with_name("router-telemetry.jsonl")


def _validate(row: object) -> None:
    if not isinstance(row, dict):
        raise ValueError("invalid telemetry row")
    if set(row) != {"deterministic_tier", "model", "effort", "escalated", "rounds_to_clear", "quota_pct_delta"}:
        raise ValueError("invalid telemetry fields")
    for field in ("deterministic_tier", "model", "effort"):
        value = row[field]
        if type(value) is not str or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}", value):
            raise ValueError("invalid routing identifier")
    rounds, delta = row["rounds_to_clear"], row["quota_pct_delta"]
    if type(row["escalated"]) is not bool or (rounds is not None and (type(rounds) is not int or not 0 <= rounds <= 3)):
        raise ValueError("invalid routing outcome")
    if delta is not None and (type(delta) not in (int, float) or not -100 <= delta <= 100):
        raise ValueError("invalid quota measurement")


def _key(session: str, model: str) -> str:
    return hashlib.sha256(f"{session}\0{model.lower()}".encode()).hexdigest()


def _weekly(model: str) -> tuple[float, float, float] | None:
    from safo.router_guard import third_party

    pool = agy_quota.POOL_SONNET if third_party(model) else agy_quota.POOL_GEMINI
    if pool == agy_quota.POOL_GEMINI and "gemini" not in model.lower():
        return None
    try:
        raw, mtime = agy_quota._discover_source()
        snapshot = agy_quota.parse_local_snapshot_bytes(raw, time.time(), file_mtime=mtime)
    except (OSError, ValueError):
        return None
    for bucket in snapshot.buckets.values():
        if bucket.pool == pool and bucket.window == "weekly" and not bucket.stale and bucket.resets_at is not None:
            return bucket.used_pct, bucket.captured_at, bucket.resets_at
    return None


def record(
    *,
    deterministic_tier: str,
    model: str,
    effort: str,
    escalated: bool,
    rounds_to_clear: int | None = None,
    quota_pct_delta: float | None = None,
    session: str | None = None,
) -> None:
    """Append one observation. Zero rounds means uncleared, None means no outcome observed."""
    row = {
        "deterministic_tier": deterministic_tier,
        "model": model,
        "effort": effort if effort != "" else "unspecified",
        "escalated": escalated,
        "rounds_to_clear": rounds_to_clear,
        "quota_pct_delta": quota_pct_delta,
    }
    _validate(row)
    if session:
        row.update(track=_key(session, model), before=_weekly(model))
    with _locked_log() as fd:
        _append(fd, row)


@contextmanager
def _locked_log() -> Iterator[int]:
    path = _path()
    directory = agy_quota._ensure_private_dir(path.parent)
    try:
        fd = agy_quota._acquire_lock(directory, path.name)
        try:
            yield fd
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def _append(fd: int, row: dict[str, Any]) -> None:
    line = (json.dumps(row, allow_nan=False) + "\n").encode("ascii")
    start = os.lseek(fd, 0, os.SEEK_END)
    if start + len(line) > _LIMIT:
        raise ValueError("router telemetry full")
    if os.write(fd, line) != len(line):
        os.ftruncate(fd, start)
        raise OSError("short telemetry write")


def _observations(raw: bytes) -> tuple[list[dict[str, Any]], set[str]]:
    rows: list[dict[str, Any]] = []
    pending: dict[str, list[dict[str, Any]]] = defaultdict(list)
    stopped: set[str] = set()
    for line in raw.splitlines():
        row = agy_quota._parse_strict_json(line, limit=768)
        if not isinstance(row, dict) or "track" not in row:
            _validate(row)
            rows.append(row)
            continue
        track = row.pop("track")
        if not isinstance(track, str) or not re.fullmatch("[0-9a-f]{64}", track):
            raise ValueError("invalid dispatch key")
        if "stop" in row:
            child = row["stop"]
            if (
                set(row) != {"stop", "quota_pct_delta"}
                or not isinstance(child, str)
                or not re.fullmatch("[0-9a-f]{64}", child)
                or child in stopped
                or len(pending[track]) != 1
            ):
                raise ValueError("unmatched completion")
            dispatch = pending.pop(track)[0]
            dispatch.pop("track")
            dispatch.pop("before")
            dispatch["quota_pct_delta"] = row["quota_pct_delta"]
            _validate(dispatch)
            dispatch["completed"] = True
            stopped.add(child)
            continue
        before = row.pop("before", False)
        if before is not None and not (
            isinstance(before, list)
            and len(before) == 3
            and all(type(n) in (int, float) for n in before[:2])
            and 0 <= before[0] <= 100
            and (before[2] is None or type(before[2]) in (int, float))
        ):
            raise ValueError("invalid quota baseline")
        _validate(row)
        row.update(track=track, before=before)
        pending[track].append(row)
        rows.append(row)
    return rows, stopped


def complete(session: str, child: str, model: str) -> None:
    """Join only an unambiguous child Stop. Completion says nothing about review clearance."""
    if not session or not child or session == child or not model or not _path().exists():
        return
    track, stop = _key(session, model), _key(session, child)
    with _locked_log() as fd:
        raw = os.read(fd, _LIMIT + 1)
        if len(raw) > _LIMIT:
            raise ValueError("router telemetry full")
        rows, stopped = _observations(raw)
        matches = [row for row in rows if row.get("track") == track]
        if len(matches) != 1 or stop in stopped:
            return
        before = matches[0]["before"]
        after = _weekly(model)
        delta = None
        if (
            before
            and after
            and before[2] is not None
            and before[2] == after[2]
            and before[1] < after[1] < after[2]
            and after[0] >= before[0]
        ):
            delta = round(after[0] - before[0], 6)
        _append(fd, {"track": track, "stop": stop, "quota_pct_delta": delta})


def report() -> list[dict[str, Any]]:
    """Return per-tier/model rates with missing observations excluded from outcome denominators."""
    try:
        raw, _ = agy_quota._read_trusted_file(_path(), limit=_LIMIT, strict_0600=True)
    except agy_quota.AgyQuotaError as exc:
        if exc.reason == "no-cache":
            return []
        raise
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    observations, _ = _observations(raw)
    for row in observations:
        groups[row["deterministic_tier"], row["model"]].append(row)
    results = []
    for (tier, model), rows in sorted(groups.items()):
        outcomes = [row["rounds_to_clear"] for row in rows if row["rounds_to_clear"] is not None]
        cleared = [n for n in outcomes if n > 0]
        deltas = [row["quota_pct_delta"] for row in rows if row["quota_pct_delta"] is not None]
        results.append(
            {
                "deterministic_tier": tier,
                "model": model,
                "count": len(rows),
                "completions": sum(row.get("completed", False) for row in rows),
                "outcomes": len(outcomes),
                "rounds_to_clear": sum(cleared) / len(cleared) if cleared else None,
                "pass_rate": len(cleared) / len(outcomes) if outcomes else None,
                "escalation_rate": sum(row["escalated"] for row in rows) / len(rows),
                "quota_pct_delta": sum(deltas) if deltas else None,
            }
        )
    return results
