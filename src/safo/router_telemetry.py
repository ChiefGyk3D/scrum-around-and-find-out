# SPDX-License-Identifier: Apache-2.0
"""Bounded, prompt-free local dispatch and outcome measurements."""

from __future__ import annotations

import json
import os
import re
from collections import defaultdict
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


def record(
    *,
    deterministic_tier: str,
    model: str,
    effort: str,
    escalated: bool,
    rounds_to_clear: int | None = None,
    quota_pct_delta: float | None = None,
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
    line = (json.dumps(row, allow_nan=False) + "\n").encode("ascii")
    path = _path()
    directory = agy_quota._ensure_private_dir(path.parent)
    try:
        fd = agy_quota._acquire_lock(directory, path.name)
        try:
            start = os.lseek(fd, 0, os.SEEK_END)
            if start + len(line) > _LIMIT:
                raise ValueError("router telemetry full")
            if os.write(fd, line) != len(line):
                os.ftruncate(fd, start)
                raise OSError("short telemetry write")
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def report() -> list[dict[str, Any]]:
    """Return per-tier/model rates with missing observations excluded from outcome denominators."""
    try:
        raw, _ = agy_quota._read_trusted_file(_path(), limit=_LIMIT, strict_0600=True)
    except agy_quota.AgyQuotaError as exc:
        if exc.reason == "no-cache":
            return []
        raise
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for line in raw.splitlines():
        row = agy_quota._parse_strict_json(line, limit=512)
        _validate(row)
        groups[row["deterministic_tier"], row["model"]].append(row)
    results = []
    for (tier, model), rows in sorted(groups.items()):
        outcomes = [row["rounds_to_clear"] for row in rows if row["rounds_to_clear"] is not None]
        deltas = [row["quota_pct_delta"] for row in rows if row["quota_pct_delta"] is not None]
        results.append(
            {
                "deterministic_tier": tier,
                "model": model,
                "count": len(rows),
                "outcomes": len(outcomes),
                "pass_rate": sum(n > 0 for n in outcomes) / len(outcomes) if outcomes else None,
                "escalation_rate": sum(row["escalated"] for row in rows) / len(rows),
                "quota_pct_delta": sum(deltas) if deltas else None,
            }
        )
    return results
