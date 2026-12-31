# SPDX-License-Identifier: Apache-2.0
"""Count active Antigravity third-party workers without storing briefs or session IDs."""

import datetime as dt
import hashlib
import json
import os
import pwd
import time
from collections.abc import Callable
from pathlib import Path

from safo import bounded, guardlog, trust
from safo.errors import ConfigError

# agy-run caps its timeout at one hour. Expire orphaned rows after a small grace period.
_MAX_AGE = 3660
_UNAVAILABLE = -1


def _folder() -> Path:
    return Path(pwd.getpwuid(os.geteuid()).pw_dir) / ".local/state/safo"


def _launcher_count(now: float) -> int:
    ledger = _folder() / "agy-runs.jsonl"
    try:
        ledger.lstat()
    except FileNotFoundError:
        return 0
    raw = trust.read_trusted_regular_file(ledger, 16 * 1024 * 1024, allow_private_group=True)
    runs: set[str] = set()
    for line in raw.splitlines():
        row = bounded.loads(line)
        if not isinstance(row, dict) or not isinstance(row.get("run"), str):
            raise ValueError("invalid run record")
        if row.get("status") == "finished":
            runs.discard(row["run"])
        elif row.get("status") != "started":
            raise ValueError("invalid run status")
        elif row.get("provider") == "anthropic" or "sonnet" in str(row.get("model", "")).lower():
            start = dt.datetime.fromisoformat(row["ts"])
            if start.tzinfo is None:
                raise ValueError("invalid timestamp")
            if start.timestamp() >= now - _MAX_AGE:
                runs.add(row["run"])
    return len(runs)


def _slots(now: float, filename: str = "router-slots.json") -> list[list[str | float]]:
    try:
        data = bounded.loads(guardlog.bounded_read(_folder() / filename, 65536))
    except FileNotFoundError:
        return []
    if not isinstance(data, list) or not all(
        isinstance(row, list) and len(row) == 2 and isinstance(row[0], str) and guardlog.finite_time(row[1])
        for row in data
    ):
        raise ValueError("invalid third-party reservations")
    return [row for row in data if row[1] >= now - _MAX_AGE]


def active_3p() -> int:
    """A missing ledger is normal before first use. Unreadable activity exhausts capacity."""
    try:
        now = time.time()
        return _launcher_count(now) + len(_slots(now))
    except (ConfigError, KeyError, OSError, TypeError, ValueError, OverflowError):
        return _UNAVAILABLE


def _key(session: str, worker: str | None = None) -> str:
    key = hashlib.sha256(session.encode()).hexdigest()
    if worker is not None:
        key += "." + hashlib.sha256(worker.encode()).hexdigest()
    return key


def release_session(session: str) -> None:
    """A final root Stop closes every native reservation, including named workers."""
    folder = _folder()
    key = _key(session)
    with guardlog.file_lock(folder / "router-slots.lock"):
        slots = _slots(time.time())
        remaining = [row for row in slots if str(row[0]).partition(".")[0] != key]
        if len(remaining) != len(slots):
            guardlog.write_text(folder / "router-slots.json", json.dumps(remaining))


def release_child(session: str, child: str) -> None:
    """Count a final child Stop at most once within the reservation lifetime."""
    folder = _folder()
    key = _key(session)
    stop = hashlib.sha256(_key(session, child).encode()).hexdigest()
    with guardlog.file_lock(folder / "router-slots.lock"):
        now = time.time()
        seen = _slots(now, "router-stops.json")
        if any(row[0] == stop for row in seen):
            return
        # Do not evict unexpired receipts or risk releasing a sibling on a replay.
        if len(seen) >= 512:
            raise ValueError("third-party Stop log full")
        seen.append([stop, now])
        guardlog.write_text(folder / "router-stops.json", json.dumps(seen))
        slots = _slots(now)
        # Native Stop has no worker name. Prefer anonymous children over named reservations.
        slot = next((row for row in slots if row[0] == key), None)
        slot = slot or next((row for row in slots if str(row[0]).startswith(key + ".")), None)
        if slot is not None:
            slots.remove(slot)
            guardlog.write_text(folder / "router-slots.json", json.dumps(slots))


def reserve(
    session: str,
    count: int,
    denial: Callable[[int], str],
    *,
    worker: str | None = None,
    switch: bool = False,
) -> str:
    """Replace a named reservation atomically on switch."""
    folder = _folder()
    key = _key(session, worker)
    with guardlog.file_lock(folder / "router-slots.lock"):
        now = time.time()
        slots = _slots(now)
        previous = next((row for row in slots if row[0] == key), None)
        if switch and previous is not None:
            slots.remove(previous)
        if count > 0:
            try:
                active = _launcher_count(now) + len(slots)
            except (ConfigError, KeyError, OSError, TypeError, ValueError, OverflowError):
                return "Third-party activity unavailable."
            reason = denial(active + count - 1)
            if reason:
                return reason
            slots.extend([key, now] for _ in range(count))
        elif not switch or previous is None:
            return ""
        guardlog.write_text(folder / "router-slots.json", json.dumps(slots))
    return ""


def launch_3p(home: str, record_start: Callable[[], None]) -> str:
    """Use the started ledger row as the reservation, visible before native or standalone admission resumes."""
    from safo import multipool, router

    try:
        with guardlog.file_lock(_folder() / "router-slots.lock"):
            reading = multipool.read_antigravity_usage(env={"HOME": home})["agy-sonnet-3p"]
            reason = router.third_party_denial(reading, active_3p(), router.settings(home))
            if not reason:
                record_start()
            return reason
    except (ConfigError, KeyError, OSError, TypeError, ValueError, OverflowError):
        return "Third-party admission or ledger unavailable."
