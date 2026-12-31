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


def _slots(now: float) -> list[list[str | float]]:
    try:
        data = bounded.loads(guardlog.bounded_read(_folder() / "router-slots.json", 65536))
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


def reserve(session: str, count: int, denial: Callable[[int], str]) -> str:
    """Serialize native admissions. A negative count releases one on a third-party child Stop."""
    folder = _folder()
    key = hashlib.sha256(session.encode()).hexdigest()
    with guardlog.file_lock(folder / "router-slots.lock"):
        now = time.time()
        slots = _slots(now)
        if count > 0:
            active = active_3p()
            if active == _UNAVAILABLE:
                return "Third-party activity unavailable."
            reason = denial(active + count - 1)
            if reason:
                return reason
            slots.extend([key, now] for _ in range(count))
        else:
            for slot in slots:
                if slot[0] == key:
                    slots.remove(slot)
                    break
            else:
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
