# SPDX-License-Identifier: Apache-2.0
"""Count active Antigravity third-party workers without storing briefs or session IDs."""

import datetime as dt
import hashlib
import json
import os
import pwd
import secrets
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
    """Release only a uniquely identified child. An unrelated or ambiguous Stop proves nothing."""
    if not child:
        return
    folder = _folder()
    key = _key(session, child)
    with guardlog.file_lock(folder / "router-slots.lock"):
        slots = _slots(time.time())
        matches = [row for row in slots if row[0] == key]
        if len(matches) == 1:
            slots.remove(matches[0])
            guardlog.write_text(folder / "router-slots.json", json.dumps(slots))


def _switch_keys(session: str, worker: str, slots: list[list[str | float]]) -> list[str]:
    """Resolve a switch against the current ledger, retaining multiplicity for admission."""
    if worker.casefold() == "all":
        prefix = _key(session) + "."
        lead = _key(session, "")
        return [
            str(key)
            for key, _ in slots
            if str(key).startswith(prefix) and key != lead and not str(key).startswith(prefix + ".")
        ]
    candidates = {_key(session, worker)}
    if worker:
        # The Antigravity adapter permits up to 32 task names per swarm add.
        candidates.update(_key(session, f"{worker}-{i}") for i in range(1, 33))
    return [str(key) for key, _ in slots if key in candidates]


def _new_keys(session: str, worker: str | None, count: int, numbered: bool) -> list[str]:
    if worker is None:
        # A separate namespace prevents swarm switches and child Stops from claiming anonymous work.
        return [_key(session) + ".." + secrets.token_hex(16) for _ in range(count)]
    if numbered or count > 1:
        return [_key(session, f"{worker}-{i}") for i in range(1, count + 1)]
    return [_key(session, worker)]


def reserve(
    session: str,
    count: int,
    denial: Callable[[int], str],
    *,
    worker: str | None = None,
    switch: bool = False,
    numbered: bool = False,
) -> str:
    """Check capacity and replace an entire switch target under one lock."""
    folder = _folder()
    with guardlog.file_lock(folder / "router-slots.lock"):
        now = time.time()
        slots = _slots(now)
        previous = _switch_keys(session, worker, slots) if switch and worker is not None else []
        if previous:
            slots = [row for row in slots if row[0] not in previous]
        elif switch and worker is not None and worker.casefold() == "all" and count > 0:
            return "Third-party swarm size unavailable."
        if count > 0:
            try:
                active = _launcher_count(now) + len(slots)
            except (ConfigError, KeyError, OSError, TypeError, ValueError, OverflowError):
                return "Third-party activity unavailable."
            reason = denial(active + (len(previous) or count) - 1)
            if reason:
                return reason
            keys = previous or _new_keys(session, worker, count, numbered)
            slots.extend([key, now] for key in keys)
        elif not previous:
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
