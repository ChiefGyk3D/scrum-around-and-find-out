# SPDX-License-Identifier: Apache-2.0
"""Count active Antigravity third-party workers without storing briefs or session IDs."""

import datetime as dt
import hashlib
import json
import os
import pwd
import re
import time
from collections.abc import Callable
from pathlib import Path
from typing import TypedDict, cast
from uuid import uuid4

from safo import bounded, guardlog, trust
from safo.errors import ConfigError

# agy-run caps its timeout at one hour. Expire orphaned rows after a small grace period.
_MAX_AGE = 3660
_UNAVAILABLE = -1
_SLOT_LIMIT = 65536
_DIGEST = re.compile(r"[0-9a-f]{64}")
_LEGACY_KEY = re.compile(r"[0-9a-f]{64}\.(?:[0-9a-f]{64}|\.[0-9a-f]{32})")
_SLOT_ID = re.compile(r"[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}")


class _Slot(TypedDict):
    id: str
    session: str
    worker: str | None
    group: str | None
    timestamp: float


def _digest(name: str) -> str:
    return hashlib.sha256(name.encode()).hexdigest()


def _folder() -> Path:
    return Path(pwd.getpwuid(os.geteuid()).pw_dir) / ".local/state/safo"


def _state_folder(home: str | None = None) -> Path:
    default_home = pwd.getpwuid(os.geteuid()).pw_dir
    current = _folder()
    if home is None or home == default_home or current != Path(default_home) / ".local/state/safo":
        return current
    return Path(home) / ".local/state/safo"


def _launcher_count(now: float, folder: Path | None = None) -> int:
    ledger = (_folder() if folder is None else folder) / "agy-runs.jsonl"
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


def _slots(now: float, folder: Path | None = None) -> tuple[list[_Slot], list[tuple[str, float]]]:
    base = _folder() if folder is None else folder
    try:
        data = bounded.loads(guardlog.bounded_read(base / "router-slots.json", _SLOT_LIMIT))
    except FileNotFoundError:
        return [], []
    if not isinstance(data, list):
        raise ValueError("invalid third-party reservations")
    slots: list[_Slot] = []
    legacy: list[tuple[str, float]] = []
    ids: set[str] = set()
    for row in data:
        # Legacy pairs lack group identity. Keep counting them until expiry or root Stop.
        if isinstance(row, list) and len(row) == 2 and _LEGACY_KEY.fullmatch(row[0]) and guardlog.finite_time(row[1]):
            if row[1] >= now - _MAX_AGE:
                legacy.append((row[0], row[1]))
            continue
        if (
            not isinstance(row, dict)
            or row.keys() != _Slot.__required_keys__
            or not _SLOT_ID.fullmatch(row["id"])
            or row["id"] in ids
            or not _DIGEST.fullmatch(row["session"])
            or (row["worker"] is not None and not _DIGEST.fullmatch(row["worker"]))
            or (row["group"] is not None and (row["worker"] is None or not _DIGEST.fullmatch(row["group"])))
            or not guardlog.finite_time(row["timestamp"])
        ):
            raise ValueError("invalid third-party reservation")
        ids.add(row["id"])
        if row["timestamp"] >= now - _MAX_AGE:
            slots.append(cast(_Slot, row))
    return slots, legacy


def active_3p(home: str | None = None) -> int:
    """A missing ledger is normal before first use. Unreadable activity exhausts capacity."""
    try:
        folder = _state_folder(home)
        now = time.time()
        slots, legacy = _slots(now, folder)
        return _launcher_count(now, folder) + len(slots) + len(legacy)
    except (ConfigError, KeyError, OSError, TypeError, ValueError, OverflowError):
        return _UNAVAILABLE


def release_session(session: str) -> None:
    """A final root Stop closes every native reservation, including named workers."""
    folder = _folder()
    key = _digest(session)
    with guardlog.file_lock(folder / "router-slots.lock"):
        slots, legacy = _slots(time.time())
        remaining = [row for row in slots if row["session"] != key]
        older = [pair for pair in legacy if not pair[0].startswith(key + ".")]
        if len(remaining) != len(slots) or len(older) != len(legacy):
            guardlog.write_text(folder / "router-slots.json", json.dumps([*remaining, *older]))


def release_child(session: str, child: str) -> None:
    """Release only a uniquely identified child. An unrelated or ambiguous Stop proves nothing."""
    if not child:
        return
    folder = _folder()
    key, name = _digest(session), _digest(child)
    with guardlog.file_lock(folder / "router-slots.lock"):
        slots, legacy = _slots(time.time())
        if any(old.startswith(key + ".") for old, _ in legacy):
            return
        matches = [row for row in slots if row["session"] == key and row["worker"] == name]
        if len(matches) == 1:
            slots.remove(matches[0])
            guardlog.write_text(folder / "router-slots.json", json.dumps([*slots, *legacy]))


def _switch_slots(worker: str, session_slots: list[_Slot]) -> list[_Slot] | None:
    """None means ambiguous. An empty selection means no current third-party reservation."""
    if worker.casefold() == "all":
        return [row for row in session_slots if row.get("worker") is not None]
    name = _digest(worker)
    exact = [row for row in session_slots if row["worker"] == name]
    group = [row for row in session_slots if row["group"] == name]
    if len(exact) > 1 or (exact and group):
        return None
    return exact or group


def _new_slots(session: str, worker: str | None, count: int, numbered: bool, now: float) -> list[_Slot]:
    group = _digest(worker) if worker is not None and (numbered or count > 1) else None
    slots: list[_Slot] = []
    for index in range(1, count + 1):
        name = f"{worker}-{index}" if group else worker
        slots.append(
            _Slot(
                id=uuid4().hex,
                session=session,
                worker=_digest(name) if name is not None else None,
                group=group,
                timestamp=now,
            )
        )
    return slots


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
        try:
            slots, legacy = _slots(now)
        except (ConfigError, OSError, TypeError, ValueError, OverflowError):
            return "Third-party activity unavailable."
        key = _digest(session)
        if worker is not None and any(old.startswith(key + ".") for old, _ in legacy):
            return "Legacy third-party reservations lack swarm identity."
        session_slots = [row for row in slots if row["session"] == key]
        previous = _switch_slots(worker, session_slots) if switch and worker is not None else []
        if previous is None:
            return "Ambiguous third-party swarm target."
        if previous:
            ids = {row["id"] for row in previous}
            slots = [row for row in slots if row["id"] not in ids]
        elif switch and worker is not None and worker.casefold() == "all" and count > 0:
            return "Third-party swarm size unavailable."
        if count > 0:
            try:
                active = _launcher_count(now) + len(slots) + len(legacy)
            except (ConfigError, KeyError, OSError, TypeError, ValueError, OverflowError):
                return "Third-party activity unavailable."
            reason = denial(active + (len(previous) or count) - 1)
            if reason:
                return reason
            if previous:
                for row in previous:
                    row["timestamp"] = now
                slots.extend(previous)
            else:
                new = _new_slots(key, worker, count, numbered, now)
                names = {row["worker"] for row in session_slots if row["worker"] is not None}
                if any(row["worker"] in names for row in new):
                    return "Duplicate active third-party worker name."
                slots.extend(new)
        elif not previous:
            return ""
        data = json.dumps([*slots, *legacy])
        if len(data) > _SLOT_LIMIT:
            return "Third-party reservation ledger full."
        guardlog.write_text(folder / "router-slots.json", data)
    return ""


def launch_3p(home: str, record_start: Callable[[], None]) -> str:
    """Use the started ledger row as the reservation, visible before native or standalone admission resumes."""
    from safo import multipool, router

    try:
        folder = _state_folder(home)
        with guardlog.file_lock(folder / "router-slots.lock"):
            reading = multipool.read_antigravity_usage(env={"HOME": home}, sync=True)["agy-sonnet-3p"]
            reason = router.third_party_denial(reading, active_3p(home=home), router.settings(home))
            if not reason:
                record_start()
            return reason
    except (ConfigError, KeyError, OSError, TypeError, ValueError, OverflowError):
        return "Third-party admission or ledger unavailable."
