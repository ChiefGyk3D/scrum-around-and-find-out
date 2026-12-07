# SPDX-License-Identifier: Apache-2.0
"""Machine-readable ready work, from one bounded adapter."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from safo import boardmap, cards
from safo.bounded import MAX_BYTES, loads, read_bounded
from safo.context import LocalContext
from safo.credentials import find_gh
from safo.errors import EXIT_OK, ApiError, ConfigError, MalformedDataError
from safo.modes import LocalMode, register_local

MAX_TITLE_CHARS = 300
BLOCKED_BY = re.compile(r"(?im)^\s*blocked by\s*:?\s+\S+")


@dataclass(frozen=True)
class Item:
    ident: str
    number: int
    title: str
    priority: str


@dataclass(frozen=True)
class Result:
    items: tuple[Item, ...]
    workers: int
    state_hash: str
    unreadable: int = 0
    truncated: bool = False


@dataclass(frozen=True)
class QueueScan:
    """What the queue-file and open-pull-request sources found: the running-worker count (None when it could not be
    read), where each ready item is (never its text), one note per unreadable source, and how many pull requests were
    skipped for an untrusted author."""

    workers: int | None
    refs: tuple[str, ...]
    notes: tuple[str, ...] = field(default_factory=tuple)
    skipped: int = 0


class QueueSourceAdapter:
    """The input of `SAFO_IDLE_QUEUE`: queue files and open pull requests, behind the same Result the board and the
    local file give. The scan itself is injected, so this module needs nothing from the hook. A ready item here is a
    reference such as `queue file QUEUE.md line 4` or `o/r#7 (failing)`, not a board card, so it is not a board key."""

    def __init__(self, scan: Callable[[], QueueScan]):
        self.scan = scan

    def result(self) -> tuple[Result | None, QueueScan]:
        found = self.scan()
        if found.workers is None:
            return None, found
        items = tuple(Item(ref, 0, "", "") for ref in found.refs)
        return Result(items, found.workers, state_hash(list(found.refs), found.workers)), found


class Adapter(Protocol):
    def read(self) -> Mapping[str, Any]: ...


class LocalFileAdapter:
    def __init__(self, path: Path):
        self.path = path

    def read(self) -> Mapping[str, Any]:
        try:
            data = loads(read_bounded(self.path, MAX_BYTES + 1))
        except (OSError, ValueError) as err:
            raise ConfigError("ready source is unreadable") from err
        if not isinstance(data, dict):
            raise ConfigError("ready source is not an object")
        return data


class ProjectBoardAdapter:
    """Read mapped cards with bounded REST calls. The hook uses one read per process.

    A blocked read retains at most one daemon thread per adapter; later reads fail open.
    """

    def __init__(
        self,
        board: boardmap.BoardMap,
        transport: boardmap.Transport,
        budget_seconds: float = 6.0,
        clock: Callable[[], float] = time.monotonic,
    ):
        if not 0 < budget_seconds <= 8.0:
            raise ConfigError("ready read budget must be positive and at most 8 seconds")
        self.budget_seconds = budget_seconds
        self.clock = clock
        self.board = board

        def rest_only(method: str, path: str, body: str | None) -> boardmap.Reply:
            if method != "GET" or "graphql" in path.lower() or body is not None:
                raise ConfigError("ready source refused a non-REST read")
            return transport(method, path, body)

        self.transport = rest_only
        self._read_lock = threading.Lock()
        self._thread: threading.Thread | None = None

    def read(self) -> Mapping[str, Any]:
        start = self.clock()
        lock = threading.Lock()
        board = copy.deepcopy(self.board)
        items: list[dict[str, Any]] = []
        running: set[str] = set()
        unreadable = 0
        truncated = False

        def read_board() -> None:
            nonlocal unreadable, truncated
            try:
                names = ["Status", "Priority", "Agent"]
                missing = [name for name in names if name not in board.fields]
                if missing:
                    cards.learn_fields(board, self.transport, missing)
                for ident, item_id in sorted(board.items.items()):
                    if self.clock() - start >= self.budget_seconds:
                        with lock:
                            truncated = True
                            unreadable += 1
                        break
                    try:
                        owner, repo, number = boardmap.parse_key(ident)
                        values = cards.current_values(board, self.transport, ident, item_id, names)
                        answer = cards._get(self.transport, f"repos/{owner}/{repo}/issues/{number}", ident)
                        if not isinstance(answer, dict):
                            raise ConfigError("ready source issue read returned no object")
                        title = answer.get("title")
                        if (
                            not isinstance(title, str)
                            or not 0 < len(title) <= MAX_TITLE_CHARS
                            or isinstance(number, bool)
                            or not isinstance(number, int)
                            or not isinstance(values["Status"], str)
                        ):
                            raise ConfigError("ready source issue has invalid required fields")
                    except (ApiError, MalformedDataError, ConfigError):
                        with lock:
                            unreadable += 1
                        continue
                    status, agent = values["Status"], values["Agent"]
                    with lock:
                        if status == "In progress" and isinstance(agent, str) and agent:
                            running.add(agent)
                        items.append(
                            {
                                "id": ident,
                                "number": number,
                                "title": title,
                                "body": answer.get("body") or "",
                                "status": status,
                                "priority": values["Priority"] or "",
                                "agent_running": isinstance(agent, str) and bool(agent),
                            }
                        )
            except Exception:
                with lock:
                    unreadable += 1
                    truncated = True

        with self._read_lock:
            if self._thread is not None and self._thread.is_alive():
                return {
                    "workers": 0,
                    "items": [],
                    "unreadable": 1,
                    "truncated": True,
                    "note": "previous board read is still running",
                }
            thread = threading.Thread(target=read_board, daemon=True)
            self._thread = thread
            thread.start()
        thread.join(max(0.0, self.budget_seconds - (self.clock() - start)))
        with lock:
            timed_out = thread.is_alive() or self.clock() - start >= self.budget_seconds
            return {
                "workers": len(running),
                "items": [item.copy() for item in items],
                "unreadable": unreadable + int(timed_out and not truncated),
                "truncated": truncated or timed_out,
            }


def blocked_ids(path: Path | None) -> set[str]:
    if path is None or not path.exists():
        return set()
    try:
        return {
            line.strip() for line in path.read_text().splitlines() if line.strip() and not line.lstrip().startswith("#")
        }
    except OSError as err:
        raise ConfigError("owner-blocked file is unreadable") from err


def state_hash(ids: list[str], workers: int) -> str:
    return hashlib.sha256(
        json.dumps({"ids": sorted(ids), "workers": workers}, separators=(",", ":")).encode()
    ).hexdigest()


def collect(adapter: Adapter, statuses: set[str], owner_blocked: Path | None = None) -> Result:
    data = adapter.read()
    raw = data.get("items")
    workers = data.get("workers", 0)
    if not isinstance(raw, list) or isinstance(workers, bool) or not isinstance(workers, int):
        raise ConfigError("ready source has invalid items or worker count")
    unreadable = data.get("unreadable", 0)
    truncated = data.get("truncated", False)
    if (
        isinstance(unreadable, bool)
        or not isinstance(unreadable, int)
        or unreadable < 0
        or not isinstance(truncated, bool)
    ):
        raise ConfigError("ready source has invalid read status")
    denied = blocked_ids(owner_blocked)
    items: list[Item] = []
    for row in raw:
        if not isinstance(row, dict):
            unreadable += 1
            continue
        ident, number, title = row.get("id"), row.get("number"), row.get("title")
        if (
            not isinstance(ident, str)
            or isinstance(number, bool)
            or not isinstance(number, int)
            or not isinstance(title, str)
            or not 0 < len(title) <= MAX_TITLE_CHARS
            or not isinstance(row.get("status"), str)
        ):
            unreadable += 1
            continue
        try:
            boardmap.parse_key(ident)  # the identifier reaches a one-line hook message: only a real issue key
        except ConfigError:
            unreadable += 1
            continue
        if row["status"] not in statuses or row["status"] == "Blocked":
            continue
        if ident in denied or row.get("agent_running") is True or BLOCKED_BY.search(str(row.get("body", ""))):
            continue
        items.append(Item(ident, number, title, str(row.get("priority", ""))))
    items.sort(key=lambda x: (x.priority, x.number, x.ident))
    return Result(tuple(items), workers, state_hash([x.ident for x in items], workers), unreadable, truncated)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true")


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    path = ctx.env.get("SAFO_READY_FILE")
    adapter: Adapter
    if path:
        adapter = LocalFileAdapter(Path(path))
    else:
        board = boardmap.load(boardmap.map_path(ctx.env))
        transport = boardmap.gh_transport(ctx.env, run=ctx.run, gh=find_gh(ctx.env, home_ok=True))
        adapter = ProjectBoardAdapter(board, transport)
    statuses = {x.strip() for x in ctx.env.get("SAFO_READY_STATUSES", "Next").split(",") if x.strip()}
    blocked = ctx.env.get("SAFO_OWNER_BLOCKED_FILE")
    result = collect(adapter, statuses, Path(blocked) if blocked else None)
    if result.truncated or result.unreadable:
        raise ConfigError("incomplete ready data: " + ("truncated" if result.truncated else "unreadable"))
    if args.json:
        document = json.dumps(
            {
                "items": [x.__dict__ for x in result.items],
                "workers": result.workers,
                "state_hash": result.state_hash,
            },
            sort_keys=True,
        )
        # still valid JSON, and no `::` for the log to read as a workflow command
        ctx.say(document.replace("::", ":" + chr(92) + "u003a"))
    else:
        for item in result.items:
            ctx.say(item.ident)
    return EXIT_OK


register_local(LocalMode("ready", "print ready work from the configured source", add_arguments, run))
