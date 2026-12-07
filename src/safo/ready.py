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
from urllib.parse import quote, urlsplit

from safo import boardmap, cards
from safo.bounded import MAX_BYTES, loads, read_bounded
from safo.context import LocalContext
from safo.credentials import find_gh
from safo.errors import EXIT_OK, ConfigError
from safo.modes import LocalMode, register_local

PAGE_SIZE = 25  # Keep listing pages below the bounded JSON limit in normal use.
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
    reason: str = ""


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
        statuses: tuple[str, ...] = ("Next",),
    ):
        if not 0 < budget_seconds <= 8.0:
            raise ConfigError("ready read budget must be positive and at most 8 seconds")
        if len(statuses) > 10:
            raise ConfigError("ready statuses exceed the REST call cap")
        if any(not re.fullmatch(r"[A-Za-z0-9 _-]+", status) or "--" in status for status in statuses):
            raise ConfigError("invalid ready status")
        self.statuses = tuple(dict.fromkeys(statuses))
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
        reason = ""
        unreadable = 0
        truncated = False

        def read_board() -> None:
            nonlocal unreadable, truncated, reason
            try:
                names = ["Status", "Priority", "Agent"]
                missing = [name for name in names if name not in board.fields]
                if missing:
                    cards.learn_fields(board, self.transport, missing)
                calls = 1 if missing else 0
                ids = "&".join(f"fields[]={board.fields[name].id}" for name in names)
                queries = [(status, False) for status in self.statuses] + [("In progress", True)]
                for status, worker_query in queries:
                    query = (
                        'status:"In progress" has:agent'
                        if worker_query
                        else (f'status:"{status}"' if " " in status else f"status:{status}")
                    )
                    path = f"{board.project}/items?per_page={PAGE_SIZE}&{ids}&q={quote(query, safe='')}"
                    seen: set[str] = set()
                    for page in range(5):
                        if calls >= 12 or self.clock() - start >= self.budget_seconds:
                            truncated = True
                            unreadable += 1
                            break
                        if path in seen:
                            unreadable += 1
                            reason = reason or "shape"
                            break
                        seen.add(path)
                        try:
                            reply = self.transport("GET", path, None)
                        except (OSError, TimeoutError):
                            unreadable += 1
                            truncated = True
                            reason = reason or "http-error"
                            break
                        calls += 1
                        if not reply.ok:
                            unreadable += 1
                            truncated = True
                            reason = reason or "http-error"
                            break
                        try:
                            listing = loads(reply.body)
                        except (ValueError, UnicodeError):
                            unreadable += 1
                            truncated = True
                            reason = reason or ("too-large" if len(reply.body) > MAX_BYTES else "malformed")
                            break
                        if not isinstance(listing, list):
                            unreadable += 1
                            truncated = True
                            reason = reason or "shape"
                            break
                        for entry in listing:
                            try:
                                if (
                                    not isinstance(entry, dict)
                                    or entry.get("content_type") not in ("Issue", "PullRequest")
                                    or entry.get("archived_at") is not None
                                ):
                                    raise ConfigError("invalid card")
                                content = entry.get("content")
                                fields = entry.get("fields")
                                if not isinstance(content, dict) or not isinstance(fields, list):
                                    raise ConfigError("invalid card")
                                number, title = content.get("number"), content.get("title")
                                body = content.get("body")
                                if body is not None and not isinstance(body, str):
                                    raise ConfigError("invalid issue body")
                                repo = content.get("repository")
                                full = repo.get("full_name") if isinstance(repo, dict) else None
                                if not isinstance(full, str):
                                    url = content.get("repository_url")
                                    parts = urlsplit(url).path.split("/") if isinstance(url, str) else []
                                    full = "/".join(parts[-2:]) if len(parts) >= 3 else ""
                                if (
                                    isinstance(number, bool)
                                    or not isinstance(number, int)
                                    or number < 1
                                    or not isinstance(title, str)
                                    or not 0 < len(title) <= MAX_TITLE_CHARS
                                ):
                                    raise ConfigError("invalid issue")
                                ident = f"{full}#{number}"
                                boardmap.parse_key(ident)
                                values: dict[str, Any] = {name: None for name in names}
                                by_id = {board.fields[name].id: name for name in names}
                                for value in fields:
                                    if not isinstance(value, dict):
                                        raise ConfigError("invalid field")
                                    raw_id = value.get("id")
                                    name = by_id.get(raw_id) if isinstance(raw_id, int) else None
                                    if name is None:
                                        continue
                                    raw = value.get("value")
                                    if isinstance(raw, dict):
                                        raw = boardmap._option_name(raw.get("name"))
                                    if raw is not None and not isinstance(raw, str):
                                        raise ConfigError("invalid field value")
                                    values[name] = raw
                                if values["Status"] != status:
                                    raise ConfigError("invalid status")
                                agent = values["Agent"]
                                with lock:
                                    if worker_query and agent:
                                        running.add(agent)
                                    items.append(
                                        {
                                            "id": ident,
                                            "number": number,
                                            "title": title,
                                            "body": body or "",
                                            "status": status,
                                            "priority": values["Priority"] or "",
                                            "agent_running": bool(agent),
                                        }
                                    )
                            except (ConfigError, TypeError, ValueError):
                                with lock:
                                    unreadable += 1
                                    reason = reason or "shape"
                        link = next((v for k, v in reply.headers.items() if k.lower() == "link"), None)
                        if link is None:
                            if len(listing) == PAGE_SIZE:
                                unreadable += 1
                                reason = reason or "shape"
                            break
                        links = re.findall(r'<([^>]+)>\s*;\s*rel="([^"]+)"', link)
                        if not links or ",".join(f'<{u}>; rel="{rel}"' for u, rel in links).replace(
                            " ", ""
                        ) != link.replace(" ", ""):
                            unreadable += 1
                            reason = reason or "shape"
                            break
                        next_links = [u for u, rel in links if rel == "next"]
                        if len(next_links) > 1:
                            unreadable += 1
                            reason = reason or "shape"
                            break
                        if not next_links:
                            break
                        parsed = urlsplit(next_links[0])
                        if (
                            parsed.scheme != "https"
                            or parsed.netloc != "api.github.com"
                            or parsed.path.lstrip("/") != f"{board.project}/items"
                            or not parsed.query
                        ):
                            unreadable += 1
                            reason = reason or "shape"
                            break
                        path = parsed.path.lstrip("/") + "?" + parsed.query
                        if page == 4:
                            truncated = True

            except Exception:
                with lock:
                    unreadable += 1
                    truncated = True
                    reason = reason or "internal"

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
                "reason": reason,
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
    reason = data.get("reason", "")
    if reason not in ("", "too-large", "malformed", "http-error", "shape", "internal"):
        raise ConfigError("ready source has invalid reason")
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
    return Result(tuple(items), workers, state_hash([x.ident for x in items], workers), unreadable, truncated, reason)


def incomplete_message(result: Result) -> str:
    status = "truncated" if result.truncated else "unreadable"
    return f"incomplete ready data: {status}" + (f" ({result.reason})" if result.reason else "")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true")


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    statuses = {x.strip() for x in ctx.env.get("SAFO_READY_STATUSES", "Next").split(",") if x.strip()}
    path = ctx.env.get("SAFO_READY_FILE")
    adapter: Adapter
    if path:
        adapter = LocalFileAdapter(Path(path))
    else:
        board = boardmap.load(boardmap.map_path(ctx.env))
        transport = boardmap.gh_transport(ctx.env, run=ctx.run, gh=find_gh(ctx.env, home_ok=True))
        adapter = ProjectBoardAdapter(board, transport, statuses=tuple(sorted(statuses)))
    blocked = ctx.env.get("SAFO_OWNER_BLOCKED_FILE")
    result = collect(adapter, statuses, Path(blocked) if blocked else None)
    if result.truncated or result.unreadable:
        raise ConfigError(incomplete_message(result))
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
