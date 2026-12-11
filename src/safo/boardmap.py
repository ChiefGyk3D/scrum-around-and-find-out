# SPDX-License-Identifier: Apache-2.0
"""A persisted map of issue -> project item id, and the numeric field and option ids, so a card edit is one REST PATCH.

On 2026-11-07 a whole-board listing cost about 600 GraphQL points and was made about 200 times in one day (#358, #355).
The user-owned board answers REST on the `core` bucket: `PATCH users/<owner>/projectsV2/<n>/items/<item id>` with
`{"fields": [{"id": <numeric field id>, "value": <option id | text | null>}]}` (verified 2026-11-07, read back
before and after; see the project-board-rest-api memory note).
Nothing here lists the board: an unmapped card is a `MapMiss`, and the one way to learn an item id is
`resolve_item`, which asks the REST item finder (`items?q=<title>`) across pages and caches the answer only when
exactly one item matches the issue's number and repository.

UNVERIFIED: the shape of the REST items listing (`id`, `content.number`, `content.repository_url`) is read
defensively as documented and has not been exercised against the live board by this code; a listing that does not
match gives `MalformedDataError`, never a guess. The kind of the Epic field (`text`) is likewise unverified: a wrong
kind shows up as a 422 on the first edit and is fixed in the map file.
"""

from __future__ import annotations

import contextlib
import fcntl
import io
import json
import os
import re
import subprocess
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

from safo import bounded, ratebudget
from safo.errors import ApiError, ConfigError, MalformedDataError, RateLimitedError, UnknownOutcomeError

DEFAULT_PROJECT = "users/ChiefGyk3D/projectsV2/3"
MAX_MAP_BYTES = 524_288
MAX_ITEMS = 5000
RESOLVE_PAGE_SIZE = 50
RESOLVE_MAX_PAGES = 100
MAP_NAME = "boardmap.json"
MAP_LOCK = "boardmap.lock"

_PROJECT = re.compile(r"(users|orgs)/[A-Za-z0-9][A-Za-z0-9-]{0,38}/projectsV2/[0-9]{1,9}")
_KEY = re.compile(r"([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100})#([1-9][0-9]{0,8})")
_FIELD_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,39}")
OPTION_ID = re.compile(r"[0-9a-f]{8}")
_KINDS = ("single_select", "text", "number")


class MapMiss(ConfigError):
    """The card is not in the map. The fix is to map it (one read), not to list the board."""


class UnknownOption(ConfigError):
    """A single-select value is neither an option id nor a name the map knows; `field` says which field."""

    def __init__(self, message: str, field: str) -> None:
        super().__init__(message)
        self.field = field


@dataclass
class Field:
    id: int
    kind: str = "single_select"
    options: dict[str, str] = field(default_factory=dict)  # option name -> option id


@dataclass
class BoardMap:
    project: str
    fields: dict[str, Field]
    items: dict[str, int]  # "owner/repo#N" -> project item id


@dataclass(frozen=True)
class Request:
    method: str
    path: str
    body: str


@dataclass(frozen=True)
class Reply:
    ok: bool
    body: bytes
    error: str = ""
    headers: Mapping[str, str] = field(default_factory=dict)


Transport = Callable[[str, str, str | None], Reply]


def default_map() -> BoardMap:
    """Project 3 of ChiefGyk3D with the numeric ids known on 2026-11-07; option ids other than Effort are learned."""
    return BoardMap(
        DEFAULT_PROJECT,
        {
            "Status": Field(423617716),
            "Kind": Field(435739141),
            "Effort": Field(435739176, options={"S": "4c1e9022", "M": "a22f24ba", "L": "4d2af34c"}),
            "Epic": Field(435739203, kind="text"),
        },
        {},
    )


def parse_key(key: str) -> tuple[str, str, int]:
    match = _KEY.fullmatch(key)
    if match is None:
        raise ConfigError("an issue is written owner/repo#N, with N at least 1")
    return match.group(1), match.group(2), int(match.group(3))


def check_id(value: Any, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value < 10**15:
        raise ConfigError(f"the board map: {what} must be a positive whole number")
    return value


def from_json(data: Any) -> BoardMap:
    """Validate a loaded map. Every problem is a ConfigError that names the part and never echoes a value."""
    if not isinstance(data, dict) or set(data) - {"project", "fields", "items"}:
        raise ConfigError("the board map: expected an object with project, fields and items")
    project = data.get("project")
    if not isinstance(project, str) or not _PROJECT.fullmatch(project):
        raise ConfigError("the board map: project must look like users/<login>/projectsV2/<number>")
    raw_fields, raw_items = data.get("fields"), data.get("items")
    if not isinstance(raw_fields, dict) or not isinstance(raw_items, dict) or len(raw_items) > MAX_ITEMS:
        raise ConfigError("the board map: fields and items must be objects (items at most 5000)")
    fields: dict[str, Field] = {}
    for name, entry in raw_fields.items():
        if not _FIELD_NAME.fullmatch(str(name)) or not isinstance(entry, dict):
            raise ConfigError("the board map: a field is named in plain words and is an object")
        kind = entry.get("kind", "single_select")
        options = entry.get("options", {})
        if kind not in _KINDS or not isinstance(options, dict):
            raise ConfigError(f"the board map: field {name}: kind is single_select or text, options an object")
        for label, option_id in options.items():
            if not isinstance(label, str) or not isinstance(option_id, str) or not OPTION_ID.fullmatch(option_id):
                raise ConfigError(f"the board map: field {name}: an option id is 8 lowercase hex digits")
        fields[str(name)] = Field(check_id(entry.get("id"), f"field {name} id"), kind, dict(options))
    items: dict[str, int] = {}
    for key, item_id in raw_items.items():
        parse_key(str(key))
        items[str(key)] = check_id(item_id, "an item id")
    return BoardMap(project, fields, items)


def to_json(board: BoardMap) -> dict[str, Any]:
    return {
        "project": board.project,
        "fields": {
            n: {"id": f.id, "kind": f.kind, "options": dict(f.options)} for n, f in sorted(board.fields.items())
        },
        "items": dict(sorted(board.items.items())),
    }


def _absent(project: str | None) -> BoardMap:
    """No map file: project 3's seeded map, or an empty one for another project (its field ids are read once)."""
    if project is None or project == DEFAULT_PROJECT:
        return default_map()
    return BoardMap(project, {}, {})


def load(path: Path, project: str | None = None) -> BoardMap:
    """The map at `path`, or the default when there is no directory or no file. Anything unsafe is a ConfigError.

    `project` is the project the caller means (#925): a missing file then gives an empty map for it, and a file for
    another project is refused.

    Read the way `save` writes: the directory is opened without following a symlink and must be ours (repaired to
    0700), and the file is opened relative to it, without following a link, must be a regular file of ours with one
    link. A big or malformed file is refused too.
    """
    name = path.name
    try:
        dfd = ratebudget.open_private_dir(path.parent, create=False)
    except FileNotFoundError:
        return _absent(project)
    except OSError as problem:  # a symlinked or foreign directory
        raise ConfigError(f"the board map directory is not safe to read ({type(problem).__name__})") from problem
    try:
        raw = ratebudget.read_private(dfd, name, MAX_MAP_BYTES)
    except FileNotFoundError:
        return _absent(project)
    except OSError as problem:  # a symlink, a special file, another user's file, a hard link
        raise ConfigError(f"the board map {name} is not safe to read ({type(problem).__name__})") from problem
    finally:
        os.close(dfd)
    if len(raw) > MAX_MAP_BYTES:
        raise ConfigError(f"the board map {name} is larger than {MAX_MAP_BYTES} bytes")
    try:
        board = from_json(bounded.loads(raw))
    except (ValueError, RecursionError) as problem:  # JSON errors, duplicate keys, nesting, encoding
        raise ConfigError(f"the board map {name} is not valid JSON ({type(problem).__name__})") from problem
    if project is not None and board.project != project:
        raise ConfigError(f"the board map {name} is for {board.project}, not {project}")
    return board


def save(board: BoardMap, path: Path) -> None:
    """Atomically write the map into a private directory (created, or repaired to 0700)."""
    ratebudget.write_private(path, json.dumps(to_json(board), indent=1, sort_keys=True).encode() + b"\n")


@contextlib.contextmanager
def _map_lock(directory: Path) -> Iterator[None]:
    """An exclusive lock for the whole read-merge-write of the map (a short, local step: no network inside)."""
    dfd = ratebudget.open_private_dir(directory, create=True)
    try:
        fd = os.open(MAP_LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
        try:
            ratebudget.check_regular(fd)
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)
    finally:
        os.close(dfd)


def merge_save(path: Path, before: Mapping[str, Any], board: BoardMap) -> None:
    """Save what this run learned (the difference between `before` and `board`) onto the map as it is now.

    Two runs that each loaded the same file and each learned something both keep their finds: the file is re-read
    under a lock and only this run's new or changed items and options are laid over it. No difference, no write.
    """
    mine = to_json(board)
    new_items = {k: v for k, v in mine["items"].items() if before["items"].get(k) != v}
    new_options = {
        name: {
            label: oid
            for label, oid in field["options"].items()
            if before["fields"].get(name, {}).get("options", {}).get(label) != oid
        }
        for name, field in mine["fields"].items()
    }
    if not new_items and not any(new_options.values()):
        return
    with _map_lock(path.parent):
        current = load(path)
        current.items.update(new_items)
        for name, options in new_options.items():
            if name in current.fields:
                current.fields[name].options.update(options)
        save(current, path)


def map_path(env: Mapping[str, str], project: str = DEFAULT_PROJECT) -> Path:
    """One map per project: project 3 keeps `boardmap.json`; another gets `boardmap-<project path>.json`."""
    if not _PROJECT.fullmatch(project):
        raise ConfigError("the board map: project must look like users/<login>/projectsV2/<number>")
    name = MAP_NAME if project == DEFAULT_PROJECT else f"boardmap-{project.replace('/', '-')}.json"
    return ratebudget.state_dir(env) / name


def replace_fields(path: Path, project: str, fields: dict[str, Field]) -> None:
    """Store freshly read field ids, kinds and options, keeping the items already in the map (under the lock)."""
    with _map_lock(path.parent):
        current = load(path, project)
        current.fields = fields
        save(current, path)


# requests


def _value(spec: Field, name: str, value: str | None) -> str | int | None:
    if value is None:
        return None  # clears the field
    if spec.kind == "text":
        return value
    if spec.kind == "number":  # sent as a JSON number, never a string
        if value.isascii() and value.isdigit() and 0 < int(value) < 10**6:
            return int(value)
        raise ConfigError(f"{name}: {value!r} is not a positive whole number")
    if value in spec.options:
        return spec.options[value]
    if OPTION_ID.fullmatch(value):
        return value
    known = ", ".join(sorted(spec.options)) or "none learned"
    raise UnknownOption(
        f"{name}: {value!r} is not an option id or a known option name ({known}); learn it with --option", name
    )


def build_request(board: BoardMap, key: str, edits: Mapping[str, str | None]) -> Request:
    """The one PATCH for these edits. Raises MapMiss when the card is unmapped; never reads anything."""
    parse_key(key)
    if not edits:
        raise ConfigError("nothing to change: give at least one Field=Value")
    item_id = board.items.get(key)
    if item_id is None:
        raise MapMiss(
            f"{key} is not in the board map; add it with --item-id N, or look it up once with --resolve "
            "(then it is remembered)"
        )
    body = []
    for name, value in edits.items():
        spec = board.fields.get(name)
        if spec is None:
            raise ConfigError(f"unknown field {name!r}; the map knows {', '.join(sorted(board.fields))}")
        body.append({"id": spec.id, "value": _value(spec, name, value)})
    return Request("PATCH", f"{board.project}/items/{item_id}", json.dumps({"fields": body}, separators=(",", ":")))


_STALE_OPTION = ("not a valid option", "invalid_field_values")


def _is_stale_option(reply: Reply) -> bool:
    """True when GitHub refused the edit because an option id is not (or no longer) one of the column's."""
    text = reply.error.lower()
    return any(marker in text for marker in _STALE_OPTION)


def _option_name(raw: Any) -> str | None:
    """An option's name from the REST field list: a string, or an object with `raw` (read defensively)."""
    if isinstance(raw, dict):
        raw = raw.get("raw")
    return raw if isinstance(raw, str) and raw else None


def live_options(board: BoardMap, transport: Transport, field_name: str) -> dict[str, str]:
    """The live option names and ids of one single-select field: one small REST read of the project's field list.

    Never lists items. A field that is missing, or an answer of the wrong shape, is an error and changes nothing.
    Options whose id is not 8 lowercase hex digits are left out (the map could not use them).
    """
    spec = board.fields[field_name]
    listing = _json_list(transport("GET", f"{board.project}/fields?per_page=100", None), f"{field_name} options")
    entry = next(
        (e for e in listing if isinstance(e, dict) and (e.get("id") == spec.id or e.get("name") == field_name)), None
    )
    options = entry.get("options") if entry is not None else None
    if not isinstance(options, list):
        raise MalformedDataError(f"{field_name}: the live field list has no options for this field")
    live: dict[str, str] = {}
    for option in options:
        name = _option_name(option.get("name")) if isinstance(option, dict) else None
        option_id = option.get("id") if isinstance(option, dict) else None
        if name is not None and isinstance(option_id, str) and OPTION_ID.fullmatch(option_id):
            live[name] = option_id
    if not live:
        raise MalformedDataError(f"{field_name}: the live field list has no usable options")
    return live


def _named_selects(board: BoardMap, edits: Mapping[str, str | None]) -> list[str]:
    """Single-select fields edited by option NAME (a raw option id would only fail the same way again)."""
    return [
        n
        for n, v in edits.items()
        if v is not None
        and n in board.fields
        and board.fields[n].kind == "single_select"
        and not OPTION_ID.fullmatch(v)
    ]


def _refresh(board: BoardMap, transport: Transport, names: list[str]) -> None:
    for name in names:
        board.fields[name].options = live_options(board, transport, name)


def _send(request: Request, transport: Transport, key: str) -> Reply:
    try:
        return transport(request.method, request.path, request.body)
    except (OSError, TimeoutError) as problem:
        raise UnknownOutcomeError(
            f"{key}: the edit may or may not have been applied; re-read the card", problem
        ) from problem


def edit_card(board: BoardMap, transport: Transport, key: str, edits: Mapping[str, str | None]) -> list[str]:
    """One PATCH, and at most one refresh of the option ids (then at most one more PATCH). Returns what was refreshed.

    A stale option id shows as an unknown option NAME in the map, or as GitHub's 400 "not a valid option". Either
    way each single-select field edited by name is re-read once from the live field list (never the items), the
    map is updated, and the edit is tried again. A name still unknown after the refresh fails closed with the live
    names; a second refusal is an ApiError. A refusal is never replayed more than that; a transport failure after
    the send is an unknown outcome and is never replayed at all.
    """
    refreshed: list[str] = []
    try:
        request = build_request(board, key, edits)
    except UnknownOption:
        names = _named_selects(board, edits)
        _refresh(board, transport, names)
        refreshed = names
        try:
            request = build_request(board, key, edits)
        except UnknownOption as problem:
            live = ", ".join(sorted(board.fields[problem.field].options))
            raise ConfigError(
                f"{problem.field}: no such option after refreshing from the live field list (live options: {live})"
            ) from problem
    reply = _send(request, transport, key)
    if not reply.ok and not refreshed and _is_stale_option(reply):
        names = _named_selects(board, edits)
        if names:
            _refresh(board, transport, names)
            refreshed = names
            retry = build_request(board, key, edits)
            if retry.body != request.body:
                reply = _send(retry, transport, key)
    if not reply.ok:
        note = f" (options of {', '.join(refreshed)} were refreshed once)" if refreshed else ""
        raise ApiError(f"{key}: GitHub refused the edit ({reply.error or 'no detail'}){note}")
    return refreshed


# a project's field ids, and adding an issue (#925)

TRACKED_FIELDS = ("Status", "Kind", "Effort", "Epic")


def live_fields(project: str, transport: Transport) -> dict[str, Field]:
    """Status, Kind, Effort and Epic with their ids and options: one REST read of the field list, never the items.

    A tracked field the project lacks is simply absent (editing it then says the map does not know it).
    """
    listing = _json_list(transport("GET", f"{project}/fields?per_page=100", None), "the field list")
    found: dict[str, Field] = {}
    for entry in listing:
        name = entry.get("name") if isinstance(entry, dict) else None
        if name not in TRACKED_FIELDS:
            continue
        field_id = entry.get("id")
        if isinstance(field_id, bool) or not isinstance(field_id, int) or not 0 < field_id < 10**15:
            raise MalformedDataError(f"the field list: {name} has no usable id")
        data_type = entry.get("data_type")
        spec = Field(field_id, data_type if data_type in ("text", "number") else "single_select")
        for option in entry.get("options") or []:
            label = _option_name(option.get("name")) if isinstance(option, dict) else None
            option_id = option.get("id") if isinstance(option, dict) else None
            if label is not None and isinstance(option_id, str) and OPTION_ID.fullmatch(option_id):
                spec.options[label] = option_id
        found[name] = spec
    if not found:
        raise MalformedDataError("the field list has none of Status, Kind, Effort or Epic")
    return found


def add_request(board: BoardMap, key: str) -> Request:
    owner, repo, number = parse_key(key)
    body = {"type": "Issue", "owner": owner, "repo": repo, "number": number}
    return Request("POST", f"{board.project}/items", json.dumps(body, separators=(",", ":")))


def add_item(board: BoardMap, transport: Transport, key: str) -> int:
    """Add the issue to the project: one POST, then the new item's id is remembered in `board`. Never replayed.

    UNVERIFIED live: the body (`type`, `owner`, `repo`, `number`) and the `id` of the answer follow the REST
    docs for adding an item to a user-owned project and have not been sent to the real board by this code.
    """
    request = add_request(board, key)
    reply = _send(request, transport, key)
    if not reply.ok:
        raise ApiError(f"{key}: GitHub refused adding the card ({reply.error or 'no detail'})")
    try:
        data = bounded.loads(reply.body)
    except (ValueError, RecursionError) as problem:
        raise MalformedDataError(
            f"{key}: the add answer is not valid JSON; check the board before retrying"
        ) from problem
    item_id = data.get("id") if isinstance(data, dict) else None
    if isinstance(item_id, bool) or not isinstance(item_id, int) or not 0 < item_id < 10**15:
        raise MalformedDataError(f"{key}: the add answer has no usable item id; check the board before retrying")
    board.items[key] = item_id
    return item_id


# finding an item id, once


def _json_list(reply: Reply, what: str) -> list[Any]:
    if not reply.ok:
        raise ApiError(f"{what}: the read failed ({reply.error or 'no detail'})")
    try:
        data = bounded.loads(reply.body)
    except (ValueError, RecursionError) as problem:
        raise MalformedDataError(f"{what}: the answer is not valid JSON") from problem
    if not isinstance(data, list):
        raise MalformedDataError(f"{what}: expected a list")
    return data


def _repo_matches(content: Mapping[str, Any], owner: str, repo: str) -> bool | None:
    """True, False, or None when the item says nothing about its repository."""
    url = content.get("repository_url")
    if isinstance(url, str):
        return url.lower().rstrip("/").endswith(f"/repos/{owner}/{repo}".lower())
    nested = content.get("repository")
    if isinstance(nested, dict) and isinstance(nested.get("full_name"), str):
        return bool(nested["full_name"].lower() == f"{owner}/{repo}".lower())
    return None


def resolve_item(board: BoardMap, transport: Transport, key: str) -> int:
    """The item id for `key`: the map's, else REST reads (the issue, then every item page), cached if unique."""
    owner, repo, number = parse_key(key)
    if key in board.items:
        return board.items[key]
    issue_reply = transport("GET", f"repos/{owner}/{repo}/issues/{number}", None)
    if not issue_reply.ok:
        raise ApiError(f"{key}: the issue read failed ({issue_reply.error or 'no detail'})")
    try:
        issue = bounded.loads(issue_reply.body)
    except (ValueError, RecursionError) as problem:
        raise MalformedDataError(f"{key}: the issue answer is not valid JSON") from problem
    title = issue.get("title") if isinstance(issue, dict) else None
    if not isinstance(title, str) or not title:
        raise MalformedDataError(f"{key}: the issue has no title")
    found: set[int] = set()
    from safo.cards import _next_cursor

    cursor: str | None = None
    seen: set[str] = set()
    for _ in range(RESOLVE_MAX_PAGES):
        suffix = "" if cursor is None else f"&after={quote(cursor, safe='')}"
        path = f"{board.project}/items?q={quote(title, safe='')}&per_page={RESOLVE_PAGE_SIZE}{suffix}"
        reply = transport("GET", path, None)
        listing = _json_list(reply, key)
        for entry in listing:
            content = entry.get("content") if isinstance(entry, dict) else None
            if (
                not isinstance(content, dict)
                or content.get("number") != number
                or isinstance(content.get("number"), bool)
            ):
                continue
            item_id = entry.get("id")
            if isinstance(item_id, bool) or not isinstance(item_id, int) or item_id < 1:
                raise MalformedDataError(f"{key}: an item has no usable id")
            if _repo_matches(content, owner, repo) is True:
                found.add(item_id)
        cursor = _next_cursor(reply.headers.get("link", ""), f"{key}: card resolution failed;")
        if cursor is None:
            if len(listing) >= RESOLVE_PAGE_SIZE:
                raise MalformedDataError(f"{key}: pagination header unavailable after a full page; lookup incomplete")
            break
        if cursor in seen:
            raise MalformedDataError(f"{key}: card resolution failed; repeated pagination cursor; lookup incomplete")
        seen.add(cursor)
    else:
        raise MalformedDataError(f"{key}: board item pagination cap reached; lookup incomplete")
    if len(found) != 1:
        raise MalformedDataError(
            f"{key}: {len(found)} board items match; map it with --item-id using the databaseId "
            "of the issue or pull request projectItems node; replace OWNER, REPO and 123 "
            "in the GitHub GraphQL API query "
            '{ repository(owner: "OWNER", name: "REPO") { issueOrPullRequest(number: 123) { '
            "... on Issue { projectItems(first: 20) { nodes { databaseId project { number } } } } "
            "... on PullRequest { projectItems(first: 20) { nodes { databaseId project { number } } } } "
            "} } }"
        )
    (item_id,) = found
    board.items[key] = item_id
    return item_id


# the real transport: gh through the shared budget


def gh_transport(
    env: Mapping[str, str],
    *,
    run: Callable[..., Any] = subprocess.run,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.time,
    gh: str | None = None,
) -> Transport:
    """`gh api` through `ratebudget.main`: spaced writes, the ledger, the headroom check, one call and no replay."""

    def send(method: str, path: str, body: str | None) -> Reply:
        argv = (
            ["api"] + (["-X", method] if method != "GET" else []) + [path] + ([] if body is None else ["--input", "-"])
        )
        out, err = io.StringIO(), io.StringIO()
        headers: dict[str, str] = {}
        code = ratebudget.main(
            argv,
            env=env,
            out=out,
            err=err,
            run=run,
            sleep=sleep,
            clock=clock,
            gh=gh,
            stdin=body,
            response_headers=headers,
        )
        if code == ratebudget.EXIT_THROTTLED:
            raise RateLimitedError(err.getvalue().strip() or "rate limited")
        if ratebudget.is_unknown_outcome_exit(code, err.getvalue()):  # a timeout, or the wrapper's own signal report
            raise TimeoutError(err.getvalue().strip() or "outcome unknown")
        text = (out.getvalue() + err.getvalue())[:300]
        return Reply(code == 0, out.getvalue().encode(), "" if code == 0 else f"exit {code}: {text}", headers)

    return send
