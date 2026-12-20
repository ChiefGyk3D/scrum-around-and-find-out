# SPDX-License-Identifier: Apache-2.0
"""safo-card: edit one project card with a single REST PATCH, from a persisted map of ids (#358). Never lists the board.

    safo-card owner/repo#N Field=Value [Field=Value ...] [--item-id N | --resolve] [--option Field:Name=ID]

    safo-card add owner/repo#N [--kind K] [--epic E] [--effort S] [--status S] [--dry-run]

`add` puts an existing issue on the project board (one POST) and sets Kind, Epic, Effort and Status (one PATCH). A
field not given as a flag is read from the issue's header lines (`Epic: #N`, `Kind: X`, `Effort: Y`, the first
paragraph of the body; one REST read). Each project has its own card map; a project with none has its field ids read
once (`GET .../fields`) and saved. The board is never listed. `--dry-run` sends nothing, not even the reads.

The map lives beside the rate-budget ledger (`boardmap.json`). A card not in it needs `--item-id` (from a read you made)
or `--resolve` (paginated REST reads, once). `Field=` with no value clears the field. `--dry-run` prints the request
and sends nothing; the map is still updated, since it is a local file. The call goes through the shared budget
(`ghw` rules).
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TextIO

from safo import boardmap, bounded, schema
from safo.context import LocalContext
from safo.errors import EXIT_OK, ApiError, ConfigError, MalformedDataError, SafoError
from safo.modes.reconcile import safe


def _edits(words: list[str]) -> dict[str, str | None]:
    edits: dict[str, str | None] = {}
    for word in words:
        name, sep, value = word.partition("=")
        if not sep or not name:
            raise ConfigError("an edit is Field=Value (Field= clears it)")
        if name in edits:
            raise ConfigError(f"field {name} is given twice")
        edits[name] = value or None
    return edits


def _learn(board: boardmap.BoardMap, spec: str) -> None:
    head, sep, option_id = spec.partition("=")
    name, sep2, label = head.partition(":")
    if not sep or not sep2 or not label or name not in board.fields:
        raise ConfigError("--option is Field:Name=ID for a field the map knows")
    if not boardmap.OPTION_ID.fullmatch(option_id):
        raise ConfigError("--option: an option id is 8 lowercase hex digits")
    board.fields[name].options[label] = option_id


def _board_info(ctx: LocalContext, args: argparse.Namespace) -> tuple[str, schema.Tracking] | None:
    """The project path and tracking rules the board file names, or None when no board is configured."""
    board_path = getattr(args, "board", None)
    if not (
        board_path or ctx.env.get("SAFO_BOARD") or ctx.env.get("SAFO_PROJECT_URL") or os.path.lexists("board.yaml")
    ):
        return None
    from safo.cli import resolve_board  # deferred: the command line imports the modes

    board = resolve_board(board_path, ctx.env)
    project = board.project
    if project.number is None:
        raise ConfigError(
            "project.number is not set; run `safo bootstrap` to create the project, then write its number in board.yaml"
        )
    owner_kind = "users" if project.owner_type == "user" else "orgs"
    return f"{owner_kind}/{project.owner}/projectsV2/{project.number}", board.rules.tracking


def _board_project(ctx: LocalContext, args: argparse.Namespace) -> str | None:
    """The project path the board file names, or None when no board is configured."""
    info = _board_info(ctx, args)
    return None if info is None else info[0]


_HEADER = re.compile(r"(Epic|Kind|Effort):[ \t]*(\S.*)")
_HEADER_EPIC = re.compile(r"#([1-9][0-9]{0,8})")


def issue_headers(body: str, owner: str, repo: str) -> dict[str, str]:
    """Epic, Kind and Effort from the header lines at the top of an issue body (up to the first blank line).

    The body is untrusted text: only these three exact line shapes are read, the first of each wins, and an Epic
    that is neither `#N` nor `owner/repo#N` is dropped. A Kind or Effort is only ever matched against the board's
    own option names later, so a value that is not one fails closed.
    """
    found: dict[str, str] = {}
    for line in body.splitlines():
        line = line.strip()
        if not line:
            break
        match = _HEADER.fullmatch(line)
        if match is None or match.group(1) in found:
            continue
        name, value = match.group(1), match.group(2).strip()
        if name == "Epic":
            value = _epic(value, owner, repo) or ""
        if value:
            found[name] = value
    return found


def _epic(value: str, owner: str, repo: str) -> str | None:
    if _HEADER_EPIC.fullmatch(value):
        return f"{owner}/{repo}{value}"
    try:
        boardmap.parse_key(value)
    except ConfigError:
        return None
    return value


def _read_issue_body(transport: boardmap.Transport, key: str) -> str:
    owner, repo, number = boardmap.parse_key(key)
    reply = transport("GET", f"repos/{owner}/{repo}/issues/{number}", None)
    if not reply.ok:
        raise ApiError(f"{key}: the issue read failed ({reply.error or 'no detail'})")
    try:
        issue = bounded.loads(reply.body)
    except (ValueError, RecursionError) as problem:
        raise MalformedDataError(f"{key}: the issue answer is not valid JSON") from problem
    body = issue.get("body") if isinstance(issue, dict) else None
    return body if isinstance(body, str) else ""


def _points(edits: dict[str, str | None], board: boardmap.BoardMap, scale: Mapping[str, int]) -> dict[str, str | None]:
    """A number Effort takes a positive integer as it is, or a size letter through the board's scale; else it fails."""
    spec = board.fields.get("Effort")
    value = edits.get("Effort")
    if spec is None or spec.kind != "number" or value is None or value.isdigit():
        return edits
    if value not in scale:
        raise ConfigError(
            f"Effort: {value!r} is neither a positive whole number nor a size in the scale ({', '.join(scale)})"
        )
    return {**edits, "Effort": str(scale[value])}


def _checked(
    board: boardmap.BoardMap,
    transport: boardmap.Transport,
    key: str,
    edits: dict[str, str | None],
    scale: Mapping[str, int],
    path: Path,
) -> dict[str, str | None]:
    """The edits as they will be sent, or a refusal before anything is added.

    A value the map cannot express (an option it does not know, or a field kind that changed) gets one re-read of the
    project's field list (never the items), which is stored; a second failure is refused with the live options.
    """
    probe = boardmap.BoardMap(board.project, board.fields, {**board.items, key: board.items.get(key, 1)})
    try:
        converted = _points(edits, board, scale)
        boardmap.build_request(probe, key, converted)
        return converted
    except (boardmap.UnknownOption, ConfigError) as first:
        if isinstance(first, boardmap.MapMiss):
            raise
        board.fields = boardmap.live_fields(board.project, transport)
        boardmap.replace_fields(path, board.project, board.fields)
        probe.fields = board.fields
    try:
        converted = _points(edits, board, scale)
        boardmap.build_request(probe, key, converted)
    except boardmap.UnknownOption as problem:
        live = ", ".join(sorted(board.fields[problem.field].options))
        raise ConfigError(f"{problem.field}: no such option on this board (options: {live})") from problem
    return converted


def _run_add(ctx: LocalContext, args: argparse.Namespace) -> int:
    if len(args.edits) != 1:
        raise ConfigError("usage: safo card add owner/repo#N [--kind K] [--epic E] [--effort S] [--status S]")
    key = args.edits[0]
    owner, repo, _number = boardmap.parse_key(key)
    info = _board_info(ctx, args)
    project = info[0] if info else boardmap.DEFAULT_PROJECT
    scale = dict((info[1] if info else schema.Tracking()).effort_points)
    path = boardmap.map_path(ctx.env, project)
    board = boardmap.load(path, project)
    dry = ctx.dry_run or args.card_dry_run
    wanted: dict[str, str | None] = {}
    for name, value in (("Kind", args.kind), ("Epic", args.epic), ("Effort", args.effort), ("Status", args.status)):
        if value is not None:
            if name == "Epic":
                epic = _epic(value, owner, repo)
                if epic is None:
                    raise ConfigError(f"--epic {value!r}: expected #N or owner/repo#N")
                value = epic
            wanted[name] = value
    transport = boardmap.gh_transport(ctx.env, run=ctx.run, gh=ctx.which("gh"))
    if dry:
        return _add_dry_run(ctx, board, key, wanted, scale)
    if not all(n in wanted for n in ("Kind", "Epic", "Effort")):
        for name, value in issue_headers(_read_issue_body(transport, key), owner, repo).items():
            wanted.setdefault(name, value)
    if not board.fields:
        board.fields = boardmap.live_fields(project, transport)
        boardmap.replace_fields(path, project, board.fields)
    if wanted:
        wanted = _checked(board, transport, key, dict(wanted), scale, path)
    before = boardmap.to_json(board)
    try:
        if key in board.items:
            ctx.say(f"{key}: already on the board (item {board.items[key]}); no add sent")
        else:
            item_id = boardmap.add_item(board, transport, key)
            ctx.say(f"{key}: added to {project} as item {item_id} (1 REST call)")
        for name in ("Kind", "Epic", "Effort"):
            if name not in wanted:
                ctx.say(f"{key}: no {name} (not in the issue header and no --{name.lower()}); set it by hand")
        if wanted:
            boardmap.edit_card(board, transport, key, wanted)
            ctx.say(f"{key}: {', '.join(wanted)} set (1 REST call)")
    finally:
        boardmap.merge_save(path, before, board)
    return EXIT_OK


def _add_dry_run(
    ctx: LocalContext, board: boardmap.BoardMap, key: str, wanted: dict[str, str | None], scale: Mapping[str, int]
) -> int:
    """Print what a real run would send. Nothing is sent, not even a read; the map is not written."""
    if key in board.items:
        ctx.say(f"{key}: already on the board (item {board.items[key]}); no add would be sent")
    else:
        request = boardmap.add_request(board, key)
        ctx.say(f"{request.method} {request.path}")
        ctx.say(request.body)
    missing = [n for n in ("Kind", "Epic", "Effort") if n not in wanted]
    if missing:
        ctx.say(f"{', '.join(missing)}: not given; a real run reads them from the issue header (1 REST read)")
    if not wanted:
        return EXIT_OK
    shown = ", ".join(f"{n}={v}" for n, v in wanted.items())
    probe = boardmap.BoardMap(board.project, board.fields, {**board.items, key: board.items.get(key, 0)})
    try:
        edit = boardmap.build_request(probe, key, _points(wanted, board, scale))
    except (boardmap.UnknownOption, ConfigError) as problem:
        ctx.say(f"PATCH {board.project}/items/<item id> with {shown}; ids or options not in the map yet ({problem})")
        return EXIT_OK
    ctx.say(f"{edit.method} {edit.path.replace('/items/0', '/items/<item id>')}  ({shown})")
    ctx.say(edit.body)
    return EXIT_OK


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    if args.issue == "add":
        return _run_add(ctx, args)
    for given, flag in (
        (args.kind, "--kind"),
        (args.epic, "--epic"),
        (args.effort, "--effort"),
        (args.status, "--status"),
    ):
        if given is not None:
            raise ConfigError(f"{flag} belongs to `add`: safo card add owner/repo#N {flag} ...")
    key = args.issue
    boardmap.parse_key(key)
    path = boardmap.map_path(ctx.env)
    board = boardmap.load(path)
    project_path = _board_project(ctx, args)
    if project_path is not None and project_path != board.project:
        own = boardmap.map_path(ctx.env, project_path)  # the map `safo card add` keeps for that project (#925)
        if not os.path.lexists(own):
            raise ConfigError(
                f"the board file names project {project_path} but the card map is for {board.project}; "
                "run safo card with a map for that project (this card edit was not sent)"
            )
        path, board = own, boardmap.load(own, project_path)
    before = boardmap.to_json(board)
    for spec in args.option:
        _learn(board, spec)
    if args.item_id:
        board.items[key] = boardmap.check_id(args.item_id, "--item-id")
    dry = ctx.dry_run or args.card_dry_run
    transport = boardmap.gh_transport(ctx.env, run=ctx.run, gh=ctx.which("gh"))
    try:
        edits = _edits(args.edits)
        if args.resolve:
            boardmap.resolve_item(board, transport, key)
        request = boardmap.build_request(board, key, edits) if dry else None
    except boardmap.UnknownOption as problem:
        raise ConfigError(
            f"{problem}; a real run would first refresh this field's options once (dry run: not done)"
        ) from problem
    finally:
        boardmap.merge_save(path, before, board)
    if request is not None:
        ctx.say(f"{request.method} {request.path}")
        ctx.say(request.body)
        return EXIT_OK
    before_edit = boardmap.to_json(board)
    try:
        refreshed = boardmap.edit_card(board, transport, key, edits)
    finally:
        boardmap.merge_save(path, before_edit, board)  # a refresh is remembered even when the retry is refused
    if refreshed:
        ctx.say(f"{key}: refreshed the options of {', '.join(refreshed)} from the live field list (1 read)")
    ctx.say(f"{key}: {', '.join(edits)} set (1 REST call)")
    return EXIT_OK


def _item_id(value: str) -> int:
    if value.startswith("PVTI_"):
        raise argparse.ArgumentTypeError(
            "--item-id needs the numeric databaseId of the issue's projectItems node, not its GraphQL node id"
        )
    try:
        return int(value)
    except ValueError as problem:
        raise argparse.ArgumentTypeError("--item-id must be a numeric databaseId") from problem


def add_arguments(p: argparse.ArgumentParser) -> None:
    """The arguments, shared by `safo-card` and `safo card`."""
    p.add_argument("issue", help="owner/repo#N, or `add` followed by owner/repo#N")
    p.add_argument("edits", nargs="*", help="Field=Value (Field= clears); for `add`, the issue")
    p.add_argument("--item-id", type=_item_id, default=0, help="the project item databaseId; remembered in the map")
    p.add_argument("--resolve", action="store_true", help="find the item id with paginated REST reads, once")
    p.add_argument("--option", action="append", default=[], help="learn an option: Field:Name=ID (8 hex digits)")
    p.add_argument("--kind", help="add: the Kind option name (else the issue's `Kind:` header line)")
    p.add_argument("--epic", help="add: #N or owner/repo#N (else the issue's `Epic:` header line)")
    p.add_argument("--effort", help="add: the Effort option name (else the issue's `Effort:` header line)")
    p.add_argument("--status", help="add: the Status option name")
    p.add_argument("--dry-run", dest="card_dry_run", action="store_true", help="print the request, send nothing")


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="safo-card", description="edit one project card with one REST PATCH")
    add_arguments(p)
    return p


def main(
    argv: Sequence[str], *, env: Mapping[str, str], out: TextIO, err: TextIO, now: dt.datetime | None = None
) -> int:
    args = parser().parse_args(argv)
    ctx = LocalContext(out, env, now or dt.datetime.now(dt.UTC))
    try:
        return run(ctx, args)
    except SafoError as problem:
        err.write(f"safo-card: {safe(str(problem))}\n")
        return problem.exit_code


def entry() -> None:
    raise SystemExit(main(sys.argv[1:], env=os.environ, out=sys.stdout, err=sys.stderr))
