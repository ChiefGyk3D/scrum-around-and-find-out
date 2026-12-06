# SPDX-License-Identifier: Apache-2.0
"""safo-card: edit one project card with a single REST PATCH, from a persisted map of ids (#358). Never lists the board.

    safo-card owner/repo#N Field=Value [Field=Value ...] [--item-id N | --resolve] [--option Field:Name=ID]

The map lives beside the rate-budget ledger (`boardmap.json`). A card not in it needs `--item-id` (from a read you made)
or `--resolve` (paginated REST reads, once). `Field=` with no value clears the field. `--dry-run` prints the request
and sends nothing; the map is still updated, since it is a local file. The call goes through the shared budget
(`ghw` rules).
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import sys
from collections.abc import Mapping, Sequence
from typing import TextIO

from safo import boardmap
from safo.context import LocalContext
from safo.errors import EXIT_OK, ConfigError, SafoError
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


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    key = args.issue
    boardmap.parse_key(key)
    path = boardmap.map_path(ctx.env)
    board = boardmap.load(path)
    board_path = getattr(args, "board", None)
    if board_path or ctx.env.get("SAFO_BOARD") or ctx.env.get("SAFO_PROJECT_URL") or os.path.lexists("board.yaml"):
        from safo.cli import resolve_board  # deferred: the command line imports the modes

        project = resolve_board(board_path, ctx.env).project
        if project.number is None:
            raise ConfigError(
                "project.number is not set; run `safo bootstrap` to create the project, "
                "then write its number in board.yaml"
            )
        owner_kind = "users" if project.owner_type == "user" else "orgs"
        project_path = f"{owner_kind}/{project.owner}/projectsV2/{project.number}"
        if project_path != board.project:
            raise ConfigError(
                f"the board file names project {project_path} but the card map is for {board.project}; "
                "run safo card with a map for that project (this card edit was not sent)"
            )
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
    p.add_argument("issue", help="owner/repo#N")
    p.add_argument("edits", nargs="*", help="Field=Value (Field= clears)")
    p.add_argument("--item-id", type=_item_id, default=0, help="the project item databaseId; remembered in the map")
    p.add_argument("--resolve", action="store_true", help="find the item id with paginated REST reads, once")
    p.add_argument("--option", action="append", default=[], help="learn an option: Field:Name=ID (8 hex digits)")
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
