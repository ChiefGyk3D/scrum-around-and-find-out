# SPDX-License-Identifier: Apache-2.0
"""audit: compare the live board with board.yaml and the listed repositories' open work."""

from __future__ import annotations

import argparse
import datetime as dt
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from safo.context import Context
from safo.coverage import card_findings, not_configured, read_tracked, tracked_from_items, unlinked_pulls
from safo.errors import EXIT_DRIFT, EXIT_OK, EXIT_UNKNOWN, ConfigError, MalformedDataError, NotFoundError
from safo.gate import gate_findings
from safo.graphql import Client
from safo.items import ItemState, collect_work, list_board_items
from safo.live import LiveBoard, LiveField, load_live
from safo.localusage import local_usage as local_usage
from safo.mergeability import read_mergeability
from safo.modes import Mode, register
from safo.plan import build_plan
from safo.schema import Board, Field
from safo.threatmodel import unthreatened_issues
from safo.values import iso_day

_DEFAULT_COLLECT_WORK = collect_work


@dataclass
class Findings:
    drift: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    unknown: list[str] = field(default_factory=list)

    @property
    def exit_code(self) -> int:
        # A question that could not be asked outranks drift: the audit is incomplete, and says so.
        if self.unknown:
            return EXIT_UNKNOWN
        return EXIT_DRIFT if self.drift else EXIT_OK


def expected_starts(f: Field) -> list[dt.date]:
    if f.start is None:
        raise ConfigError(f"iteration field {f.name!r} has no start date")
    return [f.start + dt.timedelta(days=f.duration_days * i) for i in range(f.count)]


def compare_field(f: Field, live: LiveField | None, out: Findings) -> None:
    if live is None:
        out.drift.append(f"field {f.name!r} is missing from the project")
        return
    if live.type != f.type:
        out.drift.append(f"field {f.name!r} is {live.type} on the project but {f.type} in board.yaml")
        return
    if f.type == "single_select":
        want = [o.name for o in f.options]
        have = [o.name for o in live.options]
        for name in want:
            if name not in have:
                out.drift.append(
                    f"field {f.name!r} lacks the option {name!r}; add it in the project's settings "
                    "(safo never edits an existing field's options)"
                )
        for name in have:
            if name not in want:
                out.drift.append(f"field {f.name!r} has the option {name!r}, which board.yaml does not list")
        if sorted(want) == sorted(have) and want != have:
            out.notes.append(f"field {f.name!r}: the options are in a different order than board.yaml")
        for o in f.options:
            found = live.option(o.name)
            if found and (found.color != o.color or found.description != o.description):
                out.notes.append(
                    f"field {f.name!r} option {o.name!r}: live colour/description "
                    f"{found.color}/{found.description!r}, board.yaml {o.color}/{o.description!r}"
                )
    elif f.type == "iteration":
        starts = {iso_day(i.start, f"an iteration startDate of field {f.name!r}") for i in live.iterations}
        missing = [d for d in expected_starts(f) if d not in starts]
        if missing:
            out.drift.append(
                f"field {f.name!r} lacks the iterations starting {', '.join(d.isoformat() for d in missing)}"
            )
        if any(i.duration != f.duration_days for i in live.iterations):
            out.drift.append(f"field {f.name!r} has an iteration whose duration is not {f.duration_days} days")


def compare_structure(board: Board, live: LiveBoard, out: Findings) -> None:
    for f in board.fields:
        compare_field(f, live.fields.get(f.name), out)
    for v in board.views:
        found = live.views.get(v.name)
        if found is None:
            out.drift.append(f"view {v.name!r} is missing from the project")
            continue
        if found.layout != v.layout:
            out.drift.append(f"view {v.name!r} is a {found.layout} layout on the project but {v.layout} in board.yaml")
        if " ".join(found.filter.split()) != " ".join(v.filter.split()):
            out.drift.append(f"view {v.name!r} has the filter {found.filter!r}, board.yaml says {v.filter!r}")
    wanted = {v.name for v in board.views}
    for name in live.views:
        if name not in wanted:
            out.notes.append(f"view {name!r} exists on the project but not in board.yaml")


def _add_unknown_repos(out: Findings, names: Sequence[str]) -> None:
    seen = set(out.unknown)
    for name in names:
        line = f"repository {name} cannot be read with this token (is the App installed on it?)"
        if line not in seen:
            out.unknown.append(line)
            seen.add(line)


def check_tracking(ctx: Context, board: Board, live: LiveBoard, items: list[ItemState], out: Findings) -> None:
    """The no-hidden-work checks: a linked issue on every pull request, a threat-model line on every AI-surface
    issue, and Kind, Epic, Effort and Area on every card.

    Any repository unreadable during pull-request or threat-model checks is recorded as UNKNOWN so audit fails closed.
    """
    unlinked, unlinked_unreachable = unlinked_pulls(ctx.client, board, ctx.today)
    out.drift += [f"PULL {name} has no linked issue (add `Refs #n` or `Closes #n`)" for name in unlinked]
    _add_unknown_repos(out, unlinked_unreachable)
    threats, threat_unreachable = unthreatened_issues(ctx.client, board, ctx.today)
    out.drift += [f"THREAT {name} is labeled {board.rules.threat_model.label!r} and {why}" for name, why in threats]
    _add_unknown_repos(out, threat_unreachable)
    repos = {r.full_name.lower(): r for r in board.repositories}
    folded = tracked_from_items(board, items)
    held = folded if folded is not None else read_tracked(ctx.client, board, live)
    out.drift += card_findings(board, items, held, repos)
    out.notes += not_configured(board)
    if board.rules.tracking.exempt_authors:
        names = ", ".join(board.rules.tracking.exempt_authors)
        out.notes.append(
            f"pull requests by these bot accounts need no linked issue (rules.tracking.exempt_authors): {names}"
        )
    merge = read_mergeability(ctx.client, board)
    out.drift += [
        f"CONFLICT {name} has merge conflicts with its base; rebase or merge the base into it"
        for name in merge.conflicting
    ]
    out.notes += [f"BEHIND {name} is behind its base; update the branch before merging" for name in merge.behind]
    out.unknown += [f"mergeability of open pull requests could not be read: {why}" for why in merge.malformed]
    out.notes.append(merge.count_line())
    drift, unknown, notes = gate_findings(ctx.client, board)
    out.drift += drift
    out.unknown += unknown
    out.notes += notes


def run(ctx: Context, args: argparse.Namespace) -> int:
    board = ctx.board
    findings = Findings()
    try:
        live = load_live(ctx.client, board.project)
    except (NotFoundError, MalformedDataError) as err:
        ctx.say(f"UNKNOWN {err}")
        return EXIT_UNKNOWN
    compare_structure(board, live, findings)
    if isinstance(ctx.client, Client) and len(board.repositories) > 0:
        with ThreadPoolExecutor(max_workers=2) as pool:
            items_fut = pool.submit(list_board_items, ctx.client, board, live)
            if collect_work is _DEFAULT_COLLECT_WORK:
                work_fut = pool.submit(collect_work, ctx.client, board, ctx.today, max_workers=3)
            else:
                work_fut = pool.submit(collect_work, ctx.client, board, ctx.today)
            items = items_fut.result()
            work, unreachable = work_fut.result()
    else:
        items = list_board_items(ctx.client, board, live)
        work, unreachable = collect_work(ctx.client, board, ctx.today)
    if len(items) != live.items_total:
        # Listing lag, a cut-short walk, or a contradictory count (more cards listed than totalCount):
        # the board read is inconsistent, so never report "clean".
        findings.unknown.append(
            f"read {len(items)} of {live.items_total} board items; the count does not match the listing, "
            "so the audit is incomplete"
        )
    _add_unknown_repos(findings, unreachable)
    for item in items:
        if item.content is None and item.content_type != "DraftIssue":
            findings.unknown.append(f"card {item.id} has inaccessible content")
    plan = build_plan(board, items, work, unreachable, ctx.today)
    findings.drift += plan.lines() + plan.anomalies
    check_tracking(ctx, board, live, items, findings)
    usage_drift, usage_notes = local_usage(ctx.env, ctx.today)
    findings.drift += usage_drift
    findings.notes += usage_notes
    ctx.say(
        f"audit {board.project.owner}/{board.project.number}: "
        f"{len(live.fields)} fields, {len(live.views)} views, {live.items_total} items"
    )
    for text in findings.drift:
        ctx.say(f"DRIFT   {text}")
    for text in findings.unknown:
        ctx.say(f"UNKNOWN {text}")
    for text in findings.notes:
        ctx.say(f"NOTE    {text}")
    if board.ui_only:
        ctx.say("UI-only settings (no API can read or set these; check by eye):")
        for text in board.ui_only:
            ctx.say(f"  - {text}")
    summary = (
        "clean" if findings.exit_code == EXIT_OK else f"{len(findings.drift)} drift, {len(findings.unknown)} unknown"
    )
    if not board.rules.gate_check:
        summary += " (branch gate NOT checked: rules.gate_check is empty)"
    ctx.say(summary)
    return findings.exit_code


def add_arguments(parser: argparse.ArgumentParser) -> None:
    del parser  # audit has no options of its own


register(
    Mode(
        "audit",
        "compare the live board with board.yaml and the repositories (exit 0 clean, 1 drift, 2 cannot tell)",
        add_arguments,
        run,
    )
)
