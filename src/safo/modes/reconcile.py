# SPDX-License-Identifier: Apache-2.0
"""reconcile: discover identities before adding; repair blanks without resetting manual values.

Exit codes: 0 the board is current (or the changes were applied), 1 changes are needed or something was left
(a dry run with work pending, a rate limit that did not clear, an open card sitting in Done, a repository that
was renamed), 2 the run cannot tell (an unknown outcome, an unreadable repository, cards the listing did not
show, a read that contradicts itself, a payload not shaped as asked). After an unknown outcome nothing more is
written: the run re-reads, says what it saw and stops. `--max-writes N` stops after N mutations with exit 0 and a line
saying so (a planned stop; re-run to continue). `--no-adds` repairs cards already on the board and adds none;
`--closed-only` writes only the Status and Done date of closed cards already on the board (#479).

Each card gets one desired value per field, decided from the rules in priority order (a closed card is Done,
then the Area rule, then `new_item_defaults`) against what the card holds now. The status, Area and Done
fields are never written by a default.
"""

from __future__ import annotations

import argparse
import datetime as dt
from dataclasses import dataclass, field

from safo import output
from safo.apply import Applier
from safo.context import Context
from safo.coverage import card_findings, read_tracked, unlinked_pulls
from safo.errors import (
    EXIT_DRIFT,
    EXIT_OK,
    EXIT_UNKNOWN,
    ApiError,
    AuthError,
    ConfigError,
    MalformedDataError,
    RateLimitedError,
    SafoError,
    UnknownOutcomeError,
)
from safo.items import (
    Content,
    ItemState,
    collect_work,
    content_exists,
    discover_items,
    find_item,
    list_board_items,
    mismatched_fields,
)
from safo.live import LiveBoard, load_live
from safo.modes import Mode, register
from safo.plan import Plan, build_plan
from safo.reconcile_body import tracking_hints
from safo.rules import area_for, done_day, target_status
from safo.schema import Board, Repository
from safo.threatmodel import unthreatened_issues

SHOWN = 20  # how many cards a "not attempted" line names before it counts the rest


class WriteCap(Exception):
    """The write budget of this run is spent (--max-writes). Not an error: the run stops and says so."""


@dataclass
class WriteBudget:
    """At most `limit` mutations in one run (an add counts one, each field write counts one). None means no cap."""

    limit: int | None = None
    spent: int = 0

    def take(self) -> None:
        if self.limit is not None and self.spent >= self.limit:
            raise WriteCap
        self.spent += 1


def safe(text: str) -> str:
    """Text from GitHub or from an exception, made safe for one log line (see safo.output)."""
    return output.line(text)


def _quote(value: str | None) -> str:
    return "None" if value is None else "'" + safe(value) + "'"


def say(ctx: Context, line: str) -> None:
    """Print one line through the one output path: nothing printed can act as a workflow command."""
    ctx.say(line)


@dataclass
class Outcome:
    applied: list[str] = field(default_factory=list)
    vanished: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    unknown: list[str] = field(default_factory=list)
    observed: list[str] = field(default_factory=list)
    not_attempted: list[str] = field(default_factory=list)
    verified: list[tuple[str, str]] = field(default_factory=list)
    seen: set[str] = field(default_factory=set)  # item ids the run actually read: listed, or looked up by content
    capped: bool = False  # the run stopped because --max-writes was spent
    cards_owed: int = 0
    not_added: list[str] = field(default_factory=list)  # cards left off the board because of --no-adds
    filled: dict[str, set[str]] = field(default_factory=dict)
    left_alone: int = 0  # open cards on the board that --closed-only did not touch


@dataclass(frozen=True)
class Write:
    kind: str  # select | date | clear
    field: str
    value: str
    text: str


def validate(board: Board, live: LiveBoard) -> None:
    """Every name a run will use exists on the project, checked before the first mutation."""
    rules = board.rules
    s = rules.status
    statuses = [s.opened, s.reopened, s.closed, s.merged] + [n for n in (s.opened_pr, s.draft_pr) if n]
    for status in statuses:
        live.option_id(rules.status_field, status)
    if rules.done_date_field and live.field(rules.done_date_field).type != "date":
        raise ConfigError(f"the field {rules.done_date_field!r} is not a date field on the project")
    refused = mismatched_fields(board, live)
    for field_name, option in rules.new_item_defaults:
        if field_name not in refused:  # a type mismatch is a NOTE and the field is never written
            live.option_id(field_name, option)
    for repo in board.repositories:
        for area in [repo.default_area, *(r.area for r in repo.area_rules)]:
            if area:
                live.option_id(rules.area_field, area)


def desired_writes(
    board: Board,
    repo: Repository,
    content: Content,
    item: ItemState,
    action: str,
    today: dt.date,
    refused: frozenset[str] = frozenset(),
) -> list[Write]:
    """What one card needs, one write per field at most, decided in priority order.

    1. the status, and the Done date, a closed card is owed (never a default's business);
    2. the Area, when blank, from the repository's rules;
    3. each `new_item_defaults` field, when blank, except the three above.
    A field already claimed by an earlier rule is not written again, so a default can never overwrite a value
    this run decided, and the second run finds nothing to do.
    """
    rules = board.rules
    writes: list[Write] = []
    claimed: set[str] = set()

    def claim(write: Write) -> None:
        if write.field not in claimed:
            claimed.add(write.field)
            writes.append(write)

    target = target_status(rules, content, action, item.status)
    if target:
        claim(Write("select", rules.status_field, target, f"{rules.status_field} = {target}"))
    if rules.done_date_field:
        if not content.is_open and item.done is None:
            claim(Write("date", rules.done_date_field, done_day(content, today), "Done date filled"))
        elif content.is_open and action == "reopened" and item.done is not None:
            claim(Write("clear", rules.done_date_field, "", f"{rules.done_date_field} cleared"))
    area = area_for(repo, content)
    if item.area is None and area:
        claim(Write("select", rules.area_field, area, f"{rules.area_field} = {area}"))
    roles = {rules.status_field, rules.area_field, rules.done_date_field}
    for name, option in rules.new_item_defaults:
        if name not in roles and name not in refused and item.values.get(name) is None:
            claim(Write("select", name, option, f"{name} = {option}"))
    return writes


def initialize(
    ctx: Context,
    live: LiveBoard,
    repo: Repository,
    content: Content,
    item: ItemState,
    action: str = "reconcile",
    did: list[str] | None = None,
    budget: WriteBudget | None = None,
    only: frozenset[str] | None = None,
) -> list[str]:
    """Blank-default repair policy applies to every card; nonblank manual values are never overwritten.

    Each write is appended to `did` once it succeeded, so a caller that is stopped halfway still knows what landed.
    """
    applier = Applier(ctx.client, live)
    did = [] if did is None else did
    refused = frozenset(mismatched_fields(ctx.board, live))
    for write in desired_writes(ctx.board, repo, content, item, action, ctx.today, refused):
        if only is not None and write.field not in only:
            continue
        if budget is not None:
            budget.take()
        if write.kind == "select":
            applier.set_select(item.id, write.field, write.value)
        elif write.kind == "date":
            applier.set_date(item.id, write.field, write.value)
        else:
            applier.clear(item.id, write.field)
        did.append(write.text)
    return did


def _verb(added: bool, dry: bool) -> str:
    if dry:
        return "WOULD ADD" if added else "WOULD UPDATE"
    return "ADDED" if added else "UPDATED"


def _label(repo: Repository, content: Content) -> str:
    return f"{repo.full_name}#{content.number}"


def _observe(
    ctx: Context, live: LiveBoard, content: Content, label: str, previous: ItemState | None, out: Outcome
) -> None:
    """Re-read one card after an unknown outcome and say what it looks like now. Never writes.

    Only a clean `node: null` from a dedicated read says something is gone; any other answer is "cannot tell".
    """
    try:
        if not content_exists(ctx.client, content.id):
            out.vanished.append(label)
            out.observed.append(f"observed {label}: the issue or pull request no longer exists")
            return
        item = find_item(ctx.client, ctx.board, live, content.id)
        if item is None and previous is not None and not content_exists(ctx.client, previous.id):
            out.vanished.append(label)
            out.observed.append(f"observed {label}: the card no longer exists")
            return
    except Exception as err:  # any failure of the reread still ends in a visible line and exit 2
        detail = f": {err}" if isinstance(err, SafoError) else ""
        out.observed.append(f"live reread failed; no further writes ({type(err).__name__}{detail})")
        return
    if item is None:
        out.observed.append(f"observed {label}: not on the board")
    else:
        out.observed.append(
            f"observed {label}: on the board, Status {_quote(item.status)}, Area {_quote(item.area)}, "
            f"Done on {_quote(item.done)}"
        )


Q_BODY = """query ReconcileBody($id: ID!) {
  node(id: $id) { ... on Issue { body } }
}"""
Q_CARD_TRACKING = """query ReconcileTracking($id: ID!, $kind: String!, $epic: String!) {
  node(id: $id) { ... on ProjectV2Item {
    kind: fieldValueByName(name: $kind) { __typename }
    epic: fieldValueByName(name: $epic) { __typename }
  } }
}"""
Q_EPIC = """query ReconcileEpic($owner: String!, $repo: String!, $number: Int!) {
  repository(owner: $owner, name: $repo) { issue(number: $number) { state } }
}"""


def body_writes(ctx: Context, live: LiveBoard, content: Content, item: ItemState) -> list[Write]:
    """Read untrusted hints once; unreadable hints leave the ordinary human gaps."""
    tracking = ctx.board.rules.tracking
    kind_field = live.fields.get(tracking.kind_field)
    epic_field = live.fields.get(tracking.epic_field)
    if content.kind != "issue" or not (kind_field or epic_field):
        return []
    try:
        node = ctx.client.execute(Q_BODY, {"id": content.id}).get("node")
        body = node.get("body") if isinstance(node, dict) else None
        if not isinstance(body, str):
            return []
        if ctx.client.dry_run:
            held: dict[str, object] = {"kind": None, "epic": None}
        else:
            card_tracking = ctx.client.execute(
                Q_CARD_TRACKING, {"id": item.id, "kind": tracking.kind_field, "epic": tracking.epic_field}
            ).get("node")
            if not isinstance(card_tracking, dict) or "kind" not in card_tracking or "epic" not in card_tracking:
                return []
            held = card_tracking
        options = {o.name for o in kind_field.options} if kind_field and kind_field.type == "single_select" else set()
        kind, epic = tracking_hints(body, content.repo, options)
        writes = []
        if kind and held["kind"] is None:
            writes.append(Write("select", tracking.kind_field, kind, f"{tracking.kind_field} = {kind}"))
        if epic and epic_field and epic_field.type == "text" and held["epic"] is None:
            owner, repo = epic[0].split("/", 1)
            try:
                data = ctx.client.execute(Q_EPIC, {"owner": owner, "repo": repo, "number": epic[1]})
            except (SafoError, OSError, ValueError, TypeError):
                data = {}
            repository = data.get("repository")
            issue = repository.get("issue") if isinstance(repository, dict) else None
            if isinstance(issue, dict) and issue.get("state") == "OPEN":
                value = f"{epic[0]}#{epic[1]}"
                writes.append(Write("text", tracking.epic_field, value, f"{tracking.epic_field} = {value}"))
        return writes
    except (SafoError, OSError, ValueError, TypeError):
        return []


def apply_plan(
    ctx: Context,
    live: LiveBoard,
    plan: Plan,
    work: dict[str, list[Content]],
    listed: list[ItemState],
    budget: WriteBudget | None = None,
    no_adds: bool = False,
    closed_only: bool = False,
) -> Outcome:
    out = Outcome()
    dry = ctx.client.dry_run
    repos = {r.full_name.lower(): r for r in ctx.board.repositories}
    skipped = {u.lower() for u in plan.unreachable}
    contents: dict[str, Content] = {}
    for key, rows in work.items():
        for c in rows:
            if c.repo.lower() == key:  # a renamed or transferred repository's content is the plan's NOTE, not ours
                contents.setdefault(c.id, c)
    by_content: dict[str, ItemState] = {}
    for i in listed:
        if i.content and i.content.repo.lower() in repos and i.content.repo.lower() not in skipped:
            contents.setdefault(i.content.id, i.content)
            by_content.setdefault(i.content.id, i)
    by_content.update(discover_items(ctx.client, ctx.board, live, [cid for cid in contents if cid not in by_content]))
    out.seen = {i.id for i in by_content.values()}
    pending = list(contents.values())
    refused = frozenset(mismatched_fields(ctx.board, live))
    roles = {ctx.board.rules.status_field, ctx.board.rules.done_date_field, ctx.board.rules.area_field}

    def writes_for(content: Content, item: ItemState) -> list[Write]:
        writes = desired_writes(ctx.board, repos[content.repo.lower()], content, item, "reconcile", ctx.today, refused)
        if closed_only:
            writes = [w for w in writes if w.field in {ctx.board.rules.status_field, ctx.board.rules.done_date_field}]
        return writes

    def priority(content: Content) -> bool:
        item = by_content.get(content.id)
        return not (
            item is not None and not content.is_open and any(w.field in roles for w in writes_for(content, item))
        )

    pending.sort(key=priority)
    applier = Applier(ctx.client, live)

    def applied(added: bool, label: str, did: list[str], *, stopped: bool = False) -> None:
        text = f"{_verb(added, dry)} {label}" + (": " + "; ".join(did) if did else "")
        line = text + (" (then stopped)" if stopped else "")
        out.applied.append(line)
        say(ctx, line)  # printed as it happens: a crash later cannot hide a write that landed

    for index, content in enumerate(pending):
        repo = repos[content.repo.lower()]
        label = _label(repo, content)
        did: list[str] = []
        added = False
        previous = by_content.get(content.id)
        try:
            item = previous
            if item is not None and closed_only and content.is_open:
                out.left_alone += 1
                continue
            if item is None and (no_adds or closed_only):
                out.not_added.append(label)
                continue
            if item is None:
                if not content_exists(ctx.client, content.id):
                    out.vanished.append(label)
                    continue
                if budget is not None:
                    budget.take()
                item_id = applier.add(content.id)
                added = True
                if dry:
                    item = ItemState(item_id, content, None, None, None)
                else:
                    # Verified by identity: the card for this very content must exist and be the one acknowledged.
                    item = find_item(ctx.client, ctx.board, live, content.id)
                    if item is None or item.id != item_id:
                        raise UnknownOutcomeError(f"{label}: the added card cannot be found on the board")
                    out.verified.append((content.id, item.id))
            only = frozenset({ctx.board.rules.status_field, ctx.board.rules.done_date_field}) if closed_only else None
            initialize(ctx, live, repo, content, item, did=did, budget=budget, only=only)
            if added:
                for write in body_writes(ctx, live, content, item):
                    if budget is not None:
                        budget.take()
                    if write.kind == "select":
                        applier.set_select(item.id, write.field, write.value)
                    else:
                        applier.set_text(item.id, write.field, write.value)
                    did.append(write.text)
                    out.filled.setdefault(label, set()).update(
                        {write.field, "Kind" if write.field == ctx.board.rules.tracking.kind_field else "Epic"}
                    )
        except WriteCap:
            if did or added:
                applied(added, label, did, stopped=True)
            out.capped = True
            out.cards_owed = 1 + sum(
                1
                for c in pending[index + 1 :]
                if ((candidate := by_content.get(c.id)) is None and not (no_adds or closed_only))
                or (candidate is not None and not (closed_only and c.is_open) and bool(writes_for(c, candidate)))
            )
            break
        except (UnknownOutcomeError, ApiError, AuthError) as err:
            if did or added:
                applied(added, label, did, stopped=True)
            if isinstance(err, RateLimitedError):
                out.failed.append(f"FAILED {label}: stopped: still rate limited")
            elif isinstance(err, AuthError):
                out.unknown.append(f"{label}: stopped: {err}")
            elif isinstance(err, UnknownOutcomeError) or added:
                # An acknowledged add whose follow-up read failed is as unknown as a lost reply: look, do not write.
                out.unknown.append(f"{label}: unknown outcome: re-run after checking the board")
                _observe(ctx, live, content, label, previous, out)
            else:
                out.unknown.append(f"{label}: stopped: cannot read live state ({type(err).__name__})")
            out.not_attempted = [_label(repos[c.repo.lower()], c) for c in pending[index + 1 :]]
            break
        if did or added:
            applied(added, label, did)
    return out


def verify_adds(ctx: Context, live: LiveBoard, out: Outcome) -> str | None:
    """Read the board again: every acknowledged add must now be there as the card the add returned."""
    if ctx.client.dry_run or not out.verified:
        return None
    try:
        refreshed = {i.content.id: i for i in list_board_items(ctx.client, ctx.board, live) if i.content}
        for content_id, item_id in out.verified:
            item = refreshed.get(content_id)
            if item is None:
                item = find_item(ctx.client, ctx.board, live, content_id)
            if item is None or item.id != item_id:
                return "unknown outcome: re-run after checking the board"
        # Supporting observation only, never a substitute for the identity checks above.
        say(ctx, f"items.totalCount after verified adds: {load_live(ctx.client, ctx.board.project).items_total}")
    except ApiError as err:
        return f"unknown outcome: re-run after checking the board (the adds could not be re-read: {type(err).__name__})"
    return None


def _not_attempted(names: list[str]) -> str:
    shown = ", ".join(names[:SHOWN])
    more = f" and {len(names) - SHOWN} more" if len(names) > SHOWN else ""
    return f"NOT ATTEMPTED {shown}{more}"


def _refuse_future(today: dt.date, contents: list[Content]) -> None:
    """A close date more than a day ahead of today is not a close date: stop before anything is written."""
    limit = (today + dt.timedelta(days=1)).isoformat()
    for c in contents:
        if c.closed_day and c.closed_day > limit:
            raise MalformedDataError("a closedAt from GitHub is more than a day in the future")


def needs_a_human(ctx: Context, live: LiveBoard, items: list[ItemState], plan: Plan) -> list[str]:
    """What the no-hidden-work rule finds that no rule can repair: a pull request with no linked issue, an AI-surface
    issue with no usable threat-model line, a card with no Kind, Epic, Effort or hand-picked Area. Reconcile lists these
    and writes nothing for them."""
    board = ctx.board
    unlinked, _ = unlinked_pulls(ctx.client, board, ctx.today)
    lines = [f"{name} is a pull request with no linked issue: add `Refs #n` or `Closes #n`" for name in unlinked]
    threats, _ = unthreatened_issues(ctx.client, board, ctx.today)
    lines += [
        f"{name} {why}: add `threat-model: <path or URL>` or `threat-model: n/a - <reason>`" for name, why in threats
    ]
    repos = {r.full_name.lower(): r for r in board.repositories}
    # The listing was read before the adds. A card this run adds holds only what the plan gives it, so it is checked as
    # the card it is about to be (also in a dry run, where it does not exist yet).
    added = [ItemState(f"new:{a.content.id}", a.content, a.status, a.done_on, a.area) for a in plan.adds]
    return lines + card_findings(board, [*items, *added], read_tracked(ctx.client, board, live), repos)


def run(ctx: Context, args: argparse.Namespace) -> int:
    dry = ctx.client.dry_run
    live = load_live(ctx.client, ctx.board.project)
    validate(ctx.board, live)
    try:
        items = list_board_items(ctx.client, ctx.board, live)
    except MalformedDataError as err:
        if "listed twice" not in str(err):
            raise
        say(ctx, f"UNKNOWN {err}: contradictory reads, cannot tell; no mutations sent")
        return EXIT_UNKNOWN
    ids = [i.id for i in items]
    if len(set(ids)) != len(ids) or len(ids) > live.items_total:
        say(
            ctx,
            f"UNKNOWN the listing holds {len(ids)} items (some repeated: {len(ids) != len(set(ids))}) but the project "
            f"reports {live.items_total}: contradictory reads, cannot tell; no mutations sent",
        )
        return EXIT_UNKNOWN
    closed_only = bool(getattr(args, "closed_only", False))
    work, unreachable = ({}, []) if closed_only else collect_work(ctx.client, ctx.board, ctx.today)
    _refuse_future(ctx.today, [c for rows in work.values() for c in rows] + [i.content for i in items if i.content])
    plan = build_plan(ctx.board, items, work, unreachable, ctx.today)
    if any(i.content is None and i.content_type != "DraftIssue" for i in items):
        say(ctx, "UNKNOWN inaccessible content; no mutations sent")
        return EXIT_UNKNOWN
    for name, kind in mismatched_fields(ctx.board, live).items():
        if name in {n for n, _ in ctx.board.rules.new_item_defaults}:
            plan.anomalies.append(
                f"field {name!r} is {kind} on the project but a single select in board.yaml; reconcile never writes it"
            )
    counts: dict[str, int] = {}
    labels: dict[str, str] = {}
    for i in items:
        if i.content:
            counts[i.content.id] = counts.get(i.content.id, 0) + 1
            labels[i.content.id] = f"{i.content.repo}#{i.content.number}"
    for content_id, n in counts.items():
        if n > 1:
            plan.anomalies.append(
                f"{labels[content_id]} is on the board {n} times; safo repairs one card and leaves the rest"
            )
    human = [] if closed_only else needs_a_human(ctx, live, items, plan)
    limit: int | None = getattr(args, "max_writes", None)
    out = apply_plan(
        ctx,
        live,
        plan,
        work,
        items,
        WriteBudget(limit),
        bool(getattr(args, "no_adds", False)),
        closed_only,
    )
    problem = verify_adds(ctx, live, out)
    # The listing lags behind items.totalCount, and a lookup by content id covers only the work this run knows about.
    # Cards that neither reached cannot be named: the run cannot say the board is current.
    listed_ids = set(ids)
    unread = live.items_total - len(listed_ids | out.seen)
    for line in out.vanished:
        say(ctx, f"VANISHED {line}")
    for line in out.unknown + out.observed + out.failed:
        say(ctx, line)
    if out.not_attempted:
        say(ctx, _not_attempted(out.not_attempted))
    if out.not_added:
        n = len(out.not_added)
        say(ctx, f"NOT ADDED {n} card{'s' if n != 1 else ''} not on the board (--no-adds); run without it to add them")
    if out.left_alone:
        say(ctx, f"LEFT ALONE {out.left_alone} open cards on the board (--closed-only)")
    if out.capped:
        say(ctx, f"stopped at the write cap ({limit}), re-run to continue (reconcile is idempotent)")
        say(ctx, f"{out.cards_owed} card{'s' if out.cards_owed != 1 else ''} still owed writes")
    for name in unreachable:
        say(ctx, f"UNREACHABLE {name}: the token cannot read it (is the App installed on it?)")
    for line in plan.anomalies:
        say(ctx, f"NOTE {line}")
    for line in human:
        if any(line == f"MISSING {name} on {label}" for label, names in out.filled.items() for name in names):
            continue
        say(ctx, f"HUMAN {line}")
    human = [
        line
        for line in human
        if not any(line == f"MISSING {name} on {label}" for label, names in out.filled.items() for name in names)
    ]
    if problem:
        say(ctx, problem)
    if unread > 0:
        looked_up = len(out.seen - listed_ids)
        say(
            ctx,
            f"UNKNOWN {unread} of {live.items_total} items on the project were not read (the listing lags or hides "
            f"them, so they cannot be named): {len(listed_ids)} read from the listing, {looked_up} looked up through "
            "their issue or pull request. Only the items that were read were worked on; those changes were applied "
            "as listed above. Cannot tell whether the board is current; run again in a minute",
        )
    if out.unknown or problem or unreachable or unread > 0:
        return EXIT_UNKNOWN
    if out.capped:
        return EXIT_OK  # a cap is a planned stop, said above; the next run picks up where this one ended
    if plan.anomalies or human or out.failed or (dry and out.applied):
        return EXIT_DRIFT
    if not out.applied and not out.vanished:
        say(ctx, "nothing to do: the board is current")
    return EXIT_OK


def positive(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("a whole number of at least 1") from None
    if value < 1:
        raise argparse.ArgumentTypeError("a whole number of at least 1")
    return value


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--max-writes",
        type=positive,
        default=None,
        metavar="N",
        help="stop cleanly after N mutations (exit 0); reconcile is idempotent, so re-run to continue",
    )
    parser.add_argument(
        "--closed-only",
        action="store_true",
        help="phase 1: write only Status and the Done date, on closed cards already on the board (implies --no-adds)",
    )
    parser.add_argument(
        "--no-adds",
        action="store_true",
        help="repair cards already on the board; do not add missing work (a count is printed)",
    )


register(Mode("reconcile", "add missing work and repair blank values", add_arguments, run))
