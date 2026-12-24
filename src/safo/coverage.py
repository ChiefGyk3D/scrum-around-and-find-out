# SPDX-License-Identifier: Apache-2.0
"""No hidden work, read side: pull requests that link no issue, and cards that lack Kind, Epic, Effort or Area.

Field names come from board.yaml (`rules.tracking`, `rules.area_field`). A field the board does not define is "not
configured": its check is skipped and says so, never silently passed. Only presence is read for Kind, Epic and
Effort, so the field may be any type. Everything here only reads; `audit` reports the findings and `reconcile`
lists them as needing a human, because no rule can pick an Epic or an Effort.
"""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from safo.errors import MalformedDataError, NotFoundError
from safo.graphql import JSON, Client
from safo.items import DescendingWindow, ItemState, _canonical_repo, map_repos, parse_tracked_value, tracked_names
from safo.live import LiveBoard
from safo.rules import area_for
from safo.schema import Board, Repository
from safo.values import utc_timestamp, utc_timestamp_exact, whole_number

Q_PULL_LINKS = """query RepoPullRefs(
  $owner: String!, $name: String!, $states: [PullRequestState!] = [OPEN, MERGED], $endCursor: String
) {
  repository(owner: $owner, name: $name) {
    pullRequests(states: $states, first: 100, after: $endCursor, orderBy: {field: UPDATED_AT, direction: DESC}) {
      pageInfo { hasNextPage endCursor }
      nodes {
        id number state merged closedAt updatedAt body author { __typename login } repository { nameWithOwner }
        closingIssuesReferences(first: 1) { totalCount }
      }
    }
  }
}"""

Q_PULL_LINK = """query PullRefs($id: ID!) {
  node(id: $id) {
    ... on PullRequest {
      id number body author { __typename login } repository { nameWithOwner }
      closingIssuesReferences(first: 1) { totalCount }
    }
  }
}"""

# `Refs #7`, `Closes acme/widgets#7`, `Fixes: #7` ... any of these names an issue the pull request serves
LINK = re.compile(
    r"\b(?:refs?|references?|closes?|closed|fix(?:es|ed)?|resolves?|resolved)\b:?[ \t]+(?:([\w.-]+/[\w.-]+))?#([0-9]+)",
    re.IGNORECASE,
)


def not_configured(board: Board) -> list[str]:
    """One note per check the board cannot run, so a skipped check is stated and never reads as a pass."""
    t = board.rules.tracking
    notes = []
    for label, name in (("Kind", t.kind_field), ("Epic", t.epic_field), ("Effort", t.effort_field)):
        if not name or board.field_named(name) is None:
            notes.append(f"{label} check not configured: board.yaml defines no {label} field (rules.tracking)")
    if not board.rules.done_date_field:
        notes.append("Done-on check not configured: rules.done_date_field is empty")
    if board.field_named(board.rules.area_field) is None:
        notes.append(f"Area check not configured: board.yaml defines no {board.rules.area_field!r} field")
    if not board.rules.threat_model.label:
        notes.append("Threat-model check not configured: rules.threat_model.label is empty")
    return notes


def tracked_query(count: int, kind_index: int | None = None) -> str:
    declarations = "".join(f", $t{i}: String!" for i in range(count))
    selections = "".join(f"\n      t{i}: fieldValueByName(name: $t{i}) {{ __typename }}" for i in range(count))
    if kind_index is not None:
        selections = selections.replace(
            f"t{kind_index}: fieldValueByName(name: $t{kind_index}) {{ __typename }}",
            f"t{kind_index}: fieldValueByName(name: $t{kind_index}) "
            "{ __typename ... on ProjectV2ItemFieldSingleSelectValue { name } }",
        )
    return f"""query TrackedItems($id: ID!, $endCursor: String{declarations}) {{
  node(id: $id) {{ ... on ProjectV2 {{ items(first: 100, after: $endCursor) {{
    pageInfo {{ hasNextPage endCursor }}
    nodes {{
      id{selections}
    }}
  }} }} }}
}}"""


class TrackedValues(dict[str, set[str]]):
    """Presence mapping with optional single-select Kind names."""

    def __init__(self) -> None:
        super().__init__()
        self.kinds: dict[str, str] = {}


def tracked_from_items(board: Board, items: Sequence[ItemState]) -> TrackedValues | None:
    """Build `TrackedValues` from items already loaded by `list_board_items`, or None when not populated."""
    if not tracked_names(board):
        return TrackedValues()
    held = TrackedValues()
    for item in items:
        if item.tracked is None:
            return None
        held[item.id] = set(item.tracked)
        if item.tracked_kind is not None:
            held.kinds[item.id] = item.tracked_kind
    return held


def read_tracked(client: Client, board: Board, live: LiveBoard) -> dict[str, set[str]]:
    """Card id -> the labels (Kind, Epic, Effort) that hold a value. Empty when the board configures none."""
    names = tracked_names(board)
    if not names:
        return {}
    variables: JSON = {"id": live.id, **{f"t{i}": name for i, (_, name) in enumerate(names)}}
    held = TrackedValues()
    kind_index = next((i for i, (label, _) in enumerate(names) if label == "Kind"), None)
    if not board.rules.tracking.effort_exempt_kinds:
        kind_index = None
    for node in client.nodes(tracked_query(len(names), kind_index), variables, ("node", "items"), ("id",)):
        item_id = node.get("id")
        if not isinstance(item_id, str) or not item_id:
            raise MalformedDataError("TrackedItems: a card has no id")
        if item_id in held:
            raise MalformedDataError("TrackedItems: a card was listed twice")
        present: set[str] = set()
        for i, (label, _) in enumerate(names):
            key = f"t{i}"
            if key not in node:
                raise MalformedDataError(f"TrackedItems: the {label} value was not sent")
            is_present, parsed_kind = parse_tracked_value(
                node[key], op="TrackedItems", label=label, read_kind_name=(i == kind_index)
            )
            if is_present:
                present.add(label)
            if parsed_kind is not None:
                held.kinds[item_id] = parsed_kind
        held[item_id] = present
    return held


@dataclass(frozen=True)
class Pull:
    repo: str
    number: int
    linked: bool
    author: str | None = None  # the login of a bot author; None for a person, a deleted account or anything unreadable


def links_issue(body: str, repo: str, number: int) -> bool:
    """True when the text names an issue other than the pull request itself."""
    for found in LINK.finditer(body):
        target_repo, target = found.group(1), int(found.group(2))
        if target == number and (target_repo is None or target_repo.lower() == repo.lower()):
            continue  # a pull request that refers to itself serves no issue
        return True
    return False


def _pull(node: JSON, repo: str, since: dt.date | None) -> Pull | None:
    state, merged = node.get("state"), node.get("merged")
    if state not in ("OPEN", "MERGED", "CLOSED") or not isinstance(merged, bool):
        raise MalformedDataError(f"a pull request of {repo}: state or merged is missing or malformed")
    # The boolean `merged` decides, not the spelling of `state`: a merged pull request counts either way.
    if state == "CLOSED" and not merged:
        return None  # closed without merging: no work shipped
    if merged or state == "MERGED":
        if since is None:
            return None  # no closed-work window configured: merged pull requests are outside scope
        closed = utc_timestamp(node.get("closedAt"), f"a pull request closedAt of {repo}")
        if closed.date() < since:
            return None  # merged before the window: history, not a finding
    number = whole_number(node.get("number"), f"a pull request number of {repo}")
    body = node.get("body")
    if body is not None and not isinstance(body, str):
        raise MalformedDataError(f"pull request {repo}#{number}: the body is not text")
    refs = node.get("closingIssuesReferences")
    count = refs.get("totalCount") if isinstance(refs, dict) else None
    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
        raise MalformedDataError(f"pull request {repo}#{number}: closingIssuesReferences has no count")
    return Pull(repo, number, count > 0 or links_issue(body or "", repo, number), _author(node))


def author_key(login: str) -> str:
    """A login as compared: lower case, without the `[bot]` suffix REST adds (GraphQL reports `dependabot`)."""
    low = login.lower()
    return low.removesuffix("[bot]")


def _author(node: JSON) -> str | None:
    """The author's login, only when GitHub says the author is a Bot: a person's login is never exempt."""
    author = node.get("author")
    if not isinstance(author, dict) or author.get("__typename") != "Bot":
        return None
    login = author.get("login")
    return login if isinstance(login, str) else None  # anything else stays unexempt: fail closed


def unlinked_pulls(client: Client, board: Board, today: dt.date) -> tuple[list[str], list[str]]:
    """(open or recently merged pull requests that link no issue, repositories that could not be read).

    Merged ones count within `add_closed_days` of today; with 0, only open pull requests are checked.
    """
    days = board.rules.add_closed_days
    try:
        since = today - dt.timedelta(days=days) if days else None
    except OverflowError:
        since = dt.date.min
    exempt = {r.lower() for r in board.rules.tracking.exempt_repos}
    authors = {author_key(a) for a in board.rules.tracking.exempt_authors}
    repos = [r for r in board.repositories if r.full_name.lower() not in exempt]

    def read_one(repo: Repository) -> tuple[list[str], str | None]:
        repo_found: list[str] = []
        seen: set[tuple[str, int]] = set()
        # Query OPEN without early-stop (an old open PR still counts), then MERGED with `updatedAt < since`
        # early-stop when a closed window is configured.
        passes: list[tuple[list[str], bool]] = [(["OPEN"], False)]
        if since is not None:
            passes.append((["MERGED"], True))
        try:
            for states, allow_early_stop in passes:
                variables: JSON = {"owner": repo.owner, "name": repo.name, "states": states}
                window = DescendingWindow(since if allow_early_stop else None)
                for page in client.pages(Q_PULL_LINKS, variables, ("repository", "pullRequests"), ("number", "state")):
                    window.begin_page()
                    for node in page["nodes"]:
                        pull = _pull(node, _canonical_repo(node, f"a pull request of {repo.full_name}"), since)
                        if allow_early_stop:
                            raw_closed = node.get("closedAt")
                            closed_exact = (
                                utc_timestamp_exact(raw_closed, f"a pull request closedAt of {repo.full_name}")
                                if raw_closed is not None
                                else None
                            )
                            window.observe(
                                node, f"a pull request updatedAt of {repo.full_name}", closed_at=closed_exact
                            )
                        if pull is not None and not pull.linked and not _author_exempt(pull.author, authors):
                            key = (pull.repo.lower(), pull.number)
                            if key not in seen:
                                seen.add(key)
                                repo_found.append(f"{pull.repo}#{pull.number}")
                    if window.can_stop():
                        break
        except NotFoundError:
            return [], repo.full_name
        return repo_found, None

    found: list[str] = []
    unreachable: list[str] = []
    for repo_found, missed in map_repos(client, repos, read_one):
        if missed is not None:
            unreachable.append(missed)
        else:
            found.extend(repo_found)
    return found, unreachable


def _author_exempt(author: str | None, exempt: set[str]) -> bool:
    return author is not None and author_key(author) in exempt


def pull_is_linked(client: Client, node_id: str, exempt_authors: Sequence[str] = ()) -> bool | None:
    """Whether one pull request links an issue, or needs none because its author is in `exempt_authors`.

    None when the node is not a pull request.
    """
    data = client.execute(Q_PULL_LINK, {"id": node_id})
    node = data.get("node")
    if not isinstance(node, dict) or "number" not in node:
        return None
    repo = _canonical_repo(node, "a pull request")
    pull = _pull({**node, "state": "OPEN", "merged": False}, repo, None)
    if pull is None:
        return None
    return pull.linked or _author_exempt(pull.author, {author_key(a) for a in exempt_authors})


def card_findings(
    board: Board, items: Sequence[ItemState], held: Mapping[str, set[str]], repos: Mapping[str, Repository]
) -> list[str]:
    """Cards that miss Kind, Epic, Effort or Area, each named. Status and Done-on gaps are in the reconcile plan."""
    names = tracked_names(board)
    area_configured = board.field_named(board.rules.area_field) is not None
    out: list[str] = []
    for item in items:
        c = item.content
        if c is not None and c.repo.lower() not in repos:
            continue  # work of a repository board.yaml does not list is none of our business
        label = f"{c.repo}#{c.number}" if c else f"card {item.id}"
        have = held.get(item.id, set())
        tracking = board.rules.tracking
        closed_exempt = (
            tracking.effort_exempt_closed
            and c is not None
            and not c.draft
            and ((c.kind == "issue" and c.state == "closed") or (c.kind == "pr" and c.state in ("closed", "merged")))
        )
        kinds = getattr(held, "kinds", {})
        kind_exempt = kinds.get(item.id) in tracking.effort_exempt_kinds
        exempt = closed_exempt or kind_exempt
        out += [
            f"MISSING {field_name} on {label}"
            for kind, field_name in names
            if kind not in have and not (kind == "Effort" and exempt)
        ]
        # A draft has no title rule or repository to ask; the plan already fills Area where a rule applies.
        if c is not None and area_configured and item.area is None and area_for(repos[c.repo.lower()], c) is None:
            out.append(f"MISSING Area on {label}: no area rule or default applies, set it by hand")
    return out
