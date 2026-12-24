# SPDX-License-Identifier: Apache-2.0
"""audit: exit 0 clean, 1 drift, 2 cannot tell; and it never changes anything."""

from __future__ import annotations

import argparse
import io
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from fakegh import FakeGitHub
from fakegh.core import FOption
from safo.cli import main
from safo.graphql import Client
from safo.modes.audit import run
from world import build_world, make_context


@pytest.fixture(autouse=True)
def _audit_sends_no_mutations(fake: FakeGitHub) -> Iterator[None]:
    """Every test in this file, whichever way it calls audit, fails if the fake recorded a mutation."""
    yield
    assert fake.mutations == [], "audit must never mutate"


def run_audit(fake: FakeGitHub, client: Client) -> tuple[int, str]:
    from world import load_test_board

    ctx, out = make_context(fake, load_test_board(), client)
    code = run(ctx, argparse.Namespace())
    return code, out.getvalue()


def test_a_board_that_matches_is_clean(fake: FakeGitHub, client: Client) -> None:
    build_world(fake)
    code, text = run_audit(fake, client)
    assert code == 0 and text.splitlines()[-1] == "clean"
    assert "UI-only settings" in text and "Zoom = Quarter" in text


def test_a_missing_field_is_drift(fake: FakeGitHub, client: Client) -> None:
    _, project = build_world(fake)
    project.fields = [f for f in project.fields if f.name != "Agent"]
    code, text = run_audit(fake, client)
    assert code == 1 and "DRIFT   field 'Agent' is missing from the project" in text


def test_a_field_of_the_wrong_type_is_drift(fake: FakeGitHub, client: Client) -> None:
    _, project = build_world(fake)
    fake.field(project, "Done on").data_type = "TEXT"
    code, text = run_audit(fake, client)
    assert code == 1 and "field 'Done on' is text on the project but date in board.yaml" in text


def test_a_missing_and_an_extra_option_are_drift_and_safo_says_it_will_not_edit_them(
    fake: FakeGitHub, client: Client
) -> None:
    _, project = build_world(fake)
    status = fake.field(project, "Status")
    status.options = [o for o in status.options if o.name != "Blocked"]
    fake.field(project, "Area").options.append(FOption("OPT_X", "Triage"))
    code, text = run_audit(fake, client)
    assert code == 1
    assert "lacks the option 'Blocked'" in text and "never edits an existing field's options" in text
    assert "has the option 'Triage', which board.yaml does not list" in text


def test_an_option_that_differs_only_in_colour_or_description_is_a_note_not_drift(
    fake: FakeGitHub, client: Client
) -> None:
    """Review focus 1: the option exists live with another colour. safo cannot change it, so it must not fail."""
    _, project = build_world(fake)
    fake.field(project, "Status").options[0].color = "PINK"
    fake.field(project, "Status").options[1].description = "Changed in the UI"
    code, text = run_audit(fake, client)
    assert code == 0
    assert "NOTE    field 'Status' option 'Backlog': live colour/description PINK/" in text
    assert "NOTE    field 'Status' option 'Next'" in text
    assert text.splitlines()[-1] == "clean"


def test_options_in_another_order_are_a_note(fake: FakeGitHub, client: Client) -> None:
    _, project = build_world(fake)
    fake.field(project, "Area").options.reverse()
    code, text = run_audit(fake, client)
    assert code == 0 and "different order" in text


def test_views_are_compared_by_layout_and_filter_and_a_missing_one_is_drift(fake: FakeGitHub, client: Client) -> None:
    _, project = build_world(fake)
    project.views[0].filter = "status:Done"
    project.views[1].layout = "TABLE_LAYOUT"
    fake.add_view(project, "Extra", "TABLE_LAYOUT")
    code, text = run_audit(fake, client)
    assert code == 1
    assert "view 'Board' has the filter 'status:Done'" in text
    assert "view 'Roadmap' is a table layout on the project but roadmap" in text
    assert "NOTE    view 'Extra' exists on the project but not in board.yaml" in text
    project.views.pop(0)
    assert "view 'Board' is missing" in run_audit(fake, client)[1]


def test_whitespace_in_a_filter_is_not_drift(fake: FakeGitHub, client: Client) -> None:
    _, project = build_world(fake)
    project.views[0].filter = "-status:Done  "
    assert run_audit(fake, client)[0] == 0


def test_missing_iterations_are_drift(fake: FakeGitHub, client: Client) -> None:
    _, project = build_world(fake)
    fake.field(project, "Sprint").iterations.pop()
    code, text = run_audit(fake, client)
    assert code == 1 and "lacks the iterations starting 2026-11-03" in text


def test_an_open_issue_missing_from_the_board_is_drift(fake: FakeGitHub, client: Client) -> None:
    build_world(fake)
    fake.add_content("acme/widgets", "Issue", 1, "A bug")
    fake.add_content("acme/manuals", "PullRequest", 2, "Fix typo", draft=True)
    code, text = run_audit(fake, client)
    assert code == 1
    assert "DRIFT   ADD acme/widgets#1 -> Backlog, Core" in text
    assert "DRIFT   ADD acme/manuals#2 -> Backlog, Docs" in text  # a draft takes draft_pr


def test_a_closed_item_that_is_not_done_and_an_open_item_in_done_are_drift(fake: FakeGitHub, client: Client) -> None:
    _, project = build_world(fake)
    shut = fake.add_content("acme/widgets", "Issue", 3, state="CLOSED", closed_at="2026-10-05T10:00:00Z")
    fake.add_item(project, shut, Status="In progress", Area="Core")
    wrongly = fake.add_content("acme/widgets", "Issue", 4)
    fake.add_item(project, wrongly, Status="Done", Area="Core", Done_on="2026-10-01")
    code, text = run_audit(fake, client)
    assert code == 1
    assert "DONE acme/widgets#3 In progress -> Done on 2026-10-05" in text
    assert "acme/widgets#4 is open but its status is Done; safo never reopens a card" in text


def test_a_repository_the_token_cannot_read_is_unknown_and_named_not_clean(fake: FakeGitHub, client: Client) -> None:
    """Review focus 3: an App not installed on a listed repository. Exit 2, the others still audited."""
    build_world(fake)
    fake.repos["acme/manuals"].installed = False
    fake.add_content("acme/widgets", "Issue", 1)
    code, text = run_audit(fake, client)
    assert code == 2
    assert "UNKNOWN repository acme/manuals cannot be read with this token" in text
    assert "DRIFT   ADD acme/widgets#1" in text


def test_content_the_token_cannot_read_is_unknown(fake: FakeGitHub, client: Client) -> None:
    from fakegh.reads import project_items

    _, project = build_world(fake)
    fake.add_item(project, None, Status="Backlog")

    def redacted(f: FakeGitHub, v: dict[str, Any]) -> dict[str, Any]:
        data = project_items(f, v)
        for node in data["node"]["items"]["nodes"]:
            node["content"] = None
        return data

    fake.handlers["ProjectItems"] = redacted
    code, text = run_audit(fake, client)
    assert code == 2 and "inaccessible content" in text


def test_items_of_an_unlisted_repository_are_none_of_our_business(fake: FakeGitHub, client: Client) -> None:
    _, project = build_world(fake)
    fake.add_repo("other/thing")
    other = fake.add_content("other/thing", "Issue", 1, state="CLOSED", closed_at="2026-10-05T00:00:00Z")
    fake.add_item(project, other, Status="Backlog")
    assert run_audit(fake, client)[0] == 0


def test_a_listing_of_more_than_one_page_is_read_in_full(fake: FakeGitHub, client: Client) -> None:
    fake.page_size = 2
    _, project = build_world(fake)
    for n in range(1, 6):
        c = fake.add_content("acme/widgets", "Issue", n)
        fake.add_item(project, c, Status="Backlog", Area="Core")
    code, _ = run_audit(fake, client)
    assert code == 0
    assert fake.requests.count("ProjectItems") == 3 and fake.requests.count("RepoOpenIssues") >= 3


def test_a_project_that_does_not_exist_is_unknown(fake: FakeGitHub, client: Client) -> None:
    fake.add_owner("organization", "acme")
    code, text = run_audit(fake, client)
    assert code == 2 and "UNKNOWN no project 1 under acme" in text


def test_add_closed_days_lists_recently_closed_work_as_adds_with_a_done_date(fake: FakeGitHub, client: Client) -> None:
    from dataclasses import replace

    from world import load_test_board

    board = load_test_board()
    board = replace(board, rules=replace(board.rules, add_closed_days=30))
    build_world(fake, board)
    fake.add_content("acme/widgets", "Issue", 8, state="CLOSED", closed_at="2026-10-01T00:00:00Z")
    fake.add_content("acme/widgets", "Issue", 9, state="CLOSED", closed_at="2026-01-01T00:00:00Z")
    ctx, out = make_context(fake, board, client)
    assert run(ctx, argparse.Namespace()) == 1
    assert "ADD acme/widgets#8 -> Done, Core" in out.getvalue()
    assert "#9" not in out.getvalue()


def test_the_command_line_runs_audit_and_returns_its_exit_code(fake: FakeGitHub, client: Client) -> None:
    build_world(fake)
    out, err = io.StringIO(), io.StringIO()
    board_file = str(Path(__file__).parent / "data" / "board.yaml")
    code = main(["--board", board_file, "audit"], env={}, client_factory=lambda b, e, d: client, out=out, err=err)
    assert code == 0 and "audit acme/1" in out.getvalue()


def test_context_repr_never_contains_the_environment_token(fake: FakeGitHub, client: Client) -> None:
    from world import load_test_board

    ctx, _ = make_context(fake, load_test_board(), client)
    ctx.env = {"SAFO_TOKEN": "sentinel-credential"}
    assert "sentinel-credential" not in repr(ctx)


def test_intentional_draft_is_distinct_from_inaccessible_content(
    fake: FakeGitHub, client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    from safo.items import ItemState
    from safo.modes import audit

    _, project = build_world(fake)
    fake.add_item(project, None, Status="Backlog")
    monkeypatch.setattr(
        audit, "list_board_items", lambda *a: [ItemState("draft", None, None, None, None, "DraftIssue")]
    )
    assert run_audit(fake, client)[0] == 0


def test_wrong_finished_status_is_drift_even_when_both_are_done(fake: FakeGitHub, client: Client) -> None:
    import dataclasses

    from world import load_test_board

    board = load_test_board()
    rules = dataclasses.replace(board.rules, status=dataclasses.replace(board.rules.status, merged="Next"))
    board = dataclasses.replace(board, rules=rules)
    _, project = build_world(fake, board)
    content = fake.add_content("acme/widgets", "PullRequest", 1, state="MERGED")
    fake.add_item(project, content, Status="Done", Area="Core")
    ctx, out = make_context(fake, board, client)
    assert run(ctx, argparse.Namespace()) == 1
    assert "Done -> Next" in out.getvalue()


def test_iteration_duration_alone_is_drift(fake: FakeGitHub, client: Client) -> None:
    _, project = build_world(fake)
    fake.field(project, "Sprint").iterations[0]["duration"] = 7
    code, text = run_audit(fake, client)
    assert code == 1 and "duration is not 14 days" in text


def test_a_listing_shorter_than_the_total_is_unknown_never_clean(fake: FakeGitHub, client: Client) -> None:
    """Review finding 1: three closed, not-Done cards, totalCount 3, an empty listing. Exit 2, not 0."""
    _, project = build_world(fake)
    for n in range(1, 4):
        c = fake.add_content("acme/widgets", "Issue", n, state="CLOSED", closed_at="2026-10-05T10:00:00Z")
        item = fake.add_item(project, c, Status="In progress", Area="Core")
        item.hidden_for = 5
    code, text = run_audit(fake, client)
    assert code == 2
    assert "UNKNOWN read 0 of 3 board items" in text
    assert text.splitlines()[-1] != "clean"


def test_a_listing_that_matches_the_total_is_not_flagged(fake: FakeGitHub, client: Client) -> None:
    _, project = build_world(fake)
    c = fake.add_content("acme/widgets", "Issue", 1)
    fake.add_item(project, c, Status="Backlog", Area="Core")
    code, text = run_audit(fake, client)
    assert code == 0 and "read 1 of" not in text


def _cli_audit(fake: FakeGitHub, client: Client) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    board_file = str(Path(__file__).parent / "data" / "board.yaml")
    code = main(["--board", board_file, "audit"], env={}, client_factory=lambda b, e, d: client, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def test_a_malformed_iteration_start_date_is_exit_2_not_a_traceback(fake: FakeGitHub, client: Client) -> None:
    _, project = build_world(fake)
    fake.field(project, "Sprint").iterations[0]["startDate"] = "not-a-date"
    code, out, err = _cli_audit(fake, client)
    assert code == 2 and err == ""
    assert "UNKNOWN" in out and "Sprint" in out and "startDate" in out and "not a date" in out


def test_a_non_numeric_iteration_duration_is_exit_2_not_a_traceback(fake: FakeGitHub, client: Client) -> None:
    _, project = build_world(fake)
    fake.field(project, "Sprint").iterations[0]["duration"] = "soon"
    code, out, err = _cli_audit(fake, client)
    assert code == 2 and err == ""
    assert "UNKNOWN" in out and "Sprint" in out and "duration" in out and "not an integer" in out


def test_a_non_numeric_item_total_is_exit_2_not_a_traceback(fake: FakeGitHub, client: Client) -> None:
    from fakegh.reads import meta_org

    build_world(fake)

    def broken(f: FakeGitHub, v: dict[str, Any]) -> dict[str, Any]:
        data = meta_org(f, v)
        data["organization"]["projectV2"]["items"]["totalCount"] = "many"
        return data

    fake.handlers["ProjectMetaOrg"] = broken
    code, out, err = _cli_audit(fake, client)
    assert code == 2 and err == ""
    assert "UNKNOWN" in out and "totalCount" in out and "not an integer" in out


def test_an_impossible_calendar_date_is_unknown_not_a_raise(fake: FakeGitHub, client: Client) -> None:
    _, project = build_world(fake)
    fake.field(project, "Sprint").iterations[0]["startDate"] = "2026-13-45"
    code, text = run_audit(fake, client)
    assert code == 2 and "UNKNOWN" in text


def test_a_fields_connection_with_a_null_node_is_unknown_not_a_silent_skip(fake: FakeGitHub, client: Client) -> None:
    from fakegh.reads import _field_json

    _, project = build_world(fake)

    def with_null(f: FakeGitHub, v: dict[str, Any]) -> dict[str, Any]:
        nodes: list[Any] = [_field_json(x) for x in project.fields] + [None]
        return {
            "organization": {
                "projectV2": {"fields": {"pageInfo": {"hasNextPage": False, "endCursor": None}, "nodes": nodes}}
            }
        }

    fake.handlers["ProjectFieldsOrg"] = with_null
    code, text = run_audit(fake, client)
    assert code == 2 and "UNKNOWN" in text and "null node" in text


def test_a_non_boolean_has_next_page_is_unknown_not_the_last_page(fake: FakeGitHub, client: Client) -> None:
    from fakegh.reads import _field_json

    _, project = build_world(fake)
    fake.handlers["ProjectFieldsOrg"] = lambda f, v: {
        "organization": {
            "projectV2": {
                "fields": {
                    "pageInfo": {"hasNextPage": None, "endCursor": "9"},
                    "nodes": [_field_json(x) for x in project.fields],
                }
            }
        }
    }
    code, text = run_audit(fake, client)
    assert code == 2 and "hasNextPage" in text


def test_closed_work_pagination_stops_early_when_updated_at_is_older_than_since(
    fake: FakeGitHub, client: Client
) -> None:
    from dataclasses import replace

    from world import load_test_board

    fake.page_size = 2
    board = load_test_board()
    board = replace(
        board,
        repositories=(board.repositories[0],),
        rules=replace(board.rules, add_closed_days=7),
    )
    build_world(fake, board)
    # Ordered newest-to-oldest (matching UPDATED_AT DESC): 1 recent, 5 old across 3 pages.
    fake.add_content("acme/widgets", "Issue", 1, state="CLOSED", closed_at="2026-10-05T00:00:00Z")
    for n in range(2, 7):
        fake.add_content("acme/widgets", "Issue", n, state="CLOSED", closed_at="2026-01-01T00:00:00Z")
    fake.add_content("acme/widgets", "PullRequest", 11, state="MERGED", closed_at="2026-10-05T00:00:00Z")
    for n in range(12, 17):
        fake.add_content("acme/widgets", "PullRequest", n, state="MERGED", closed_at="2026-01-01T00:00:00Z")
    ctx, out = make_context(fake, board, client)
    code = run(ctx, argparse.Namespace())
    text = out.getvalue()
    assert code == 1
    assert "ADD acme/widgets#1 -> Done, Core" in text and "ADD acme/widgets#11 -> Done, Core" in text
    assert "#2 " not in text and "#12 " not in text
    # Page 1 already ends with an item updated before `since`, so pages 2 and 3 are never requested.
    assert fake.requests.count("RepoClosedIssues") == 1
    assert fake.requests.count("RepoClosedPulls") == 1


def test_unlinked_pulls_skips_merged_when_window_zero_and_keeps_old_open_prs(fake: FakeGitHub, client: Client) -> None:
    from dataclasses import replace

    from world import load_test_board

    fake.page_size = 2
    board = replace(load_test_board(), repositories=(load_test_board().repositories[0],))
    _, project = build_world(fake, board)
    # Old open PR (updated months ago) + 5 old merged PRs. With add_closed_days=0, only OPEN is fetched.
    old_open = fake.add_content(
        "acme/widgets", "PullRequest", 1, state="OPEN", updated_at="2025-01-01T00:00:00Z", body="no link"
    )
    fake.add_item(project, old_open, Status="In progress", Area="Core", Priority="P2 later")
    for n in range(2, 7):
        fake.add_content(
            "acme/widgets", "PullRequest", n, state="MERGED", closed_at="2026-01-01T00:00:00Z", body="no link"
        )
    ctx, out = make_context(fake, board, client)
    assert run(ctx, argparse.Namespace()) == 1
    assert "PULL acme/widgets#1 has no linked issue" in out.getvalue()
    assert fake.requests.count("RepoPullRefs") == 1

    # With add_closed_days=7, OPEN finds the old open PR and MERGED stops early after page 1.
    fake.requests.clear()
    board_window = replace(board, rules=replace(board.rules, add_closed_days=7))
    recent = fake.add_content(
        "acme/widgets", "PullRequest", 20, state="MERGED", closed_at="2026-10-05T00:00:00Z", body="no link"
    )
    # Insert newest merged PR at the front (UPDATED_AT DESC).
    fake.repos["acme/widgets"].contents.remove(recent)
    fake.repos["acme/widgets"].contents.insert(0, recent)
    fake.add_item(project, recent, Status="Done", Area="Core", Priority="P2 later", Done_on="2026-10-05")
    ctx2, out2 = make_context(fake, board_window, client)
    assert run(ctx2, argparse.Namespace()) == 1
    text2 = out2.getvalue()
    assert "PULL acme/widgets#1 has no linked issue" in text2
    assert "PULL acme/widgets#20 has no linked issue" in text2
    assert "#2 has no linked" not in text2
    # 1 page for OPEN + 1 page for MERGED (stopped early before pages 2-3 of old merged PRs).
    assert fake.requests.count("RepoPullRefs") == 2


def test_threat_issues_preserves_old_open_and_stops_early_on_old_closed(fake: FakeGitHub, client: Client) -> None:
    from dataclasses import replace

    from safo.schema import ThreatModel
    from world import load_test_board

    fake.page_size = 2
    base = load_test_board()
    board = replace(
        base,
        repositories=(base.repositories[0],),
        rules=replace(base.rules, add_closed_days=7, threat_model=ThreatModel("ai-surface", ())),
    )
    _, project = build_world(fake, board)
    old_open = fake.add_content(
        "acme/widgets", "Issue", 1, state="OPEN", updated_at="2025-01-01T00:00:00Z", labels=["ai-surface"], body=""
    )
    fake.add_item(project, old_open, Status="Backlog", Area="Core", Priority="P2 later")
    recent_closed = fake.add_content(
        "acme/widgets", "Issue", 2, state="CLOSED", closed_at="2026-10-05T00:00:00Z", labels=["ai-surface"], body=""
    )
    fake.add_item(project, recent_closed, Status="Done", Area="Core", Priority="P2 later", Done_on="2026-10-05")
    for n in range(3, 8):
        fake.add_content(
            "acme/widgets", "Issue", n, state="CLOSED", closed_at="2026-01-01T00:00:00Z", labels=["ai-surface"], body=""
        )
    ctx, out = make_context(fake, board, client)
    assert run(ctx, argparse.Namespace()) == 1
    text = out.getvalue()
    assert "THREAT acme/widgets#1" in text and "THREAT acme/widgets#2" in text
    assert "THREAT acme/widgets#3" not in text
    # 1 page for OPEN + 1 page for CLOSED (stopped early before pages 2-3 of old closed issues).
    assert fake.requests.count("RepoThreatIssues") == 2


def test_malformed_updated_at_fails_closed(fake: FakeGitHub, client: Client) -> None:
    from dataclasses import replace

    from safo.errors import MalformedDataError
    from world import load_test_board

    board = replace(
        load_test_board(),
        repositories=(load_test_board().repositories[0],),
        rules=replace(load_test_board().rules, add_closed_days=7),
    )
    build_world(fake, board)
    fake.add_content(
        "acme/widgets",
        "Issue",
        1,
        state="CLOSED",
        closed_at="2026-10-05T00:00:00Z",
        updated_at="not-a-timestamp",
    )
    ctx, _ = make_context(fake, board, client)
    with pytest.raises(MalformedDataError, match="updatedAt"):
        run(ctx, argparse.Namespace())


def test_concurrent_multi_repo_audit_preserves_deterministic_repository_order(fake: FakeGitHub, client: Client) -> None:
    from dataclasses import replace

    from safo.schema import Repository
    from world import load_test_board

    base = load_test_board()
    repos = tuple(Repository("acme", f"repo-{i}", "Core", ()) for i in range(6))
    board = replace(base, repositories=repos)
    build_world(fake, board)
    for i, r in enumerate(repos, start=1):
        fake.add_content(r.full_name, "Issue", i, f"Bug {i}")
    ctx, out = make_context(fake, board, client)
    code = run(ctx, argparse.Namespace())
    assert code == 1
    add_lines = [line for line in out.getvalue().splitlines() if line.startswith("DRIFT   ADD acme/repo-")]
    assert [line.split()[2] for line in add_lines] == [f"acme/repo-{i}#{i + 1}" for i in range(6)]


@pytest.mark.parametrize("failing_op", ["RepoPullRefs", "RepoThreatIssues"])
def test_unreadable_repo_in_pull_or_threat_check_is_reported_as_unknown(
    fake: FakeGitHub, client: Client, failing_op: str
) -> None:
    from dataclasses import replace

    from fakegh.core import GqlError
    from safo.schema import ThreatModel
    from world import load_test_board

    base = load_test_board()
    board = replace(
        base,
        repositories=(base.repositories[0],),
        rules=replace(base.rules, threat_model=ThreatModel("ai-surface", ())),
    )
    build_world(fake, board)

    def raise_not_found(f: FakeGitHub, v: dict[str, Any]) -> dict[str, Any]:
        raise GqlError(
            "NOT_FOUND",
            f"Could not resolve to a Repository with the name '{v['owner']}/{v['name']}'.",
            {"repository": None},
        )

    fake.handlers[failing_op] = raise_not_found
    ctx, out = make_context(fake, board, client)
    code = run(ctx, argparse.Namespace())
    text = out.getvalue()
    assert code == 2
    assert "UNKNOWN repository acme/widgets cannot be read with this token" in text
    assert text.splitlines()[-1] != "clean"


@pytest.mark.parametrize("bad_closed_at", [None, 123, "", "not-a-timestamp", "2026-10-05", "2026-13-45T00:00:00Z"])
def test_merged_pr_with_malformed_closed_at_fails_closed(fake: FakeGitHub, client: Client, bad_closed_at: Any) -> None:
    from dataclasses import replace

    from safo.errors import MalformedDataError
    from world import load_test_board

    base = load_test_board()
    board = replace(
        base,
        repositories=(base.repositories[0],),
        rules=replace(base.rules, add_closed_days=7),
    )
    build_world(fake, board)

    def pulls(f: FakeGitHub, v: dict[str, Any]) -> dict[str, Any]:
        if "MERGED" not in (v.get("states") or []):
            return {"repository": {"pullRequests": f.connection([], v)}}
        row = {
            "id": "PR_BAD",
            "number": 9,
            "state": "MERGED",
            "merged": True,
            "closedAt": bad_closed_at,
            "updatedAt": "2026-10-05T00:00:00Z",
            "body": "",
            "author": None,
            "repository": {"nameWithOwner": "acme/widgets"},
            "closingIssuesReferences": {"totalCount": 0},
        }
        return {"repository": {"pullRequests": f.connection([row], v)}}

    fake.handlers["RepoPullRefs"] = pulls
    ctx, _ = make_context(fake, board, client)
    with pytest.raises(MalformedDataError, match="closedAt"):
        run(ctx, argparse.Namespace())


@pytest.mark.parametrize("bad_closed_at", [None, 123, "", "not-a-timestamp", "2026-10-05"])
def test_closed_threat_issue_with_malformed_closed_at_fails_closed(
    fake: FakeGitHub, client: Client, bad_closed_at: Any
) -> None:
    from dataclasses import replace

    from safo.errors import MalformedDataError
    from safo.schema import ThreatModel
    from world import load_test_board

    base = load_test_board()
    board = replace(
        base,
        repositories=(base.repositories[0],),
        rules=replace(base.rules, add_closed_days=7, threat_model=ThreatModel("ai-surface", ())),
    )
    build_world(fake, board)

    def threats(f: FakeGitHub, v: dict[str, Any]) -> dict[str, Any]:
        if "CLOSED" not in (v.get("states") or []):
            return {"repository": {"issues": f.connection([], v)}}
        row = {
            "number": 9,
            "state": "CLOSED",
            "closedAt": bad_closed_at,
            "updatedAt": "2026-10-05T00:00:00Z",
            "body": "",
            "repository": {"nameWithOwner": "acme/widgets"},
        }
        return {"repository": {"issues": f.connection([row], v)}}

    fake.handlers["RepoThreatIssues"] = threats
    ctx, _ = make_context(fake, board, client)
    with pytest.raises(MalformedDataError, match="closedAt"):
        run(ctx, argparse.Namespace())


def test_duplicate_board_item_id_fails_closed_even_when_row_count_matches_total(
    fake: FakeGitHub, client: Client
) -> None:
    from fakegh.reads import project_items
    from safo.errors import MalformedDataError

    _, project = build_world(fake)
    first = fake.add_content("acme/widgets", "Issue", 1)
    second = fake.add_content("acme/widgets", "Issue", 2, state="CLOSED", closed_at="2026-10-05T00:00:00Z")
    fake.add_item(project, first, Status="Backlog", Area="Core", Priority="P2 later")
    fake.add_item(project, second, Status="In progress", Area="Core", Priority="P2 later")

    def duplicated(f: FakeGitHub, v: dict[str, Any]) -> dict[str, Any]:
        data = project_items(f, v)
        nodes = data["node"]["items"]["nodes"]
        assert len(nodes) == 2
        data["node"]["items"]["nodes"] = [nodes[0], nodes[0]]
        return data

    fake.handlers["ProjectItems"] = duplicated
    with pytest.raises(MalformedDataError, match="listed twice"):
        run_audit(fake, client)
    code, out, err = _cli_audit(fake, client)
    assert code == 2 and "clean" not in out.splitlines() and "listed twice" in err


def test_a_listing_longer_than_the_total_is_unknown_never_clean(fake: FakeGitHub, client: Client) -> None:
    """R3-2: two distinct compliant cards with items.totalCount == 1 must report UNKNOWN, never clean."""
    from fakegh.reads import meta_org

    _, project = build_world(fake)
    first = fake.add_content("acme/widgets", "Issue", 1)
    second = fake.add_content("acme/widgets", "Issue", 2)
    fake.add_item(project, first, Status="Backlog", Area="Core", Priority="P2 later")
    fake.add_item(project, second, Status="Backlog", Area="Core", Priority="P2 later")

    def understated_total(f: FakeGitHub, v: dict[str, Any]) -> dict[str, Any]:
        data = meta_org(f, v)
        data["organization"]["projectV2"]["items"]["totalCount"] = 1
        return data

    fake.handlers["ProjectMetaOrg"] = understated_total
    code, text = run_audit(fake, client)
    assert code == 2
    assert "UNKNOWN read 2 of 1 board items" in text
    assert text.splitlines()[-1] != "clean"


def test_out_of_order_closed_work_page_does_not_stop_early(fake: FakeGitHub, client: Client) -> None:
    """R3-4: an out-of-order closed-work page must continue paginating even if its last node is older than since."""
    from dataclasses import replace

    from world import load_test_board

    fake.page_size = 3
    board = replace(
        load_test_board(),
        repositories=(load_test_board().repositories[0],),
        rules=replace(load_test_board().rules, add_closed_days=7),
    )
    build_world(fake, board)
    # Page 1 is NOT monotonically descending (old -> recent -> older than since); page 2 holds recent issue #4.
    fake.add_content("acme/widgets", "Issue", 1, state="CLOSED", closed_at="2026-01-01T00:00:00Z")
    fake.add_content("acme/widgets", "Issue", 2, state="CLOSED", closed_at="2026-10-05T00:00:00Z")
    fake.add_content("acme/widgets", "Issue", 3, state="CLOSED", closed_at="2025-12-01T00:00:00Z")
    fake.add_content("acme/widgets", "Issue", 4, state="CLOSED", closed_at="2026-10-06T00:00:00Z")

    ctx, out = make_context(fake, board, client)
    code = run(ctx, argparse.Namespace())
    text = out.getvalue()
    assert code == 1
    assert "ADD acme/widgets#2 -> Done, Core" in text
    assert "ADD acme/widgets#4 -> Done, Core" in text
    assert fake.requests.count("RepoClosedIssues") == 2


def test_out_of_order_merged_pulls_and_threat_issues_pages_do_not_stop_early(fake: FakeGitHub, client: Client) -> None:
    """R3-5/R3-6: out-of-order merged-PR and closed-threat pages must continue paginating to later pages."""
    from dataclasses import replace

    from safo.schema import ThreatModel
    from world import load_test_board

    fake.page_size = 3
    base = load_test_board()
    board = replace(
        base,
        repositories=(base.repositories[0],),
        rules=replace(base.rules, add_closed_days=7, threat_model=ThreatModel("ai-surface", ())),
    )
    _, project = build_world(fake, board)
    # Out-of-order merged PRs: page 1 ends older than since, page 2 holds recent unlinked PR #14.
    pr1 = fake.add_content("acme/widgets", "PullRequest", 11, state="MERGED", closed_at="2026-01-01T00:00:00Z", body="")
    pr2 = fake.add_content("acme/widgets", "PullRequest", 12, state="MERGED", closed_at="2026-10-05T00:00:00Z", body="")
    pr3 = fake.add_content("acme/widgets", "PullRequest", 13, state="MERGED", closed_at="2025-12-01T00:00:00Z", body="")
    pr4 = fake.add_content("acme/widgets", "PullRequest", 14, state="MERGED", closed_at="2026-10-06T00:00:00Z", body="")
    for pr in (pr1, pr2, pr3, pr4):
        fake.add_item(project, pr, Status="Done", Area="Core", Priority="P2 later", Done_on="2026-10-05")
    # Out-of-order closed threat-labeled issues: page 1 ends older than since, page 2 holds recent issue #24.
    i1 = fake.add_content(
        "acme/widgets", "Issue", 21, state="CLOSED", closed_at="2026-01-01T00:00:00Z", labels=["ai-surface"], body=""
    )
    i2 = fake.add_content(
        "acme/widgets", "Issue", 22, state="CLOSED", closed_at="2026-10-05T00:00:00Z", labels=["ai-surface"], body=""
    )
    i3 = fake.add_content(
        "acme/widgets", "Issue", 23, state="CLOSED", closed_at="2025-12-01T00:00:00Z", labels=["ai-surface"], body=""
    )
    i4 = fake.add_content(
        "acme/widgets", "Issue", 24, state="CLOSED", closed_at="2026-10-06T00:00:00Z", labels=["ai-surface"], body=""
    )
    for issue in (i1, i2, i3, i4):
        fake.add_item(project, issue, Status="Done", Area="Core", Priority="P2 later", Done_on="2026-10-05")

    ctx, out = make_context(fake, board, client)
    code = run(ctx, argparse.Namespace())
    text = out.getvalue()
    assert code == 1
    assert "PULL acme/widgets#14 has no linked issue" in text
    assert "THREAT acme/widgets#24" in text
    # 1 OPEN page + 2 MERGED pages for RepoPullRefs; 1 OPEN page + 2 CLOSED pages for RepoThreatIssues.
    assert fake.requests.count("RepoPullRefs") == 3
    assert fake.requests.count("RepoThreatIssues") == 3


def test_missing_updated_at_on_closed_page_does_not_stop_early(fake: FakeGitHub, client: Client) -> None:
    """A page with any missing updatedAt disables early-stop even when the last node is older than since."""
    from dataclasses import replace

    from fakegh.reads import closed_issues
    from world import load_test_board

    fake.page_size = 2
    board = replace(
        load_test_board(),
        repositories=(load_test_board().repositories[0],),
        rules=replace(load_test_board().rules, add_closed_days=7),
    )
    build_world(fake, board)
    fake.add_content("acme/widgets", "Issue", 1, state="CLOSED", closed_at="2026-01-02T00:00:00Z")
    fake.add_content("acme/widgets", "Issue", 2, state="CLOSED", closed_at="2026-01-01T00:00:00Z")
    fake.add_content("acme/widgets", "Issue", 3, state="CLOSED", closed_at="2026-10-06T00:00:00Z")

    def missing_first_updated(f: FakeGitHub, v: dict[str, Any]) -> dict[str, Any]:
        data = closed_issues(f, v)
        if not v.get("endCursor"):
            data["repository"]["issues"]["nodes"][0]["updatedAt"] = None
        return data

    fake.handlers["RepoClosedIssues"] = missing_first_updated
    ctx, out = make_context(fake, board, client)
    code = run(ctx, argparse.Namespace())
    assert code == 1
    assert "ADD acme/widgets#3 -> Done, Core" in out.getvalue()
    assert fake.requests.count("RepoClosedIssues") == 2


def test_subsecond_out_of_order_closed_work_page_does_not_stop_early(fake: FakeGitHub, client: Client) -> None:
    """R4-1: increasing fractional seconds on a closed-work page must disable early-stop."""
    from dataclasses import replace

    from world import load_test_board

    fake.page_size = 2
    board = replace(
        load_test_board(),
        repositories=(load_test_board().repositories[0],),
        rules=replace(load_test_board().rules, add_closed_days=7),
    )
    build_world(fake, board)
    # Page 1 has ascending sub-second timestamps (.100Z then .900Z); page 2 has recent issue #3.
    fake.add_content(
        "acme/widgets",
        "Issue",
        1,
        state="CLOSED",
        closed_at="2026-01-01T00:00:00.100Z",
        updated_at="2026-01-01T00:00:00.100Z",
    )
    fake.add_content(
        "acme/widgets",
        "Issue",
        2,
        state="CLOSED",
        closed_at="2026-01-01T00:00:00.900Z",
        updated_at="2026-01-01T00:00:00.900Z",
    )
    fake.add_content("acme/widgets", "Issue", 3, state="CLOSED", closed_at="2026-10-06T00:00:00Z")

    ctx, out = make_context(fake, board, client)
    code = run(ctx, argparse.Namespace())
    assert code == 1
    assert "ADD acme/widgets#3 -> Done, Core" in out.getvalue()
    assert fake.requests.count("RepoClosedIssues") == 2


@pytest.mark.parametrize(
    ("typename", "op", "field_key"),
    [
        ("Issue", "RepoClosedIssues", "issues"),
        ("PullRequest", "RepoClosedPulls", "pullRequests"),
    ],
)
@pytest.mark.parametrize("bad_closed_at", ["MISSING", None, "", "not-a-timestamp"])
def test_closed_work_with_missing_or_malformed_closed_at_fails_closed(
    fake: FakeGitHub,
    client: Client,
    typename: str,
    op: str,
    field_key: str,
    bad_closed_at: Any,
) -> None:
    """Missing or malformed closedAt in closed-only queries must raise MalformedDataError, never silently drop."""
    from dataclasses import replace

    from fakegh.core import HANDLERS
    from safo.errors import MalformedDataError
    from world import load_test_board

    board = replace(
        load_test_board(),
        repositories=(load_test_board().repositories[0],),
        rules=replace(load_test_board().rules, add_closed_days=7),
    )
    build_world(fake, board)
    fake.add_content(
        "acme/widgets",
        typename,
        7,
        state="CLOSED",
        closed_at="2026-10-05T00:00:00Z",
        updated_at="2025-01-01T00:00:00Z",
    )

    real = HANDLERS[op]

    def damaged(f: FakeGitHub, v: dict[str, Any]) -> dict[str, Any]:
        data = real(f, v)
        for node in data["repository"][field_key]["nodes"]:
            if bad_closed_at == "MISSING":
                node.pop("closedAt", None)
            else:
                node["closedAt"] = bad_closed_at
        return data

    fake.handlers[op] = damaged
    ctx, _ = make_context(fake, board, client)
    with pytest.raises(MalformedDataError, match="closedAt"):
        run(ctx, argparse.Namespace())
