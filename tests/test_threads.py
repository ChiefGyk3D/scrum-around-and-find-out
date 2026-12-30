# SPDX-License-Identifier: Apache-2.0
"""safo-threads against a fake `gh` on PATH (issues #587 and #1330). Nothing reaches the network."""

from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any

import pytest

from safo import threads

REPO = "o/r"
GOOD_OID = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
GOOD_SHA = GOOD_OID[:7]
GOOD_RATIONALE = "Keeping existing helper name for caller parity across repos."

STUB = textwrap.dedent(
    """\
    #!{python}
    import json, os, sys
    path = os.environ["FAKE_STATE"]
    state = json.load(open(path))
    argv = sys.argv[1:]
    state["calls"].append(argv)

    def reply(item):
        json.dump(state, open(path, "w"))
        sys.stdout.write(item.get("out", ""))
        sys.exit(item.get("rc", 0))

    if argv[:2] == ["api", "graphql"]:
        text = " ".join(argv)
        if "resolveReviewThread" in text:
            reply(state["resolve"].pop(0) if len(state["resolve"]) > 1 else state["resolve"][0])
        if "commits(first:100" in text:
            commits = state["commits"]
            reply(commits.pop(0) if len(commits) > 1 else commits[0])
        pages = state["pages"]
        reply(pages.pop(0) if len(pages) > 1 else pages[0])
    reply(state["reply"].pop(0) if len(state["reply"]) > 1 else state["reply"][0])
    """
)


def node(
    cid: int,
    path: str = "a.py",
    *,
    resolved: bool = False,
    outdated: bool = False,
    body: str = "fix",
    replies: list[tuple[int, str, str]] | None = None,
    comments_more: bool = False,
) -> dict[str, Any]:
    comment_nodes: list[dict[str, Any]] = [{"databaseId": cid, "author": {"login": "rev"}, "body": body}]
    for rid, author, rbody in replies or ():
        comment_nodes.append({"databaseId": rid, "author": {"login": author}, "body": rbody})
    return {
        "id": f"PRRT_{cid}",
        "isResolved": resolved,
        "isOutdated": outdated,
        "path": path,
        "line": 7,
        "comments": {"pageInfo": {"hasNextPage": comments_more}, "nodes": comment_nodes},
    }


def page(nodes: list[dict[str, Any]], more: bool = False, cursor: str = "") -> dict[str, Any]:
    block = {"nodes": nodes, "pageInfo": {"hasNextPage": more, "endCursor": cursor}}
    return {"data": {"repository": {"pullRequest": {"reviewThreads": block}}}}


def commits_page(oids: list[str], more: bool = False, cursor: str = "") -> dict[str, Any]:
    block = {
        "nodes": [{"commit": {"oid": oid}} for oid in oids],
        "pageInfo": {"hasNextPage": more, "endCursor": cursor},
    }
    return {"data": {"repository": {"pullRequest": {"commits": block}}}}


def digest_for(cid: int, body: str = "fix", replies: list[tuple[int, str, str]] | None = None) -> str:
    items = [threads.ThreadComment(cid, "rev", body)]
    for rid, author, rbody in replies or ():
        items.append(threads.ThreadComment(rid, author, rbody))
    return threads.thread_digest(items)


def disp(
    cid: Any = 1,
    *,
    digest: Any = None,
    severity: Any = "medium",
    action: Any = "reply_resolve",
    resolution: Any = "fix",
    body: Any = "done",
    **extra: Any,
) -> dict[str, Any]:
    if digest is None:
        digest = digest_for(cid if isinstance(cid, int) and not isinstance(cid, bool) else 1)
    row: dict[str, Any] = {
        "comment_id": cid,
        "comment_digest": digest,
        "severity": severity,
        "action": action,
    }
    if action != "skip":
        row["resolution"] = resolution
        row["body"] = body
    row.update(extra)
    return row


OK_RESOLVE = {"out": json.dumps({"data": {"resolveReviewThread": {"thread": {"isResolved": True}}}})}


class Rig:
    def __init__(self, tmp: Path, monkeypatch: pytest.MonkeyPatch):
        self.tmp = tmp
        self.bin = tmp / "bin"
        self.bin.mkdir()
        f = self.bin / "gh"
        f.write_text(STUB.format(python=sys.executable), encoding="utf-8")
        f.chmod(f.stat().st_mode | stat.S_IXUSR)
        self.state_path = tmp / "state.json"
        self.state: dict[str, Any] = {
            "calls": [],
            "pages": [{"out": json.dumps(page([node(1), node(2, "b.py")]))}],
            "commits": [{"out": json.dumps(commits_page([GOOD_OID]))}],
            "reply": [{"rc": 0}],
            "resolve": [OK_RESOLVE],
        }
        monkeypatch.setenv("FAKE_STATE", str(self.state_path))
        (tmp / "work").mkdir()
        monkeypatch.chdir(tmp / "work")  # gh must not live under the working directory

    def go(self, *argv: str) -> tuple[int, str, str, list[list[str]]]:
        self.state_path.write_text(json.dumps(self.state), encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        code = threads.main([*argv], env={"PATH": str(self.bin), "FAKE_STATE": str(self.state_path)}, out=out, err=err)
        calls = json.loads(self.state_path.read_text(encoding="utf-8"))["calls"]
        return code, out.getvalue(), err.getvalue(), calls

    def apply(self, rows: Any, raw: str | None = None) -> tuple[int, str, str, list[list[str]]]:
        f = self.tmp / "d.json"
        f.write_text(raw if raw is not None else json.dumps(rows), encoding="utf-8")
        return self.go("apply", REPO, "5", str(f))


@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Rig:
    return Rig(tmp_path, monkeypatch)


def writes(calls: list[list[str]]) -> list[list[str]]:
    return [c for c in calls if "POST" in c or any("resolveReviewThread" in a for a in c)]


def pages_of(*nodes_per_page: list[dict[str, Any]]) -> list[dict[str, Any]]:
    last = len(nodes_per_page) - 1
    return [{"out": json.dumps(page(n, i < last, f"c{i}"))} for i, n in enumerate(nodes_per_page)]


# list


def test_list_groups_by_file_marks_outdated_shows_digest_and_drops_resolved(rig: Rig) -> None:
    nodes = [node(1, "b.py"), node(2, "a.py"), node(3, "a.py", resolved=True), node(4, "a.py", outdated=True)]
    rig.state["pages"] = pages_of(nodes)
    code, out, _err, calls = rig.go("list", REPO, "5")
    assert code == 0
    lines = out.splitlines()
    assert lines[0] == "a.py" and lines[1].startswith(f"  2 a.py:7 [digest:{digest_for(2)}] rev: fix")
    assert lines[2].startswith(f"  4 a.py:7 [outdated] [digest:{digest_for(4)}] rev: fix")
    assert lines[3] == "b.py" and lines[4].startswith("  1 ") and "[outdated]" not in lines[4]
    assert "  3 a.py" not in out and "3 unresolved" in out
    assert writes(calls) == []


def test_list_prints_full_body_without_truncation_and_escapes_control_characters(rig: Rig) -> None:
    tail_marker = "FINAL_CRITICAL_DETAIL_PAST_200"
    body = chr(27) + "[31m\nline2 ::error::boom " + "y" * 400 + " " + tail_marker
    expected_digest = digest_for(1, body)
    rig.state["pages"] = pages_of([node(1, body=body)])
    code, out, _err, _calls = rig.go("list", REPO, "5")
    assert code == 0
    row = out.splitlines()[1]
    assert f"[digest:{expected_digest}]" in row
    assert chr(27) not in out and "::error" not in out and "\\x1b" in row
    assert row.split(": ", 1)[1].count("y") == 400
    assert tail_marker in row


def test_list_prints_all_follow_up_comments_and_digest_covers_full_transcript(rig: Rig) -> None:
    replies = [(11, "sec", "Severity: Critical - missing auth check " + "z" * 250)]
    rig.state["pages"] = pages_of([node(1, body="typo on line 7", replies=replies)])
    expected_full_digest = digest_for(1, "typo on line 7", replies)
    first_only_digest = digest_for(1, "typo on line 7")
    assert expected_full_digest != first_only_digest
    code, out, _err, _calls = rig.go("list", REPO, "5")
    assert code == 0
    lines = out.splitlines()
    assert f"[digest:{expected_full_digest}]" in lines[1]
    assert lines[2].startswith("    reply 11 sec: Severity: Critical - missing auth check ")
    assert lines[2].count("z") == 250


def test_thread_digest_uses_length_prefixed_framing_against_boundary_collisions() -> None:
    a = threads.thread_digest([threads.ThreadComment(1, "u", "ab"), threads.ThreadComment(2, "u", "c")])
    b = threads.thread_digest([threads.ThreadComment(1, "u", "a"), threads.ThreadComment(2, "u", "bc")])
    assert a != b


def test_thread_with_truncated_comments_page_fails_closed_exit_4(rig: Rig) -> None:
    rig.state["pages"] = pages_of([node(1, comments_more=True)])
    code, _out, err, _calls = rig.go("list", REPO, "5")
    assert code == threads.EXIT_READ and "not read in full" in err
    code2, _o, _e, calls2 = rig.apply([disp(1, action="skip")])
    assert code2 == threads.EXIT_READ and writes(calls2) == []


def test_list_paginates_and_is_bounded(rig: Rig) -> None:
    rig.state["pages"] = pages_of([node(1)], [node(2)], [node(3)])
    code, out, _err, calls = rig.go("list", REPO, "5")
    assert code == 0 and "3 unresolved" in out and len(calls) == 3
    assert any(a == "cursor=c1" for a in calls[2])
    rig.state["calls"] = []
    rig.state["pages"] = [{"out": json.dumps(page([node(1)], True, "again"))}]  # never ends
    code, _out, err, calls = rig.go("list", REPO, "5")
    assert code == threads.EXIT_READ and "not read in full" in err and len(calls) == 20


def test_list_gh_failure_and_bad_shape_are_exit_4(rig: Rig) -> None:
    rig.state["pages"] = [{"rc": 1, "out": ""}]
    assert rig.go("list", REPO, "5")[0] == threads.EXIT_READ
    rig.state["pages"] = [{"out": json.dumps({"data": {"nope": 1}})}]
    assert rig.go("list", REPO, "5")[0] == threads.EXIT_READ
    rig.state["pages"] = [{"out": "not json"}]
    assert rig.go("list", REPO, "5")[0] == threads.EXIT_READ
    rig.state["pages"] = [{"out": json.dumps({"errors": [{"message": "x"}], "data": None})}]
    assert rig.go("list", REPO, "5")[0] == threads.EXIT_READ
    # Non-string comment body fails closed as unreadable GraphQL response
    bad_body = page([node(1)])
    bad_body["data"]["repository"]["pullRequest"]["reviewThreads"]["nodes"][0]["comments"]["nodes"][0]["body"] = None
    rig.state["pages"] = [{"out": json.dumps(bad_body)}]
    assert rig.go("list", REPO, "5")[0] == threads.EXIT_READ


@pytest.mark.parametrize(
    "payload",
    [
        [],  # root not a dict
        {"data": []},  # data not a dict
        {"data": {"repository": []}},
        {"data": {"repository": {"pullRequest": []}}},
        {"data": {"repository": {"pullRequest": {"reviewThreads": []}}}},
        # nodes is {} instead of list: must NEVER silently iterate 0 times and pass!
        {"data": {"repository": {"pullRequest": {"reviewThreads": {"nodes": {}, "pageInfo": {"hasNextPage": False}}}}}},
        {
            "data": {
                "repository": {"pullRequest": {"reviewThreads": {"nodes": ["bad"], "pageInfo": {"hasNextPage": False}}}}
            }
        },
        # comments.nodes is {} or empty list
        page([{**node(1), "comments": {"pageInfo": {"hasNextPage": False}, "nodes": {}}}]),
        page([{**node(1), "comments": {"pageInfo": {"hasNextPage": False}, "nodes": []}}]),
        page(
            [{**node(1), "comments": {"pageInfo": {"hasNextPage": "false"}, "nodes": [{"databaseId": 1, "body": "x"}]}}]
        ),
        page([{**node(1), "comments": {"pageInfo": {"hasNextPage": False}, "nodes": ["not-a-dict"]}}]),
        # Malformed path, line, or author.login must fail closed instead of stringifying
        page([{**node(1), "path": 123}]),
        page([{**node(1), "line": "7"}]),
        page([{**node(1), "line": True}]),
        page([{**node(1), "line": -1}]),
        page(
            [
                {
                    **node(1),
                    "comments": {
                        "pageInfo": {"hasNextPage": False},
                        "nodes": [{"databaseId": 1, "author": {"login": {"bad": 1}}, "body": "fix"}],
                    },
                }
            ]
        ),
    ],
)
def test_malformed_graphql_containers_fail_closed_exit_4(rig: Rig, payload: Any) -> None:
    rig.state["pages"] = [{"out": json.dumps(payload)}]
    assert rig.go("list", REPO, "5")[0] == threads.EXIT_READ
    code, _o, _e, calls = rig.apply([disp(1, action="skip")])
    assert code == threads.EXIT_READ and writes(calls) == []


@pytest.mark.parametrize("flag", [0, 1, "false", None, "", []])
def test_a_non_boolean_has_next_page_is_exit_4_and_apply_writes_nothing(rig: Rig, flag: Any) -> None:
    bad = page([node(1)])
    bad["data"]["repository"]["pullRequest"]["reviewThreads"]["pageInfo"]["hasNextPage"] = flag
    rig.state["pages"] = [{"out": json.dumps(bad)}]
    assert rig.go("list", REPO, "5")[0] == threads.EXIT_READ
    code, _o, _e, calls = rig.apply([disp(1, action="reply", body="a")])
    assert code == threads.EXIT_READ and writes(calls) == []


def test_bad_repo_or_number_is_usage_exit_2(rig: Rig) -> None:
    assert rig.go("list", "../x", "5")[0] == threads.EXIT_USAGE
    assert rig.go("list", "o/..", "5")[0] == threads.EXIT_USAGE
    assert rig.go("list", REPO, "0")[0] == threads.EXIT_USAGE


# apply: happy paths across all severities


def test_apply_replies_by_rest_and_resolves_with_one_mutation_per_thread(rig: Rig) -> None:
    code, out, _err, calls = rig.apply(
        [
            disp(1, severity="high", action="reply_resolve", resolution="fix", fix_commit=GOOD_SHA, body="done"),
            disp(
                2,
                severity="medium",
                action="reply",
                resolution="escalate",
                rationale=GOOD_RATIONALE,
                body="see below",
            ),
        ]
    )
    assert code == 0, out
    w = writes(calls)
    assert w[0][:4] == ["api", "-X", "POST", f"repos/{REPO}/pulls/5/comments/1/replies"] and "body=done" in w[0]
    assert w[2][3].endswith("/comments/2/replies")
    mutations = [c for c in calls if any("resolveReviewThread" in a for a in c)]
    assert len(mutations) == 1 and "id=PRRT_1" in mutations[0]
    assert len(w) == 3


def test_apply_replies_to_and_resolves_an_outdated_unresolved_thread(rig: Rig) -> None:
    rig.state["pages"] = pages_of([node(7, outdated=True)])
    code, out, _err, calls = rig.apply(
        [disp(7, severity="low", action="reply_resolve", resolution="note", rationale=GOOD_RATIONALE, body="obsolete")]
    )
    assert code == 0, out
    assert "noted 7 [low/note]" in out
    assert len(writes(calls)) == 2 and any("id=PRRT_7" in c for c in calls)


def test_skip_makes_no_write_and_still_verifies_digest(rig: Rig) -> None:
    code, out, _err, calls = rig.apply([disp(1, severity="critical", action="skip")])
    assert code == 0 and "skip 1 [critical]" in out and writes(calls) == []


@pytest.mark.parametrize("severity", ["critical", "high"])
def test_critical_and_high_fix_with_commit_sha_succeeds_and_escalate_reply_stays_open(rig: Rig, severity: str) -> None:
    code, out, _err, calls = rig.apply(
        [
            disp(1, severity=severity, action="reply_resolve", resolution="fix", fix_commit=GOOD_SHA, body="fixed"),
            disp(
                2, severity=severity, action="reply", resolution="escalate", rationale=GOOD_RATIONALE, body="checking"
            ),
        ]
    )
    assert code == 0, out
    mutations = [c for c in calls if any("resolveReviewThread" in a for a in c)]
    assert len(mutations) == 1 and "id=PRRT_1" in mutations[0]


@pytest.mark.parametrize("resolution", ["escalate", "defer", "wontfix"])
def test_medium_non_fix_requires_owner_approved_only_for_resolve(rig: Rig, resolution: str) -> None:
    code, _out, _err, calls = rig.apply(
        [
            disp(1, severity="medium", action="reply", resolution=resolution, rationale=GOOD_RATIONALE, body="noted"),
            disp(
                2,
                severity="medium",
                action="reply_resolve",
                resolution=resolution,
                rationale=GOOD_RATIONALE,
                owner_approved=True,
                body="approved by owner",
            ),
        ]
    )
    assert code == 0
    mutations = [c for c in calls if any("resolveReviewThread" in a for a in c)]
    assert len(mutations) == 1 and "id=PRRT_2" in mutations[0]


@pytest.mark.parametrize("resolution", ["note", "wontfix", "defer", "escalate"])
def test_low_non_fix_records_note_and_resolves_with_rationale(rig: Rig, resolution: str) -> None:
    code, out, _err, calls = rig.apply(
        [disp(1, severity="low", action="reply_resolve", resolution=resolution, rationale=GOOD_RATIONALE, body="noted")]
    )
    assert code == 0
    assert f"noted 1 [low/{resolution}]" in out
    assert len(writes(calls)) == 2


# apply: #1330 read-first digest, severity floor, PR commit verification, and rationale visibility


def test_digest_mismatch_or_edited_or_follow_up_comment_refuses_all_writes(rig: Rig) -> None:
    original_body = "Please check this edge case carefully."
    edited_body = original_body + " Also guard against None."
    stale_digest = digest_for(1, original_body)
    rig.state["pages"] = pages_of([node(1, body=edited_body), node(2, body="fix")])
    code, _out, err, calls = rig.apply(
        [
            disp(2, severity="low", action="reply_resolve", resolution="fix", body="fixed"),
            disp(1, digest=stale_digest, severity="low", action="reply_resolve", resolution="fix", body="fixed"),
        ]
    )
    assert code == threads.EXIT_FILE and "comment_digest mismatch" in err and writes(calls) == []

    # A new follow-up comment arriving after `list` also invalidates the digest and blocks writes.
    rig.state["calls"] = []
    rig.state["pages"] = pages_of([node(1, body=original_body, replies=[(10, "rev", "Actually critical")])])
    code2, _o2, err2, calls2 = rig.apply(
        [
            disp(
                1,
                digest=stale_digest,
                severity="critical",
                action="reply_resolve",
                resolution="fix",
                fix_commit=GOOD_SHA,
            )
        ]
    )
    assert code2 == threads.EXIT_FILE and "comment_digest mismatch" in err2 and writes(calls2) == []


@pytest.mark.parametrize(
    ("body", "replies", "detected", "downgraded"),
    [
        ("Severity: Critical\nSQL injection here.", [], "critical", "high"),
        ("**Severity:** High - missing check.", [], "high", "medium"),
        ("[High | I | O1 | threads.py:10] Missing validation.", [], "high", "low"),
        ("**Critical**: bypassable check.", [], "critical", "low"),
        ("**High:** SQL injection in query builder.", [], "high", "low"),
        ("**Critical:** auth bypass on empty header.", [], "critical", "low"),
        ("*High:* missing signature check.", [], "high", "low"),
        ("__Medium:__ unbounded cache growth.", [], "medium", "low"),
        ("__Critical:__ unchecked path join.", [], "critical", "low"),
        ("Medium: should document edge case.", [], "medium", "low"),
        ("- High: missing bounds check", [], "high", "low"),
        # Severity label in a follow-up comment also raises the floor!
        ("Looks like a small typo.", [(12, "sec", "[Critical] Actually this skips auth.")], "critical", "low"),
        # Invisible zero-width characters inside severity label cannot hide the marker!
        ("Se\u200bverity: Cr\u200bitical\nFix now.", [], "critical", "low"),
        # Long bracket annotations (>80 chars) and unclosed earlier brackets cannot mask severity (#1330).
        ("[Critical | " + "a" * 90 + "] Long bracket annotation must still enforce floor.", [], "critical", "low"),
        ("[Critical | missing `[` in parser " + "x" * 90 + "] Still enforces critical.", [], "critical", "low"),
        ("[Low | unclosed bracket before [Critical] real finding.", [], "critical", "low"),
    ],
)
def test_severity_downgrade_below_detected_thread_marker_is_blocked(
    rig: Rig, body: str, replies: list[tuple[int, str, str]], detected: str, downgraded: str
) -> None:
    rig.state["pages"] = pages_of([node(1, body=body, replies=replies)])
    dig = digest_for(1, body, replies)
    row = disp(
        1,
        digest=dig,
        severity=downgraded,
        action="reply_resolve",
        resolution="note" if downgraded == "low" else "fix",
        rationale=GOOD_RATIONALE,
        body="trying to downgrade",
    )
    if downgraded in ("high", "critical"):
        row["fix_commit"] = GOOD_SHA
        row.pop("rationale", None)
    code, _out, err, calls = rig.apply([row])
    assert code == threads.EXIT_FILE
    assert f"below detected thread severity {detected}" in err
    assert writes(calls) == []


def test_ordinary_prose_words_do_not_trigger_false_severity_floor(rig: Rig) -> None:
    body = "High-level note: this touches a critical path and medium-sized buffer; consider renaming."
    rig.state["pages"] = pages_of([node(1, body=body)])
    dig = digest_for(1, body)
    code, out, _err, calls = rig.apply(
        [disp(1, digest=dig, severity="low", action="reply_resolve", resolution="note", rationale=GOOD_RATIONALE)]
    )
    assert code == 0, out
    assert len(writes(calls)) == 2


@pytest.mark.parametrize(
    "adversarial_body",
    [
        "High" + " " * 10_000 + "x",
        "Severity:" + " " * 10_000 + "x",
        "[High" + " " * 10_000 + "x",
        "**High" + " " * 10_000 + "x",
        "High" + " *" * 5_000 + "x",
        "[Critical | " + "x" * 10_000,
        "[Critical | " * 5_000,
        "]" + "[Critical | " * 5_000,
        "[High" + " " * 10_000 + "x]",
    ],
)
def test_severity_detection_scales_linearly_on_adversarial_whitespace(adversarial_body: str) -> None:
    from time import perf_counter

    start = perf_counter()
    got = threads.detected_min_severity([threads.ThreadComment(1, "rev", adversarial_body)])
    elapsed = perf_counter() - start
    assert got is None
    assert elapsed < 0.05, f"severity detection took {elapsed:.3f}s (possible ReDoS)"


def test_fix_commit_must_exist_uniquely_on_pr_before_any_write(rig: Rig) -> None:
    # Missing commit on PR is refused with EXIT_FILE and zero writes.
    rig.state["commits"] = [{"out": json.dumps(commits_page(["1111111222222233333334444444555555566666"]))}]
    code, _out, err, calls = rig.apply(
        [
            disp(2, severity="low", action="reply_resolve", resolution="fix", body="ok"),
            disp(1, severity="high", action="reply_resolve", resolution="fix", fix_commit=GOOD_SHA, body="fake sha"),
        ]
    )
    assert code == threads.EXIT_FILE and "is not a commit on" in err and writes(calls) == []

    # Ambiguous short SHA prefix matching two PR commits is refused with EXIT_FILE and zero writes.
    rig.state["calls"] = []
    rig.state["commits"] = [
        {
            "out": json.dumps(
                commits_page(
                    [
                        "a1b2c3d000000000000000000000000000000001",
                        "a1b2c3d000000000000000000000000000000002",
                    ]
                )
            )
        }
    ]
    code2, _o2, err2, calls2 = rig.apply(
        [disp(1, severity="high", action="reply_resolve", resolution="fix", fix_commit="a1b2c3d", body="ambiguous")]
    )
    assert code2 == threads.EXIT_FILE and "is ambiguous on" in err2 and writes(calls2) == []

    # Paginated commits across 2 pages finds the matching commit on page 2.
    rig.state["calls"] = []
    rig.state["commits"] = [
        {"out": json.dumps(commits_page(["1111111222222233333334444444555555566666"], more=True, cursor="p1"))},
        {"out": json.dumps(commits_page([GOOD_OID], more=False))},
    ]
    code3, _o3, _e3, calls3 = rig.apply(
        [disp(1, severity="high", action="reply_resolve", resolution="fix", fix_commit=GOOD_SHA, body="fixed")]
    )
    assert code3 == 0 and len(writes(calls3)) == 2

    # Malformed commits response fails closed with EXIT_READ and zero writes.
    rig.state["calls"] = []
    rig.state["commits"] = [
        {
            "out": json.dumps(
                {
                    "data": {
                        "repository": {"pullRequest": {"commits": {"nodes": {}, "pageInfo": {"hasNextPage": False}}}}
                    }
                }
            )
        }
    ]
    code4, _o4, _e4, calls4 = rig.apply(
        [disp(1, severity="high", action="reply_resolve", resolution="fix", fix_commit=GOOD_SHA, body="fixed")]
    )
    assert code4 == threads.EXIT_READ and writes(calls4) == []


@pytest.mark.parametrize(
    "padded",
    [
        "abcdef\u200b\u200b\u200b\u200b\u200b\u200b",  # ZWSP (Cf)
        "abcdef\u2060\u2060\u2060\u2060\u2060\u2060",  # WORD JOINER (Cf)
        "abcdef\u00ad\u00ad\u00ad\u00ad\u00ad\u00ad",  # SOFT HYPHEN (Cf)
        "abcdef\u3164\u3164\u3164\u3164\u3164\u3164",  # HANGUL FILLER (Lo)
        "abcdef\u2800\u2800\u2800\u2800\u2800\u2800",  # BRAILLE PATTERN BLANK (So)
        "abcdef\ufe0f\ufe0f\ufe0f\ufe0f\ufe0f\ufe0f",  # VARIATION SELECTOR-16 (Mn)
        "abcdef\x1b[31m123456",  # ANSI ESC (Cc)
        "abcdef\u2028ghijkl",  # LINE SEPARATOR (Zl)
        "abcdef" + "\u0301" * 6,  # combining acute accents (Mn) padding only 6 base chars
        "abcdef" + "\u20dd" * 6,  # combining enclosing circle (Me) padding only 6 base chars
        "abcdef       gh",  # whitespace-only padding collapsing to 9 visible chars
    ],
)
def test_rationale_rejects_invisible_unicode_and_whitespace_padding(rig: Rig, padded: str) -> None:
    code, _out, _err, calls = rig.apply(
        [disp(1, severity="low", action="reply_resolve", resolution="note", rationale=padded, body="noted")]
    )
    assert code == threads.EXIT_FILE and writes(calls) == []


@pytest.mark.parametrize("severity", ["critical", "high"])
@pytest.mark.parametrize("resolution", ["wontfix", "ignore", "defer", "escalate", "note"])
def test_critical_and_high_cannot_resolve_without_fix(rig: Rig, severity: str, resolution: str) -> None:
    row = disp(
        1,
        severity=severity,
        action="reply_resolve",
        resolution=resolution,
        rationale=GOOD_RATIONALE,
        body="trying to dismiss",
    )
    code, _out, _err, calls = rig.apply([row])
    assert code == threads.EXIT_FILE and writes(calls) == []
    # Even setting owner_approved=True cannot bypass Critical/High fix policy
    row["owner_approved"] = True
    code2, _out2, _err2, calls2 = rig.apply([row])
    assert code2 == threads.EXIT_FILE and writes(calls2) == []


@pytest.mark.parametrize("severity", ["critical", "high"])
@pytest.mark.parametrize("resolution", ["wontfix", "ignore", "defer", "note"])
def test_critical_and_high_cannot_be_dismissed_even_on_reply(rig: Rig, severity: str, resolution: str) -> None:
    row = disp(1, severity=severity, action="reply", resolution=resolution, rationale=GOOD_RATIONALE, body="dismissing")
    code, _out, _err, calls = rig.apply([row])
    assert code == threads.EXIT_FILE and writes(calls) == []


@pytest.mark.parametrize("severity", ["critical", "high"])
@pytest.mark.parametrize("bad_sha", [None, "", "123456", "0000000", "aaaaaaa", "A1B2C3D", "g1b2c3d", "a" * 41, 1234567])
def test_critical_and_high_fix_requires_valid_non_degenerate_commit_sha(rig: Rig, severity: str, bad_sha: Any) -> None:
    row = disp(1, severity=severity, action="reply_resolve", resolution="fix", body="fixed")
    if bad_sha is not None:
        row["fix_commit"] = bad_sha
    code, _out, _err, calls = rig.apply([row])
    assert code == threads.EXIT_FILE and writes(calls) == []


@pytest.mark.parametrize("resolution", ["escalate", "defer", "wontfix"])
def test_medium_non_fix_resolve_blocks_without_strict_boolean_owner_approved(rig: Rig, resolution: str) -> None:
    for bad_approval in (None, False, "true", "yes", 1):
        row = disp(
            1,
            severity="medium",
            action="reply_resolve",
            resolution=resolution,
            rationale=GOOD_RATIONALE,
            body="deferring",
        )
        if bad_approval is not None:
            row["owner_approved"] = bad_approval
        code, _out, _err, calls = rig.apply([row])
        assert code == threads.EXIT_FILE and writes(calls) == []


@pytest.mark.parametrize(
    "bad_row",
    [
        # Missing required fields (read-first / triage)
        {"comment_id": 1, "action": "reply_resolve", "body": "done"},  # old legacy format refused!
        {"comment_id": 1, "severity": "low", "action": "skip"},  # missing comment_digest
        {"comment_id": 1, "comment_digest": digest_for(1), "action": "skip"},  # missing severity
        {"comment_id": 1, "comment_digest": digest_for(1), "severity": "low", "action": "reply", "body": "hi"},
        # Malformed digest (wrong length, uppercase, non-hex, full 64-char sha, non-string)
        disp(1, digest=""),
        disp(1, digest=digest_for(1)[:6]),
        disp(1, digest=digest_for(1).upper()),
        disp(1, digest="zzzzzzzzzzzz"),
        disp(1, digest=digest_for(1) * 2),
        disp(1, digest=123456789012),
        # Malformed severity
        disp(1, severity="CRITICAL"),
        disp(1, severity="info"),
        disp(1, severity=""),
        # Ignore is never allowed at any severity
        disp(1, severity="low", action="reply_resolve", resolution="ignore", rationale=GOOD_RATIONALE),
        disp(1, severity="low", action="reply", resolution="ignore", rationale=GOOD_RATIONALE),
        disp(
            1,
            severity="medium",
            action="reply_resolve",
            resolution="ignore",
            rationale=GOOD_RATIONALE,
            owner_approved=True,
        ),
        # Medium note is blocked; medium non-fix without rationale is blocked
        disp(
            1,
            severity="medium",
            action="reply_resolve",
            resolution="note",
            rationale=GOOD_RATIONALE,
            owner_approved=True,
        ),
        disp(1, severity="medium", action="reply", resolution="escalate"),
        disp(1, severity="medium", action="reply_resolve", resolution="fix", owner_approved=True),
        # Low non-fix without concrete rationale is blocked
        disp(1, severity="low", action="reply_resolve", resolution="note"),
        disp(1, severity="low", action="reply_resolve", resolution="note", rationale="too short"),
        disp(1, severity="low", action="reply_resolve", resolution="note", rationale="................"),
        disp(1, severity="low", action="reply_resolve", resolution="note", rationale="a" * 1001),
        disp(1, severity="low", action="reply_resolve", resolution="note", rationale="valid text" + chr(0) + "more"),
        disp(1, severity="low", action="reply_resolve", resolution="wontfix", rationale="   nope   "),
        disp(1, severity="low", action="reply_resolve", resolution="fix", owner_approved=True),
        # fix_commit only allowed on resolution=fix
        disp(
            1, severity="low", action="reply_resolve", resolution="note", rationale=GOOD_RATIONALE, fix_commit=GOOD_SHA
        ),
        # skip forbids policy/body fields
        {"comment_id": 1, "comment_digest": digest_for(1), "severity": "low", "action": "skip", "body": "typo"},
        {"comment_id": 1, "comment_digest": digest_for(1), "severity": "low", "action": "skip", "resolution": "fix"},
        disp(1, action="skip", fix_commit=GOOD_SHA),
        disp(1, action="skip", rationale=GOOD_RATIONALE),
        disp(1, action="skip", owner_approved=True),
    ],
)
def test_policy_and_schema_violations_write_nothing_and_exit_3(rig: Rig, bad_row: dict[str, Any]) -> None:
    code, _out, _err, calls = rig.apply([bad_row])
    assert code == threads.EXIT_FILE and writes(calls) == []


@pytest.mark.parametrize(
    "rows",
    [
        [disp(99, action="reply", body="x")],  # unknown id
        [disp(1, action="reply", body="  ")],  # empty body
        [disp(1, action="reply", body="x" * 2001)],
        [disp(1, action="reply", body="a"), disp(1, action="skip")],  # duplicate id
        [disp(1, action="delete", body="a")],
        [disp("1", action="reply", body="a")],
        [disp(True, action="reply", body="a")],
        [disp(1, action="reply", body="a", extra=1)],
        [{"comment_id": 1, "comment_digest": digest_for(1), "severity": "low", "action": "reply", "resolution": "fix"}],
        [disp(1, action="reply", body="a" + chr(0) + "b")],  # NUL cannot go in argv
        [disp(1, action="reply", body="a" + chr(0xD800))],  # lone surrogate cannot be encoded
        [],
        {"comment_id": 1},
        [disp(1, action="reply", body="ok"), disp(99, action="skip")],  # later bad row
    ],
)
def test_a_refused_file_writes_nothing_and_exits_3(rig: Rig, rows: Any) -> None:
    code, _out, _err, calls = rig.apply(rows)
    assert code == threads.EXIT_FILE and writes(calls) == []


def test_body_of_exactly_2000_is_accepted(rig: Rig) -> None:
    code, *_ = rig.apply([disp(1, action="reply", body="x" * 2000)])
    assert code == 0


def test_duplicate_json_keys_nan_and_depth_are_refused(rig: Rig) -> None:
    d1 = digest_for(1)
    dup = (
        f'[{{"comment_id":1,"comment_digest":"{d1}","severity":"low",'
        f'"action":"reply","resolution":"fix","body":"a","body":"b"}}]'
    )
    nan_row = f'[{{"comment_id":NaN,"comment_digest":"{d1}","severity":"low","action":"skip"}}]'
    for raw in (dup, nan_row, "[" * 100 + "]" * 100):
        code, _o, _e, calls = rig.apply(None, raw)
        assert code == threads.EXIT_FILE and writes(calls) == []


def test_resolved_thread_ids_are_unknown_to_apply(rig: Rig) -> None:
    rig.state["pages"] = pages_of([node(1, resolved=True), node(2, resolved=True, outdated=True)])
    for cid in (1, 2):
        code, _o, _e, calls = rig.apply([disp(cid, action="reply", body="a")])
        assert code == threads.EXIT_FILE and writes(calls) == []


def test_file_must_be_a_regular_file_and_exist(rig: Rig) -> None:
    assert rig.go("apply", REPO, "5", str(rig.tmp / "missing.json"))[0] == threads.EXIT_FILE
    link = rig.tmp / "link.json"
    (rig.tmp / "real.json").write_text(json.dumps([disp(1, action="skip")]))
    link.symlink_to(rig.tmp / "real.json")
    assert rig.go("apply", REPO, "5", str(link))[0] == threads.EXIT_FILE
    fifo = rig.tmp / "pipe.json"
    os.mkfifo(fifo)
    assert rig.go("apply", REPO, "5", str(fifo))[0] == threads.EXIT_FILE
    big = rig.tmp / "big.json"
    big.write_text(" " * (threads.FILE_LIMIT + 5))
    assert rig.go("apply", REPO, "5", str(big))[0] == threads.EXIT_FILE


def test_failed_reply_stops_exit_5_never_retries_and_never_resolves(rig: Rig) -> None:
    rig.state["reply"] = [{"rc": 1}]
    code, out, err, calls = rig.apply(
        [
            disp(1, severity="low", action="reply_resolve", resolution="note", rationale=GOOD_RATIONALE, body="a"),
            disp(2, action="reply", body="b"),
        ]
    )
    assert code == threads.EXIT_WRITE and "not retried" in err
    assert "noted 1" not in out
    assert len(writes(calls)) == 1  # one POST, no mutation, no second item


def test_resolve_failure_is_exit_5_and_says_the_reply_posted(rig: Rig) -> None:
    for bad in (
        {"rc": 1},
        {"out": json.dumps({"data": {"resolveReviewThread": {"thread": {"isResolved": False}}}})},
        {"out": json.dumps({"errors": [{"message": "x"}], "data": None})},
        {"out": "junk"},
    ):
        rig.state["calls"] = []
        rig.state["resolve"] = [bad]
        code, out, err, _calls = rig.apply(
            [disp(1, severity="low", action="reply_resolve", resolution="note", rationale=GOOD_RATIONALE, body="a")]
        )
        assert code == threads.EXIT_WRITE and "posted, but the thread was not resolved" in err and "replied 1" in out
        assert "noted 1" not in out


def test_gh_missing_is_exit_4(rig: Rig) -> None:
    out, err = io.StringIO(), io.StringIO()
    code = threads.main(["list", REPO, "5"], env={"PATH": str(rig.tmp / "nowhere")}, out=out, err=err)
    assert code == threads.EXIT_READ


def test_no_token_is_read_or_printed() -> None:
    src = Path(threads.__file__).read_text(encoding="utf-8")
    assert "GH_TOKEN" not in src and "GITHUB_TOKEN" not in src


def test_entry_point_is_declared_and_dispatch_guard_untouched() -> None:
    root = Path(__file__).parent.parent
    assert 'safo-threads = "safo.threads:run"' in (root / "pyproject.toml").read_text(encoding="utf-8")
    assert "threads" not in (root / "src/safo/guard.py").read_text(encoding="utf-8")


def test_an_argument_encoding_error_from_the_subprocess_is_a_controlled_failure() -> None:
    def boom(*_a: Any, **_k: Any) -> Any:
        raise UnicodeEncodeError("utf-8", "x", 0, 1, "surrogate")

    assert threads.Gh("gh", {}, boom).call("api") == (127, "")


def test_fetch_unresolved_thread_ids_uses_lightweight_status_query_without_comments() -> None:
    seen_queries: list[str] = []

    def fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        query = next(a.split("=", 1)[1] for a in argv if a.startswith("query="))
        seen_queries.append(query)
        cursor = next((a.split("=", 1)[1] for a in argv if a.startswith("cursor=")), "")
        if not cursor:
            block = {
                "pageInfo": {"hasNextPage": True, "endCursor": "c2"},
                "nodes": [
                    {"id": "PRRT_open1", "isResolved": False, "isOutdated": False},
                    {"id": "PRRT_closed", "isResolved": True, "isOutdated": False},
                ],
            }
        else:
            block = {
                "pageInfo": {"hasNextPage": False, "endCursor": ""},
                "nodes": [
                    {"id": "PRRT_outdated", "isResolved": False, "isOutdated": True},
                ],
            }
        return subprocess.CompletedProcess(
            argv, 0, json.dumps({"data": {"repository": {"pullRequest": {"reviewThreads": block}}}}), ""
        )

    gh = threads.Gh("/fake/gh", {}, fake_run)
    got = threads.fetch_unresolved_thread_ids(gh, REPO, 5)
    assert got == ["PRRT_open1", "PRRT_outdated"]
    assert seen_queries == [threads.STATUS_QUERY, threads.STATUS_QUERY]
    assert "comments" not in threads.STATUS_QUERY and "body" not in threads.STATUS_QUERY


def test_fetch_unresolved_thread_ids_fails_closed_on_bad_shape_and_over_max_pages() -> None:
    def make_gh(block: dict[str, Any]) -> threads.Gh:
        body = json.dumps({"data": {"repository": {"pullRequest": {"reviewThreads": block}}}})
        return threads.Gh("/fake/gh", {}, lambda argv, **kw: subprocess.CompletedProcess(argv, 0, body, ""))

    # Missing endCursor when hasNextPage is True
    with pytest.raises(threads.ThreadsError) as exc1:
        threads.fetch_unresolved_thread_ids(
            make_gh({"pageInfo": {"hasNextPage": True, "endCursor": ""}, "nodes": []}), REPO, 5
        )
    assert exc1.value.code == threads.EXIT_READ

    # Malformed thread id on unresolved thread
    with pytest.raises(threads.ThreadsError) as exc2:
        threads.fetch_unresolved_thread_ids(
            make_gh(
                {
                    "pageInfo": {"hasNextPage": False, "endCursor": ""},
                    "nodes": [{"id": "bad id!", "isResolved": False, "isOutdated": False}],
                }
            ),
            REPO,
            5,
        )
    assert exc2.value.code == threads.EXIT_READ

    # Exceeding MAX_PAGES fails closed
    with pytest.raises(threads.ThreadsError) as exc3:
        threads.fetch_unresolved_thread_ids(
            make_gh({"pageInfo": {"hasNextPage": True, "endCursor": "next"}, "nodes": []}), REPO, 5
        )
    assert exc3.value.code == threads.EXIT_READ and "not read in full" in str(exc3.value)
