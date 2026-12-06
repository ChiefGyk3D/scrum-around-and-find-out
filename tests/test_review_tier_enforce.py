"""Review-tier policy decisions and configuration."""

from datetime import UTC

import pytest

from safo.review_tiers import decide, load_config
from safo.schema import ConfigError

PIN = "a" * 40
CONFIG = {
    "tiers": {"order": ["none", "direct-read", "sealed-scan"], "accepted_for_root": ["sealed-scan"]},
    "root_level": {"repos": ["acme/widgets"], "paths": ["critical/"]},
    "override": {"prefix": "OVERRIDE", "owner_logins": ["owner"]},
}


def test_decision_refuses_bad_reports():
    for head, tier in [(PIN, "direct-read"), (PIN, None), (PIN, "unknown"), ("b" * 40, "sealed-scan")]:
        assert not decide(
            [("reviewer", head, "SHIP", tier)],
            PIN,
            CONFIG,
            [],
            "acme/widgets",
            1,
            report_time="2026-12-02T12:00:00Z",
            head_time="2026-12-02T12:00:00Z",
        )[0]
    assert not decide(
        [("reviewer", PIN, "SHIP", "sealed-scan"), ("reviewer", PIN, "SHIP", "direct-read")],
        PIN,
        CONFIG,
        [],
        "acme/widgets",
        1,
    )[0]
    assert decide(
        [("reviewer", PIN, "SHIP", "sealed-scan")],
        PIN,
        CONFIG,
        [],
        "acme/widgets",
        1,
        report_time="2026-12-02T12:00:00Z",
        head_time="2026-12-02T12:00:00Z",
    )[0]


@pytest.mark.parametrize("verdict", ["DO NOT SHIP", "FINDINGS", "SHIP WITH CHANGES", "NOT ATTACKED", None])
def test_decision_refuses_nonpassing_verdict(verdict):
    assert not decide(
        [("reviewer", PIN, verdict, "sealed-scan")],
        PIN,
        CONFIG,
        [],
        "acme/widgets",
        1,
        report_time="2026-12-02T12:00:00Z",
        head_time="2026-12-02T12:00:00Z",
    )[0]


@pytest.mark.parametrize("verdict", ["SHIP", "APPROVE"])
def test_decision_accepts_passing_verdict(verdict):
    assert decide(
        [("reviewer", PIN, verdict, "sealed-scan")],
        PIN,
        CONFIG,
        [],
        "acme/widgets",
        1,
        report_time="2026-12-02T12:00:00Z",
        head_time="2026-12-02T12:00:00Z",
    )[0]


def test_decision_refuses_unknown_role():
    assert not decide(
        [(None, PIN, "SHIP", "sealed-scan")],
        PIN,
        CONFIG,
        [],
        "acme/widgets",
        1,
        report_time="2026-12-02T12:00:00Z",
        head_time="2026-12-02T12:00:00Z",
    )[0]


def test_overrides_are_bound_to_owner_pr_and_full_head():
    line = f'OVERRIDE review-tier acme/widgets#1 head={PIN} "accepted" at=2026-12-02T12:00:00Z'
    bad = [
        ("owner", line.replace("#1", "#2")),
        ("owner", line.replace(PIN, "b" * 40)),
        ("owner", line.replace(PIN, PIN[:7])),
        ("other", line),
    ]
    for comment in bad:
        assert not decide([], PIN, CONFIG, [comment], "acme/widgets", 1)[0]
    assert decide([], PIN, CONFIG, [("owner", line)], "acme/widgets", 1)[0]


def test_config_rejects_duplicate_key(tmp_path):
    path = tmp_path / "review-tiers.yaml"
    path.write_text("tiers: {}\ntiers: {}\n")
    with pytest.raises(ConfigError):
        load_config(path)


def node(tier="sealed-scan", head=PIN, body="", login="owner"):
    return {
        "author": {"login": login},
        "authorAssociation": "OWNER",
        "createdAt": "2026-12-02T12:00:00Z",
        "lastEditedAt": None,
        "isMinimized": False,
        "bodyHTML": f"<p>ROLE: reviewer<br>HEAD: {head}   BASE: 1234567<br>VERDICT: SHIP<br>TIER: {tier}</p>",
        "body": body,
    }


def test_fetch_inputs_reads_nodes_and_requests_pagination():
    import json

    from safo.review_tiers import fetch_inputs

    calls = []
    item = node()
    entries, comments, _ = fetch_inputs(lambda argv: calls.append(argv) or (0, json.dumps(item), ""), "o/r", 5)
    assert entries == [("reviewer", PIN, "SHIP", "sealed-scan")]
    assert comments[0][0] == "owner"
    assert "--paginate" in calls[0] and "number=5" in calls[0]


@pytest.mark.parametrize("kind", ["visible", "edited", "minimized", "html_comment", "fenced"])
def test_fetch_inputs_override_visibility(kind):
    import json

    from safo.review_tiers import fetch_inputs

    line = f'OVERRIDE review-tier acme/widgets#1 head={PIN} "accepted" at=2026-12-02T12:00:00Z'
    item = node(body=line)
    item["bodyHTML"] = f"<p>{line}</p>"
    if kind == "edited":
        item["lastEditedAt"] = "2026-12-02T13:00:00Z"
    elif kind == "minimized":
        item["isMinimized"] = True
    elif kind == "html_comment":
        item["bodyHTML"] = f"<!-- {line} -->"
    elif kind == "fenced":
        item["bodyHTML"] = f"<pre><code>{line}</code></pre>"
    if kind in {"edited", "minimized"}:
        from safo.review_tiers import ReviewTierError

        with pytest.raises(ReviewTierError):
            fetch_inputs(lambda _: (0, json.dumps(item), ""), "acme/widgets", 1)
        return
    _, comments, _ = fetch_inputs(lambda _: (0, json.dumps(item), ""), "acme/widgets", 1)
    assert decide([], PIN, CONFIG, comments, "acme/widgets", 1)[0] == (kind == "visible")


@pytest.mark.parametrize("answer", [(1, "", "secret"), (0, "not json", ""), (0, "[]", ""), (0, "{}", "")])
def test_fetch_inputs_rejects_bad_answers(answer):
    from safo.review_tiers import ReviewTierError, fetch_inputs

    with pytest.raises(ReviewTierError, match=r"^cannot read review reports$"):
        fetch_inputs(lambda _: answer, "o/r", 5)


from test_ship import GREEN, HEAD, REPO, Rig, merges, rig, view  # noqa: E402, F401


@pytest.mark.parametrize(
    ("kind", "expected"),
    [
        ("direct", 10),
        ("sealed", 0),
        ("none", 10),
        ("other_head", 10),
        ("override", 0),
        ("edited_override", 10),
        ("minimized_override", 10),
        ("html_comment_override", 10),
        ("fenced_override", 10),
        ("short_override", 10),
        ("other_pr", 10),
        ("other_owner", 10),
        ("non_root", 0),
        ("api_error", 10),
        ("bad_json", 10),
    ],
)
def test_review_tier_merge_gate(kind, expected, rig: Rig, tmp_path, monkeypatch):  # noqa: F811
    import json

    from safo import ship
    from safo.review_tiers import COMMENTS_QUERY, HEAD_TIME_QUERY

    config = {**CONFIG, "root_level": {"repos": [REPO], "paths": []}}
    if kind == "non_root":
        config["root_level"] = {"repos": [], "paths": ["critical/"]}
        rig.state["changed"] = ["other/file"]
    path = tmp_path / "tiers.json"
    path.write_text(json.dumps(config))
    line = f'OVERRIDE review-tier {REPO}#5 head={HEAD} "accepted" at=2026-12-02T12:00:00Z'
    if kind == "short_override":
        line = line.replace(HEAD, HEAD[:7])
    if kind == "other_pr":
        line = line.replace("#5", "#6")
    login = "other" if kind == "other_owner" else "owner"
    override = line if "override" in kind or kind in {"other_pr", "other_owner"} else ""
    item = node(
        "direct-read" if kind != "sealed" else "sealed-scan",
        "b" * 40 if kind == "other_head" else HEAD,
        override,
        login,
    )
    if override:
        item["bodyHTML"] += f"<p>{override}</p>"
    if kind == "edited_override":
        item["lastEditedAt"] = "2026-12-02T13:00:00Z"
    if kind == "minimized_override":
        item["isMinimized"] = True
    if kind == "html_comment_override":
        item["bodyHTML"] = f"<!-- {line} -->"
    if kind == "fenced_override":
        item["bodyHTML"] = f"<pre><code>{line}</code></pre>"
    response = (0, "" if kind == "none" else json.dumps(item), "")
    if kind == "api_error":
        response = (1, "", "private error")
    if kind == "bad_json":
        response = (0, "invalid", "")
    original = ship.Gh.gh_call
    reads = []

    def call(self, *args):
        if args[:2] == ("api", f"repos/{REPO}/pulls/5/commits"):
            return (0, HEAD, "")
        if len(args) > 1 and args[0] == "api" and args[1].startswith(f"repos/{REPO}/actions/runs?"):
            return (0, "1\n2026-12-02T12:00:00Z", "")
        if (
            args[:2] == ("api", "graphql")
            and any(isinstance(arg, str) and arg.startswith("number=") for arg in args)
            and f"query={HEAD_TIME_QUERY}" in args
        ):
            return (
                0,
                json.dumps(
                    {
                        "data": {
                            "repository": {
                                "pullRequest": {"timelineItems": {"nodes": [], "pageInfo": {"hasPreviousPage": False}}}
                            }
                        }
                    }
                ),
                "",
            )
        if (
            args[:2] == ("api", "graphql")
            and f"query={COMMENTS_QUERY}" in args
            and any(isinstance(arg, str) and arg.startswith("number=") for arg in args)
        ):
            reads.append(args)
            return response
        return original(self, *args)

    monkeypatch.setattr(ship.Gh, "gh_call", call)
    rig.state["views"] = [view(GREEN), view(GREEN), view(GREEN, state="MERGED")]
    code, out, calls = rig.go("5", "--repo", REPO, "--interval", "1", "--review-tiers", str(path))
    assert code == expected, out
    assert bool(reads) == (kind != "non_root")
    assert bool(merges(calls)) == (expected == 0)
    if expected:
        assert "review-tier" in out
    else:
        assert out.strip().splitlines() == [f"MERGED {REPO}#5 head={HEAD[:12]}"]


def test_no_flag_preserves_output_and_skips_review_inputs(rig: Rig, monkeypatch):  # noqa: F811
    from safo import ship

    def unexpected_fetch(*args):
        pytest.fail("fetch_inputs called without --review-tiers")

    monkeypatch.setattr(ship, "fetch_inputs", unexpected_fetch)
    rig.state["views"] = [view(GREEN), view(GREEN), view(GREEN, state="MERGED")]
    code, out, calls = rig.go("5", "--repo", REPO)
    assert code == 0 and merges(calls)
    assert out == f"MERGED {REPO}#5 head={HEAD[:12]}\n"


def test_short_head_resolution_through_watcher(monkeypatch):
    from safo import ship

    watcher = ship.Watcher.__new__(ship.Watcher)
    watcher.review_tiers = CONFIG
    watcher.review_tiers_name = "tiers.yaml"
    watcher.gh = object()
    monkeypatch.setattr(
        ship, "fetch_inputs", lambda *args: ([("reviewer", PIN[:7], "SHIP", "sealed-scan")], [], "2026-12-02T12:00:00Z")
    )
    monkeypatch.setattr(ship, "fetch_head_time", lambda *args: "2026-12-02T12:00:00Z")
    monkeypatch.setattr(ship, "fetch_commit_oids", lambda *args: [PIN])
    assert watcher._review_tier_stop("acme/widgets", 1, PIN, []) is None
    monkeypatch.setattr(ship, "fetch_commit_oids", lambda *args: [PIN, PIN[:7] + "b" * 33])
    assert watcher._review_tier_stop("acme/widgets", 1, PIN, []) is not None

    def fail(*args):
        raise ship.ReviewTierError("failure")

    monkeypatch.setattr(ship, "fetch_commit_oids", fail)
    assert watcher._review_tier_stop("acme/widgets", 1, PIN, []).word == "NEEDS-HUMAN"


def test_config_name_blocks_even_non_root():
    from safo import ship

    watcher = ship.Watcher.__new__(ship.Watcher)
    watcher.review_tiers = CONFIG
    watcher.review_tiers_name = "tiers.yaml"
    result = watcher._review_tier_stop("other/repo", 1, PIN, ["sub/tiers.yaml"])
    assert result is not None and result.detail == "review-tier: the pull request changes the review-tier configuration"


@pytest.mark.parametrize("kind", ["comments", "commits"])
def test_fetch_line_caps(kind):
    import json

    from safo.review_tiers import ReviewTierError, fetch_commit_oids, fetch_inputs

    line = json.dumps(node()) if kind == "comments" else PIN
    with pytest.raises(ReviewTierError):
        (fetch_inputs if kind == "comments" else fetch_commit_oids)(lambda _: (0, (line + "\n") * 5001, ""), "o/r", 1)


def test_fetch_comments_byte_cap():
    import json

    from safo.review_tiers import ReviewTierError, fetch_inputs

    item = node()
    item["bodyHTML"] += "x" * 8_000_001
    with pytest.raises(ReviewTierError):
        fetch_inputs(lambda _: (0, json.dumps(item), ""), "o/r", 1)


def test_commit_fetch_validates_lines():
    from safo.review_tiers import ReviewTierError, fetch_commit_oids

    calls = []
    assert fetch_commit_oids(lambda args: calls.append(args) or (0, PIN + "\n", ""), "o/r", 1) == [PIN]
    assert calls[0] == ["api", "repos/o/r/pulls/1/commits", "--paginate", "--jq", ".[].sha"]
    with pytest.raises(ReviewTierError):
        fetch_commit_oids(lambda _: (0, "invalid", ""), "o/r", 1)


def test_override_future_limit():
    from datetime import datetime

    now = datetime(2026, 12, 2, tzinfo=UTC)
    line = f'OVERRIDE review-tier acme/widgets#1 head={PIN} "accepted" at='
    assert not decide([], PIN, CONFIG, [("owner", line + "2099-01-01T00:00:00Z")], "acme/widgets", 1, now=now)[0]
    assert decide([], PIN, CONFIG, [("owner", line + "2026-12-01T00:00:00Z")], "acme/widgets", 1, now=now)[0]


def test_bounded_lines_enforces_bytes_and_count():
    from safo.review_tiers import bounded_lines

    with pytest.raises(ValueError):
        bounded_lines("x" * 8_000_001)
    with pytest.raises(ValueError):
        bounded_lines("x\n" * 5001)


def test_commit_fetch_error():
    from safo.review_tiers import ReviewTierError, fetch_commit_oids

    with pytest.raises(ReviewTierError):
        fetch_commit_oids(lambda _: (1, "", "failure"), "o/r", 1)


@pytest.mark.parametrize("kind", ["edited", "minimized"])
def test_tainted_newer_report_refused(kind):
    import json

    from safo.review_tiers import ReviewTierError, fetch_inputs

    newer = node()
    newer["createdAt"] = "2026-12-02T13:00:00Z"
    newer["bodyHTML"] = newer["bodyHTML"].replace("SHIP", "FINDINGS")
    if kind == "edited":
        newer["lastEditedAt"] = "2026-12-02T14:00:00Z"
    else:
        newer["isMinimized"] = True
    with pytest.raises(ReviewTierError):
        fetch_inputs(lambda _: (0, "\n".join(map(json.dumps, [node(), newer])), ""), "o/r", 1)
    for association in ("OWNER", "NONE"):
        comment = node()
        comment["lastEditedAt"] = "2026-12-02T13:00:00Z"
        comment["authorAssociation"] = association
        if association == "OWNER":
            comment["bodyHTML"] = "<p>ordinary comment</p>"
        payload = "\n".join(map(json.dumps, [node(), comment]))
        if association == "OWNER":
            with pytest.raises(ReviewTierError):
                fetch_inputs(lambda _, data=payload: (0, data, ""), "o/r", 1)
        else:
            entries, _, _ = fetch_inputs(lambda _, data=payload: (0, data, ""), "o/r", 1)
            assert entries == [("reviewer", PIN, "SHIP", "sealed-scan")]


@pytest.mark.parametrize(
    ("report_time", "allowed"),
    [
        ("2026-12-02T11:59:59Z", False),
        ("2026-12-02T12:00:00Z", True),
        ("2026-12-02T12:00:01Z", True),
        ("bad", False),
        (None, False),
    ],
)
def test_report_must_not_predate_head(report_time, allowed):
    result = decide(
        [("reviewer", PIN, "SHIP", "sealed-scan")],
        PIN,
        CONFIG,
        [],
        "o/r",
        1,
        report_time=report_time,
        head_time="2026-12-02T12:00:00Z",
    )
    assert result[0] == allowed
    if not allowed:
        assert result[1] == "review-tier report predates the pinned head"


@pytest.mark.parametrize("value", ["/", ".", "./critical", "critical/../safe", "a//b", "/critical", "a\\b"])
def test_invalid_root_paths(tmp_path, value):
    import json

    path = tmp_path / "config.json"
    path.write_text(json.dumps({**CONFIG, "root_level": {"repos": [], "paths": [value]}}))
    with pytest.raises(ConfigError):
        load_config(path)


@pytest.mark.parametrize("value", ["a", "/a", "a/b/c", "a b/c"])
def test_invalid_root_repos(tmp_path, value):
    import json

    path = tmp_path / "config.json"
    path.write_text(json.dumps({**CONFIG, "root_level": {"repos": [value], "paths": []}}))
    with pytest.raises(ConfigError):
        load_config(path)


def test_head_time_fetch_and_fail_closed():
    import json

    from safo.review_tiers import ReviewTierError, fetch_head_time

    def fetch(runs, events=(), previous=False, total=None):
        def gh(args):
            if args[1] == "graphql":
                timeline = {"nodes": list(events), "pageInfo": {"hasPreviousPage": previous}}
                return 0, json.dumps({"data": {"repository": {"pullRequest": {"timelineItems": timeline}}}}), ""
            assert args[1].startswith("repos/o/r/actions/runs?")
            assert "index(1)" in args[-1]
            return 0, "\n".join([str(len(runs) if total is None else total), *runs]), ""

        return fetch_head_time(gh, "o/r", 1, PIN)

    run = "2026-12-02T12:00:00Z"
    head_time = fetch([run])
    assert head_time == "2026-12-02T12:00:00+00:00"
    for report, expected in (("2026-12-02T11:00:00Z", False), ("2026-12-02T12:30:00Z", True)):
        assert (
            decide(
                [("reviewer", PIN, "SHIP", "sealed-scan")],
                PIN,
                CONFIG,
                [],
                "o/r",
                1,
                report_time=report,
                head_time=head_time,
            )[0]
            is expected
        )
    for typename in ("HeadRefForcePushedEvent", "HeadRefRestoredEvent"):
        event = {"__typename": typename, "createdAt": "2026-12-02T13:00:00Z"}
        with pytest.raises(ReviewTierError):
            fetch([run], [event])
        assert fetch(["2026-12-02T13:00:20Z"], [event]) == "2026-12-02T13:00:20+00:00"
        assert fetch(["2026-12-02T13:05:00Z"], [event]) == "2026-12-02T13:05:00+00:00"
        assert fetch(["2026-12-02T12:59:30Z"], [event]) == "2026-12-02T13:00:00+00:00"
    # An unrelated PR is filtered out by jq, leaving a count but no timestamps.
    for runs, previous, total in (
        ([], False, 1),
        ([], False, 0),
        ([run], False, 101),
        ([run], True, 1),
        (["bad"], False, 1),
        ([run], False, "bad"),
    ):
        with pytest.raises(ReviewTierError):
            fetch(runs, previous=previous, total=total)


def test_finish_rechecks_review_before_merge(monkeypatch):
    from safo import ship

    watcher = ship.Watcher.__new__(ship.Watcher)
    watcher.last_base = "main"
    watcher.race_accepted = False
    calls = []
    monkeypatch.setattr(watcher, "await_review", lambda *args: None)
    monkeypatch.setattr(watcher, "base_moved", lambda *args: None)

    def workflow(*args):
        watcher.changed_files = ["critical/file"]
        return watcher._review_tier_stop("o/r", 1, PIN, watcher.changed_files)

    monkeypatch.setattr(watcher, "workflow_stop", workflow)
    monkeypatch.setattr(watcher, "threads", lambda *args: [])
    monkeypatch.setattr(watcher, "require_protection", lambda *args: None)
    monkeypatch.setattr(watcher, "regate", lambda *args: None)

    def check(*args):
        calls.append(args[-1])
        return None if len(calls) == 1 else ship.Result(ship.EXIT_NEEDS_HUMAN, "NEEDS-HUMAN", "edited")

    monkeypatch.setattr(watcher, "_review_tier_stop", check)
    monkeypatch.setattr(watcher, "merge", lambda *args: pytest.fail("merge called"))
    assert watcher.finish("o/r", 1, PIN, 0).word == "NEEDS-HUMAN"
    assert calls == [["critical/file"], ["critical/file"]]


def test_review_tiers_symlink_is_usage_error(tmp_path, capsys):
    from safo import ship

    target = tmp_path / "actual.json"
    target.write_text("{}")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    with pytest.raises(SystemExit) as exc:
        ship.main(["1", "--review-tiers", str(link)])
    assert exc.value.code == 2
    assert "--review-tiers must not be a symlink" in capsys.readouterr().err


def test_review_tiers_parent_symlink_resolves_name(tmp_path, monkeypatch):
    import json

    from safo import ship

    real = tmp_path / "real"
    real.mkdir()
    (real / "tiers.json").write_text(json.dumps(CONFIG))
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    seen = {}
    watcher_class = ship.Watcher
    original_resolve = ship.Path.resolve
    monkeypatch.setattr(
        ship.Path,
        "resolve",
        lambda self: self.with_name("resolved.json") if self == link / "tiers.json" else original_resolve(self),
    )

    class Captured(Exception):
        pass

    def capture(*args, **kwargs):
        seen.update(kwargs)
        raise Captured

    monkeypatch.setattr(ship, "find_gh", lambda *args: "gh")
    monkeypatch.setattr(ship, "find_executable", lambda *args: "git")
    monkeypatch.setattr(ship, "Watcher", capture)
    with pytest.raises(Captured):
        ship.main(["1", "--review-tiers", str(link / "tiers.json")])
    assert seen["review_tiers_name"] == "resolved.json"
    watcher = watcher_class.__new__(watcher_class)
    watcher.review_tiers = CONFIG
    watcher.review_tiers_name = seen["review_tiers_name"]
    assert watcher._review_tier_stop("other/repo", 1, PIN, ["sub/resolved.json"]).word == "NEEDS-HUMAN"


@pytest.mark.parametrize("response", [(0, "", ""), (1, "", "error")])
def test_head_time_failure_stops_watcher(monkeypatch, response):
    from safo import ship

    watcher = ship.Watcher.__new__(ship.Watcher)
    watcher.review_tiers = CONFIG
    watcher.review_tiers_name = "tiers.yaml"
    watcher.gh = type("Gh", (), {"gh_call": lambda self, *args: response})()
    monkeypatch.setattr(
        ship, "fetch_inputs", lambda *args: ([("reviewer", PIN, "SHIP", "sealed-scan")], [], "2026-12-02T12:00:00Z")
    )
    result = watcher._review_tier_stop("acme/widgets", 1, PIN, [])
    assert result.word == "NEEDS-HUMAN"
    assert result.detail == "review-tier: cannot read the review reports"
