"""Review-tier policy decisions and configuration."""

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
        assert not decide([("reviewer", head, "PASS", tier)], PIN, CONFIG, [], "acme/widgets", 1)[0]
    assert not decide(
        [("reviewer", PIN, "PASS", "sealed-scan"), ("reviewer", PIN, "PASS", "direct-read")],
        PIN,
        CONFIG,
        [],
        "acme/widgets",
        1,
    )[0]
    assert decide([("reviewer", PIN, "PASS", "sealed-scan")], PIN, CONFIG, [], "acme/widgets", 1)[0]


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
        "bodyHTML": f"<p>ROLE: reviewer<br>HEAD: {head}   BASE: 1234567<br>VERDICT: PASS<br>TIER: {tier}</p>",
        "body": body,
    }


def test_fetch_inputs_reads_nodes_and_requests_pagination():
    import json

    from safo.review_tiers import fetch_inputs

    calls = []
    item = node()
    entries, comments = fetch_inputs(lambda argv: calls.append(argv) or (0, json.dumps(item), ""), "o/r", 5)
    assert entries == [("reviewer", PIN, None, "sealed-scan")]
    assert comments == [("owner", "")]
    assert "--paginate" in calls[0] and "number=5" in calls[0]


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
    override = line if kind in {"override", "short_override", "other_pr", "other_owner"} else ""
    item = node(
        "direct-read" if kind != "sealed" else "sealed-scan",
        "b" * 40 if kind == "other_head" else HEAD,
        override,
        login,
    )
    response = (0, "" if kind == "none" else json.dumps(item), "")
    if kind == "api_error":
        response = (1, "", "private error")
    if kind == "bad_json":
        response = (0, "invalid", "")
    original = ship.Gh.gh_call
    reads = []

    def call(self, *args):
        if args[:2] == ("api", "graphql") and "--paginate" in args:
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
