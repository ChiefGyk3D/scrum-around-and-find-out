# SPDX-License-Identifier: Apache-2.0
"""`safo merge`: the lead's head-pinned merge (#762, stage marker #767). A fake `gh` answers; nothing reaches GitHub."""

from __future__ import annotations

import argparse
import io
import json
import os
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

from agentsdata import agents_dict
from meterdata import NOW
from safo import credentials, leadmerge, trust
from safo.context import LocalContext
from safo.errors import ConfigError
from safo.modes import merge as merge_mode
from safo.threads import CALL_TIMEOUT

REPO = "own/dev"
HEAD = "a" * 40
OTHER = "b" * 40
MERGE_COMMIT = "c" * 40
# A synthetic stand-in for a credential, built from one repeated word (low entropy, not any real token format); the
# tests prove it never appears in any output or argument.
TOKEN = "-".join(["leakcheck"] * 4)


ACTIONS_APP = 15368
NO_APP = object()  # the check run carries no `app` object at all


def run_item(
    head: str = HEAD,
    name: str = "CI green",
    status: str = "completed",
    conclusion: str | None = "success",
    app: Any = ACTIONS_APP,
) -> dict[str, Any]:
    item: dict[str, Any] = {"name": name, "status": status, "conclusion": conclusion, "head_sha": head}
    if app is not NO_APP:
        item["app"] = None if app is None else {"id": app}
    return item


def thread(
    resolved: bool,
    *,
    outdated: bool = False,
    path: str | None = "a.py",
    comment_id: int = 1,
    thread_id: str = "PRRT_1",
) -> dict[str, Any]:
    return {
        "id": thread_id,
        "isResolved": resolved,
        "isOutdated": outdated,
        "path": path,
        "line": 3,
        "comments": {
            "pageInfo": {"hasNextPage": False},
            "nodes": [{"databaseId": comment_id, "author": {"login": "rev"}, "body": "fix"}],
        },
    }


class FakeGitHub:
    """Stands in for `subprocess.run` of `gh`. Every call is recorded; the PR state is a plain dict."""

    def __init__(self) -> None:
        self.pr: dict[str, Any] = {
            "state": "open", "merged": False, "draft": False,
            "head": {"sha": HEAD, "repo": {"full_name": REPO}},
            "base": {"ref": "main", "repo": {"full_name": REPO, "default_branch": "main"}},
            "mergeable": True, "mergeable_state": "clean", "merge_commit_sha": None,
        }  # fmt: skip
        self.runs: list[list[dict[str, Any]]] = [[run_item()]]  # one list per poll
        self.thread_pages: list[list[dict[str, Any]]] = [[thread(True)]]
        self.merge_rc = 0
        self.merge_commit: str | None = MERGE_COMMIT
        self.broken: set[str] = set()  # "pulls", "runs", "graphql": that read exits non-zero
        self.merges_state = True  # a successful merge call really merges
        self.calls: list[list[str]] = []
        self.envs: list[dict[str, str]] = []
        self.pr_reads = 0
        self.tick: Callable[[float], None] | None = None  # advances the fake clock
        self.cost = 0.0  # how long every call takes, for the deadline tests
        self.timeouts: list[float | None] = []
        self.run_reads = 0

    def __call__(self, argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        args = argv[1:]
        self.calls.append(args)
        timeout = kw.get("timeout")
        self.timeouts.append(timeout)
        if self.tick is not None and self.cost:
            if timeout is not None and self.cost > timeout:
                self.tick(timeout)
                raise subprocess.TimeoutExpired(argv, timeout)
            self.tick(self.cost)
        self.envs.append(dict(kw.get("env") or {}))
        if args[:1] == ["pr"]:
            if self.merge_rc == 0 and self.merges_state:
                self.pr.update(state="closed", merged=True, merge_commit_sha=self.merge_commit)
            return self.done(self.merge_rc, "")
        path = args[1] if args[:1] == ["api"] and len(args) > 1 else ""
        kind = "graphql" if path == "graphql" else "runs" if "/check-runs" in path else "pulls"
        if kind in self.broken:
            return self.done(1, "")
        if path == "graphql":
            cursor = next((a.split("=", 1)[1] for a in args if a.startswith("cursor=")), "")
            index = int(cursor) if cursor else 0
            more = index + 1 < len(self.thread_pages)
            block = {"nodes": self.thread_pages[index], "pageInfo": {"hasNextPage": more, "endCursor": str(index + 1)}}
            return self.done(0, json.dumps({"data": {"repository": {"pullRequest": {"reviewThreads": block}}}}))
        if "/check-runs" in path:
            self.run_reads += 1
            runs = self.runs[min(self.run_reads - 1, len(self.runs) - 1)]
            return self.done(0, json.dumps({"total_count": len(runs), "check_runs": runs}))
        if path.startswith(f"repos/{REPO}/pulls/"):
            self.pr_reads += 1
            return self.done(0, json.dumps(self.pr))
        return self.done(1, "")

    @staticmethod
    def done(code: int, out: str) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess([], code, out, "")

    def merge_calls(self) -> list[list[str]]:
        return [c for c in self.calls if c[:2] == ["pr", "merge"]]


class Clock:
    def __init__(self) -> None:
        self.now = 0.0
        self.slept: list[float] = []
        self.on_sleep: Callable[[], None] | None = None

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        assert len(self.slept) < 1000, "the wait loop is not bounded"
        if self.on_sleep is not None:
            self.on_sleep()
        self.now += seconds


NOFILE = object()  # the owner's agents file does not exist
ACCOUNT: dict[str, Path] = {}


@pytest.fixture(autouse=True)
def _account_home(monkeypatch: pytest.MonkeyPatch) -> None:
    """The password-database home is the one place `safo merge` reads policy from; the tests point it at a temp dir."""
    monkeypatch.setattr(merge_mode, "account_home", lambda: ACCOUNT["home"])
    monkeypatch.setattr(trust, "trusted_executable", lambda name: "/fake/gh")


def write_overlay(directory: Path, repos: Any) -> Path:
    path = directory / "agents.local.yaml"
    path.write_text(yaml.safe_dump({"repos": repos}))
    path.chmod(0o600)
    return path


def write_policy(directory: Path, name: str, repos: Any) -> Path:
    data = agents_dict()
    if repos is not None:
        data["repos"] = repos
    path = directory / name
    path.write_text(yaml.safe_dump(data))
    path.chmod(0o600)
    lessons = directory / "docs" / "lessons.md"
    lessons.parent.mkdir(exist_ok=True)
    lessons.write_bytes((Path(__file__).parent.parent / "docs" / "lessons.md").read_bytes())
    return path


class Rig:
    def __init__(self, tmp: Path, repos: Any = None) -> None:
        self.tmp = tmp
        self.home = tmp / "acct"
        self.config = self.home / ".config" / "safo"
        self.config.mkdir(parents=True)
        for d in (self.home, self.home / ".config", self.config):
            d.chmod(0o700)
        ACCOUNT["home"] = self.home
        self.repos = {REPO: {"stage": "development"}} if repos is None else repos
        self.policy = None if self.repos is NOFILE else write_policy(self.config, "agents.yaml", self.repos)
        self.gh = FakeGitHub()
        self.clock = Clock()
        self.env: dict[str, str] = {"HOME": str(self.home), "PATH": "", "SAFO_TOKEN": TOKEN}
        self.err = io.StringIO()

    def go(self, *extra: str, head: str = HEAD, pr: str = "7", repo: str = REPO) -> tuple[int, str]:
        out = io.StringIO()
        ctx = LocalContext(out, self.env, NOW, run=self.gh, which_override=lambda name: "/fake/gh", err=self.err)
        parser = argparse.ArgumentParser()
        merge_mode.add_arguments(parser)
        args = parser.parse_args([pr, "--repo", repo, "--head", head, *extra])
        code = merge_mode.run_with(ctx, args, sleep=self.clock.sleep, clock=self.clock)
        return code, out.getvalue()


@pytest.fixture
def rig(tmp_path: Path) -> Rig:
    return Rig(tmp_path)


def refused(code: int, out: str, reason: str) -> None:
    assert code == leadmerge.EXIT[reason], out
    assert code != 0
    assert out.startswith(f"REFUSED {reason}"), out
    assert len(out.strip().splitlines()) == 1


# -- the success path ------------------------------------------------------------------------------------------------


def test_success_merges_the_pinned_head_with_squash_and_reads_the_merge_commit_back(rig: Rig) -> None:
    code, out = rig.go()
    assert code == 0 and out.startswith("MERGED"), out
    assert MERGE_COMMIT in out and HEAD[:12] in out
    (call,) = rig.gh.merge_calls()
    assert call == ["pr", "merge", "7", "-R", REPO, "--squash", "--match-head-commit", HEAD]
    flat = " ".join(call)
    assert "--admin" not in flat and "--auto" not in flat and "--delete-branch" not in flat


def test_delete_branch_only_when_the_flag_is_given(rig: Rig) -> None:
    code, _ = rig.go("--delete-branch")
    assert code == 0
    assert rig.gh.merge_calls()[0][-1] == "--delete-branch"


def test_json_output_is_one_object_with_the_result(rig: Rig) -> None:
    code, out = rig.go("--json")
    data = json.loads(out)
    assert code == 0 and data["result"] == "merged" and data["merge_commit"] == MERGE_COMMIT
    assert data["repo"] == REPO and data["pr"] == 7 and data["head"] == HEAD and data["stage"] == "development"
    assert data["exit"] == 0 and len(out.strip().splitlines()) == 1


def test_a_refusal_in_json_names_the_reason(rig: Rig) -> None:
    rig.gh.pr["draft"] = True
    code, out = rig.go("--json")
    data = json.loads(out)
    assert code == leadmerge.EXIT["draft"] and data["result"] == "refused" and data["reason"] == "draft"
    assert data["exit"] == code and rig.gh.merge_calls() == []


def test_a_gate_with_another_name_is_honored(tmp_path: Path) -> None:
    rig = Rig(tmp_path, {REPO: {"stage": "development", "gate": "all-good"}})
    rig.gh.runs = [[run_item(name="all-good")]]
    code, out = rig.go()
    assert code == 0, out
    rig.gh.runs = [[run_item(name="CI green")]]  # the default name does not satisfy a repo that names another
    rig.gh.pr.update(state="open", merged=False)
    code, out = rig.go()
    refused(code, out, "gate-missing")


# -- one test per refusal --------------------------------------------------------------------------------------------


def test_production_stage_refuses_and_reads_nothing(tmp_path: Path) -> None:
    rig = Rig(tmp_path, {REPO: {"stage": "production"}})
    code, out = rig.go()
    refused(code, out, "production")
    assert "owner merge" in out
    assert rig.gh.calls == []


def test_an_unlisted_repo_is_production_and_refuses(tmp_path: Path) -> None:
    rig = Rig(tmp_path, {"someone/else": {"stage": "development"}})
    code, out = rig.go()
    refused(code, out, "production")
    assert rig.gh.calls == []


def test_no_repos_section_at_all_refuses(tmp_path: Path) -> None:
    rig = Rig(tmp_path, {})
    code, out = rig.go()
    refused(code, out, "production")


def test_a_missing_owner_file_means_production(tmp_path: Path) -> None:
    rig = Rig(tmp_path, NOFILE)
    code, out = rig.go()
    refused(code, out, "production")
    assert rig.gh.calls == []


def test_a_closed_pr_is_refused(rig: Rig) -> None:
    rig.gh.pr.update(state="closed")
    code, out = rig.go()
    refused(code, out, "pr-closed")
    assert rig.gh.merge_calls() == []


def test_an_already_merged_pr_is_refused_not_reported_as_a_new_merge(rig: Rig) -> None:
    rig.gh.pr.update(state="closed", merged=True, merge_commit_sha=MERGE_COMMIT)
    code, out = rig.go()
    refused(code, out, "pr-closed")


def test_a_moved_head_is_refused_and_named(rig: Rig) -> None:
    rig.gh.pr["head"] = {"sha": OTHER}
    code, out = rig.go()
    refused(code, out, "head-moved")
    assert OTHER[:12] in out and rig.gh.merge_calls() == []


def test_a_missing_gate_is_refused(rig: Rig) -> None:
    rig.gh.runs = [[run_item(name="lint")]]
    code, out = rig.go()
    refused(code, out, "gate-missing")
    assert rig.gh.merge_calls() == []


def test_unexpected_run_on_another_sha_is_not_a_gate(rig: Rig) -> None:
    rig.gh.runs = [[run_item(head=OTHER)]]
    code, out = rig.go()
    refused(code, out, "gate-missing")
    assert rig.gh.merge_calls() == []


def test_a_gate_on_another_sha_does_not_hide_behind_a_name_prefix_match(rig: Rig) -> None:
    rig.gh.runs = [[run_item(name="CI green (x)"), run_item(name="ci green")]]  # exact match only
    code, out = rig.go()
    refused(code, out, "gate-missing")


@pytest.mark.parametrize("conclusion", ["failure", "cancelled", "skipped", "neutral", "timed_out", "action_required"])
def test_a_gate_that_did_not_succeed_is_refused(rig: Rig, conclusion: str) -> None:
    rig.gh.runs = [[run_item(conclusion=conclusion)]]
    code, out = rig.go()
    refused(code, out, "gate-failed")
    assert rig.gh.merge_calls() == []


def test_a_second_run_of_the_gate_that_failed_blocks_a_first_that_passed(rig: Rig) -> None:
    rig.gh.runs = [[run_item(), run_item(conclusion="failure")]]
    code, out = rig.go()
    refused(code, out, "gate-failed")


def test_a_gate_still_running_is_refused_at_once_without_wait(rig: Rig) -> None:
    rig.gh.runs = [[run_item(status="in_progress", conclusion=None)]]
    code, out = rig.go()
    refused(code, out, "pending")
    assert rig.clock.slept == [] and rig.gh.merge_calls() == []


def test_an_unresolved_thread_is_refused_and_counted(rig: Rig) -> None:
    rig.gh.thread_pages = [[thread(True), thread(False)]]
    code, out = rig.go()
    refused(code, out, "threads")
    assert "1 unresolved" in out and rig.gh.merge_calls() == []


def test_threads_on_a_later_page_are_found(rig: Rig) -> None:
    rig.gh.thread_pages = [[thread(True)], [thread(True)], [thread(False)]]
    code, out = rig.go()
    refused(code, out, "threads")


def test_a_branch_that_is_behind_is_refused(rig: Rig) -> None:
    rig.gh.pr.update(mergeable_state="behind")
    code, out = rig.go()
    refused(code, out, "behind")
    assert rig.gh.merge_calls() == []


@pytest.mark.parametrize("fields", [{"mergeable": False}, {"mergeable_state": "dirty", "mergeable": False}])
def test_a_conflicting_pr_is_refused(rig: Rig, fields: dict[str, Any]) -> None:
    rig.gh.pr.update(fields)
    code, out = rig.go()
    refused(code, out, "conflicting")
    assert rig.gh.merge_calls() == []


def test_a_draft_is_refused(rig: Rig) -> None:
    rig.gh.pr.update(draft=True, mergeable_state="draft")
    code, out = rig.go()
    refused(code, out, "draft")


def test_mergeability_not_yet_computed_is_not_a_pass(rig: Rig) -> None:
    rig.gh.pr.update(mergeable=None, mergeable_state="unknown")
    code, out = rig.go()
    refused(code, out, "pending")
    assert rig.gh.merge_calls() == []


# -- fail closed on anything odd -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "broken",
    [{"head": None}, {"head": {"sha": 5}}, {"state": 3}, {"draft": "no"}, {"merged": None}, {"mergeable_state": None}],
)
def test_a_malformed_pr_answer_is_cannot_tell_never_a_merge(rig: Rig, broken: dict[str, Any]) -> None:
    rig.gh.pr.update(broken)
    code, out = rig.go()
    refused(code, out, "cannot-tell")
    assert rig.gh.merge_calls() == []


@pytest.mark.parametrize("which", ["pulls", "runs", "graphql"])
def test_a_failing_gh_read_is_cannot_tell(rig: Rig, which: str) -> None:
    rig.gh.broken = {which}
    code, out = rig.go()
    refused(code, out, "cannot-tell")
    assert rig.gh.merge_calls() == []


def test_a_merge_call_that_fails_and_did_not_merge_exits_non_zero(rig: Rig) -> None:
    rig.gh.merge_rc = 1
    code, out = rig.go()
    refused(code, out, "merge-failed")


def test_a_merge_that_is_accepted_but_not_read_back_as_merged_exits_non_zero(rig: Rig) -> None:
    rig.gh.merges_state = False  # gh exits 0, the PR still reads open
    code, out = rig.go()
    refused(code, out, "readback")


def test_a_read_back_without_a_merge_commit_is_a_miss(rig: Rig) -> None:
    rig.gh.merge_commit = None  # merged, but no merge commit sha to report
    code, out = rig.go()
    refused(code, out, "readback")


# -- bounded --wait --------------------------------------------------------------------------------------------------


def test_wait_polls_while_the_gate_is_pending_then_merges(rig: Rig) -> None:
    pending = [run_item(status="in_progress", conclusion=None)]
    rig.gh.runs = [pending, pending, [run_item()]]
    code, out = rig.go("--wait", "300")
    assert code == 0 and out.startswith("MERGED"), out
    assert rig.gh.run_reads == 4 and len(rig.clock.slept) == 2
    assert len(rig.gh.merge_calls()) == 1


def test_wait_is_bounded_and_ends_in_a_refusal_never_a_merge(rig: Rig) -> None:
    rig.gh.runs = [[run_item(status="queued", conclusion=None)]]
    code, out = rig.go("--wait", "100")
    refused(code, out, "pending")
    assert sum(rig.clock.slept) <= 100
    assert len(rig.clock.slept) <= 100 // leadmerge.INTERVAL
    assert rig.gh.run_reads <= 100 // leadmerge.INTERVAL + 1
    assert rig.gh.merge_calls() == []


def test_wait_refuses_at_once_on_a_failed_gate(rig: Rig) -> None:
    rig.gh.runs = [[run_item(conclusion="failure")], [run_item()]]
    code, out = rig.go("--wait", "300")
    refused(code, out, "gate-failed")
    assert rig.clock.slept == [] and rig.gh.run_reads == 1


def test_wait_refuses_at_once_when_the_head_moves_while_waiting(rig: Rig) -> None:
    rig.gh.runs = [[run_item(status="in_progress", conclusion=None)]]
    rig.clock.on_sleep = lambda: rig.gh.pr.update(head={"sha": OTHER})
    code, out = rig.go("--wait", "300")
    refused(code, out, "head-moved")
    assert rig.gh.merge_calls() == []


def test_the_wait_cap_is_validated(rig: Rig) -> None:
    for bad in ("-1", "x", "99999", "1.5", " 5"):
        with pytest.raises(SystemExit):
            rig.go("--wait", bad)


# -- usage errors are exit 2, never a merge --------------------------------------------------------------------------


@pytest.mark.parametrize("head", ["abc", "A" * 40, "g" * 40, "a" * 39, "a" * 41, ""])
def test_the_pin_must_be_a_full_lower_case_sha(rig: Rig, head: str) -> None:
    with pytest.raises(ConfigError):
        rig.go(head=head)
    assert rig.gh.calls == []


@pytest.mark.parametrize("repo", ["noslash", "a/b/c", "../x", "o/r --admin", "-o/r"])
def test_the_repo_must_be_owner_slash_name(rig: Rig, repo: str) -> None:
    with pytest.raises((ConfigError, SystemExit)):
        rig.go(repo=repo)
    assert rig.gh.calls == []


@pytest.mark.parametrize("number", ["0", "-3", "x", "1e3", "07x"])
def test_the_pr_number_must_be_positive(rig: Rig, number: str) -> None:
    with pytest.raises((ConfigError, SystemExit)):
        rig.go(pr=number)
    assert rig.gh.calls == []


def test_a_bad_agents_file_is_an_error_not_a_default(tmp_path: Path) -> None:
    rig = Rig(tmp_path, {REPO: {"stage": "lead"}})
    with pytest.raises(ConfigError):
        rig.go()
    assert rig.gh.calls == []


# -- the credential never shows --------------------------------------------------------------------------------------


@pytest.mark.parametrize("scenario", ["merged", "refused", "json", "merge-failed"])
def test_the_token_is_in_the_child_environment_and_in_no_output(rig: Rig, scenario: str) -> None:
    if scenario == "refused":
        rig.gh.pr["draft"] = True
    if scenario == "merge-failed":
        rig.gh.merge_rc = 1
    code, out = rig.go(*(["--json"] if scenario == "json" else []))
    assert TOKEN not in out and "leakcheck" not in out
    assert rig.gh.envs and all(env.get("GH_TOKEN") == TOKEN for env in rig.gh.envs)
    assert all("GH_HOST" not in env and "GITHUB_TOKEN" not in env for env in rig.gh.envs)
    assert all(TOKEN not in " ".join(call) for call in rig.gh.calls)  # never in argv, where ps could show it
    assert (code == 0) == (scenario in ("merged", "json"))


def test_child_environment_is_an_exact_allowlist(rig: Rig) -> None:
    rig.env.update(
        {
            "LANG": "C",
            "LC_ALL": "C",
            "TMPDIR": "/tmp",
            "SAFO_TOKEN_KIND": "token",
            "SAFO_TOKEN": TOKEN,
            "SAFO_BOARD": "board",
            "SAFO_EXTRA": "extra",
            "GITHUB_TOKEN": "ambient",
            "GH_HOST": "ambient",
            "GH_EXTRA": "ambient",
            "UNRELATED": "ambient",
        }
    )
    rig.env.update({"SAFO_AGENTS": "ambient", "SAFO_AGENTS_LOCAL": "ambient"})
    ctx = LocalContext(io.StringIO(), rig.env, NOW, run=rig.gh, which_override=lambda name: "/fake/gh", err=rig.err)
    env = merge_mode.gh_environment(ctx, "/fake/gh")
    assert set(env) == {"PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "GH_TOKEN", "GH_PROMPT_DISABLED"}
    assert env["PATH"] == os.pathsep.join(trust.SYSTEM_EXECUTABLE_DIRS)
    assert env["GH_PROMPT_DISABLED"] == "1"
    rig.env.pop("SAFO_AGENTS")
    rig.env.pop("SAFO_AGENTS_LOCAL")
    code, out = rig.go()
    assert code == 0, out
    for env in rig.gh.envs:
        assert set(env) == {"PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "GH_TOKEN", "GH_PROMPT_DISABLED"}
        assert env["HOME"] == str(rig.home)
        assert env["GH_TOKEN"] == TOKEN
        assert env["GH_PROMPT_DISABLED"] == "1"
    assert all(TOKEN not in " ".join(call) for call in rig.gh.calls)


@pytest.mark.parametrize(
    "change,reason",
    [
        ("check", "gate-failed"),
        ("thread", "threads"),
        ("behind", "behind"),
        ("conflict", "conflicting"),
        ("head", "head-moved"),
    ],
)
def test_final_read_refuses_changed_gates(rig: Rig, change: str, reason: str) -> None:
    original = rig.gh.__class__.__call__

    def changing(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        if rig.gh.pr_reads == 1 and argv[1:2] == ["api"] and "/pulls/" in argv[2]:
            if change == "check":
                rig.gh.runs = [[run_item()], [run_item(conclusion="failure")]]
            elif change == "thread":
                rig.gh.thread_pages = [[thread(False)]]
            elif change == "behind":
                rig.gh.pr["mergeable_state"] = "behind"
            elif change == "conflict":
                rig.gh.pr["mergeable_state"] = "dirty"
            else:
                rig.gh.pr["head"]["sha"] = OTHER
        return original(rig.gh, argv, **kw)

    # Special methods are resolved on the class; route the rig's runner through a proxy.
    class Proxy:
        def __call__(self, argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            return changing(argv, **kw)

    out = io.StringIO()
    ctx = LocalContext(out, rig.env, NOW, run=Proxy(), which_override=lambda name: "/fake/gh", err=rig.err)
    parser = argparse.ArgumentParser()
    merge_mode.add_arguments(parser)
    args = parser.parse_args(["7", "--repo", REPO, "--head", HEAD])
    code = merge_mode.run_with(ctx, args, sleep=rig.clock.sleep, clock=rig.clock)
    refused(code, out.getvalue(), reason)
    assert rig.gh.merge_calls() == []


def test_without_a_token_it_refuses_before_any_call(rig: Rig) -> None:
    rig.env.pop("SAFO_TOKEN")
    with pytest.raises(ConfigError):
        rig.go()
    assert rig.gh.calls == []


def test_the_exit_codes_are_distinct_and_never_zero() -> None:
    codes = list(leadmerge.EXIT.values())
    assert len(codes) == len(set(codes)) and 0 not in codes and 2 not in codes and len(codes) >= 12


# -- the gate pinned to an app (gate_app_id) -------------------------------------------------------------------------

PINNED = {REPO: {"stage": "development", "gate_app_id": ACTIONS_APP}}


def test_a_gate_from_the_pinned_app_passes(tmp_path: Path) -> None:
    rig = Rig(tmp_path, PINNED)
    code, out = rig.go()
    assert code == 0, out
    assert rig.err.getvalue() == ""  # pinned: no warning


def test_a_same_named_run_from_another_app_does_not_count(tmp_path: Path) -> None:
    rig = Rig(tmp_path, PINNED)
    rig.gh.runs = [[run_item(app=99)]]
    code, out = rig.go()
    refused(code, out, "gate-missing")
    assert rig.gh.merge_calls() == []


def test_a_spoofed_success_beside_the_real_pending_run_does_not_merge(tmp_path: Path) -> None:
    rig = Rig(tmp_path, PINNED)
    rig.gh.runs = [[run_item(app=99), run_item(status="in_progress", conclusion=None)]]
    code, out = rig.go()
    refused(code, out, "pending")


@pytest.mark.parametrize("app", [NO_APP, None])
def test_a_run_with_no_app_information_is_refused_when_pinned(tmp_path: Path, app: Any) -> None:
    rig = Rig(tmp_path, PINNED)
    rig.gh.runs = [[run_item(app=app)]]
    code, out = rig.go()
    refused(code, out, "gate-missing")


def test_a_failing_same_named_run_from_any_app_still_refuses(tmp_path: Path) -> None:
    rig = Rig(tmp_path, PINNED)
    rig.gh.runs = [[run_item(), run_item(app=99, conclusion="failure")]]
    code, out = rig.go()
    refused(code, out, "gate-failed")


def test_the_app_filter_does_not_hide_a_run_that_is_only_on_another_sha(tmp_path: Path) -> None:
    rig = Rig(tmp_path, PINNED)
    rig.gh.runs = [[run_item(head=OTHER)]]
    code, out = rig.go()
    refused(code, out, "gate-missing")


def test_a_malformed_app_object_is_cannot_tell(tmp_path: Path) -> None:
    rig = Rig(tmp_path, PINNED)
    rig.gh.runs = [[run_item(app="15368")]]  # the id has to be an integer, not text
    code, out = rig.go()
    refused(code, out, "cannot-tell")


def test_unpinned_warns_once_on_stderr_and_not_in_the_result(rig: Rig) -> None:
    code, out = rig.go("--json")
    assert code == 0
    warning = rig.err.getvalue()
    assert warning.count("\n") == 1 and "not pinned to an app" in warning and "gate_app_id" in warning
    assert "pinned to an app" not in out and set(json.loads(out)) >= {"result", "reason"}
    assert TOKEN not in warning


def test_the_warning_is_also_given_when_the_merge_is_refused(rig: Rig) -> None:
    rig.gh.pr["draft"] = True
    rig.go()
    assert "not pinned to an app" in rig.err.getvalue()


def test_production_gives_no_gate_warning(tmp_path: Path) -> None:
    rig = Rig(tmp_path, {REPO: {"stage": "production"}})
    rig.go()
    assert rig.err.getvalue() == ""


def test_no_token_in_any_output_when_pinned(tmp_path: Path) -> None:
    rig = Rig(tmp_path, PINNED)
    rig.gh.runs = [[run_item(app=99)]]
    code, out = rig.go()
    assert code != 0 and TOKEN not in out and TOKEN not in rig.err.getvalue()
    assert all(TOKEN not in " ".join(call) for call in rig.gh.calls)


# -- the policy comes only from the owner's fixed files (#762 security finding) ---------------------------------------


def planted(tmp_path: Path) -> Path:
    """A file an agent could write anywhere, marking the repo as development."""
    elsewhere = tmp_path / "agent-writable"
    elsewhere.mkdir(mode=0o700)
    return write_policy(elsewhere, "mine.yaml", {REPO: {"stage": "development"}})


@pytest.mark.parametrize("flag", ["--agents", "--agents-local"])
def test_an_agents_option_is_refused_not_ignored(tmp_path: Path, flag: str) -> None:
    rig = Rig(tmp_path, {REPO: {"stage": "production"}})
    code, out = rig.go(flag, str(planted(tmp_path)))
    refused(code, out, "policy-override")
    assert "agents" in out and rig.gh.calls == []


def test_the_equals_form_and_an_empty_value_are_refused_too(tmp_path: Path) -> None:
    rig = Rig(tmp_path, {REPO: {"stage": "production"}})
    for words in (["--agents=" + str(planted(tmp_path))], ["--agents", ""], ["--agents-local="]):
        code, out = rig.go(*words)
        refused(code, out, "policy-override")
    assert rig.gh.calls == []


@pytest.mark.parametrize("name", ["SAFO_AGENTS", "SAFO_AGENTS_LOCAL"])
@pytest.mark.parametrize("value", ["/some/where.yaml", ""])
def test_an_agents_environment_variable_is_refused_even_when_empty(tmp_path: Path, name: str, value: str) -> None:
    rig = Rig(tmp_path, {REPO: {"stage": "production"}})
    rig.env[name] = value
    code, out = rig.go()
    refused(code, out, "policy-override")
    assert name in out and rig.gh.calls == []


def test_a_refused_override_does_not_depend_on_the_repo_being_production(rig: Rig, tmp_path: Path) -> None:
    code, out = rig.go("--agents", str(planted(tmp_path)))  # the real file says development; still refused
    refused(code, out, "policy-override")


def test_a_home_that_is_not_the_account_home_is_refused(rig: Rig, tmp_path: Path) -> None:
    other = tmp_path / "other-home"
    planted_config = other / ".config" / "safo"
    planted_config.mkdir(parents=True)
    write_policy(planted_config, "agents.yaml", {REPO: {"stage": "development"}})
    rig.env["HOME"] = str(other)
    code, out = rig.go()
    refused(code, out, "policy-override")
    assert "HOME" in out and rig.gh.calls == []


def test_a_home_that_reaches_the_account_home_through_a_link_is_the_same_home(rig: Rig, tmp_path: Path) -> None:
    link = tmp_path / "homelink"
    link.symlink_to(rig.home)
    rig.env["HOME"] = str(link)
    code, out = rig.go()
    assert code == 0, out


def test_an_unset_home_still_reads_the_account_home(rig: Rig) -> None:
    rig.env.pop("HOME")
    code, out = rig.go()
    assert code == 0, out


def test_xdg_variables_cannot_move_the_policy(rig: Rig, tmp_path: Path) -> None:
    rig.env["XDG_CONFIG_HOME"] = str(planted(tmp_path).parent)
    write_policy(rig.config, "agents.yaml", {REPO: {"stage": "production"}})
    code, out = rig.go()
    refused(code, out, "production")


def test_a_group_writable_policy_file_is_refused(rig: Rig) -> None:
    assert rig.policy is not None
    rig.policy.chmod(0o660)
    with pytest.raises(ConfigError):
        rig.go()
    assert rig.gh.calls == []


def test_a_world_writable_policy_file_is_refused(rig: Rig) -> None:
    assert rig.policy is not None
    rig.policy.chmod(0o602)
    with pytest.raises(ConfigError):
        rig.go()
    assert rig.gh.calls == []


def test_a_group_writable_config_directory_is_refused(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(trust, "private_group", lambda gid: False)
    rig.config.chmod(0o770)
    with pytest.raises(ConfigError):
        rig.go()
    assert rig.gh.calls == []


def test_a_policy_file_owned_by_someone_else_is_refused(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("safo.trust.effective_uid", lambda: os.geteuid() + 1)
    with pytest.raises(ConfigError):
        rig.go()
    assert rig.gh.calls == []


def test_a_symlinked_policy_file_is_refused(rig: Rig, tmp_path: Path) -> None:
    assert rig.policy is not None
    real = planted(tmp_path)
    rig.policy.unlink()
    rig.policy.symlink_to(real)
    with pytest.raises(ConfigError):
        rig.go()
    assert rig.gh.calls == []


def test_the_local_overlay_at_its_fixed_path_is_read(tmp_path: Path) -> None:
    rig = Rig(tmp_path, {})
    write_overlay(rig.config, {REPO: {"stage": "development"}})
    code, out = rig.go()
    assert code == 0, out


def test_a_group_writable_local_overlay_is_refused(tmp_path: Path) -> None:
    rig = Rig(tmp_path, {})
    overlay = write_overlay(rig.config, {REPO: {"stage": "development"}})
    overlay.chmod(0o660)
    with pytest.raises(ConfigError):
        rig.go()
    assert rig.gh.calls == []


# -- base branch, forks, merge states (R1-G1-02, R1-G1-03) ----------------------------------------------------------


def test_a_pr_into_a_non_default_branch_is_refused(rig: Rig) -> None:
    rig.gh.pr["base"] = {"ref": "release", "repo": {"full_name": REPO, "default_branch": "main"}}
    code, out = rig.go()
    refused(code, out, "base-branch")
    assert "release" in out and "main" in out and rig.gh.merge_calls() == []


def test_a_pr_into_the_default_branch_when_that_is_not_main_merges(rig: Rig) -> None:
    rig.gh.pr["base"] = {"ref": "trunk", "repo": {"full_name": REPO, "default_branch": "trunk"}}
    code, out = rig.go()
    assert code == 0, out


def test_a_branch_name_that_only_looks_like_the_default_is_refused(rig: Rig) -> None:
    rig.gh.pr["base"] = {"ref": "Main", "repo": {"full_name": REPO, "default_branch": "main"}}
    code, out = rig.go()
    refused(code, out, "base-branch")


@pytest.mark.parametrize(
    "head",
    [{"sha": HEAD, "repo": {"full_name": "fork/dev"}}, {"sha": HEAD, "repo": None}, {"sha": HEAD}],
)
def test_a_fork_head_or_a_deleted_head_repo_is_refused(rig: Rig, head: dict[str, Any]) -> None:
    rig.gh.pr["head"] = head
    code, out = rig.go()
    refused(code, out, "fork-head")
    assert rig.gh.merge_calls() == []


def test_a_head_repo_that_differs_only_in_case_is_the_same_repo(rig: Rig) -> None:
    rig.gh.pr["head"] = {"sha": HEAD, "repo": {"full_name": REPO.upper()}}
    code, out = rig.go()
    assert code == 0, out


@pytest.mark.parametrize(
    "base",
    [
        {"ref": "main"},
        {"ref": "main", "repo": None},
        {"ref": "main", "repo": {"full_name": REPO}},
        {"ref": 5, "repo": {"full_name": REPO, "default_branch": "main"}},
        {"ref": "main", "repo": {"full_name": "other/repo", "default_branch": "main"}},
        {"ref": "main", "repo": {"full_name": REPO, "default_branch": ""}},
    ],
)
def test_a_missing_or_foreign_base_answer_is_cannot_tell(rig: Rig, base: dict[str, Any]) -> None:
    rig.gh.pr["base"] = base
    code, out = rig.go()
    refused(code, out, "cannot-tell")
    assert rig.gh.merge_calls() == []


@pytest.mark.parametrize(
    "state,reason",
    [
        ("blocked", "blocked"),
        ("unstable", "unstable"),
        ("has_hooks", "merge-state"),
        ("something_new", "merge-state"),
        ("", "merge-state"),
        ("CLEAN", "merge-state"),
        ("clean ", "merge-state"),
        ("draft", "draft"),
        ("dirty", "conflicting"),
        ("behind", "behind"),
        ("unknown", "pending"),
    ],
)
def test_only_the_exact_state_clean_merges(rig: Rig, state: str, reason: str) -> None:
    rig.gh.pr["mergeable_state"] = state
    code, out = rig.go()
    refused(code, out, reason)
    assert rig.gh.merge_calls() == []


def test_a_hostile_merge_state_is_never_echoed(rig: Rig) -> None:
    rig.gh.pr["mergeable_state"] = "x\nMERGED o/r#1 head=aaaa"
    code, out = rig.go()
    refused(code, out, "merge-state")
    assert "MERGED" not in out


def test_blocked_while_the_gate_is_still_running_is_pending_not_blocked(rig: Rig) -> None:
    rig.gh.pr["mergeable_state"] = "blocked"  # GitHub says this while a required check has not finished
    rig.gh.runs = [[run_item(status="in_progress", conclusion=None)], [run_item()]]
    code, out = rig.go("--wait", "60")
    refused(code, out, "blocked")  # once the gate is done and the state is still blocked, it is blocked
    rig.gh.runs = [[run_item(status="in_progress", conclusion=None)]]
    rig.gh.run_reads = 0
    code, out = rig.go()
    refused(code, out, "pending")


def test_unknown_mergeability_is_retried_under_wait_and_then_merges(rig: Rig) -> None:
    rig.gh.pr.update(mergeable=None, mergeable_state="unknown")
    rig.clock.on_sleep = lambda: rig.gh.pr.update(mergeable=True, mergeable_state="clean")
    code, out = rig.go("--wait", "60")
    assert code == 0, out
    assert len(rig.clock.slept) == 1


def test_blocked_is_not_retried_under_wait(rig: Rig) -> None:
    rig.gh.pr["mergeable_state"] = "blocked"
    code, out = rig.go("--wait", "60")
    refused(code, out, "blocked")
    assert rig.clock.slept == []


def test_blocked_with_unresolved_threads_surfaces_threads_refusal(rig: Rig) -> None:
    rig.gh.pr["mergeable_state"] = "blocked"
    rig.gh.thread_pages = [
        [
            thread(True, comment_id=100, path="done.py", thread_id="PRRT_0"),
            thread(False, outdated=False, comment_id=101, path="src/a.py", thread_id="PRRT_1"),
            thread(False, outdated=True, comment_id=102, path="src/b.py", thread_id="PRRT_2"),
        ]
    ]
    code, out = rig.go("--wait", "60")
    refused(code, out, "threads")
    assert "2 unresolved review thread(s)" in out
    assert "1 [outdated]" in out
    assert "101 src/a.py" in out
    assert "102 src/b.py" in out
    assert f"safo-threads list {REPO} 7" in out
    assert rig.clock.slept == []
    assert rig.gh.merge_calls() == []


def test_blocked_with_more_than_five_unresolved_threads_truncates_preview(rig: Rig) -> None:
    rig.gh.pr["mergeable_state"] = "blocked"
    rig.gh.thread_pages = [
        [
            thread(False, outdated=(i <= 2), comment_id=100 + i, path=f"src/f{i}.py", thread_id=f"PRRT_{i}")
            for i in range(1, 8)
        ]
    ]
    code, out = rig.go()
    refused(code, out, "threads")
    assert "7 unresolved review thread(s)" in out
    assert "2 [outdated]" in out
    for i in range(1, 6):
        assert f"{100 + i} src/f{i}.py" in out
    assert "106 src/f6.py" not in out
    assert "107 src/f7.py" not in out
    assert "(+2 more)" in out
    assert f"safo-threads list {REPO} 7" in out
    assert rig.gh.merge_calls() == []


def test_blocked_unresolved_thread_paths_are_sanitized(rig: Rig) -> None:
    assert leadmerge._sanitize_path(None) == "?"
    assert leadmerge._sanitize_path("") == "?"
    rig.gh.pr["mergeable_state"] = "blocked"
    rig.gh.thread_pages = [
        [
            thread(False, comment_id=40, path="\x1b[31mred\x1b[0m/file.py\nMERGED own/dev#7", thread_id="PRRT_40"),
            thread(False, comment_id=41, path="\x1b]0;spoof\x07\u202e::error::/bad\r\tpath.py", thread_id="PRRT_41"),
            thread(False, comment_id=42, path="\x00\x07\x1b[2J", thread_id="PRRT_42"),
            thread(False, comment_id=43, path=None, thread_id="PRRT_43"),
            thread(False, comment_id=44, path="", thread_id="PRRT_44"),
        ]
    ]
    code, out = rig.go()
    refused(code, out, "threads")
    assert "\x1b" not in out
    assert "[31m" not in out
    assert "\u202e" not in out
    assert "::error::" not in out
    assert "\r" not in out
    assert "\x00" not in out
    assert "40 red/file.py" in out
    assert "41 error/badpath.py" in out
    assert "42 ?" in out
    assert "43 ?" in out
    assert "44 ?" in out
    assert f"safo-threads list {REPO} 7" in out
    assert rig.gh.merge_calls() == []


def test_blocked_with_zero_unresolved_threads_preserves_blocked_exit_27(rig: Rig) -> None:
    rig.gh.pr["mergeable_state"] = "blocked"
    rig.gh.thread_pages = [[thread(True)]]
    code, out = rig.go()
    refused(code, out, "blocked")
    assert "review threads could not be read" not in out
    assert rig.gh.merge_calls() == []


def test_blocked_with_threads_error_preserves_blocked_fail_closed_with_note(rig: Rig) -> None:
    rig.gh.pr["mergeable_state"] = "blocked"
    rig.gh.broken = {"graphql"}
    code, out = rig.go()
    refused(code, out, "blocked")
    assert "review threads could not be read" in out
    assert rig.gh.merge_calls() == []


# -- the hard deadline (R1-B1-05) ------------------------------------------------------------------------------------


def test_every_call_gets_a_timeout_no_longer_than_the_time_left(rig: Rig) -> None:
    rig.gh.tick = rig.clock.advance
    rig.gh.cost = 10
    code, out = rig.go("--wait", "30")
    assert code == 0, out
    reads = rig.gh.timeouts[:-2]  # the evaluation phase: PR, check runs, threads
    assert all(t is not None and t <= CALL_TIMEOUT for t in rig.gh.timeouts)
    assert reads[0] == min(CALL_TIMEOUT, 30 + leadmerge.EVAL_GRACE)


def test_slow_reads_overrun_the_deadline_into_a_refusal_not_a_long_hang(rig: Rig) -> None:
    rig.gh.tick = rig.clock.advance
    rig.gh.cost = 40  # each call is slow; together they run into the hard deadline
    code, out = rig.go("--wait", "30")
    refused(code, out, "deadline")
    hard = 30 + leadmerge.EVAL_GRACE
    assert rig.clock.now <= hard, (rig.clock.now, hard)
    assert rig.gh.merge_calls() == []
    assert rig.gh.timeouts and all(t is not None and t > 0 for t in rig.gh.timeouts)


def test_no_call_is_started_once_the_deadline_has_passed(rig: Rig) -> None:
    rig.gh.tick = rig.clock.advance
    rig.gh.cost = 100
    code, out = rig.go("--wait", "0")
    refused(code, out, "deadline")  # one call used the whole 60 s grace
    assert len(rig.gh.calls) == 1 and rig.gh.timeouts == [CALL_TIMEOUT]


def test_the_merge_call_and_the_read_back_get_their_own_full_timeout(rig: Rig) -> None:
    rig.gh.tick = rig.clock.advance
    rig.gh.cost = 5
    code, _ = rig.go("--wait", "0")
    assert code == 0
    assert rig.gh.timeouts[-2:] == [CALL_TIMEOUT, CALL_TIMEOUT]


# -- the hooks command list grants no allowance (R1-T1-07) -----------------------------------------------------------


def test_merge_in_the_command_list_is_not_a_guard_line_and_allows_nothing() -> None:
    from safo.modes import hooks

    assert "merge" in hooks.TOP_LEVEL_COMMANDS
    assert hooks.guard_words(["merge", "7", "--repo", REPO, "--head", HEAD]) is None  # argparse's, not the guard's
    assert hooks.hooks_tail(["merge", "7"]) is None
    assert hooks.hook_event(["merge", "7"]) is None


def test_a_lost_option_value_before_merge_is_argparse_s_and_before_a_made_up_word_is_still_the_guard() -> None:
    from safo.modes import hooks

    assert hooks.corrupted_guard_words(["--board", "hooks", "merge", "7"]) is None
    assert hooks.corrupted_guard_words(["--board", "hooks", "bogus", "7"]) == ["?", "7"]  # the guard still bites


def test_the_command_list_has_no_gh_or_merge_allowance_words() -> None:
    from safo.modes import hooks

    assert not any(" " in c or c.startswith("gh") for c in hooks.TOP_LEVEL_COMMANDS)
    assert tuple(sorted(hooks.TOP_LEVEL_COMMANDS)) == hooks.TOP_LEVEL_COMMANDS


def test_missing_system_gh_refuses_before_reading_credentials(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    from safo import cli

    monkeypatch.setattr(trust, "trusted_executable", lambda name: None)
    monkeypatch.setattr(credentials, "from_env", lambda env: pytest.fail("credential read"))
    monkeypatch.setattr(credentials, "from_gh", lambda *args, **kwargs: pytest.fail("credential read"))
    err = io.StringIO()
    code = cli.main(["merge", "7", "--repo", REPO, "--head", HEAD], env=rig.env, err=err)
    assert code == 2
    assert "install gh in a system directory" in err.getvalue()
    assert os.pathsep.join(trust.SYSTEM_EXECUTABLE_DIRS) in err.getvalue()


def test_merge_token_lookup_uses_selected_executable(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    rig.env.pop("SAFO_TOKEN")
    seen: dict[str, Any] = {}

    def lookup(env: Any, user: str, *, executable: str) -> Any:
        seen.update(env=env, executable=executable)
        return credentials.Credentials(TOKEN, "gh")

    monkeypatch.setattr(credentials, "from_gh", lookup)
    code, out = rig.go()
    assert code == 0, out
    assert seen["executable"] == "/fake/gh"
    assert seen["env"]["PATH"] == os.pathsep.join(trust.SYSTEM_EXECUTABLE_DIRS)
    assert all(env["PATH"] == os.pathsep.join(trust.SYSTEM_EXECUTABLE_DIRS) for env in rig.gh.envs)
