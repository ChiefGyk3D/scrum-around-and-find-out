# SPDX-License-Identifier: Apache-2.0
"""safo-ship against a fake `gh` and `git` on PATH (issue #85). Nothing reaches the network or a real repository."""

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

from gitrepo import git as plain_git
from gitrepo import make_repo
from safo import safegit, ship


def test_ship_push_refuses_a_local_remote_before_receive_hook(tmp_path: Path) -> None:
    work, origin = tmp_path / "work", tmp_path / "origin.git"
    make_repo(work, {"a.txt": "a\n"})
    plain_git(tmp_path, "init", "-q", "--bare", str(origin))
    plain_git(work, "remote", "add", "origin", str(origin))
    marker = tmp_path / "marker"
    hook = origin / "hooks" / "pre-receive"
    hook.write_text(f"#!/bin/sh\necho ran > {marker}\n")
    hook.chmod(0o755)
    gh = ship.Gh("gh", safegit.git_path(), os.environ, cwd=str(work))
    with pytest.raises(ship.ShipError):
        gh.git_call("push", "origin", "main", repo="o/r")
    assert not marker.exists()
    plain_git(work, "push", "origin", "main")
    assert marker.exists()


HEAD = "a" * 40
MOVED = "b" * 40
REPO = "o/r"

STUB = textwrap.dedent(
    """\
    #!{python}
    # fake gh and git: answers come from $FAKE_STATE (a JSON file); every call is appended to its "calls" list
    import json, os, sys
    from urllib.parse import unquote
    # git runs with a built environment (#1024), so the state file is also found next to the stub's folder
    path = os.environ.get("FAKE_STATE") or os.path.join(os.path.dirname(os.path.dirname(sys.argv[0])), "state.json")
    state = json.load(open(path))
    argv = os.path.basename(sys.argv[0]), *sys.argv[1:]
    raw = list(argv)
    while argv[0] == "git" and argv[1:2] in (("-c",), ("-C",)):  # safegit's -c and -C pairs are not part of the call
        argv = (argv[0], *argv[3:])
    if argv[0] == "git" and argv[1:2] in (("config",), ("ls-files",)):  # the config check before a push, not a call
        default = "local\\0core.repositoryformatversion\\n0\\0local\\0remote.origin.url\\ngit@github.com:o/r.git\\0"
        sys.stdout.write(state.get("git_config", default) if argv[1] == "config" else "")
        sys.exit(0)
    state.setdefault("raw_calls", []).append(raw)
    state["calls"].append(list(argv))

    def pop(key):
        queue = state[key]
        item = queue.pop(0) if len(queue) > 1 else queue[0]
        return item

    def reply(item):
        json.dump(state, open(path, "w"))
        sys.stdout.write(item.get("out", ""))
        sys.stderr.write(item.get("err", ""))
        sys.exit(item.get("rc", 0))

    tool, rest = argv[0], argv[1:]
    if tool == "git":
        reply(state["git"].get(rest[0], {{}}))
    key = " ".join(rest[:2])
    if key == "pr view":
        state["last_view"] = pop("views")
        state["last_pr"] = int(rest[2])
        reply({{"out": json.dumps(state["last_view"])}})
    if key == "pr merge":
        # the fake server: a merge must carry exactly one --match-head-commit equal to the PR's current head
        pins = [rest[i + 1] for i, a in enumerate(rest) if a == "--match-head-commit" and i + 1 < len(rest)]
        head = state.get("head_at_merge") or state.get("last_view", {{}}).get("headRefOid")
        state.setdefault("merge_attempts", []).append(pins)
        if len(pins) != 1 or pins[0] != head:
            reply({{"rc": 1, "err": "Head branch was modified. Review and try the merge again."}})
        reply(pop("merges"))
    if key == "api graphql":
        reply({{"out": json.dumps(pop("threads"))}})
    if rest[0] == "api" and "/check-runs" in rest[1]:
        runs = [
            {{
                "name": i["name"],
                "status": i["status"].lower(),
                "conclusion": i["conclusion"].lower(),
                "app_id": i.get("app_id", 15368),
                "details_url": i.get("detailsUrl") or "https://github.com/o/r/actions/runs/777/job/1",
            }}
            for i in state.get("last_view", {{}}).get("statusCheckRollup", [])
            if "name" in i
        ]
        if not state.get("derive_evidence", True) and "check_runs" not in state:
            runs = []  # nothing is made up for the code under test: no evidence, no green
        listed = pop("check_runs_seq") if "check_runs_seq" in state else state.get("check_runs", runs)
        reply({{"out": "\\n".join(json.dumps(x) for x in listed)}})
    if rest[0] == "api" and "/actions/runs/" in rest[1]:
        run_id = rest[1].rsplit("/", 1)[1]
        view_now = state.get("last_view", {{}})
        run = {{
            "path": ".github/workflows/ci.yml",
            "head_sha": view_now.get("headRefOid"),
            "event": "pull_request",
            "status": "completed",
            "conclusion": "success",
            "repository": {{"full_name": "o/r"}},
            "pull_requests": [
                {{"number": state.get("last_pr"), "base": {{"ref": view_now.get("baseRefName")}}}}
            ],
            "head_branch": view_now.get("headRefName", "feat"),
        }}
        run.update(state.get("run_api", {{}}).get(run_id, {{}}))
        reply({{"out": json.dumps(run)}})
    if rest[0] == "api" and "/compare/" in rest[1]:
        files = pop("changed_seq") if "changed_seq" in state else state.get("changed", [])
        reply({{"out": "\\n".join(files)}})
    url = next((a for a in rest if a.startswith("repos/")), "")
    fref = next((a[4:] for a in rest if a.startswith("ref=")), "")
    if rest[0] == "api" and "/contents/" in url:
        assert "?" not in url and "-X" in rest and rest[rest.index("-X") + 1] == "GET", rest  # the ref is a field
        cpath = unquote(url.split("/contents/")[1])
        shown = state.get("path_override", {{}}).get(cpath, cpath)  # a test can make an answer be about another path
        jq = rest[rest.index("--jq") + 1] if "--jq" in rest else ""
        shaky = state.get("shaky", {{}})
        absent_companion = (
            cpath == ".github/workflows/guard-gate.yml"
            and cpath not in state.get("workflows", [".github/workflows/ci.yml"])
            and cpath not in shaky
            and cpath + "@" + fref not in shaky
        )
        gone = (
            absent_companion
            or cpath in state.get("missing", [])
            or cpath + "@" + fref in state.get("missing_at", [])
        )
        if gone and "-H" not in rest and cpath != ".github/workflows":
            if "--jq" in rest:
                reply({{"rc": 1, "err": "Not Found"}})
            reply({{"rc": 1, "out": "HTTP/2.0 404 Not Found\\r\\n\\r\\n{{}}", "err": "gh: Not Found (HTTP 404)"}})
        mode = state.get("shaky", {{}}).get(cpath + "@" + fref) or state.get("shaky", {{}}).get(cpath)
        if mode and "-H" not in rest and "--jq" not in rest:  # a failing or odd answer for a local-state read
            if mode in ("500", "403", "429"):
                reply({{"rc": 1, "out": "HTTP/2.0 " + mode + " X\\r\\n\\r\\n{{}}", "err": "gh: Not Found (HTTP 404)"}})
            if mode == "fail":
                reply({{"rc": 1, "err": "boom"}})
            if mode == "empty":
                reply({{"out": "HTTP/2.0 200 OK\\r\\n\\r\\n"}})
            if mode == "json":
                reply({{"out": "HTTP/2.0 200 OK\\r\\n\\r\\nnot json"}})
            if mode == "nostatus":
                reply({{"out": json.dumps({{"path": shown, "sha": "x"}})}})
        if "-H" in rest:  # the raw text of a file, with the HTTP status line of `gh api -i`
            assert "-i" in rest, rest
            if cpath in state.get("missing_files", []):
                reply({{"rc": 1, "out": "HTTP/2.0 404 Not Found\\r\\n\\r\\nnot found"}})
            if cpath in state.get("error_files", []):
                reply({{"rc": 1, "out": "HTTP/2.0 500 Server Error\\r\\n\\r\\nboom", "err": "Not Found 404"}})
            default = state.get("gate_text", "jobs:\\n  a:\\n    runs-on: ubuntu-latest\\n")
            if not cpath.endswith((".yml", ".yaml")):
                default = "#!/bin/bash\\n# nothing to run\\n"
            reply({{"out": "HTTP/2.0 200 OK\\r\\n\\r\\n" + state.get("texts", {{}}).get(cpath, default)}})
        if cpath == ".github/workflows":
            reply({{"out": "\\n".join(state.get("workflows", [".github/workflows/ci.yml"]))}})
        if "join" in jq:  # the content sha of the gate file
            reply({{"out": shown + "|" + state.get("blob_by_ref", {{}}).get(fref, "blobsha")}})
        by_ref = state.get("local_by_ref", {{}}).get(fref, "same")
        sha = state.get("local_by_path", {{}}).get(cpath + "@" + fref, by_ref)
        if cpath in state.get("dirs", []):  # a directory answers with a list of entries, as the real API does
            entries = [{{"path": cpath + "/e" + str(n), "sha": "s" + str(n), "type": "file"}} for n in range(3)]
            reply({{"out": "HTTP/2.0 200 OK\\r\\n\\r\\n" + json.dumps(entries)}})
        kind = state.get("kinds", {{}}).get(cpath, "file")
        reply({{"out": "HTTP/2.0 200 OK\\r\\n\\r\\n" + json.dumps({{"path": shown, "sha": sha, "type": kind}})}})
    if rest[0] == "api" and "/git/trees/" in url:
        tref = unquote(url.split("/git/trees/")[1].split("?")[0])
        if state.get("tree_status"):
            reply({{"rc": 1, "out": "HTTP/2.0 " + str(state["tree_status"]) + " X\\r\\n\\r\\n{{}}"}})
        listed = state.get("tree_by_ref", {{}}).get(tref)
        if listed is None:
            listed = []  # by default the repository has no links
        modes = {{"040000": "tree", "100644": "blob", "100755": "blob", "120000": "blob", "160000": "commit"}}
        hexdigits = "0123456789abcdef"
        seen_paths = set()
        impossible = []
        if not isinstance(listed, list):
            impossible.append("the tree is not a list")
        for item in listed if isinstance(listed, list) else []:
            ok = isinstance(item, dict) and all(isinstance(item.get(k), str) for k in ("path", "type", "mode", "sha"))
            ok = ok and modes.get(item["mode"]) == item["type"]
            ok = ok and len(item["sha"]) in (40, 64) and all(c in hexdigits for c in item["sha"])
            ok = ok and item["path"] != "" and all(
                part not in ("", ".", "..") for part in item["path"].split("/")
            )
            ok = ok and all(32 <= ord(c) != 127 and ord(c) not in (0x2028, 0x2029) for c in item["path"])
            ok = ok and item["path"] not in seen_paths
            if ok:
                seen_paths.add(item["path"])
            else:
                impossible.append(str(item)[:80])
        for first in seen_paths:  # a path that is a file (or link) and also the parent of another path
            kinds_of = {{i["path"]: i["type"] for i in listed if isinstance(i, dict) and "path" in i}}
            if kinds_of.get(first) != "tree" and any(other.startswith(first + "/") for other in seen_paths):
                impossible.append("a file that is also a directory: " + first)
        if impossible and not state.get("allow_invalid_tree"):
            state.setdefault("impossible", []).extend(impossible)  # the Rig asserts that this stays empty
        body = {{"sha": "x", "truncated": state.get("tree_truncated", False), "tree": listed}}
        reply({{"out": "HTTP/2.0 200 OK\\r\\n\\r\\n" + json.dumps(body)}})
    if rest[0] == "api" and rest[1].endswith("/protection"):
        on = {{
            "out": json.dumps(
                {{
                    "required_conversation_resolution": {{"enabled": True}},
                    "required_status_checks": {{"strict": True, "contexts": []}},
                }}
            )
        }}
        item = pop("full_protection_seq") if "full_protection_seq" in state else state.get("full_protection", on)
        try:  # a real answer says which branch it is about: the exact url, unless a test takes it away on purpose
            body = json.loads(item["out"]) if item.get("rc", 0) == 0 and "out" in item else None
        except ValueError:
            body = None
        if isinstance(body, dict) and "url" not in body and not state.get("omit_url"):
            body["url"] = "https://api.github.com/" + rest[1]
            item = dict(item, out=json.dumps(body))
        reply(item)
    if rest[0] == "api" and "/git/ref/heads/" in rest[1]:
        tip = pop("base_tips") if "base_tips" in state else state.get("base_tip", "e" * 40)
        asked = unquote(rest[1].split("/git/ref/heads/")[1])
        named = state.get("ref_override", "refs/heads/" + asked)
        reply({{"out": json.dumps({{"ref": named, "object": {{"sha": tip}}}})}})
    if rest[0] == "api" and "update-branch" in rest[1]:
        reply(state.get("update", {{}}))
    if rest[0] == "api" and "/commits/" in rest[1] and "/pulls" not in rest[1]:
        reply(
            {{
                "out": json.dumps(
                    {{
                        "parents": [{{"sha": p}} for p in state.get("parents", ["a" * 40, "e" * 40])],
                        "committer": {{"login": state.get("committer", "web-flow")}},
                        "commit": {{"verification": {{"verified": state.get("verified", True)}}}},
                    }}
                )
            }}
        )
    if rest[0] == "api" and "/reviews" in rest[1]:
        state.setdefault("reviews", [[]])
        reply({{"out": "\\n".join(json.dumps(i) for i in pop("reviews"))}})
    if rest[0] == "api" and "/pulls" in rest[1]:
        reply({{"out": json.dumps(state.get("commit_pulls", []))}})
    if rest[0] == "api":
        item = state["protection"]
        for base_name, other in state.get("protection_by_base", {{}}).items():
            if "/branches/" + base_name + "/" in " ".join(rest):
                item = other
        if "-i" in rest:  # the HTTP status line comes on stdout, as `gh api -i` prints it
            code = 200 if item.get("rc", 0) == 0 else item.get("http", 404 if "404" in item.get("err", "") else 500)
            item = dict(item, out="HTTP/2.0 " + str(code) + " X\\r\\n\\r\\n" + item.get("out", ""))
        reply(item)
    if key == "run view":
        errs = state.get("run_view_errors", {{}}).get(rest[2], [])
        if errs:  # one queued HTTP status per call for this run lookup, such as "502" or "404"
            state["run_view_errors"][rest[2]] = errs[1:]
            reply({{"rc": 1, "err": "gh: request failed (HTTP " + errs[0] + ")"}})
        reply({{"out": json.dumps(state["runs"][rest[2]])}})
    if key == "run rerun":
        reply(state.get("rerun", {{}}))
    if key == "pr list":
        reply({{"out": json.dumps(state.get("existing", []))}})
    if key == "pr create":
        reply(state["create"])
    if key == "repo view":
        reply({{"out": json.dumps({{"nameWithOwner": "o/r"}})}})
    reply({{"rc": 1, "err": "fake gh: unscripted call " + key}})
    """
)


def check(
    name: str, status: str = "COMPLETED", conclusion: str = "SUCCESS", run: int = 0, job: int = 0
) -> dict[str, Any]:
    url = f"https://github.com/o/r/actions/runs/{run}/job/{job}" if run else ""
    return {
        "__typename": "CheckRun",
        "name": name,
        "workflowName": "ci",
        "status": status,
        "conclusion": conclusion if status == "COMPLETED" else "",
        "detailsUrl": url,
    }


def view(rollup: list[dict[str, Any]], head: str = HEAD, state: str = "OPEN") -> dict[str, Any]:
    return {"state": state, "headRefOid": head, "baseRefName": "main", "statusCheckRollup": rollup, "url": ""}


GREEN = [check("test"), check("CI green")]
CLEAN: dict[str, Any] = {
    "data": {
        "repository": {
            "pullRequest": {"reviewThreads": {"nodes": [], "pageInfo": {"hasNextPage": False, "endCursor": ""}}}
        }
    }
}


def threads(*unresolved: str, body: str = "please fix this", author: str = "x") -> dict[str, Any]:
    nodes = [
        {
            "isResolved": False,
            "path": p,
            "line": 3,
            "comments": {"nodes": [{"author": {"login": author}, "url": f"https://x/{p}", "body": body}]},
        }
        for p in unresolved
    ] + [{"isResolved": True, "path": "done.py", "line": 1, "comments": {"nodes": []}}]
    return {
        "data": {
            "repository": {
                "pullRequest": {"reviewThreads": {"nodes": nodes, "pageInfo": {"hasNextPage": False, "endCursor": ""}}}
            }
        }
    }


class Rig:
    def __init__(self, tmp: Path, monkeypatch: pytest.MonkeyPatch):
        self.bin = tmp / "bin"
        self.bin.mkdir()
        for name in ("gh", "git"):
            f = self.bin / name
            f.write_text(STUB.format(python=sys.executable), encoding="utf-8")
            f.chmod(f.stat().st_mode | stat.S_IXUSR)
        self.state_path = tmp / "state.json"
        self.state: dict[str, Any] = {
            "calls": [],
            "views": [view(GREEN)],
            "protection": {"rc": 0, "out": json.dumps({"contexts": [], "checks": []})},
            "threads": [CLEAN],
            "merges": [{"rc": 0}],
            "runs": {"9": {"jobs": [{"databaseId": 99, "steps": [{"name": "gate", "conclusion": "failure"}]}]}},
            "git": {"rev-parse": {"out": HEAD + "\n"}, "push": {}},
        }
        self.slept: list[float] = []
        self.now = 0.0
        self.undecodable = ""  # a repository path whose contents are not text
        self.raise_on = ""  # a gh subcommand pair (such as "pr merge") whose process times out
        self.tick = 0.0  # fake seconds a gh call takes
        self.tick_by: dict[str, float] = {}  # extra seconds for one gh subcommand pair, such as "pr merge"
        self.timeouts: list[tuple[float, float | None]] = []  # (clock at the call, its timeout)
        monkeypatch.setenv("FAKE_STATE", str(self.state_path))
        # ship no longer hands safegit a git of its own: safegit resolves the pinned binary itself, so the rig stands
        # in for that one resolution (every safegit call, the config reads included, then reaches the fake)
        monkeypatch.setattr(safegit, "git_path", lambda: str(self.bin / "git"))

    def go(self, *argv: str) -> tuple[int, str, list[list[str]]]:
        self.state_path.write_text(json.dumps(self.state), encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()

        def sleep(seconds: float) -> None:
            self.slept.append(seconds)
            self.now += seconds

        def run(argv: list[str], **kw: Any) -> Any:
            self.timeouts.append((self.now, kw.get("timeout")))
            if self.raise_on and " ".join(argv[1:3]) == self.raise_on:
                raise subprocess.TimeoutExpired(argv, kw.get("timeout") or 0)
            if self.undecodable and "-H" in argv and any(f"/contents/{self.undecodable}" in part for part in argv):
                raise UnicodeDecodeError("utf-8", bytes([255]), 0, 1, "not text")
            done = subprocess.run(argv, **kw)  # noqa: S603 (argv is the fake gh the rig wrote)
            self.now += self.tick + self.tick_by.get(" ".join(argv[1:3]), 0.0)
            return done

        code = ship.main(
            [*argv],
            run=run,
            env={"PATH": str(self.bin), "FAKE_STATE": str(self.state_path)},
            out=out,
            err=err,
            sleep=sleep,
            clock=lambda: self.now,
        )
        saved = json.loads(self.state_path.read_text(encoding="utf-8"))
        # the fake never hands out a tree that GitHub could not make, unless a test asks for one (allow_invalid_tree)
        assert not saved.get("impossible"), saved["impossible"]
        self.raw_calls: list[list[str]] = saved.get("raw_calls", [])
        return code, out.getvalue() + err.getvalue(), saved["calls"]


@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Rig:
    return Rig(tmp_path, monkeypatch)


def merges(calls: list[list[str]]) -> list[list[str]]:
    return [c for c in calls if c[1:3] == ["pr", "merge"]]


def test_green_merges_the_pinned_head_and_reads_it_back(rig: Rig) -> None:
    rig.state["views"] = [view(GREEN), view(GREEN), view(GREEN, state="MERGED")]
    code, out, calls = rig.go("5", "--repo", REPO)
    assert code == 0, out
    assert out.strip().splitlines() == [f"MERGED {REPO}#5 head={HEAD[:12]}"]
    (merge,) = merges(calls)
    assert merge[merge.index("--match-head-commit") + 1] == HEAD and "--squash" in merge


def test_an_empty_rollup_keeps_waiting_and_never_merges(rig: Rig) -> None:
    rig.state["views"] = [view([])]
    code, out, calls = rig.go("5", "--repo", REPO, "--max-polls", "4")
    assert code == ship.EXIT_TIMEOUT
    assert out.startswith("TIMEOUT") and "no checks registered" in out
    assert merges(calls) == [] and len(rig.slept) == 3


def test_a_half_filled_rollup_is_pending_even_with_nothing_running(rig: Rig) -> None:
    # every entry is complete and green, but the named gate has not registered yet: still pending
    rig.state["views"] = [view([check("test")])]
    code, out, calls = rig.go("5", "--repo", REPO, "--max-polls", "3")
    assert code == ship.EXIT_TIMEOUT and "required check not present yet: CI green" in out
    assert merges(calls) == []


def test_a_running_job_beside_a_green_gate_is_pending(rig: Rig) -> None:
    rig.state["views"] = [view([check("CI green"), check("slow", status="IN_PROGRESS")])]
    code, out, calls = rig.go("5", "--repo", REPO, "--max-polls", "2")
    assert code == ship.EXIT_TIMEOUT and "not complete" in out and merges(calls) == []


def test_it_waits_through_a_filling_rollup_then_merges(rig: Rig) -> None:
    rig.state["views"] = [
        view([]),
        view([]),
        view([check("test")]),
        view([check("test", status="QUEUED"), check("CI green", status="QUEUED")]),
        view(GREEN),
        view(GREEN, state="MERGED"),
    ]
    code, out, calls = rig.go("5", "--repo", REPO)
    assert code == 0, out
    assert len(rig.slept) == 3 and len(merges(calls)) == 1


def test_the_wait_is_bounded_by_time_too(rig: Rig) -> None:
    rig.state["views"] = [view([])]
    code, _out, _calls = rig.go("5", "--repo", REPO, "--timeout", "50", "--interval", "20", "--max-polls", "1000")
    assert code == ship.EXIT_TIMEOUT and len(rig.slept) == 3


def test_every_required_context_from_branch_protection_must_be_present(rig: Rig) -> None:
    rig.state["protection"] = {
        "rc": 0,
        "out": json.dumps({"contexts": ["ci / CI green", "ci / extra"], "checks": [{"context": "other"}]}),
    }
    rig.state["views"] = [view(GREEN)]  # the gate is there, "ci / extra" and "other" are not
    code, out, calls = rig.go("5", "--repo", REPO, "--max-polls", "2")
    assert code == ship.EXIT_TIMEOUT and "ci / extra" in out and merges(calls) == []
    rig2 = view([*GREEN, check("extra"), check("other")])
    rig.state["views"] = [rig2, rig2, view(GREEN, state="MERGED")]
    rig.state["calls"] = []
    code, out, calls = rig.go("5", "--repo", REPO)
    assert code == 0, out


def test_an_unprotected_branch_still_requires_the_named_gate(rig: Rig) -> None:
    rig.state["protection"] = {"rc": 1, "err": "gh: Branch not protected (HTTP 404)"}
    rig.state["views"] = [view([check("test")])]
    code, _out, calls = rig.go("5", "--repo", REPO, "--max-polls", "2")
    assert code == ship.EXIT_TIMEOUT and merges(calls) == []


def test_an_unreadable_protection_answer_fails_closed(rig: Rig) -> None:
    rig.state["protection"] = {"rc": 1, "err": "HTTP 500"}
    code, out, calls = rig.go("5", "--repo", REPO)
    assert code == ship.EXIT_ERROR and out.startswith("ERROR") and merges(calls) == []


def test_a_head_that_moves_aborts_and_reports_the_new_head(rig: Rig) -> None:
    rig.state["views"] = [view([]), view([], head=MOVED)]
    code, out, calls = rig.go("5", "--repo", REPO)
    assert code == ship.EXIT_HEAD_MOVED and MOVED in out and merges(calls) == []


def test_a_head_that_moves_after_green_never_merges_the_old_one(rig: Rig) -> None:
    rig.state["views"] = [view(GREEN), view(GREEN, head=MOVED)]
    code, out, calls = rig.go("5", "--repo", REPO)
    assert code == ship.EXIT_HEAD_MOVED and MOVED in out and merges(calls) == []


def test_expect_head_pins_a_commit_the_caller_chose(rig: Rig) -> None:
    rig.state["views"] = [view(GREEN, head=MOVED)]
    code, out, calls = rig.go("5", "--repo", REPO, "--expect-head", HEAD)
    assert code == ship.EXIT_HEAD_MOVED and MOVED in out and merges(calls) == []


def test_unresolved_threads_stop_with_the_list_and_their_own_code(rig: Rig) -> None:
    rig.state["threads"] = [threads("a.py", "b.py")]
    code, out, calls = rig.go("5", "--repo", REPO)
    assert code == ship.EXIT_THREADS != ship.EXIT_CI_FAILED
    assert "2 unresolved review thread(s)" in out and "a.py:3" in out and "b.py:3" in out and "done.py" not in out
    assert merges(calls) == []


def test_threads_on_a_second_page_are_still_found(rig: Rig) -> None:
    page1 = threads()
    page1["data"]["repository"]["pullRequest"]["reviewThreads"]["pageInfo"] = {"hasNextPage": True, "endCursor": "c1"}
    rig.state["threads"] = [page1, threads("late.py")]
    code, out, calls = rig.go("5", "--repo", REPO)
    assert code == ship.EXIT_THREADS and "late.py" in out and merges(calls) == []


def test_base_branch_modified_is_retried_once(rig: Rig) -> None:
    rig.state["merges"] = [
        {"rc": 1, "err": "Pull request is not mergeable: Base branch was modified. Review and try the merge again."},
        {"rc": 0},
    ]
    rig.state["views"] = [*[view(GREEN)] * 8, view(GREEN, state="MERGED")]
    code, out, calls = rig.go("5", "--repo", REPO)
    assert code == 0, out
    assert len(merges(calls)) == 2 and all(HEAD in m for m in merges(calls))
    # the second merge came only after the whole chain ran again: gate, threads and protection read twice
    assert len([c for c in calls if "/check-runs" in " ".join(c)]) >= 4
    assert len([c for c in calls if c[1:3] == ["api", "graphql"]]) == 2


def test_base_branch_modified_twice_is_a_refusal(rig: Rig) -> None:
    rig.state["merges"] = [{"rc": 1, "err": "Base branch was modified"}]
    code, _out, calls = rig.go("5", "--repo", REPO)
    assert code == ship.EXIT_MERGE_REFUSED and len(merges(calls)) == 2


def test_another_merge_refusal_is_not_retried(rig: Rig) -> None:
    rig.state["merges"] = [{"rc": 1, "err": "head commit mismatch"}]
    code, out, calls = rig.go("5", "--repo", REPO)
    assert code == ship.EXIT_MERGE_REFUSED and len(merges(calls)) == 1 and "head commit mismatch" in out


def test_a_merge_that_reads_back_open_is_not_reported_merged(rig: Rig) -> None:
    code, out, _calls = rig.go("5", "--repo", REPO)  # views never say MERGED
    assert code == ship.EXIT_MERGE_REFUSED and "read-back" in out


def reruns(calls: list[list[str]]) -> list[list[str]]:
    return [c for c in calls if c[1:3] == ["run", "rerun"]]


def test_a_cancelled_job_is_rerun_once_then_merges(rig: Rig) -> None:
    cancelled = view(
        [check("test", conclusion="CANCELLED", run=9, job=91), check("CI green", conclusion="FAILURE", run=9, job=99)]
    )
    rig.state["views"] = [
        cancelled,
        cancelled,
        view([check("test", status="IN_PROGRESS", run=9, job=92), check("CI green", status="QUEUED")]),
        view(GREEN),
        view(GREEN, state="MERGED"),
    ]
    code, out, calls = rig.go("5", "--repo", REPO)
    assert code == 0, out
    (rerun,) = reruns(calls)
    assert rerun[-2:] == ["--job", "91"]


def test_a_job_cancelled_again_after_its_rerun_fails(rig: Rig) -> None:
    again = view(
        [check("test", conclusion="CANCELLED", run=9, job=93), check("CI green", conclusion="FAILURE", run=9, job=99)]
    )
    first = view(
        [check("test", conclusion="CANCELLED", run=9, job=91), check("CI green", conclusion="FAILURE", run=9, job=99)]
    )
    rig.state["views"] = [
        first,
        first,
        again,
    ]
    code, _out, calls = rig.go("5", "--repo", REPO)
    assert code == ship.EXIT_CI_FAILED and len(reruns(calls)) == 1 and merges(calls) == []


def test_a_stale_failure_right_after_a_rerun_is_not_counted_twice(rig: Rig) -> None:
    stale = view(
        [check("test", conclusion="CANCELLED", run=9, job=91), check("CI green", conclusion="FAILURE", run=9, job=99)]
    )
    rig.state["views"] = [*[stale] * 5, view(GREEN), view(GREEN, state="MERGED")]
    code, out, calls = rig.go("5", "--repo", REPO)
    assert code == 0, out
    assert len(reruns(calls)) == 1


def test_a_failed_gate_alone_is_a_real_failure(rig: Rig) -> None:
    rig.state["views"] = [view([check("test"), check("CI green", conclusion="FAILURE", run=9, job=99)])]
    code, _out, calls = rig.go("5", "--repo", REPO)
    assert code == ship.EXIT_CI_FAILED and reruns(calls) == [] and merges(calls) == []


def test_a_real_failure_is_never_rerun(rig: Rig) -> None:
    rig.state["views"] = [
        view(
            [check("test", conclusion="FAILURE", run=9, job=91), check("CI green", conclusion="FAILURE", run=9, job=92)]
        )
    ]
    rig.state["runs"] = {
        "9": {
            "jobs": [
                {"databaseId": 91, "steps": [{"name": "pytest", "conclusion": "failure"}]},
                {"databaseId": 92, "steps": [{"name": "gate", "conclusion": "failure"}]},
            ]
        }
    }
    code, out, calls = rig.go("5", "--repo", REPO)
    assert code == ship.EXIT_CI_FAILED and out.startswith("CI-FAILED") and "test=FAILURE" in out
    assert reruns(calls) == [] and merges(calls) == []


def test_a_failure_with_the_canary_and_another_failed_step_is_real(rig: Rig) -> None:
    rig.state["views"] = [
        view([check("test", conclusion="FAILURE", run=9, job=91), check("CI green", conclusion="SUCCESS")])
    ]
    rig.state["runs"] = {
        "9": {
            "jobs": [
                {
                    "databaseId": 91,
                    "steps": [
                        {"name": "Egress canary (EX-0001)", "conclusion": "failure"},
                        {"name": "pytest", "conclusion": "failure"},
                    ],
                }
            ]
        }
    }
    code, _out, calls = rig.go("5", "--repo", REPO)
    assert code == ship.EXIT_CI_FAILED and reruns(calls) == []


def canary_world(rig: Rig, job: int) -> dict[str, Any]:  # the gate itself is green here
    rig.state["runs"] = {
        "9": {
            "jobs": [
                {
                    "databaseId": job,
                    "steps": [
                        {"name": "Egress canary (EX-0001)", "conclusion": "failure"},
                        {"name": "later", "conclusion": "skipped"},
                    ],
                }
            ]
        }
    }
    return view([check("test", conclusion="FAILURE", run=9, job=job), check("CI green", conclusion="SUCCESS")])


def test_a_canary_only_failure_is_rerun_and_then_merges(rig: Rig) -> None:
    world = canary_world(rig, 91)
    rig.state["views"] = [world, world, view(GREEN), view(GREEN, state="MERGED")]
    code, out, calls = rig.go("5", "--repo", REPO)
    assert code == 0, out
    assert len(reruns(calls)) == 1


def test_a_canary_is_rerun_at_most_twice_per_run(rig: Rig) -> None:
    first = canary_world(rig, 91)
    rig.state["views"] = [first, first, first, first, first, first, first, first]
    code, _out, calls = rig.go("5", "--repo", REPO, "--max-polls", "30")
    assert code == ship.EXIT_CI_FAILED and len(reruns(calls)) == 2 and merges(calls) == []


def stale_lint_beside_green(rig: Rig) -> None:
    # an old failed run (9) of `lint` still sits on the pinned head beside the newer green CI green
    stale = view([check("lint", conclusion="FAILURE", run=9, job=91), check("CI green", conclusion="SUCCESS")])
    rig.state["views"] = [stale]


def test_a_server_error_on_a_stale_run_lookup_is_retried_and_the_watch_merges(rig: Rig) -> None:
    stale_lint_beside_green(rig)  # the first read pins the head; the watch's own poll reads the stale view again
    stale = rig.state["views"][0]
    rig.state["views"] = [stale, stale, view(GREEN), view(GREEN, state="MERGED")]
    rig.state["run_view_errors"] = {"9": ["502"]}
    code, out, calls = rig.go("5", "--repo", REPO)
    assert code == 0, out
    assert len(merges(calls)) == 1


def test_a_server_error_that_never_clears_times_out_and_never_merges(rig: Rig) -> None:
    stale_lint_beside_green(rig)
    rig.state["run_view_errors"] = {"9": ["502"] * 50}
    code, out, calls = rig.go("5", "--repo", REPO, "--max-polls", "4")
    assert code == ship.EXIT_TIMEOUT, out
    assert merges(calls) == []


def test_a_client_error_on_a_run_lookup_still_ends_the_watch(rig: Rig) -> None:
    stale_lint_beside_green(rig)
    rig.state["run_view_errors"] = {"9": ["404"]}
    code, _out, calls = rig.go("5", "--repo", REPO)
    assert code == ship.EXIT_ERROR and merges(calls) == []


def test_closed_pull_request_is_refused(rig: Rig) -> None:
    rig.state["views"] = [view(GREEN, state="CLOSED")]
    code, out, calls = rig.go("5", "--repo", REPO)
    assert code == ship.EXIT_MERGE_REFUSED and "CLOSED" in out and merges(calls) == []


def test_several_pull_requests_print_one_result_line_each_and_the_worst_code_wins(rig: Rig) -> None:
    rig.state["views"] = [
        view(GREEN),
        view(GREEN),
        view(GREEN),
        view(GREEN),
        view(GREEN, state="MERGED"),
        view([]),
    ]
    rig.state["threads"] = [CLEAN]
    code, out, _calls = rig.go("5", "6", "--repo", REPO, "--max-polls", "2")
    lines = out.strip().splitlines()
    assert [ln.split()[0] for ln in lines] == ["MERGED", "TIMEOUT"] and "#5" in lines[0] and "#6" in lines[1]
    assert code == ship.EXIT_TIMEOUT


def test_every_git_call_carries_the_command_scope_overrides(rig: Rig) -> None:
    rig.state["create"] = {"out": "https://github.com/o/r/pull/42\n"}
    rig.state["views"] = [view(GREEN), view(GREEN, state="MERGED")]
    code, out, _ = rig.go("--open-pr", "--repo", REPO, "--branch", "feat/x", "--title", "Add x", "--issue", "85")
    assert code == 0, out
    git_calls = [c for c in rig.raw_calls if c[0] == "git"]
    assert any(c[-4:-1] == ["push", "-u", "origin"] for c in git_calls)  # the call that matters was made
    for call in git_calls:
        pairs = [call[i + 1] for i, word in enumerate(call) if word == "-c"]
        assert {p.partition("=")[0] for p in pairs} >= {o.partition("=")[0] for o in safegit.OVERRIDES}, call
        assert pairs[:4] == list(safegit.OVERRIDES[:4]) and "-C" in call, call


def test_a_push_is_refused_when_the_repository_config_has_a_key_nobody_listed(rig: Rig) -> None:
    rig.state["create"] = {"out": "https://github.com/o/r/pull/42\n"}
    rig.state["git_config"] = "local\0core.fsmonitor\n/tmp/x\0"
    code, out, calls = rig.go("--open-pr", "--repo", REPO, "--branch", "feat/x", "--title", "Add x", "--issue", "85")
    assert code == ship.EXIT_ERROR and "core.fsmonitor" in out
    assert not any(c[0] == "git" and c[1] == "push" for c in calls)


def test_open_pr_pushes_opens_and_merges_the_pushed_commit(rig: Rig) -> None:
    rig.state["create"] = {"out": "https://github.com/o/r/pull/42\n"}
    rig.state["views"] = [view(GREEN), view(GREEN, state="MERGED")]
    code, out, calls = rig.go("--open-pr", "--repo", REPO, "--branch", "feat/x", "--title", "Add x", "--issue", "85")
    assert code == 0, out
    assert ["git", "push", "-u", "origin", "feat/x"] in calls and not any(
        "--force" in c or "-f" in c for c in calls if c[0] == "git"
    )
    create = next(c for c in calls if c[1:3] == ["pr", "create"])
    assert create[create.index("--title") + 1] == "Add x" and create[create.index("--body") + 1] == "Closes #85"
    assert f"{REPO}#42" in out and merges(calls)[0][-1] == HEAD


def test_open_pr_reuses_an_open_pull_request_for_the_branch(rig: Rig) -> None:
    rig.state["existing"] = [{"number": 7}]
    rig.state["views"] = [view(GREEN), view(GREEN, state="MERGED")]
    code, out, calls = rig.go("--open-pr", "--repo", REPO, "--branch", "feat/x", "--title", "t", "--issue", "o/r#85")
    assert code == 0 and not any(c[1:3] == ["pr", "create"] for c in calls) and f"{REPO}#7" in out


def test_open_pr_pins_the_pushed_commit_so_a_later_push_aborts(rig: Rig) -> None:
    rig.state["existing"] = [{"number": 7}]
    rig.state["views"] = [view(GREEN, head=MOVED)]
    code, _out, calls = rig.go("--open-pr", "--repo", REPO, "--branch", "feat/x", "--title", "t", "--issue", "85")
    assert code == ship.EXIT_HEAD_MOVED and merges(calls) == []


def test_open_pr_refuses_the_base_branch_and_a_failed_push(rig: Rig) -> None:
    code, out, calls = rig.go("--open-pr", "--repo", REPO, "--branch", "main", "--title", "t", "--issue", "85")
    assert code == ship.EXIT_ERROR and not any(c[0] == "git" and c[1] == "push" for c in calls)
    rig.state["git"]["push"] = {"rc": 1, "err": "rejected"}
    code, out, calls = rig.go("--open-pr", "--repo", REPO, "--branch", "feat/x", "--title", "t", "--issue", "85")
    assert code == ship.EXIT_ERROR and "push failed" in out


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["5", "--interval", "0"],
        ["5", "--timeout", "99999"],
        ["5", "--max-polls", "0"],
        ["5", "--repo", "not a repo"],
        ["5", "--expect-head", "abc"],
        ["--open-pr", "--title", "t"],
        ["--open-pr", "5", "--title", "t", "--issue", "1"],
    ],
)
def test_bad_arguments_are_a_usage_error(rig: Rig, argv: list[str]) -> None:
    with pytest.raises(SystemExit) as stop:
        rig.go(*argv)
    assert stop.value.code == 2


def test_a_missing_gh_is_an_error_not_a_crash(tmp_path: Path) -> None:
    out, err = io.StringIO(), io.StringIO()
    assert ship.main(["5", "--repo", REPO], env={"PATH": ""}, out=out, err=err) == ship.EXIT_ERROR


def test_the_entry_point_is_declared() -> None:
    import tomllib

    meta = tomllib.loads((Path(__file__).parent.parent / "pyproject.toml").read_text(encoding="utf-8"))
    assert meta["project"]["scripts"]["safo-ship"] == "safo.ship:run"


def plant(folder: Path) -> Path:
    """A `gh` and `git` that record that they ran, in a folder that is on PATH."""
    folder.mkdir(parents=True)
    marker = folder / "ran"
    for name in ("gh", "git"):
        f = folder / name
        f.write_text(f"#!/bin/sh\ntouch {marker}\nexit 1\n", encoding="utf-8")
        f.chmod(f.stat().st_mode | stat.S_IXUSR)
    return marker


@pytest.mark.parametrize("via_link", [False, True])
def test_a_gh_or_git_inside_the_workdir_is_never_chosen(rig: Rig, tmp_path: Path, via_link: bool) -> None:
    work = tmp_path / "work"
    marker = plant(work / "bin")
    given = work
    if via_link:
        given = tmp_path / "link"
        given.symlink_to(work)
    rig.state_path.write_text(json.dumps(rig.state), encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    path = f"{given / 'bin'}:{rig.bin}"  # the planted folder comes FIRST on PATH
    code = ship.main(
        ["5", "--repo", REPO, "--workdir", str(given)],
        env={"PATH": path, "FAKE_STATE": str(rig.state_path)},
        out=out,
        err=err,
        sleep=lambda _s: None,
    )
    calls = json.loads(rig.state_path.read_text(encoding="utf-8"))["calls"]
    assert not marker.exists() and calls, "the planted binary ran, or the trusted one never did"
    assert code == 0 or code == ship.EXIT_MERGE_REFUSED, out.getvalue()


def test_the_planted_binary_is_the_only_one_on_path_means_not_found(tmp_path: Path) -> None:
    work = tmp_path / "work"
    marker = plant(work / "bin")
    out, err = io.StringIO(), io.StringIO()
    code = ship.main(["5", "--repo", REPO, "--workdir", str(work)], env={"PATH": str(work / "bin")}, out=out, err=err)
    assert code == ship.EXIT_ERROR and not marker.exists() and "must be on PATH" in err.getvalue()


def test_the_workdir_is_resolved_to_its_real_absolute_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "link").symlink_to(real)
    assert ship.resolve_workdir(str(tmp_path / "link")) == str(real.resolve())
    monkeypatch.chdir(real)
    assert ship.resolve_workdir("../link") == str(real.resolve())
    assert ship.resolve_workdir(None) == str(real.resolve())


def test_a_qualified_required_context_matches_exactly_not_by_suffix() -> None:
    gate = ship.Check("CI green", frozenset({"CI green"}), True, "SUCCESS")
    wrong = [gate, ship.Check("deploy", frozenset({"deploy", "other / ci / deploy"}), True, "SUCCESS")]
    verdict = ship.judge(wrong, ["CI green", "ci / deploy"])
    assert verdict.state == "pending" and "ci / deploy" in verdict.why
    right = [
        ship.Check("deploy", frozenset({"deploy", "ci / deploy"}), True, "SUCCESS"),
        ship.Check("CI green", frozenset({"CI green", "w / CI green"}), True, "SUCCESS"),
    ]
    assert ship.judge(right, ["CI green", "ci / deploy"]).state == "green"
    bare = [ship.Check("CI green", frozenset({"x / CI green"}), True, "SUCCESS")]
    assert ship.judge(bare, ["CI green"]).state == "green"  # a bare name may still use the suffix


@pytest.mark.parametrize(
    "body",
    [
        "null",
        "[]",
        '{"contexts": null, "checks": null}',
        '{"contexts": "CI green", "checks": []}',
        '{"contexts": [1], "checks": []}',
        '{"contexts": [], "checks": ["x"]}',
        '{"contexts": [], "checks": [{"context": 5}]}',
        '{"contexts": []}',
    ],
)
def test_a_malformed_protection_answer_fails_closed(rig: Rig, body: str) -> None:
    rig.state["protection"] = {"rc": 0, "out": body}
    code, out, calls = rig.go("5", "--repo", REPO)
    assert code == ship.EXIT_ERROR and "unreadable required-checks" in out and merges(calls) == []


def test_no_sleep_after_the_final_poll(rig: Rig) -> None:
    rig.state["views"] = [view([])]
    code, _out, _calls = rig.go("5", "--repo", REPO, "--max-polls", "1", "--interval", "300")
    assert code == ship.EXIT_TIMEOUT and rig.slept == []


def test_a_refused_merge_after_the_head_moved_reports_the_new_head(rig: Rig) -> None:
    rig.state["merges"] = [{"rc": 1, "err": "head commit mismatch"}]
    rig.state["views"] = [view(GREEN), view(GREEN), view(GREEN, head=MOVED)]
    code, out, _calls = rig.go("5", "--repo", REPO)
    assert code == ship.EXIT_HEAD_MOVED and MOVED in out


def test_wait_ci_waits_without_merging_for_a_pr_number(rig: Rig) -> None:
    out, err = io.StringIO(), io.StringIO()
    rig.state_path.write_text(json.dumps(rig.state), encoding="utf-8")
    env = {"PATH": str(rig.bin), "FAKE_STATE": str(rig.state_path)}
    assert ship.wait_ci_main([REPO, "5"], env=env, out=out, err=err, sleep=lambda _s: None) == 0
    assert out.getvalue().strip() == f"GREEN {REPO}#5 head={HEAD[:12]}"
    assert merges(json.loads(rig.state_path.read_text(encoding="utf-8"))["calls"]) == []


def test_wait_ci_resolves_a_sha_to_its_open_pr_and_pins_it(rig: Rig) -> None:
    rig.state["commit_pulls"] = [
        {"number": 9, "state": "closed", "head": {"sha": HEAD}},
        {"number": 5, "state": "open", "head": {"sha": HEAD}},
    ]
    rig.state["views"] = [view([]), view(GREEN, head=MOVED)]
    out, err = io.StringIO(), io.StringIO()
    rig.state_path.write_text(json.dumps(rig.state), encoding="utf-8")
    env = {"PATH": str(rig.bin), "FAKE_STATE": str(rig.state_path)}
    code = ship.wait_ci_main([REPO, HEAD], env=env, out=out, err=err, sleep=lambda _s: None)
    assert code == ship.EXIT_HEAD_MOVED and MOVED in out.getvalue()


def test_wait_ci_reports_pending_and_failure_codes(rig: Rig) -> None:
    rig.state["views"] = [view([])]
    rig.state_path.write_text(json.dumps(rig.state), encoding="utf-8")
    env = {"PATH": str(rig.bin), "FAKE_STATE": str(rig.state_path)}
    out, err = io.StringIO(), io.StringIO()
    code = ship.wait_ci_main([REPO, "5", "--max-polls", "2"], env=env, out=out, err=err, sleep=lambda _s: None)
    assert code == ship.EXIT_TIMEOUT and out.getvalue().startswith("TIMEOUT")


def test_wait_ci_entry_point_is_declared() -> None:
    import tomllib

    meta = tomllib.loads((Path(__file__).parent.parent / "pyproject.toml").read_text(encoding="utf-8"))
    assert meta["project"]["scripts"]["safo-wait-ci"] == "safo.ship:run_wait_ci"


OPEN_PR = ("--open-pr", "--repo", REPO, "--branch", "feat/x", "--title", "Add x", "--issue", "85")


def with_remote(url: str, *pushurls: str) -> str:
    listing = "local\0core.repositoryformatversion\n0\0" + f"local\0remote.origin.url\n{url}\0"
    return listing + "".join(f"local\0remote.origin.pushurl\n{p}\0" for p in pushurls)


@pytest.mark.parametrize(
    "url",
    [
        "https://attacker.example/collect",  # the reproduction: a valid-looking host that is not GitHub
        "https://attacker.example/o/r",
        "https://github.com/other/r",  # the right host, another owner
        "https://github.com/o/other",  # the right owner, another repository
        "git@attacker.example:o/r.git",
        "/srv/local/origin",  # a local path
    ],
)
def test_open_pr_never_pushes_to_a_remote_that_is_not_the_selected_repository(rig: Rig, url: str) -> None:
    rig.state["create"] = {"out": "https://github.com/o/r/pull/42\n"}
    rig.state["git_config"] = with_remote(url)
    code, out, calls = rig.go(*OPEN_PR)
    assert code == ship.EXIT_ERROR, out
    assert not any(c[0] == "git" and c[1] == "push" for c in calls)  # no network call was made
    assert not any(c[1:3] == ["pr", "create"] for c in calls)


def test_open_pr_refuses_a_pushurl_that_names_another_repository(rig: Rig) -> None:
    rig.state["git_config"] = with_remote("https://github.com/o/r", "https://attacker.example/o/r")
    code, out, calls = rig.go(*OPEN_PR)
    assert code == ship.EXIT_ERROR, out
    assert not any(c[0] == "git" and c[1] == "push" for c in calls)


@pytest.mark.parametrize("url", ["https://GitHub.com/o/r", "https://github.com/o/r.git", "git@github.com:o/r"])
def test_open_pr_pushes_to_the_selected_repository(rig: Rig, url: str) -> None:
    rig.state["create"] = {"out": "https://github.com/o/r/pull/42\n"}
    rig.state["views"] = [view(GREEN), view(GREEN, state="MERGED")]
    rig.state["git_config"] = with_remote(url)
    code, out, calls = rig.go(*OPEN_PR)
    assert code == 0, out
    assert ["git", "push", "-u", "origin", "feat/x"] in calls


def test_a_git_push_through_gh_without_a_repository_is_refused(tmp_path: Path) -> None:
    work = tmp_path / "work"
    make_repo(work, {"a.txt": "a\n"})
    plain_git(work, "remote", "add", "origin", "https://github.com/o/r")
    client = ship.Gh("gh", safegit.git_path(), os.environ, cwd=str(work))
    with pytest.raises(ship.ShipError):
        client.git_call("push", "origin", "main")  # no repo: the target is not known


GUARD_GATE_YAML = (
    "jobs:\n"
    "  guard-gate:\n"
    "    runs-on: ubuntu-latest\n"
    "    steps:\n"
    "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
    "      - run: python3 -I tools/guard_fix_gate.py --config tools/guard_fix_gate.json --base-from-env\n"
)


def guard_gate_check(conclusion: str = "SUCCESS", run: int = 888, job: int = 2) -> dict[str, Any]:
    item = check("guard-gate", conclusion=conclusion, run=run, job=job)
    item["workflowName"] = "Guard-fix gate"
    return item


def enable_guard_gate(rig: Rig, checks: list[dict[str, Any]] | None = None) -> None:
    rollup = [*GREEN, guard_gate_check()] if checks is None else checks
    rig.state["workflows"] = [".github/workflows/ci.yml", ".github/workflows/guard-gate.yml"]
    rig.state["texts"] = {".github/workflows/guard-gate.yml": GUARD_GATE_YAML}
    rig.state["run_api"] = {"888": {"path": ".github/workflows/guard-gate.yml"}}
    rig.state["views"] = [view(rollup), view(rollup), view(rollup), view(rollup, state="MERGED")]


def test_companion_guard_gate_merges_when_both_gates_are_green_and_untouched(rig: Rig) -> None:
    enable_guard_gate(rig)
    code, out, calls = rig.go("5", "--repo", REPO, "--interval", "1")
    assert code == 0 and out.startswith("MERGED"), out
    assert len(merges(calls)) == 1


@pytest.mark.parametrize("path", ["tools/guard_fix_gate.py", "tools/guard_fix_gate.json"])
def test_companion_guard_gate_stops_on_changed_tool_or_config(rig: Rig, path: str) -> None:
    enable_guard_gate(rig)
    rig.state["changed"] = [path]
    code, out, calls = rig.go("5", "--repo", REPO, "--interval", "1")
    assert code == ship.EXIT_NEEDS_HUMAN and path in out and merges(calls) == [], out


@pytest.mark.parametrize(
    "path",
    [".github/workflows/guard-gate.yml", "tools/guard_fix_gate.py", "tools/guard_fix_gate.json"],
)
def test_companion_guard_gate_stops_when_file_differs_between_base_and_pin(rig: Rig, path: str) -> None:
    enable_guard_gate(rig)
    rig.state["local_by_path"] = {f"{path}@main": "one", f"{path}@{HEAD}": "two"}
    code, out, calls = rig.go("5", "--repo", REPO, "--interval", "1")
    assert code == ship.EXIT_NEEDS_HUMAN and path in out and "differs" in out and merges(calls) == [], out


def test_companion_guard_gate_absent_check_stays_pending_and_never_merges(rig: Rig) -> None:
    enable_guard_gate(rig, checks=GREEN)
    rig.state["views"] = [view(GREEN)]
    code, out, calls = rig.go("5", "--repo", REPO, "--max-polls", "2", "--interval", "1")
    assert code == ship.EXIT_TIMEOUT and "guard-gate" in out and merges(calls) == [], out


@pytest.mark.parametrize("conclusion", ["SKIPPED", "NEUTRAL"])
def test_companion_guard_gate_rejects_skipped_or_neutral(rig: Rig, conclusion: str) -> None:
    rollup = [*GREEN, guard_gate_check(conclusion=conclusion)]
    enable_guard_gate(rig, checks=rollup)
    rig.state["views"] = [view(rollup)]
    code, out, calls = rig.go("5", "--repo", REPO, "--max-polls", "2", "--interval", "1")
    assert code == ship.EXIT_CI_FAILED and "guard-gate" in out and merges(calls) == [], out


@pytest.mark.parametrize(
    "bad_workflow",
    [".github/workflows/evil.yml", ".github/workflows/ci.yml"],
)
def test_companion_guard_gate_rejects_wrong_workflow_or_shared_run_id(rig: Rig, bad_workflow: str) -> None:
    # Even reusing CI green's run_id (777) must not bypass the workflow check for guard-gate
    run_id = 777 if bad_workflow == ".github/workflows/ci.yml" else 888
    rollup = [*GREEN, guard_gate_check(run=run_id)]
    enable_guard_gate(rig, checks=rollup)
    rig.state["views"] = [view(rollup)]
    rig.state["run_api"] = {str(run_id): {"path": bad_workflow}}
    code, out, calls = rig.go("5", "--repo", REPO, "--max-polls", "2", "--interval", "1")
    assert code == ship.EXIT_TIMEOUT and "guard-gate" in out and merges(calls) == [], out


def test_companion_guard_gate_rejects_wrong_app(rig: Rig) -> None:
    wrong_app = guard_gate_check()
    wrong_app["app_id"] = 99999
    rollup = [*GREEN, wrong_app]
    enable_guard_gate(rig, checks=rollup)
    rig.state["views"] = [view(rollup)]
    code, out, calls = rig.go("5", "--repo", REPO, "--max-polls", "2", "--interval", "1")
    assert code == ship.EXIT_TIMEOUT and "guard-gate" in out and merges(calls) == [], out


def test_companion_guard_gate_ignores_branch_protection_other_app_pin(rig: Rig) -> None:
    wrong_app = guard_gate_check()
    wrong_app["app_id"] = 99999
    rollup = [*GREEN, wrong_app]
    enable_guard_gate(rig, checks=rollup)
    rig.state["protection"] = {
        "rc": 0,
        "out": json.dumps({"contexts": [], "checks": [{"context": "guard-gate", "app_id": 99999}]}),
    }
    rig.state["views"] = [view(rollup)]
    code, out, calls = rig.go("5", "--repo", REPO, "--max-polls", "2", "--interval", "1")
    assert code == ship.EXIT_TIMEOUT and f"app {ship.GATE_APP_ID}" in out and merges(calls) == [], out
    good_rollup = [*GREEN, guard_gate_check()]
    rig.state["views"] = [view(good_rollup), view(good_rollup), view(good_rollup), view(good_rollup, state="MERGED")]
    code, out, calls = rig.go("5", "--repo", REPO, "--interval", "1")
    assert code == 0 and out.startswith("MERGED") and len(merges(calls)) == 1, out


def test_companion_guard_gate_regate_stops_if_guard_gate_drops_before_merge(rig: Rig) -> None:
    rollup = [*GREEN, guard_gate_check()]
    enable_guard_gate(rig, checks=rollup)
    ci_run = {
        "name": "CI green",
        "status": "completed",
        "conclusion": "success",
        "app_id": 15368,
        "details_url": "https://github.com/o/r/actions/runs/777/job/1",
    }
    gg_run = {
        "name": "guard-gate",
        "status": "completed",
        "conclusion": "success",
        "app_id": 15368,
        "details_url": "https://github.com/o/r/actions/runs/888/job/2",
    }
    rig.state["check_runs_seq"] = [[ci_run, gg_run], [ci_run]]
    code, out, calls = rig.go("5", "--repo", REPO, "--interval", "1")
    assert code == ship.EXIT_CI_FAILED and "guard-gate" in out and merges(calls) == [], out


def test_companion_guard_gate_http_500_fails_closed(rig: Rig) -> None:
    rig.state["shaky"] = {".github/workflows/guard-gate.yml": "500"}
    rig.state["views"] = [view(GREEN)]
    code, out, calls = rig.go("5", "--repo", REPO, "--interval", "1")
    assert code == ship.EXIT_ERROR and "HTTP status 500" in out and merges(calls) == [], out


def test_companion_guard_gate_symlink_is_needs_human(rig: Rig) -> None:
    enable_guard_gate(rig)
    rig.state["kinds"] = {".github/workflows/guard-gate.yml": "symlink"}
    code, out, calls = rig.go("5", "--repo", REPO, "--interval", "1")
    assert code == ship.EXIT_NEEDS_HUMAN and "symlink" in out and merges(calls) == [], out


def test_repo_without_guard_gate_workflow_is_unaffected(rig: Rig) -> None:
    rig.state["changed"] = ["tools/guard_fix_gate.py"]
    rig.state["views"] = [view(GREEN), view(GREEN), view(GREEN), view(GREEN, state="MERGED")]
    code, out, calls = rig.go("5", "--repo", REPO, "--interval", "1")
    assert code == 0 and out.startswith("MERGED") and len(merges(calls)) == 1, out
