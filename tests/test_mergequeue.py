# SPDX-License-Identifier: Apache-2.0
"""Tests for `safo merge-queue` (Gap 26, #1304). Fake `gh` only; nothing reaches GitHub."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

from agentsdata import agents_dict
from meterdata import NOW
from safo import mergequeue, review_gate, trust
from safo.context import LocalContext
from safo.errors import ConfigError
from safo.modes import hooks, load_all
from safo.modes import merge_queue as mq_mode

REPO = "own/dev"
PUB_REPO = "own/pub"
BASE_SHA = "0" * 40
BASE_TREE = "9" * 40
HEAD1 = "a" * 40
HEAD2 = "b" * 40
HEAD3 = "c" * 40
NEW_HEAD = "d" * 40
TREE1 = "1" * 40
TREE2 = "2" * 40
TREE_NEW = "3" * 40
MERGE1 = "e" * 40
MERGE2 = "f" * 40
ACTIONS_APP = 15368
TOKEN = "-".join(["leakcheck"] * 4)


def run_item(
    head: str = HEAD1,
    name: str = "CI green",
    status: str = "completed",
    conclusion: str | None = "success",
    app: int | None = ACTIONS_APP,
) -> dict[str, Any]:
    return {
        "name": name,
        "status": status,
        "conclusion": conclusion,
        "head_sha": head,
        "app": None if app is None else {"id": app},
    }


def thread_node(resolved: bool, *, outdated: bool = False) -> dict[str, Any]:
    return {
        "id": "PRRT_1",
        "isResolved": resolved,
        "isOutdated": outdated,
        "path": "src/a.py",
        "line": 10,
        "comments": {"nodes": [{"databaseId": 1, "author": {"login": "rev"}, "body": "fix"}]},
    }


def make_pr(
    number: int,
    head: str,
    *,
    repo: str = REPO,
    private: bool = True,
    state: str = "open",
    merged: bool = False,
    draft: bool = False,
    mergeable: bool | None = True,
    mergeable_state: str = "clean",
    merge_commit_sha: str | None = None,
    base_ref: str = "main",
    created_at: str = "2026-12-28T01:00:00Z",
    changed_files: int = 1,
) -> dict[str, Any]:
    return {
        "number": number,
        "title": f"PR {number}",
        "state": state,
        "merged": merged,
        "draft": draft,
        "created_at": created_at,
        "changed_files": changed_files,
        "head": {"sha": head, "ref": f"feat/{number}", "repo": {"full_name": repo}},
        "base": {
            "ref": base_ref,
            "sha": BASE_SHA,
            "repo": {"full_name": repo, "default_branch": "main", "private": private},
        },
        "mergeable": mergeable,
        "mergeable_state": mergeable_state,
        "merge_commit_sha": merge_commit_sha,
    }


def write_valid_receipt(home: Path, head_sha: str, tree_hash: str, *, run_id: str = "run-1") -> Path:
    """Create a real valid Daybreak report, security ledger entry, and checksummed receipt under `home`."""
    state_dir = home / ".local" / "state" / "safo"
    receipts_dir = state_dir / "review-receipts"
    reports_dir = state_dir / "reports"
    for d in (home, home / ".local", home / ".local" / "state", state_dir, receipts_dir, reports_dir):
        d.mkdir(parents=True, exist_ok=True)
        d.chmod(0o700)

    report_text = (
        f"Reviewed-Commit: {head_sha}\n"
        "| Severity | Status | Summary |\n"
        "| --- | --- | --- |\n"
        "| None | - | No findings |\n"
        "COVERED: F1 S1 O1 L1 P1 B1 E1 K1 T1 D1 G1 X1\n"
        "NOT COVERED: none\n"
        "Stop rule: S1\n"
    )
    report_path = reports_dir / f"{run_id}.md"
    report_path.write_text(report_text, encoding="utf-8")
    report_path.chmod(0o600)

    ledger_path = state_dir / "codex-runs.jsonl"
    entry = {
        "run_id": run_id,
        "status": "finished",
        "class": "security",
        "exit": 0,
        "out": str(report_path),
        "reviewed_commit": head_sha,
    }
    with ledger_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")
    ledger_path.chmod(0o600)

    receipt: dict[str, Any] = {
        "head_sha": head_sha,
        "tree_hash": tree_hash,
        "changed_files": ["src/a.py"],
        "docs_only": False,
        "base_ref": "origin/main",
        "base_sha": "0" * 40,
        "stop_rule": "S1",
        "open_findings": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0},
        "not_covered": "",
        "ledger_run_id": run_id,
        "ledger_out": str(report_path),
        "report_sha256": hashlib.sha256(report_text.encode("utf-8")).hexdigest(),
        "recorded_at": NOW.isoformat(),
    }
    receipt["receipt_sha256"] = review_gate._checksum(receipt)
    receipt_path = receipts_dir / f"{tree_hash}.json"
    receipt_path.write_text(json.dumps(receipt, sort_keys=True), encoding="utf-8")
    receipt_path.chmod(0o600)
    return receipt_path


class FakeGitHub:
    def __init__(self, repo: str = REPO) -> None:
        self.repo = repo
        self.prs: dict[int, list[dict[str, Any]]] = {}
        self.runs: dict[str, list[list[dict[str, Any]]]] = {}
        self.trees: dict[str, str] = {BASE_SHA: BASE_TREE}
        self.git_trees: dict[str, dict[str, Any]] = {}
        self.compare_files: dict[tuple[str, str], dict[str, Any]] = {}
        self.threads: dict[int, list[list[dict[str, Any]]]] = {}
        self.thread_read_counts: dict[int, int] = {}
        self.merge_commits: dict[int, str] = {}
        self.update_target: dict[int, dict[str, Any]] = {}
        self.update_rc: int = 0
        self.calls: list[list[str]] = []
        self.envs: list[dict[str, str]] = []
        self.pr_read_counts: dict[int, int] = {}
        self.run_read_counts: dict[str, int] = {}
        self.list_prs: list[dict[str, Any]] = []

    def set_pr(
        self,
        number: int,
        pr_dict: dict[str, Any],
        *,
        tree_hash: str = TREE1,
        runs: list[list[dict[str, Any]]] | None = None,
        files: list[dict[str, Any]] | None = None,
        threads: list[dict[str, Any]] | None = None,
        thread_seq: list[list[dict[str, Any]]] | None = None,
        merge_commit: str = MERGE1,
    ) -> None:
        self.prs[number] = [pr_dict]
        head = pr_dict["head"]["sha"]
        base_sha = pr_dict["base"]["sha"]
        self.trees[head] = tree_hash
        self.runs[head] = runs if runs is not None else [[run_item(head=head)]]
        file_list = files if files is not None else [{"filename": "src/a.py", "status": "modified"}]
        self.compare_files[(base_sha, head)] = {
            "total_commits": 1,
            "merge_base_commit": {"sha": base_sha},
            "files": file_list,
        }
        if thread_seq is not None:
            self.threads[number] = thread_seq
        else:
            self.threads[number] = [threads if threads is not None else [thread_node(True)]]
        self.merge_commits[number] = merge_commit

    def __call__(self, argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        args = argv[1:]
        self.calls.append(args)
        self.envs.append(dict(kw.get("env") or {}))
        if args[:2] == ["pr", "update-branch"]:
            num = int(args[2])
            if self.update_rc != 0:
                return self.done(self.update_rc, "")
            if num in self.update_target:
                self.prs[num] = [self.update_target[num]]
                self.pr_read_counts[num] = 0
            return self.done(0, "")
        if args[:2] == ["pr", "merge"]:
            num = int(args[2])
            cur = dict(self.prs[num][-1])
            cur.update(state="closed", merged=True, merge_commit_sha=self.merge_commits.get(num, MERGE1))
            self.prs[num] = [cur]
            self.pr_read_counts[num] = 0
            return self.done(0, "")
        if args[:1] != ["api"] or len(args) < 2:
            return self.done(1, "")
        path = args[1]
        if path == "graphql":
            num_arg = next(a for a in args if a.startswith("number="))
            num = int(num_arg.split("=", 1)[1])
            thread_pages = self.threads.get(num, [[]])
            idx = self.thread_read_counts.get(num, 0)
            self.thread_read_counts[num] = idx + 1
            nodes = thread_pages[min(idx, len(thread_pages) - 1)]
            block = {
                "nodes": nodes,
                "pageInfo": {"hasNextPage": False, "endCursor": ""},
            }
            return self.done(0, json.dumps({"data": {"repository": {"pullRequest": {"reviewThreads": block}}}}))
        if path.startswith(f"repos/{self.repo}/pulls?"):
            return self.done(0, json.dumps(self.list_prs))
        if f"repos/{self.repo}/compare/" in path:
            spec = path.split("/compare/", 1)[1].split("?", 1)[0]
            base_sha, _, head_sha = spec.partition("...")
            payload = self.compare_files.get((base_sha, head_sha))
            if payload is None:
                return self.done(1, "")
            return self.done(0, json.dumps(payload))
        if f"repos/{self.repo}/pulls/" in path:
            num = int(path.split("/pulls/", 1)[1].split("?", 1)[0])
            seq = self.prs.get(num)
            if not seq:
                return self.done(1, "")
            idx = self.pr_read_counts.get(num, 0)
            self.pr_read_counts[num] = idx + 1
            return self.done(0, json.dumps(seq[min(idx, len(seq) - 1)]))
        if "/check-runs" in path:
            sha = path.split("/commits/", 1)[1].split("/", 1)[0]
            runs_seq = self.runs.get(sha, [[]])
            idx = self.run_read_counts.get(sha, 0)
            self.run_read_counts[sha] = idx + 1
            items = runs_seq[min(idx, len(runs_seq) - 1)]
            return self.done(0, json.dumps({"total_count": len(items), "check_runs": items}))
        if f"repos/{self.repo}/commits/" in path:
            sha = path.split("/commits/", 1)[1]
            tree = self.trees.get(sha)
            if not tree:
                return self.done(1, "")
            return self.done(0, json.dumps({"sha": sha, "commit": {"tree": {"sha": tree}}}))
        if f"repos/{self.repo}/git/trees/" in path:
            tree = path.split("/git/trees/", 1)[1].split("?", 1)[0]
            payload = self.git_trees.get(tree)
            if payload is None:
                return self.done(1, "")
            return self.done(0, json.dumps(payload))
        return self.done(1, "")

    @staticmethod
    def done(code: int, out: str) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess([], code, out, "")

    def merge_calls(self) -> list[list[str]]:
        return [c for c in self.calls if c[:2] == ["pr", "merge"]]

    def update_calls(self) -> list[list[str]]:
        return [c for c in self.calls if c[:2] == ["pr", "update-branch"]]


class Clock:
    def __init__(self) -> None:
        self.now = 0.0
        self.slept: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        assert len(self.slept) < 500, "wait loop is not bounded"
        self.now += seconds


ACCOUNT: dict[str, Path] = {}


@pytest.fixture(autouse=True)
def _account_home(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mq_mode, "account_home", lambda: ACCOUNT["home"])
    monkeypatch.setattr(trust, "trusted_executable", lambda name: "/fake/gh")


def write_policy(config_dir: Path, repos: dict[str, Any]) -> None:
    data = agents_dict()
    data["repos"] = repos
    path = config_dir / "agents.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    path.chmod(0o600)
    lessons = config_dir / "docs" / "lessons.md"
    lessons.parent.mkdir(exist_ok=True)
    lessons.write_bytes((Path(__file__).parent.parent / "docs" / "lessons.md").read_bytes())


class Rig:
    def __init__(self, tmp: Path, repo: str = REPO, repos: dict[str, Any] | None = None) -> None:
        self.tmp = tmp
        self.repo = repo
        self.home = tmp / "acct"
        self.config = self.home / ".config" / "safo"
        self.config.mkdir(parents=True)
        for d in (self.home, self.home / ".config", self.config):
            d.chmod(0o700)
        ACCOUNT["home"] = self.home
        policy_repos = (
            {
                REPO: {"stage": "development", "gate_app_id": ACTIONS_APP, "data_class": "private"},
                PUB_REPO: {"stage": "production", "gate_app_id": ACTIONS_APP, "data_class": "public"},
            }
            if repos is None
            else repos
        )
        write_policy(self.config, policy_repos)
        self.gh = FakeGitHub(repo)
        self.clock = Clock()
        self.env: dict[str, str] = {"HOME": str(self.home), "PATH": "", "SAFO_TOKEN": TOKEN}
        self.err = io.StringIO()

    def go(self, *extra: str, repo: str | None = None) -> tuple[int, str]:
        out = io.StringIO()
        ctx = LocalContext(out, self.env, NOW, run=self.gh, which_override=lambda name: "/fake/gh", err=self.err)
        parser = argparse.ArgumentParser()
        mq_mode.add_arguments(parser)
        args = parser.parse_args(["--repo", repo or self.repo, *extra])
        code = mq_mode.run_with(ctx, args, sleep=self.clock.sleep, clock=self.clock)
        return code, out.getvalue()


def test_mode_is_registered_and_in_top_level_commands() -> None:
    assert "merge-queue" in load_all()
    assert "merge-queue" in hooks.TOP_LEVEL_COMMANDS


def test_public_repo_default_handoff_prints_head_pinned_command_and_never_merges(tmp_path: Path) -> None:
    rig = Rig(tmp_path, repo=PUB_REPO)
    rig.gh.set_pr(101, make_pr(101, HEAD1, repo=PUB_REPO, private=False), tree_hash=TREE1)
    rig.gh.set_pr(102, make_pr(102, HEAD2, repo=PUB_REPO, private=False), tree_hash=TREE2)
    write_valid_receipt(rig.home, HEAD1, TREE1)

    code, out = rig.go("101", "102", "--json")
    data = json.loads(out)
    assert code == 0, out
    assert data["result"] == "ready"
    assert rig.gh.merge_calls() == []
    assert data["items"][0]["status"] == "ready"
    assert data["items"][0]["merge_command"] == f"safo merge 101 --repo {PUB_REPO} --head {HEAD1}"
    assert data["items"][0]["review_gate"] == "verified"
    assert data["items"][1]["status"] == "queued"
    assert TOKEN not in out and TOKEN not in rig.err.getvalue()


def test_skips_already_merged_head_and_prepares_next_pr(tmp_path: Path) -> None:
    rig = Rig(tmp_path, repo=PUB_REPO)
    rig.gh.set_pr(
        101,
        make_pr(101, HEAD1, repo=PUB_REPO, private=False, state="closed", merged=True, merge_commit_sha=MERGE1),
        tree_hash=TREE1,
    )
    rig.gh.set_pr(102, make_pr(102, HEAD2, repo=PUB_REPO, private=False), tree_hash=TREE2)
    write_valid_receipt(rig.home, HEAD2, TREE2, run_id="run-2")

    code, out = rig.go("101", "102")
    assert code == 0, out
    assert "PR #101 [already-merged]" in out
    assert "PR #102 [ready]" in out
    assert f"handoff: safo merge 102 --repo {PUB_REPO} --head {HEAD2}" in out
    assert rig.gh.merge_calls() == []


def test_discover_orders_oldest_open_non_draft_default_branch_prs(tmp_path: Path) -> None:
    rig = Rig(tmp_path, repo=PUB_REPO)
    rig.gh.list_prs = [
        make_pr(205, HEAD2, repo=PUB_REPO, private=False, created_at="2026-12-28T03:00:00Z"),
        make_pr(201, HEAD3, repo=PUB_REPO, private=False, draft=True, created_at="2026-12-28T00:30:00Z"),
        make_pr(202, HEAD3, repo=PUB_REPO, private=False, base_ref="release", created_at="2026-12-28T00:45:00Z"),
        make_pr(203, HEAD1, repo=PUB_REPO, private=False, created_at="2026-12-28T01:00:00Z"),
    ]
    rig.gh.set_pr(203, rig.gh.list_prs[3], tree_hash=TREE1)
    rig.gh.set_pr(205, rig.gh.list_prs[0], tree_hash=TREE2)
    write_valid_receipt(rig.home, HEAD1, TREE1)

    code, out = rig.go("--discover", "--json")
    data = json.loads(out)
    assert code == 0
    assert [item["pr"] for item in data["items"]] == [203, 205]
    assert data["items"][0]["status"] == "ready"
    assert data["items"][1]["status"] == "queued"


def test_discover_empty_returns_exit_34(tmp_path: Path) -> None:
    rig = Rig(tmp_path, repo=PUB_REPO)
    rig.gh.list_prs = []
    code, out = rig.go("--discover", "--json")
    data = json.loads(out)
    assert code == mergequeue.EXIT["empty-queue"]
    assert data["result"] == "empty"


def test_missing_review_gate_receipt_fails_closed_with_exit_31(tmp_path: Path) -> None:
    rig = Rig(tmp_path, repo=PUB_REPO)
    rig.gh.set_pr(101, make_pr(101, HEAD1, repo=PUB_REPO, private=False), tree_hash=TREE1)

    code, out = rig.go("101", "--json")
    data = json.loads(out)
    assert code == mergequeue.EXIT["review-gate"]
    assert data["result"] == "refused"
    assert data["reason"] == "review-gate"
    assert rig.gh.merge_calls() == []


def test_tampered_review_receipt_fails_closed(tmp_path: Path) -> None:
    rig = Rig(tmp_path, repo=PUB_REPO)
    rig.gh.set_pr(101, make_pr(101, HEAD1, repo=PUB_REPO, private=False), tree_hash=TREE1)
    rpath = write_valid_receipt(rig.home, HEAD1, TREE1)
    raw = json.loads(rpath.read_text(encoding="utf-8"))
    raw["receipt_sha256"] = "0" * 64
    rpath.write_text(json.dumps(raw), encoding="utf-8")

    code, out = rig.go("101", "--json")
    data = json.loads(out)
    assert code == mergequeue.EXIT["review-gate"]
    assert "checksum" in data["items"][0]["detail"]


def test_docs_only_pr_with_regular_100644_blob_clears_without_receipt(tmp_path: Path) -> None:
    rig = Rig(tmp_path, repo=PUB_REPO)
    rig.gh.set_pr(
        101,
        make_pr(101, HEAD1, repo=PUB_REPO, private=False),
        tree_hash=TREE1,
        files=[{"filename": "docs/guide.md", "status": "modified"}],
    )
    rig.gh.git_trees[TREE1] = {
        "truncated": False,
        "tree": [{"path": "docs/guide.md", "mode": "100644", "type": "blob"}],
    }
    rig.gh.git_trees[BASE_TREE] = {
        "truncated": False,
        "tree": [{"path": "docs/guide.md", "mode": "100644", "type": "blob"}],
    }

    code, out = rig.go("101", "--json")
    data = json.loads(out)
    assert code == 0
    assert data["items"][0]["review_gate"] == "docs-only"
    # Verify pinned compare endpoint with explicit pagination params was used, never unpinned pulls/{number}/files.
    assert any(
        f"compare/{BASE_SHA}...{HEAD1}?per_page={mergequeue.DOCS_FILE_CAP}&page=1" in " ".join(c) for c in rig.gh.calls
    )
    assert not any("/pulls/101/files" in " ".join(c) for c in rig.gh.calls)


def test_docs_only_paginated_or_truncated_compare_is_refused_without_receipt(tmp_path: Path) -> None:
    """Compare returning fewer files than PR changed_files must fail closed instead of clearing as docs-only."""
    rig = Rig(tmp_path, repo=PUB_REPO)
    rig.gh.set_pr(
        101,
        make_pr(101, HEAD1, repo=PUB_REPO, private=False, changed_files=2),
        tree_hash=TREE1,
        files=[{"filename": "docs/guide.md", "status": "modified"}],
    )
    rig.gh.git_trees[TREE1] = {
        "truncated": False,
        "tree": [{"path": "docs/guide.md", "mode": "100644", "type": "blob"}],
    }
    rig.gh.git_trees[BASE_TREE] = {
        "truncated": False,
        "tree": [{"path": "docs/guide.md", "mode": "100644", "type": "blob"}],
    }

    code, out = rig.go("101", "--json")
    data = json.loads(out)
    assert code == mergequeue.EXIT["review-gate"]
    assert data["reason"] == "review-gate"


def test_docs_only_symlink_attack_is_refused_without_receipt(tmp_path: Path) -> None:
    rig = Rig(tmp_path, repo=PUB_REPO)
    rig.gh.set_pr(
        101,
        make_pr(101, HEAD1, repo=PUB_REPO, private=False),
        tree_hash=TREE1,
        files=[{"filename": "docs/evil.md", "status": "added"}],
    )
    rig.gh.git_trees[TREE1] = {
        "truncated": False,
        "tree": [{"path": "docs/evil.md", "mode": "120000", "type": "blob"}],
    }

    code, out = rig.go("101", "--json")
    data = json.loads(out)
    assert code == mergequeue.EXIT["review-gate"]
    assert data["reason"] == "review-gate"


def test_docs_only_removed_symlink_in_base_tree_is_refused_without_receipt(tmp_path: Path) -> None:
    """F3: deleting a symlink at docs/link.md must NOT clear as docs-only."""
    rig = Rig(tmp_path, repo=PUB_REPO)
    rig.gh.set_pr(
        101,
        make_pr(101, HEAD1, repo=PUB_REPO, private=False),
        tree_hash=TREE1,
        files=[{"filename": "docs/link.md", "status": "removed"}],
    )
    rig.gh.git_trees[BASE_TREE] = {
        "truncated": False,
        "tree": [{"path": "docs/link.md", "mode": "120000", "type": "blob"}],
    }

    code, out = rig.go("101", "--json")
    data = json.loads(out)
    assert code == mergequeue.EXIT["review-gate"]
    assert data["reason"] == "review-gate"


def test_merge_dev_refuses_when_review_thread_appears_before_merge_call(tmp_path: Path) -> None:
    """F6: leadmerge.merge re-checks review threads right before gh pr merge, closing any thread race."""
    rig = Rig(tmp_path, repo=REPO)
    rig.gh.set_pr(
        101,
        make_pr(101, HEAD1, repo=REPO, private=True),
        tree_hash=TREE1,
        thread_seq=[[thread_node(True)], [thread_node(False)]],
    )
    write_valid_receipt(rig.home, HEAD1, TREE1)

    code, out = rig.go("101", "--merge-dev", "--json")
    data = json.loads(out)
    assert code == mergequeue.EXIT["threads"]
    assert data["reason"] == "threads"
    assert rig.gh.merge_calls() == []


def test_merge_dev_refuses_when_repo_becomes_public_before_merge_call(tmp_path: Path) -> None:
    """Pre-merge fresh PR read refuses --merge-dev if repository visibility flipped to public."""
    rig = Rig(tmp_path, repo=REPO)
    rig.gh.set_pr(101, make_pr(101, HEAD1, repo=REPO, private=True), tree_hash=TREE1)
    rig.gh.prs[101] = [
        make_pr(101, HEAD1, repo=REPO, private=True),
        make_pr(101, HEAD1, repo=REPO, private=False),
    ]
    write_valid_receipt(rig.home, HEAD1, TREE1)

    code, out = rig.go("101", "--merge-dev", "--json")
    data = json.loads(out)
    assert code == mergequeue.EXIT["public-repo"]
    assert data["reason"] == "public-repo"
    assert rig.gh.merge_calls() == []


def test_merge_dev_refuses_docs_only_pr_when_base_sha_moves_before_merge_call(tmp_path: Path) -> None:
    """MQ-1: docs-only PR under --merge-dev refuses if base.sha moves before merge."""
    rig = Rig(tmp_path, repo=REPO)
    rig.gh.set_pr(
        101,
        make_pr(101, HEAD1, repo=REPO, private=True),
        tree_hash=TREE1,
        files=[{"filename": "docs/guide.md", "status": "modified"}],
    )
    moved = make_pr(101, HEAD1, repo=REPO, private=True)
    moved["base"]["sha"] = "8" * 40
    rig.gh.prs[101] = [
        make_pr(101, HEAD1, repo=REPO, private=True),
        moved,
    ]
    rig.gh.git_trees[TREE1] = {
        "truncated": False,
        "tree": [{"path": "docs/guide.md", "mode": "100644", "type": "blob"}],
    }
    rig.gh.git_trees[BASE_TREE] = {
        "truncated": False,
        "tree": [{"path": "docs/guide.md", "mode": "100644", "type": "blob"}],
    }

    code, out = rig.go("101", "--merge-dev", "--json")
    data = json.loads(out)
    assert code == mergequeue.EXIT["review-gate"]
    assert data["reason"] == "review-gate"
    assert rig.gh.merge_calls() == []


def test_unresolved_threads_refuse_with_exit_17(tmp_path: Path) -> None:
    rig = Rig(tmp_path, repo=PUB_REPO)
    rig.gh.set_pr(
        101,
        make_pr(101, HEAD1, repo=PUB_REPO, private=False),
        tree_hash=TREE1,
        threads=[thread_node(False, outdated=True)],
    )
    write_valid_receipt(rig.home, HEAD1, TREE1)

    code, out = rig.go("101", "--json")
    data = json.loads(out)
    assert code == mergequeue.EXIT["threads"]
    assert data["reason"] == "threads"
    assert data["items"][0]["unresolved_threads"] == 1


def test_conflicting_pr_refuses_with_exit_19(tmp_path: Path) -> None:
    rig = Rig(tmp_path, repo=PUB_REPO)
    rig.gh.set_pr(
        101,
        make_pr(101, HEAD1, repo=PUB_REPO, private=False, mergeable=False, mergeable_state="dirty"),
        tree_hash=TREE1,
    )
    code, out = rig.go("101", "--json")
    data = json.loads(out)
    assert code == mergequeue.EXIT["conflicting"]
    assert data["reason"] == "conflicting"


def test_behind_refuses_without_flag_and_updates_once_with_update_behind(tmp_path: Path) -> None:
    rig = Rig(tmp_path, repo=PUB_REPO)
    behind_pr = make_pr(101, HEAD1, repo=PUB_REPO, private=False, mergeable=True, mergeable_state="behind")
    rig.gh.set_pr(101, behind_pr, tree_hash=TREE1)

    code, out = rig.go("101", "--json")
    data = json.loads(out)
    assert code == mergequeue.EXIT["behind"]
    assert "--update-behind" in data["items"][0]["detail"]
    assert rig.gh.update_calls() == []

    # Now enable --update-behind + --wait and advance head SHA -> NEW_HEAD with green CI and valid receipt.
    rig.gh.pr_read_counts.clear()
    rig.gh.update_target[101] = make_pr(101, NEW_HEAD, repo=PUB_REPO, private=False, mergeable_state="clean")
    rig.gh.trees[NEW_HEAD] = TREE_NEW
    rig.gh.compare_files[(BASE_SHA, NEW_HEAD)] = {
        "total_commits": 2,
        "merge_base_commit": {"sha": BASE_SHA},
        "files": [{"filename": "src/a.py", "status": "modified"}],
    }
    rig.gh.runs[NEW_HEAD] = [
        [run_item(head=NEW_HEAD, status="in_progress", conclusion=None)],
        [run_item(head=NEW_HEAD, status="completed", conclusion="success")],
    ]
    write_valid_receipt(rig.home, NEW_HEAD, TREE_NEW, run_id="run-new")

    code, out = rig.go("101", "--update-behind", "--wait", "60", "--json")
    data = json.loads(out)
    assert code == 0, out
    assert rig.gh.update_calls() == [["pr", "update-branch", "101", "-R", PUB_REPO]]
    assert data["items"][0]["head"] == NEW_HEAD
    assert data["items"][0]["updated_branch"] is True
    assert data["items"][0]["merge_command"] == f"safo merge 101 --repo {PUB_REPO} --head {NEW_HEAD}"


def test_merge_dev_refuses_production_and_public_repos(tmp_path: Path) -> None:
    # 1. Production repo refused before touching gh.
    rig_prod = Rig(tmp_path / "p1", repo=PUB_REPO)
    code, out = rig_prod.go("101", "--merge-dev", "--json")
    data = json.loads(out)
    assert code == mergequeue.EXIT["production"]
    assert data["reason"] == "production"
    assert rig_prod.gh.calls == []

    # 2. stage: development + data_class: public refused before touching gh.
    rig_pub_dev = Rig(
        tmp_path / "p2",
        repo=REPO,
        repos={REPO: {"stage": "development", "gate_app_id": ACTIONS_APP, "data_class": "public"}},
    )
    code, out = rig_pub_dev.go("101", "--merge-dev", "--json")
    data = json.loads(out)
    assert code == mergequeue.EXIT["public-repo"]
    assert rig_pub_dev.gh.calls == []

    # 3. stage: development + data_class: private BUT GitHub API says private=False -> refused, never merged!
    rig_api_pub = Rig(tmp_path / "p3", repo=REPO)
    rig_api_pub.gh.set_pr(101, make_pr(101, HEAD1, repo=REPO, private=False), tree_hash=TREE1)
    write_valid_receipt(rig_api_pub.home, HEAD1, TREE1)
    code, out = rig_api_pub.go("101", "--merge-dev", "--json")
    data = json.loads(out)
    assert code == mergequeue.EXIT["public-repo"]
    assert rig_api_pub.gh.merge_calls() == []


def test_merge_dev_private_development_repo_merges_sequentially(tmp_path: Path) -> None:
    rig = Rig(tmp_path, repo=REPO)
    rig.gh.set_pr(101, make_pr(101, HEAD1, repo=REPO, private=True), tree_hash=TREE1, merge_commit=MERGE1)
    rig.gh.set_pr(
        102,
        make_pr(102, HEAD2, repo=REPO, private=True, mergeable_state="behind"),
        tree_hash=TREE2,
        merge_commit=MERGE2,
    )
    rig.gh.update_target[102] = make_pr(102, NEW_HEAD, repo=REPO, private=True, mergeable_state="clean")
    rig.gh.trees[NEW_HEAD] = TREE_NEW
    rig.gh.compare_files[(BASE_SHA, NEW_HEAD)] = {
        "total_commits": 2,
        "merge_base_commit": {"sha": BASE_SHA},
        "files": [{"filename": "src/a.py", "status": "modified"}],
    }
    rig.gh.runs[NEW_HEAD] = [[run_item(head=NEW_HEAD)]]
    write_valid_receipt(rig.home, HEAD1, TREE1, run_id="run-1")
    write_valid_receipt(rig.home, NEW_HEAD, TREE_NEW, run_id="run-2")

    code, out = rig.go("101", "102", "--merge-dev", "--update-behind", "--wait", "30", "--json")
    data = json.loads(out)
    assert code == 0, out
    assert data["result"] == "completed"
    assert [item["status"] for item in data["items"]] == ["merged", "merged"]
    assert rig.gh.merge_calls() == [
        ["pr", "merge", "101", "-R", REPO, "--squash", "--match-head-commit", HEAD1],
        ["pr", "merge", "102", "-R", REPO, "--squash", "--match-head-commit", NEW_HEAD],
    ]
    for call in rig.gh.merge_calls():
        assert "--admin" not in call and "--auto" not in call


@pytest.mark.parametrize(
    "env_key",
    [
        "SAFO_AGENTS",
        "SAFO_AGENTS_LOCAL",
        "SAFO_REVIEW_RECEIPTS_DIR",
        "SAFO_CODEX_RUNS_LEDGER",
        "SAFO_REVIEW_GATE_BROKER",
    ],
)
def test_policy_and_receipt_env_overrides_are_refused(tmp_path: Path, env_key: str) -> None:
    rig = Rig(tmp_path, repo=REPO)
    rig.env[env_key] = "/tmp/override"
    code, out = rig.go("101", "--json")
    data = json.loads(out)
    assert code == mergequeue.EXIT["policy-override"]
    assert data["reason"] == "policy-override"
    assert rig.gh.calls == []


def test_cli_validation_rejects_bad_flag_combinations(tmp_path: Path) -> None:
    rig = Rig(tmp_path, repo=REPO)
    with pytest.raises(ConfigError, match="owner/name"):
        rig.go("101", repo="bad..repo")
    with pytest.raises(ConfigError, match="not both"):
        rig.go("101", "--discover")
    with pytest.raises(ConfigError, match="PR numbers or --discover"):
        rig.go()
    with pytest.raises(ConfigError, match="--merge-dev"):
        rig.go("101", "--delete-branch")
