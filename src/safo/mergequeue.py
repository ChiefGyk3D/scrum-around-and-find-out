# SPDX-License-Identifier: Apache-2.0
"""Sequential multi-PR merge-queue orchestrator (`safo merge-queue`, Gap 26, #1304).

Takes ordered pull request numbers (or discovers open non-draft PRs targeting the default branch), skips PRs that are
already merged, and checks the active head PR through all five gates:

    1. PR state: open, default base branch, same repository (non-fork), non-draft, non-conflicting.
    2. Branch freshness: if behind base, refuse with `behind` unless `--update-behind` is set; with `--update-behind`,
       invoke non-force `gh pr update-branch` at most once per PR and wait boundedly for the new 40-char head SHA.
    3. CI gate + mergeability: `setting.gate` (default `CI green`, app-pinned if `setting.gate_app_id` is configured)
       concluded `success` on the exact 40-char head SHA, and GitHub `mergeable` True + `mergeable_state == "clean"`.
    4. Unresolved review threads: 0 unresolved threads via `safo.threads.fetch_unresolved_thread_ids` (outdated count).
    5. Daybreak review gate: verified `S1`/`S2` receipt bound to `(head_sha, tree_hash)` in the owner's fixed receipts
       directory and verified against the security run ledger, or strictly verified docs-only PR.

Public and production repositories are NEVER auto-merged: when all five gates pass on the head PR, this command prints
the exact head-pinned `safo merge <PR> --repo <OWNER/REPO> --head <40-char-sha>` handoff command (and stops so the
owner approves and merges one PR at a time). With `--merge-dev` on an explicitly private, `stage: development`
repository (`data_class != "public"` and GitHub `private: true`), it merges via `safo.leadmerge.merge` and advances
sequentially to the next PR in the queue. Never uses `--admin` or `--auto`.
"""

from __future__ import annotations

import datetime as dt
import re
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safo import bounded, leadmerge, review_gate
from safo.agentsfile import RepoSetting
from safo.threads import Gh, ThreadsError, fetch_unresolved_thread_ids

MAX_QUEUE_PRS = 50
DEFAULT_DISCOVER_LIMIT = 20
UPDATE_WAIT_POLLS = 10
DOCS_FILE_CAP = 100
COMPARE_COMMIT_CAP = DOCS_FILE_CAP

EXIT: dict[str, int] = {
    **leadmerge.EXIT,
    "review-gate": 31,
    "public-repo": 32,
    "update-failed": 33,
    "empty-queue": 34,
}


@dataclass(frozen=True)
class QueuePullRequest:
    pr: leadmerge.PullRequest
    private: bool
    title: str
    head_ref: str
    base_sha: str
    changed_files: int | None = None


@dataclass(frozen=True)
class QueueItemResult:
    number: int
    status: str  # "ready" | "merged" | "already-merged" | "refused" | "queued"
    reason: str
    detail: str
    head: str = ""
    tree_hash: str = ""
    merge_commit: str = ""
    updated_branch: bool = False
    unresolved_threads: int = 0
    review_gate: str = ""  # "verified" | "docs-only" | "missing" | ""
    merge_command: str = ""
    owner_gh_command: str = ""
    exit_code: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "pr": self.number,
            "status": self.status,
            "reason": self.reason,
            "detail": self.detail,
            "head": self.head,
            "tree_hash": self.tree_hash,
            "merge_commit": self.merge_commit,
            "updated_branch": self.updated_branch,
            "unresolved_threads": self.unresolved_threads,
            "review_gate": self.review_gate,
            "merge_command": self.merge_command,
            "owner_gh_command": self.owner_gh_command,
            "exit": self.exit_code,
        }


@dataclass(frozen=True)
class QueueReport:
    code: int
    result: str  # "ready" | "completed" | "refused" | "empty"
    reason: str
    detail: str
    repo: str
    stage: str
    gate: str
    gate_app_id: int | None
    merge_dev: bool
    items: tuple[QueueItemResult, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "result": self.result,
            "reason": self.reason,
            "detail": self.detail,
            "repo": self.repo,
            "stage": self.stage,
            "gate": self.gate,
            "gate_app_id": self.gate_app_id,
            "merge_dev": self.merge_dev,
            "exit": self.code,
            "items": [item.to_dict() for item in self.items],
        }

    def lines(self) -> list[str]:
        out = [f"MERGE-QUEUE {self.result.upper()} {self.repo}: {self.detail}"]
        for item in self.items:
            head_tag = item.head[:12] if item.head else "-"
            reason_part = f" ({item.reason})" if item.reason else ""
            out.append(f"  PR #{item.number} [{item.status}{reason_part}] head={head_tag}: {item.detail}")
            if item.merge_command:
                out.append(f"    handoff: {item.merge_command}")
        return out


def _get_json(gh: Gh, path: str) -> Any:
    try:
        return gh.json(EXIT["cannot-tell"], "api", path)
    except ThreadsError:
        segment = path.split("?")[0].split("/")[-1] or "GitHub"
        raise leadmerge.Unreadable(f"the read of {segment} failed") from None


def read_queue_pr(gh: Gh, repo: str, number: int) -> QueuePullRequest:
    """Read PR metadata including strict `base.repo.private` boolean and head ref."""
    data = _get_json(gh, f"repos/{repo}/pulls/{number}")
    if not isinstance(data, dict):
        raise leadmerge.Unreadable("the pull request answer was not an object")
    head, base = data.get("head"), data.get("base")
    if not isinstance(head, dict) or not isinstance(base, dict):
        raise leadmerge.Unreadable("the pull request answer is missing head or base")
    state, merged, draft = data.get("state"), data.get("merged"), data.get("draft")
    mergeable, mstate, mcommit = data.get("mergeable"), data.get("mergeable_state"), data.get("merge_commit_sha")
    sha = head.get("sha")
    base_sha = base.get("sha")
    head_ref = head.get("ref")
    title = data.get("title", "")
    if not (
        isinstance(state, str)
        and isinstance(sha, str)
        and isinstance(base_sha, str)
        and leadmerge.SHA.fullmatch(base_sha)
        and isinstance(mstate, str)
        and isinstance(head_ref, str)
    ):
        raise leadmerge.Unreadable("the pull request answer is missing a field or has one of the wrong kind")
    if not (isinstance(merged, bool) and isinstance(draft, bool)):
        raise leadmerge.Unreadable("the pull request answer is missing a boolean field")
    if not (mergeable is None or isinstance(mergeable, bool)) or not (mcommit is None or isinstance(mcommit, str)):
        raise leadmerge.Unreadable("the pull request answer has an invalid mergeability field")
    if not isinstance(title, str):
        raise leadmerge.Unreadable("the pull request answer has a non-string title")
    base_repo_obj, head_repo_obj = base.get("repo"), head.get("repo")
    if not isinstance(base_repo_obj, dict):
        raise leadmerge.Unreadable("the pull request answer has no base repository")
    private = base_repo_obj.get("private")
    if not isinstance(private, bool):
        raise leadmerge.Unreadable("the pull request answer is missing base repository visibility")
    base_repo = leadmerge._name(base_repo_obj.get("full_name")).lower()
    if base_repo != repo.lower():
        raise leadmerge.Unreadable("the pull request answer is for a different repository")
    head_repo = None
    if head_repo_obj is not None:
        if not isinstance(head_repo_obj, dict):
            raise leadmerge.Unreadable("the pull request answer has a head repository of the wrong kind")
        head_repo = leadmerge._name(head_repo_obj.get("full_name")).lower()
    raw_changed = data.get("changed_files")
    changed_files = (
        raw_changed if isinstance(raw_changed, int) and not isinstance(raw_changed, bool) and raw_changed >= 0 else None
    )
    pr = leadmerge.PullRequest(
        state=state,
        merged=merged,
        draft=draft,
        head=sha,
        mergeable=mergeable,
        mergeable_state=mstate,
        merge_commit=mcommit or "",
        base_ref=leadmerge._name(base.get("ref")),
        default_branch=leadmerge._name(base_repo_obj.get("default_branch")),
        base_repo=base_repo,
        head_repo=head_repo,
    )
    return QueuePullRequest(
        pr=pr,
        private=private,
        title=title,
        head_ref=head_ref,
        base_sha=base_sha,
        changed_files=changed_files,
    )


def discover_open_prs(gh: Gh, repo: str, *, limit: int = DEFAULT_DISCOVER_LIMIT) -> list[int]:
    """Discover open non-draft PRs targeting the repository's default branch, oldest first."""
    if not 1 <= limit <= MAX_QUEUE_PRS:
        raise ValueError(f"limit must be between 1 and {MAX_QUEUE_PRS}")
    data = _get_json(gh, f"repos/{repo}/pulls?state=open&sort=created&direction=asc&per_page=100")
    if not isinstance(data, list):
        raise leadmerge.Unreadable("the pull request list answer was not a list")
    found: list[tuple[str, int]] = []
    for item in data:
        if not isinstance(item, dict):
            raise leadmerge.Unreadable("a pull request list entry was not an object")
        number = item.get("number")
        draft = item.get("draft")
        created_at = item.get("created_at")
        base = item.get("base")
        if (
            isinstance(number, bool)
            or not isinstance(number, int)
            or number < 1
            or not isinstance(draft, bool)
            or not isinstance(created_at, str)
            or not isinstance(base, dict)
        ):
            raise leadmerge.Unreadable("a pull request list entry is malformed")
        if draft:
            continue
        base_repo = base.get("repo")
        if not isinstance(base_repo, dict):
            raise leadmerge.Unreadable("a pull request list entry has no base repository")
        if base.get("ref") != base_repo.get("default_branch"):
            continue
        found.append((created_at, number))
    found.sort(key=lambda pair: (pair[0], pair[1]))
    return [num for _, num in found[:limit]]


def _read_commit_tree_sha(gh: Gh, repo: str, head_sha: str) -> str:
    data = _get_json(gh, f"repos/{repo}/commits/{head_sha}")
    if not isinstance(data, dict):
        raise leadmerge.Unreadable("the commit answer was not an object")
    commit = data.get("commit")
    tree = commit.get("tree") if isinstance(commit, dict) else None
    tree_sha = tree.get("sha") if isinstance(tree, dict) else None
    if not isinstance(tree_sha, str) or not leadmerge.SHA.fullmatch(tree_sha):
        raise leadmerge.Unreadable("the commit answer has no valid 40-char tree SHA")
    return tree_sha


def _tree_modes_100644(gh: Gh, repo: str, tree_hash: str, paths: Sequence[str]) -> bool:
    """True only when the git tree is not truncated and every path in `paths` is a plain 100644 blob."""
    if not paths:
        return True
    tree_data = _get_json(gh, f"repos/{repo}/git/trees/{tree_hash}?recursive=1")
    if not isinstance(tree_data, dict) or tree_data.get("truncated") is not False:
        return False
    entries = tree_data.get("tree")
    if not isinstance(entries, list):
        return False
    modes: dict[str, tuple[str, str]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            return False
        epath, emode, etype = entry.get("path"), entry.get("mode"), entry.get("type")
        if isinstance(epath, str) and isinstance(emode, str) and isinstance(etype, str):
            modes[epath] = (emode, etype)
    return all(modes.get(path) == ("100644", "blob") for path in paths)


def _pr_is_docs_only(
    gh: Gh,
    repo: str,
    base_sha: str,
    head_sha: str,
    head_tree_hash: str,
    *,
    expected_changed_files: int | None,
) -> bool:
    """True only when every file changed in `base_sha...head_sha` is strictly a 100644 doc blob (fail closed)."""
    if expected_changed_files is None or not 1 <= expected_changed_files < DOCS_FILE_CAP:
        return False
    compare = _get_json(gh, f"repos/{repo}/compare/{base_sha}...{head_sha}?per_page={DOCS_FILE_CAP}&page=1")
    if not isinstance(compare, dict):
        return False
    total_commits = compare.get("total_commits")
    if (
        isinstance(total_commits, bool)
        or not isinstance(total_commits, int)
        or not 1 <= total_commits < COMPARE_COMMIT_CAP
    ):
        return False
    files = compare.get("files")
    if not isinstance(files, list) or not files or len(files) >= DOCS_FILE_CAP or len(files) != expected_changed_files:
        return False
    live_paths: list[str] = []
    base_checked_paths: list[str] = []
    for item in files:
        if not isinstance(item, dict):
            return False
        filename = item.get("filename")
        status = item.get("status")
        previous = item.get("previous_filename")
        if not isinstance(filename, str) or not filename or not isinstance(status, str):
            return False
        if status not in ("added", "modified", "removed"):
            return False
        if previous is not None and (not isinstance(previous, str) or not review_gate._docs(previous)):
            return False
        if not review_gate._docs(filename):
            return False
        if status != "removed":
            live_paths.append(filename)
        if status in ("modified", "removed"):
            base_checked_paths.append(filename)
    if not _tree_modes_100644(gh, repo, head_tree_hash, live_paths):
        return False
    if base_checked_paths:
        merge_base_obj = compare.get("merge_base_commit")
        merge_base_sha = merge_base_obj.get("sha") if isinstance(merge_base_obj, dict) else None
        if not isinstance(merge_base_sha, str) or not leadmerge.SHA.fullmatch(merge_base_sha):
            return False
        base_tree_hash = _read_commit_tree_sha(gh, repo, merge_base_sha)
        if not _tree_modes_100644(gh, repo, base_tree_hash, base_checked_paths):
            return False
    return True


def verify_review_gate(
    gh: Gh,
    repo: str,
    base_sha: str,
    head_sha: str,
    *,
    receipts_dir: Path,
    ledger_path: Path,
    expected_changed_files: int | None = None,
    allow_docs_only: bool = True,
) -> tuple[bool, str, str]:
    """Verify Daybreak `safo-review-gate` receipt bound to `(head_sha, tree_hash)` or strictly docs-only PR.

    Returns `(cleared, status_label_and_tree, detail)`. Fails closed on any missing or invalid evidence.
    When `allow_docs_only` is False (used by `--merge-dev`), a Daybreak receipt bound to `(head_sha, tree_hash)` is
    always required so base-branch movement cannot create a TOCTOU gap against `--match-head-commit`.
    """
    tree_hash = _read_commit_tree_sha(gh, repo, head_sha)
    if allow_docs_only and _pr_is_docs_only(
        gh,
        repo,
        base_sha,
        head_sha,
        tree_hash,
        expected_changed_files=expected_changed_files,
    ):
        return True, f"docs-only:{tree_hash}", "documentation-only PR cleared without Daybreak receipt"
    try:
        with review_gate._directory(receipts_dir, receipts=True) as directory:
            raw, _ = review_gate._read(tree_hash + ".json", review_gate.LIMIT, directory, receipt=True)
            receipt = bounded.loads(raw, review_gate.LIMIT)
    except (OSError, ValueError, review_gate.ReviewGateError):
        return (
            False,
            f"missing:{tree_hash}",
            f"missing or unreadable Daybreak review receipt for commit {head_sha[:12]} (tree {tree_hash[:12]})",
        )
    if (
        not isinstance(receipt, dict)
        or receipt.get("head_sha") != head_sha
        or receipt.get("tree_hash") != tree_hash
        or receipt.get("docs_only") is not False
    ):
        return (
            False,
            f"invalid:{tree_hash}",
            f"review receipt does not match commit {head_sha[:12]} and tree {tree_hash[:12]}",
        )
    try:
        review_gate._eligible(receipt)
        checksum = receipt.pop("receipt_sha256", None)
        if checksum != review_gate._checksum(receipt):
            raise review_gate.Refusal("review receipt checksum mismatch")
        digest = receipt.get("report_sha256")
        stamp = receipt.get("recorded_at")
        if (
            not isinstance(digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or not isinstance(stamp, str)
            or dt.datetime.fromisoformat(stamp).tzinfo is None
        ):
            raise review_gate.Refusal("malformed review receipt metadata")
        run_id = receipt.get("ledger_run_id")
        if not isinstance(run_id, str) or not run_id:
            raise review_gate.Refusal("missing security run ID in receipt")
        verified = review_gate._verified_report(
            {"head_sha": head_sha, "tree_hash": tree_hash},
            ledger_path,
            run_id=run_id,
        )
        if any(receipt.get(k) != v for k, v in verified.items()):
            raise review_gate.Refusal("recorded security report changed since receipt was written")
    except (OSError, ValueError, review_gate.ReviewGateError) as exc:
        return False, f"invalid:{tree_hash}", str(exc)
    return True, f"verified:{tree_hash}", f"Daybreak receipt verified ({receipt.get('stop_rule')})"


def _update_branch_and_wait(
    gh: Gh,
    repo: str,
    number: int,
    old_head: str,
    *,
    deadline: float,
    hard_deadline: float,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
) -> tuple[QueuePullRequest | None, leadmerge.Outcome | None]:
    """Call non-force `gh pr update-branch` once and poll boundedly for the new 40-char head SHA."""
    rc, _ = gh.call("pr", "update-branch", str(number), "-R", repo)
    if rc != 0:
        return None, leadmerge.Outcome(
            EXIT["update-failed"],
            "refused",
            "update-failed",
            f"gh pr update-branch failed (exit {rc})",
        )
    for poll in range(UPDATE_WAIT_POLLS):
        if clock() >= hard_deadline:
            return None, leadmerge.refuse("deadline", "timed out waiting for head SHA after update-branch")
        qpr = read_queue_pr(gh, repo, number)
        if qpr.pr.head != old_head and leadmerge.SHA.fullmatch(qpr.pr.head):
            return qpr, None
        if poll + 1 >= UPDATE_WAIT_POLLS or clock() + leadmerge.INTERVAL > deadline:
            break
        sleep(leadmerge.INTERVAL)
    return None, leadmerge.Outcome(
        EXIT["pending"],
        "refused",
        "pending",
        f"branch update accepted, but head SHA is still {old_head[:12]}",
    )


def _evaluate_head_pr(
    gh: Gh,
    setting: RepoSetting,
    number: int,
    *,
    update_behind: bool,
    wait: int,
    receipts_dir: Path,
    ledger_path: Path,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
    allow_docs_only: bool = True,
) -> tuple[QueuePullRequest | None, QueueItemResult]:
    """Check one PR through all five gates with optional one-shot `--update-behind` and bounded `--wait`."""
    start = clock()
    deadline = start + wait
    hard = deadline + leadmerge.EVAL_GRACE
    gh.timeout_for = lambda: hard - clock()
    updated = False
    try:
        qpr = read_queue_pr(gh, setting.repo, number)
        if qpr.pr.merged:
            return qpr, QueueItemResult(
                number=number,
                status="already-merged",
                reason="",
                detail=f"already merged ({qpr.pr.merge_commit[:12] or 'merged'})",
                head=qpr.pr.head,
                merge_commit=qpr.pr.merge_commit,
                exit_code=0,
            )
        if qpr.pr.state != "open":
            return qpr, QueueItemResult(
                number=number,
                status="refused",
                reason="pr-closed",
                detail="the pull request is closed without merge",
                head=qpr.pr.head,
                exit_code=EXIT["pr-closed"],
            )
        if not leadmerge.SHA.fullmatch(qpr.pr.head):
            return qpr, QueueItemResult(
                number=number,
                status="refused",
                reason="cannot-tell",
                detail="pull request head SHA is not a 40-char commit SHA",
                exit_code=EXIT["cannot-tell"],
            )

        pinned_head = qpr.pr.head
        reads = 0
        need_reread = False
        while True:
            reads += 1
            if need_reread:
                qpr = read_queue_pr(gh, setting.repo, number)
            need_reread = True
            verdict = leadmerge.judge_pr(qpr.pr, pinned_head)
            # If the branch is behind base (either initially or after GitHub finishes computing mergeability),
            # update it at most once when `--update-behind` was requested, then re-pin to the new head SHA.
            if verdict is not None and verdict.reason == "behind" and update_behind and not updated:
                new_qpr, update_err = _update_branch_and_wait(
                    gh,
                    setting.repo,
                    number,
                    pinned_head,
                    deadline=deadline,
                    hard_deadline=hard,
                    clock=clock,
                    sleep=sleep,
                )
                if update_err is not None or new_qpr is None:
                    err = update_err or leadmerge.refuse("cannot-tell", "branch update returned no PR state")
                    return qpr, QueueItemResult(
                        number=number,
                        status="refused",
                        reason=err.reason,
                        detail=err.detail,
                        head=pinned_head,
                        updated_branch=True,
                        exit_code=err.code,
                    )
                qpr = new_qpr
                pinned_head = qpr.pr.head
                updated = True
                need_reread = False
                continue
            if verdict is None:
                runs = leadmerge.read_runs(gh, setting.repo, pinned_head)
                verdict = leadmerge.judge_gate(runs, setting.gate, pinned_head, setting.gate_app_id)
            if verdict is None:
                verdict = leadmerge.judge_state(qpr.pr)
            if verdict is None:
                break
            if clock() >= hard and verdict.reason == "cannot-tell":
                verdict = leadmerge.refuse(
                    "deadline", f"the reads did not finish within {wait + leadmerge.EVAL_GRACE}s"
                )
            can_change = verdict.reason in ("pending", "gate-missing")
            out_of_budget = (
                not (wait and can_change)
                or reads > wait // leadmerge.INTERVAL
                or clock() + leadmerge.INTERVAL > deadline
            )
            if out_of_budget:
                detail = verdict.detail
                if verdict.reason == "behind" and not update_behind:
                    detail = f"{detail} (re-run with --update-behind to update via gh pr update-branch)"
                return qpr, QueueItemResult(
                    number=number,
                    status="refused",
                    reason=verdict.reason,
                    detail=detail,
                    head=pinned_head,
                    updated_branch=updated,
                    exit_code=verdict.code,
                )
            sleep(leadmerge.INTERVAL)

        open_threads = fetch_unresolved_thread_ids(gh, setting.repo, number)
        if open_threads:
            return qpr, QueueItemResult(
                number=number,
                status="refused",
                reason="threads",
                detail=f"{len(open_threads)} unresolved review thread(s)",
                head=pinned_head,
                updated_branch=updated,
                unresolved_threads=len(open_threads),
                exit_code=EXIT["threads"],
            )

        cleared, gate_meta, gate_detail = verify_review_gate(
            gh,
            setting.repo,
            qpr.base_sha,
            pinned_head,
            receipts_dir=receipts_dir,
            ledger_path=ledger_path,
            expected_changed_files=qpr.changed_files,
            allow_docs_only=allow_docs_only,
        )
        rg_status, _, tree_hash = gate_meta.partition(":")
        if not cleared:
            return qpr, QueueItemResult(
                number=number,
                status="refused",
                reason="review-gate",
                detail=gate_detail,
                head=pinned_head,
                tree_hash=tree_hash,
                updated_branch=updated,
                unresolved_threads=0,
                review_gate=rg_status,
                exit_code=EXIT["review-gate"],
            )

        merge_cmd = f"safo merge {number} --repo {setting.repo} --head {pinned_head}"
        owner_gh = f"gh pr merge {number} -R {setting.repo} --squash --match-head-commit {pinned_head}"
        return qpr, QueueItemResult(
            number=number,
            status="ready",
            reason="",
            detail=f"all 5 gates green ({gate_detail})",
            head=pinned_head,
            tree_hash=tree_hash,
            updated_branch=updated,
            unresolved_threads=0,
            review_gate=rg_status,
            merge_command=merge_cmd,
            owner_gh_command=owner_gh,
            exit_code=0,
        )
    except (leadmerge.Unreadable, ThreadsError) as exc:
        if clock() >= hard:
            return None, QueueItemResult(
                number=number,
                status="refused",
                reason="deadline",
                detail=f"the reads did not finish within {wait + leadmerge.EVAL_GRACE}s",
                updated_branch=updated,
                exit_code=EXIT["deadline"],
            )
        msg = str(exc) if isinstance(exc, leadmerge.Unreadable) else "the review-thread read failed"
        return None, QueueItemResult(
            number=number,
            status="refused",
            reason="cannot-tell",
            detail=msg,
            updated_branch=updated,
            exit_code=EXIT["cannot-tell"],
        )
    finally:
        gh.timeout_for = None


def run_queue(
    gh: Gh,
    setting: RepoSetting,
    prs: Sequence[int],
    *,
    discover: bool = False,
    limit: int = DEFAULT_DISCOVER_LIMIT,
    update_behind: bool = False,
    wait: int = 0,
    merge_dev: bool = False,
    delete_branch: bool = False,
    receipts_dir: Path,
    ledger_path: Path,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> QueueReport:
    """Process a sequential multi-PR merge queue. Never auto-merges public or production repositories."""
    if merge_dev and setting.stage != "development":
        where = "production" if setting.listed else "not listed, so production"
        return QueueReport(
            code=EXIT["production"],
            result="refused",
            reason="production",
            detail=f"{setting.repo} is {where}; --merge-dev is only allowed on private development repos",
            repo=setting.repo,
            stage=setting.stage,
            gate=setting.gate,
            gate_app_id=setting.gate_app_id,
            merge_dev=merge_dev,
            items=(),
        )
    if merge_dev and setting.data_class == "public":
        return QueueReport(
            code=EXIT["public-repo"],
            result="refused",
            reason="public-repo",
            detail=f"{setting.repo} has data_class=public; public repositories require explicit owner merge",
            repo=setting.repo,
            stage=setting.stage,
            gate=setting.gate,
            gate_app_id=setting.gate_app_id,
            merge_dev=merge_dev,
            items=(),
        )

    try:
        queue = discover_open_prs(gh, setting.repo, limit=limit) if discover else list(dict.fromkeys(prs))
    except leadmerge.Unreadable as exc:
        return QueueReport(
            code=EXIT["cannot-tell"],
            result="refused",
            reason="cannot-tell",
            detail=str(exc),
            repo=setting.repo,
            stage=setting.stage,
            gate=setting.gate,
            gate_app_id=setting.gate_app_id,
            merge_dev=merge_dev,
            items=(),
        )

    if not queue:
        return QueueReport(
            code=EXIT["empty-queue"],
            result="empty",
            reason="empty-queue",
            detail="no open non-draft pull requests found for the default branch",
            repo=setting.repo,
            stage=setting.stage,
            gate=setting.gate,
            gate_app_id=setting.gate_app_id,
            merge_dev=merge_dev,
            items=(),
        )

    results: list[QueueItemResult] = []
    for idx, number in enumerate(queue):
        qpr, item = _evaluate_head_pr(
            gh,
            setting,
            number,
            update_behind=update_behind,
            wait=wait,
            receipts_dir=receipts_dir,
            ledger_path=ledger_path,
            clock=clock,
            sleep=sleep,
            allow_docs_only=not merge_dev,
        )
        if item.status == "already-merged":
            results.append(item)
            continue
        if item.status != "ready":
            results.append(item)
            for rest in queue[idx + 1 :]:
                results.append(
                    QueueItemResult(
                        number=rest,
                        status="queued",
                        reason="",
                        detail=f"waiting behind PR #{number}",
                    )
                )
            return QueueReport(
                code=item.exit_code,
                result="refused",
                reason=item.reason,
                detail=f"queue stopped at PR #{number} ({item.reason}): {item.detail}",
                repo=setting.repo,
                stage=setting.stage,
                gate=setting.gate,
                gate_app_id=setting.gate_app_id,
                merge_dev=merge_dev,
                items=tuple(results),
            )

        # All 5 gates passed on PR #number!
        if not merge_dev:
            results.append(item)
            for rest in queue[idx + 1 :]:
                results.append(
                    QueueItemResult(
                        number=rest,
                        status="queued",
                        reason="",
                        detail=f"waiting for owner merge of PR #{number}",
                    )
                )
            return QueueReport(
                code=0,
                result="ready",
                reason="",
                detail=f"PR #{number} is verified and ready for head-pinned owner merge ({item.head[:12]})",
                repo=setting.repo,
                stage=setting.stage,
                gate=setting.gate,
                gate_app_id=setting.gate_app_id,
                merge_dev=merge_dev,
                items=tuple(results),
            )

        # --merge-dev requested: perform a fresh GitHub API visibility and head re-check right before touching merge.
        fresh_qpr: QueuePullRequest | None = None
        fresh_reason = ""
        fresh_detail = ""
        if qpr is None or not qpr.private:
            fresh_reason = "public-repo"
            fresh_detail = "GitHub reports this repository is public; never auto-merging a public repository"
        else:
            try:
                fresh_qpr = read_queue_pr(gh, setting.repo, number)
            except leadmerge.Unreadable as exc:
                fresh_reason = "cannot-tell"
                fresh_detail = str(exc)
            else:
                if not fresh_qpr.private:
                    fresh_reason = "public-repo"
                    fresh_detail = "GitHub reports this repository became public; refusing --merge-dev"
                elif fresh_qpr.pr.state != "open" or fresh_qpr.pr.merged:
                    fresh_reason = "pr-closed"
                    fresh_detail = "the pull request is no longer open"
                elif fresh_qpr.pr.head != item.head:
                    fresh_reason = "head-moved"
                    fresh_detail = f"head moved from {item.head[:12]} to {fresh_qpr.pr.head[:12]} before merge"
                elif fresh_qpr.pr.base_ref != qpr.pr.base_ref:
                    fresh_reason = "base-branch"
                    fresh_detail = f"base branch changed from {qpr.pr.base_ref} to {fresh_qpr.pr.base_ref} before merge"
        if fresh_reason:
            refused_code = EXIT[fresh_reason]
            refused_item = QueueItemResult(
                number=number,
                status="refused",
                reason=fresh_reason,
                detail=fresh_detail,
                head=item.head,
                tree_hash=item.tree_hash,
                updated_branch=item.updated_branch,
                review_gate=item.review_gate,
                merge_command=item.merge_command if fresh_reason == "public-repo" else "",
                owner_gh_command=item.owner_gh_command if fresh_reason == "public-repo" else "",
                exit_code=refused_code,
            )
            results.append(refused_item)
            for rest in queue[idx + 1 :]:
                results.append(
                    QueueItemResult(
                        number=rest,
                        status="queued",
                        reason="",
                        detail=f"waiting behind PR #{number}",
                    )
                )
            return QueueReport(
                code=refused_code,
                result="refused",
                reason=fresh_reason,
                detail=fresh_detail,
                repo=setting.repo,
                stage=setting.stage,
                gate=setting.gate,
                gate_app_id=setting.gate_app_id,
                merge_dev=merge_dev,
                items=tuple(results),
            )

        merged_outcome = leadmerge.merge(
            gh,
            setting,
            number,
            item.head,
            wait=0,
            delete_branch=delete_branch,
            clock=clock,
            sleep=sleep,
        )
        if merged_outcome.result != "merged":
            failed_item = QueueItemResult(
                number=number,
                status="refused",
                reason=merged_outcome.reason,
                detail=merged_outcome.detail,
                head=item.head,
                tree_hash=item.tree_hash,
                updated_branch=item.updated_branch,
                review_gate=item.review_gate,
                exit_code=merged_outcome.code,
            )
            results.append(failed_item)
            for rest in queue[idx + 1 :]:
                results.append(
                    QueueItemResult(
                        number=rest,
                        status="queued",
                        reason="",
                        detail=f"waiting behind PR #{number}",
                    )
                )
            return QueueReport(
                code=merged_outcome.code,
                result="refused",
                reason=merged_outcome.reason,
                detail=f"merge refused on PR #{number} ({merged_outcome.reason}): {merged_outcome.detail}",
                repo=setting.repo,
                stage=setting.stage,
                gate=setting.gate,
                gate_app_id=setting.gate_app_id,
                merge_dev=merge_dev,
                items=tuple(results),
            )

        results.append(
            QueueItemResult(
                number=number,
                status="merged",
                reason="",
                detail=f"merged head={item.head[:12]} merge={merged_outcome.merge_commit[:12]}",
                head=item.head,
                tree_hash=item.tree_hash,
                merge_commit=merged_outcome.merge_commit,
                updated_branch=item.updated_branch,
                review_gate=item.review_gate,
                exit_code=0,
            )
        )

    merged_count = sum(1 for item in results if item.status == "merged")
    already_count = sum(1 for item in results if item.status == "already-merged")
    return QueueReport(
        code=0,
        result="completed",
        reason="",
        detail=f"queue complete ({merged_count} merged, {already_count} already merged)",
        repo=setting.repo,
        stage=setting.stage,
        gate=setting.gate,
        gate_app_id=setting.gate_app_id,
        merge_dev=merge_dev,
        items=tuple(results),
    )
