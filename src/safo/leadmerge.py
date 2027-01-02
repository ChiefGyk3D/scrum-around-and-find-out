# SPDX-License-Identifier: Apache-2.0
"""The lead's merge: `safo merge PR --repo OWNER/NAME --head SHA` (#762, stage marker #767).

One command that merges one pull request, and only when every gate holds on the exact commit the caller pinned. It is
the tested path the lead uses for development work; a repository the owner has not marked `stage: development` in
agents.yaml (see `agentsfile.RepoSetting`) is production, and the command refuses without reading anything.

Gates, in this order; the first that does not hold refuses with its own reason and exit code (`EXIT`):

    production   the repo is not marked development (an unlisted repo is production): an owner merge is needed
    policy-override  the command line or environment tries to choose where the stage policy is read from
    pr-closed    the pull request is not open (closed, or already merged)
    head-moved   the head is not the pinned commit
    draft        a draft is never merged
    conflicting  GitHub says the PR does not merge cleanly
    behind       the branch is behind its base
    gate-*       the repo's named check run (default `CI green`), matched exactly, on the pinned commit, concluded
                 success: `gate-missing` (no such run on the pinned commit),
                 `gate-failed` (a run that is not a success). With
                 `gate_app_id` set, only a run from that GitHub App can satisfy the gate; one from another app is
                 `gate-missing`, but a failing same-named run from any app still refuses
    pending      the gate is queued or running, or GitHub has not computed mergeability yet
    threads      an unresolved review thread (outdated ones count)
    cannot-tell  any read that failed or came back in a shape this code does not know

Then `gh pr merge --squash --match-head-commit SHA` (never `--admin`, never `--auto`, `--delete-branch` only when
asked) and a read-back: the PR must read merged and carry a merge commit sha. Any miss is a non-zero exit.

`--wait N` re-reads, every INTERVAL seconds and for at most N seconds, while the answer is `pending` or the gate has not
appeared yet; every other refusal is final at once. The loop has a fixed interval and a cap on the number of reads, so
it can neither spin nor run unbounded, and one read costs at most three requests plus the threads query.

The credential is the one the rest of safo uses (SAFO_TOKEN, else the caller's `gh auth token`). It travels only in the
environment of the `gh` child (GH_TOKEN), never in an argument, and no message here ever carries it.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from safo.agentsfile import RepoSetting
from safo.threads import Gh, Thread, ThreadsError, fetch_threads, fetch_unresolved_thread_ids

INTERVAL = 15  # seconds between two reads under --wait: fixed
MAX_WAIT = 3600
EVAL_GRACE = 60  # seconds beyond --wait that the reads of one command may use in all: the hard deadline
RUN_PAGE = 100
MAX_RUN_PAGES = 10  # 1000 check runs; a full last page is "cannot tell", never "the gate is absent"
MAX_THREAD_PREVIEW = 5
SHA = re.compile(r"[0-9a-f]{40}")
SLUG = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}")
_ANSI_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])|\x9b[0-?]*[ -/]*[@-~]")
_UNSAFE_PATH_RE = re.compile(r"[^A-Za-z0-9._/@+? -]")

# Each refusal has its own exit code. 0 is a merge; 2 is a usage or configuration error (the command line's own).
EXIT: dict[str, int] = {
    "production": 10,
    "pr-closed": 11,
    "head-moved": 12,
    "gate-missing": 13,
    "gate-failed": 15,
    "pending": 16,
    "threads": 17,
    "behind": 18,
    "conflicting": 19,
    "draft": 20,
    "cannot-tell": 21,
    "merge-failed": 22,
    "readback": 23,
    "policy-override": 24,
    "base-branch": 25,
    "fork-head": 26,
    "blocked": 27,
    "unstable": 28,
    "merge-state": 29,
    "deadline": 30,
    "unattended": 31,
}


def owner_merge_command(repo: str, number: int, head: str, *, delete_branch: bool = False) -> str:
    """Return the exact head-pinned owner merge command (zero credentials or --admin/--auto)."""
    parts = ["gh", "pr", "merge", str(number), "-R", repo, "--squash", "--match-head-commit", head]
    if delete_branch:
        parts.append("--delete-branch")
    return " ".join(parts)


class Unreadable(Exception):
    """A read that failed or answered in an unknown shape. The message never carries what GitHub sent."""


@dataclass(frozen=True)
class Outcome:
    code: int
    result: str  # "merged" or "refused"
    reason: str  # "" for a merge, else a key of EXIT
    detail: str
    merge_commit: str = ""

    def line(self, repo: str, number: int) -> str:
        if self.result == "merged":
            return f"MERGED {repo}#{number} {self.detail}"
        return f"REFUSED {self.reason} {repo}#{number}: {self.detail}"


def refuse(reason: str, detail: str) -> Outcome:
    return Outcome(EXIT[reason], "refused", reason, detail)


# -- strict reads ----------------------------------------------------------------------------------------------------


def _get(gh: Gh, path: str) -> dict[str, Any]:
    try:
        data = gh.json(21, "api", path)
    except ThreadsError:
        raise Unreadable(f"the read of {path.split('?')[0].split('/')[-1] or 'GitHub'} failed") from None
    if not isinstance(data, dict):
        raise Unreadable("an answer from GitHub was not an object")
    return data


@dataclass(frozen=True)
class PullRequest:
    state: str
    merged: bool
    draft: bool
    head: str
    mergeable: bool | None
    mergeable_state: str
    merge_commit: str
    base_ref: str = ""
    default_branch: str = ""
    base_repo: str = ""  # full name, lower case
    head_repo: str | None = None  # full name, lower case; None when the head repository is gone


def _name(value: Any) -> str:
    if not isinstance(value, str) or not value or len(value) > 255 or not value.isprintable():
        raise Unreadable("the pull request answer is missing a field or has one of the wrong kind")
    return value


def read_pr(gh: Gh, repo: str, number: int) -> PullRequest:
    data = _get(gh, f"repos/{repo}/pulls/{number}")
    head, base = data.get("head"), data.get("base")
    if not isinstance(head, dict) or not isinstance(base, dict):
        raise Unreadable("the pull request answer is missing a field or has one of the wrong kind")
    state, merged, draft = data.get("state"), data.get("merged"), data.get("draft")
    mergeable, mstate, mcommit = data.get("mergeable"), data.get("mergeable_state"), data.get("merge_commit_sha")
    sha = head.get("sha")
    if not (isinstance(state, str) and isinstance(sha, str) and isinstance(mstate, str)):
        raise Unreadable("the pull request answer is missing a field or has one of the wrong kind")
    if not (isinstance(merged, bool) and isinstance(draft, bool)):
        raise Unreadable("the pull request answer is missing a field or has one of the wrong kind")
    if not (mergeable is None or isinstance(mergeable, bool)) or not (mcommit is None or isinstance(mcommit, str)):
        raise Unreadable("the pull request answer is missing a field or has one of the wrong kind")
    base_repo_obj, head_repo_obj = base.get("repo"), head.get("repo")
    if not isinstance(base_repo_obj, dict):
        raise Unreadable("the pull request answer has no base repository")
    base_repo = _name(base_repo_obj.get("full_name")).lower()
    if base_repo != repo.lower():
        raise Unreadable("the pull request answer is for a different repository")
    head_repo = None
    if head_repo_obj is not None:
        if not isinstance(head_repo_obj, dict):
            raise Unreadable("the pull request answer has a head repository of the wrong kind")
        head_repo = _name(head_repo_obj.get("full_name")).lower()
    return PullRequest(
        state,
        merged,
        draft,
        sha,
        mergeable,
        mstate,
        mcommit or "",
        _name(base.get("ref")),
        _name(base_repo_obj.get("default_branch")),
        base_repo,
        head_repo,
    )


@dataclass(frozen=True)
class CheckRun:
    name: str
    status: str
    conclusion: str
    head: str
    app_id: int | None = None  # the GitHub App that reported the run; None when GitHub named none


def read_runs(gh: Gh, repo: str, sha: str) -> list[CheckRun]:
    runs: list[CheckRun] = []
    for page in range(1, MAX_RUN_PAGES + 1):
        data = _get(gh, f"repos/{repo}/commits/{sha}/check-runs?per_page={RUN_PAGE}&filter=latest&page={page}")
        items = data.get("check_runs")
        if not isinstance(items, list):
            raise Unreadable("the check-run answer has no list")
        for item in items:
            if not isinstance(item, dict):
                raise Unreadable("a check run is not an object")
            name, status, conclusion, head = (item.get(k) for k in ("name", "status", "conclusion", "head_sha"))
            if not (isinstance(name, str) and isinstance(status, str) and isinstance(head, str)):
                raise Unreadable("a check run is missing a field or has one of the wrong kind")
            if conclusion is not None and not isinstance(conclusion, str):
                raise Unreadable("a check run has a conclusion of the wrong kind")
            app = item.get("app")
            if app is not None and not isinstance(app, dict):
                raise Unreadable("a check run has an app of the wrong kind")
            app_id = None if app is None else app.get("id")
            if app_id is not None and (isinstance(app_id, bool) or not isinstance(app_id, int)):
                raise Unreadable("a check run has an app id of the wrong kind")
            runs.append(CheckRun(name, status, conclusion or "", head, app_id))
        if len(items) < RUN_PAGE:
            return runs
    raise Unreadable(f"more than {RUN_PAGE * MAX_RUN_PAGES} check runs: not read in full")


# -- the gates -------------------------------------------------------------------------------------------------------


def judge_pr(pr: PullRequest, head: str) -> Outcome | None:
    """The gates that need only the pull request itself, in the documented order; None when all hold. What GitHub
    says about the overall merge state is judged after the gate (`judge_state`): while a required check is still
    running GitHub reports `blocked`, which would hide `pending`."""
    if pr.state != "open" or pr.merged:
        return refuse("pr-closed", "the pull request is not open")
    if pr.head != head:
        return refuse("head-moved", f"pinned {head[:12]}, head is now {pr.head[:12]}")
    if pr.base_ref != pr.default_branch:
        return refuse(
            "base-branch", f"the base is {_show(pr.base_ref)}, not the default branch {_show(pr.default_branch)}"
        )
    if pr.head_repo != pr.base_repo:
        return refuse("fork-head", "the head is in another repository (a fork, or a deleted one)")
    if pr.draft or pr.mergeable_state == "draft":
        return refuse("draft", "a draft is not merged")
    if pr.mergeable is False or pr.mergeable_state == "dirty":
        return refuse("conflicting", "the branch conflicts with its base")
    if pr.mergeable_state == "behind":
        return refuse("behind", "the branch is behind its base")
    return None


def _show(text: str) -> str:
    return f"`{text}`" if text.isascii() and re.fullmatch(r"[\w./+@=-]{1,100}", text) else "(odd name)"


def judge_state(pr: PullRequest) -> Outcome | None:
    """GitHub's own verdict on the merge: only the exact value `clean` passes."""
    if pr.mergeable is None or pr.mergeable_state == "unknown":
        return refuse("pending", "GitHub has not computed mergeability yet")
    if pr.mergeable_state == "clean":
        return None
    if pr.mergeable_state == "blocked":
        return refuse("blocked", "GitHub reports the merge as blocked (a required review or rule is not met)")
    if pr.mergeable_state == "unstable":
        return refuse("unstable", "GitHub reports the merge as unstable (a check that is not the gate failed)")
    return refuse("merge-state", "GitHub reports a merge state other than clean")


def judge_gate(runs: list[CheckRun], gate: str, head: str, app_id: int | None = None) -> Outcome | None:
    named = [r for r in runs if r.name == gate]  # exact, case-sensitive
    here = [r for r in named if r.head == head]
    if not here:
        return refuse("gate-missing", f"no `{gate}` check run on {head[:12]}")
    if app_id is not None:
        # A failing same-named run from any app still refuses; only a run from the pinned app can satisfy the gate.
        foreign = sorted(
            {
                r.conclusion or "none"
                for r in here
                if r.app_id != app_id and r.status == "completed" and r.conclusion != "success"
            }
        )
        if foreign:
            return refuse("gate-failed", f"`{gate}` concluded {', '.join(foreign)} on {head[:12]} (from another app)")
        here = [r for r in here if r.app_id == app_id]
        if not here:
            return refuse("gate-missing", f"no `{gate}` check run from app {app_id} on {head[:12]}")
    if any(r.status != "completed" for r in here):
        return refuse("pending", f"`{gate}` has not finished on {head[:12]}")
    bad = sorted({r.conclusion or "none" for r in here if r.conclusion != "success"})
    if bad:
        return refuse("gate-failed", f"`{gate}` concluded {', '.join(bad)} on {head[:12]}")
    return None


def _sanitize_path(path: str | None, limit: int = 80) -> str:
    """Strip ANSI escapes, control chars, newlines, and untrusted chars from a PR path."""
    if not path:
        return "?"
    cleaned = _ANSI_RE.sub("", path)
    cleaned = _UNSAFE_PATH_RE.sub("", cleaned)
    cleaned = " ".join(cleaned.split())
    return cleaned[:limit] if cleaned else "?"


def _format_blocked_threads(threads: list[Thread], repo: str, number: int) -> str:
    """Summarize unresolved threads found under mergeable_state=blocked with a bounded preview."""
    total = len(threads)
    outdated = sum(1 for item in threads if item.outdated)
    preview = ", ".join(f"{item.comment_id} {_sanitize_path(item.path)}" for item in threads[:MAX_THREAD_PREVIEW])
    extra = f" (+{total - MAX_THREAD_PREVIEW} more)" if total > MAX_THREAD_PREVIEW else ""
    return (
        f"{total} unresolved review thread(s) ({outdated} [outdated]): {preview}{extra}; "
        f"run: safo-threads list {repo} {number}"
    )


def _inspect_blocked_threads(gh: Gh, repo: str, number: int, blocked: Outcome) -> Outcome:
    """When GitHub reports `blocked`, surface unresolved review threads if any; fail closed on read error."""
    try:
        open_threads = fetch_threads(gh, repo, number)
    except ThreadsError:
        return refuse("blocked", f"{blocked.detail}; review threads could not be read")
    if open_threads:
        return refuse("threads", _format_blocked_threads(open_threads, repo, number))
    return blocked


def evaluate(gh: Gh, setting: RepoSetting, number: int, head: str) -> Outcome | None:
    """Every read gate, cheapest first; the threads query only once everything else holds. None means merge."""
    try:
        pr = read_pr(gh, setting.repo, number)
        verdict = judge_pr(pr, head) or judge_gate(
            read_runs(gh, setting.repo, head), setting.gate, head, setting.gate_app_id
        )
        verdict = verdict or judge_state(pr)
        if verdict is not None:
            if verdict.reason == "blocked":
                return _inspect_blocked_threads(gh, setting.repo, number, verdict)
            return verdict
        open_threads = fetch_unresolved_thread_ids(gh, setting.repo, number)
    except (Unreadable, ThreadsError) as err:
        text = str(err) if isinstance(err, Unreadable) else "the review-thread read failed"
        return refuse("cannot-tell", text)
    if open_threads:
        return refuse("threads", f"{len(open_threads)} unresolved review thread(s)")
    return None


# -- the merge -------------------------------------------------------------------------------------------------------


def settle(
    gh: Gh,
    setting: RepoSetting,
    number: int,
    head: str,
    wait: int,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
) -> Outcome | None:
    """evaluate(), repeated under --wait only for what can still change by itself. Every call gets at most the time
    left to a hard deadline (`wait` + EVAL_GRACE seconds from the start); past it nothing more is started."""
    start = clock()
    deadline = start + wait
    hard = deadline + EVAL_GRACE
    gh.timeout_for = lambda: hard - clock()
    reads = 0
    while True:
        reads += 1
        verdict = evaluate(gh, setting, number, head)
        if verdict is None:
            return None
        if clock() >= hard and verdict.reason == "cannot-tell":
            return refuse("deadline", f"the reads did not finish within {wait + EVAL_GRACE} seconds")
        can_change = verdict.reason in ("pending", "gate-missing")
        if not (wait and can_change) or reads > wait // INTERVAL or clock() + INTERVAL > deadline:
            return verdict
        sleep(INTERVAL)


def merge(
    gh: Gh,
    setting: RepoSetting,
    number: int,
    head: str,
    *,
    wait: int = 0,
    delete_branch: bool = False,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> Outcome:
    if setting.stage != "development":
        where = "production" if setting.listed else "not listed, so production"
        cmd = owner_merge_command(setting.repo, number, head, delete_branch=delete_branch)
        return refuse("production", f"{setting.repo} is {where}; an owner merge is needed; run: {cmd}")
    try:
        verdict = settle(gh, setting, number, head, wait, clock, sleep)
        if verdict is None:
            verdict = evaluate(gh, setting, number, head)
            if (
                verdict is not None
                and verdict.reason == "cannot-tell"
                and gh.timeout_for is not None
                and gh.timeout_for() <= 0
            ):
                verdict = refuse("deadline", f"the reads did not finish within {wait + EVAL_GRACE} seconds")
    finally:
        gh.timeout_for = None  # the merge call and its read-back each get a full timeout of their own
    if verdict is not None:
        return verdict
    argv = ["pr", "merge", str(number), "-R", setting.repo, "--squash", "--match-head-commit", head]
    if delete_branch:
        argv.append("--delete-branch")
    rc, _ = gh.call(*argv)
    try:  # settle what the call did by reading, whatever its exit code said
        after = read_pr(gh, setting.repo, number)
    except Unreadable:
        return refuse("merge-failed" if rc else "readback", "could not read the pull request back after the merge call")
    if rc != 0 and not after.merged:
        return refuse("merge-failed", f"gh refused the merge (exit {rc}); the pull request is not merged")
    if not (after.merged and after.state == "closed" and SHA.fullmatch(after.merge_commit)):
        return refuse(
            "readback",
            "the merge call was accepted, but the pull request does not read back as merged with a merge commit",
        )
    return Outcome(0, "merged", "", f"head={head[:12]} merge={after.merge_commit}", after.merge_commit)
