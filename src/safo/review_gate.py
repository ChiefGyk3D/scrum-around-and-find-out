# SPDX-License-Identifier: Apache-2.0
"""Local Daybreak receipts and the Bash PreToolUse gate for pull requests."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from safo import bounded, frameworks, output, shellunits, trust
from safo.agyhook import read_bounded_stdin
from safo.errors import SafoError
from safo.gitconfig import base_git_env, remote_url_is_repo
from safo.idea_gate_io import run_bounded

LIMIT = 65536
CLASSES = frozenset(["F1", "S1", "O1", "L1", "P1", "B1", "E1", "K1", "T1", "D1", "G1", "X1"])
SEVERITIES = ("Critical", "High", "Medium", "Low")
_EMPTY_TABLE_SENTINELS = frozenset(
    {"none", "none.", "no findings", "no findings.", "no open findings", "no open findings."}
)
_EMPTY_CELL_FILLERS = frozenset({"", "-", "--", "---", "\u2014", "n/a", "none"})
REMEDY = (
    "Run safo-codex-run --class security --reviewed-commit COMMIT --prompt-file PROMPT for the committed diff, "
    "then safo-review-gate record --worktree PATH --report FILE and retry from that worktree."
)
AMBIENT_TARGET_ENV = frozenset(
    {
        "GH_REPO",
        "GH_HOST",
        "CDPATH",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_CONFIG",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_NAMESPACE",
        "GIT_SUPER_PREFIX",
    }
)
ERRORS = (OSError, ValueError, SafoError, subprocess.SubprocessError, shellunits.Unreadable)
Data = dict[str, Any]


class ReviewGateError(ValueError):
    """Review evidence cannot clear the current worktree."""


class Refusal(ReviewGateError):
    """Only fixed, safe explanations can reach hook output."""


def _eligible(report: Data) -> None:
    counts = report.get("open_findings")
    if (
        report.get("stop_rule") not in ("S1", "S2")
        or report.get("not_covered") != ""
        or not isinstance(counts, dict)
        or set(counts) != set(SEVERITIES)
        or any(type(n) is not int or n < 0 for n in counts.values())
        or counts["Critical"]
        or counts["High"]
        or (report.get("stop_rule") == "S1" and counts["Medium"])
    ):
        raise Refusal(
            "Review requires S1 (zero Critical, High or Medium) or S2 (zero Critical or High) and complete coverage."
        )


def _is_empty_table_row(cells: list[str]) -> bool:
    allowed = _EMPTY_TABLE_SENTINELS | _EMPTY_CELL_FILLERS
    return bool(
        cells
        and cells[0] in allowed
        and any(cell in _EMPTY_TABLE_SENTINELS for cell in cells)
        and all(cell in allowed for cell in cells)
    )


def _required_frameworks_for_state(state: Data) -> tuple[str, ...]:
    changed = state.get("changed_files")
    if not isinstance(changed, list) or not changed or state.get("docs_only") is True:
        return ()
    try:
        return frameworks.required_frameworks(changed)
    except frameworks.FrameworkError:
        raise Refusal("Cannot classify changed paths for framework coverage.") from None


def parse_daybreak_report(
    text: str, *, state: Data | None = None, required_frameworks: Sequence[str] | None = None
) -> Data:
    bound = False
    has_frameworks = False
    counts = dict.fromkeys(SEVERITIES, 0)
    fields: dict[str, str] = {}
    header: list[str] = []
    separated = False
    finding_rows = 0
    empty_sentinel = False
    table_ended = False
    for raw in text.splitlines():
        if re.match(r"(?i)^[ \t]*(?:Reviewed-)?(?:Commit|Tree)[ \t]*:", raw):
            binding = re.fullmatch(r"(?:Reviewed-)?(Commit|Tree): ([0-9a-f]{40})", raw)
            if not binding or bound:
                raise Refusal("Malformed or repeated review binding.")
            key = "head_sha" if binding[1] == "Commit" else "tree_hash"
            if state is not None and binding[2] != state[key]:
                raise Refusal("Review binding does not match the current commit or tree.")
            bound = True
            continue
        if raw.startswith("FRAMEWORKS_COVERED:"):
            if has_frameworks or (header and not separated):
                raise Refusal("Malformed or repeated FRAMEWORKS_COVERED line.")
            has_frameworks = True
            if separated:
                table_ended = True
            continue
        line = raw.strip().replace("**", "").replace("`", "")
        if not line:
            continue
        match = re.fullmatch(r"(COVERED|NOT COVERED|Stop rule)\s*:\s*(.*)", line, re.I)
        if match:
            key = match[1].lower()
            if key in fields or not separated:
                raise Refusal("Missing table or repeated report field.")
            fields[key] = match[2].strip()
        elif "|" in line:
            cells = [s.strip().lower() for s in line.removeprefix("|").removesuffix("|").split("|")]
            if fields or table_ended:
                raise Refusal("Unexpected table after coverage.")
            if not header:
                if cells.count("severity") != 1 or len(set(cells)) != len(cells):
                    raise Refusal("Expected a findings table with one severity column.")
                header = cells
                continue
            if (
                separated
                and finding_rows == 0
                and not empty_sentinel
                and (len(cells) == len(header) or (len(cells) == 1 and line.startswith("|") and line.endswith("|")))
                and _is_empty_table_row(cells)
            ):
                empty_sentinel = True
                table_ended = True
                continue
            if len(cells) != len(header):
                raise Refusal("Malformed findings row.")
            if not separated:
                if not all(re.fullmatch(":?-+:?", s) for s in cells):
                    raise Refusal("Missing Markdown table separator.")
                separated = True
                continue
            severity = cells[header.index("severity")].capitalize()
            if severity not in SEVERITIES:
                raise Refusal("Unknown finding severity.")
            finding_rows += 1
            if "status" not in header or cells[header.index("status")] not in ("closed", "fixed", "resolved"):
                counts[severity] += 1
        elif (
            separated
            and not fields
            and finding_rows == 0
            and not empty_sentinel
            and not table_ended
            and line.lower() in _EMPTY_TABLE_SENTINELS
        ):
            empty_sentinel = True
            table_ended = True
        else:
            raise Refusal("Unexpected text inside review results.")
    if state is not None and not bound:
        raise Refusal("Report must include Reviewed-Commit or Reviewed-Tree with the full SHA.")
    if not CLASSES.issubset(re.findall(r"\b[A-Z]1\b", fields.get("covered", ""))) or "not covered" not in fields:
        raise Refusal("Missing review coverage.")
    missing = fields["not covered"].lower()
    report: Data = {
        "stop_rule": fields.get("stop rule", ""),
        "open_findings": counts,
        "not_covered": "" if missing in ("", "none", "none.", "[]") else missing,
    }
    _eligible(report)
    req: tuple[str, ...] | None = None
    if required_frameworks is not None:
        req = tuple(required_frameworks)
    elif state is not None:
        state_req = _required_frameworks_for_state(state)
        if state_req:
            req = state_req
    if req is not None:
        verdict = frameworks.validate_framework_coverage(text, req)
        if not verdict.ok:
            raise Refusal(f"Framework coverage check failed: {verdict.errors[0]}")
        report["required_frameworks"] = list(req)
    elif has_frameworks:
        verdict = frameworks.validate_framework_coverage(text, ("CIA",))
        if not verdict.ok:
            raise Refusal(f"Framework coverage check failed: {verdict.errors[0]}")
    return report


_AGENT_DOC_NAMES = frozenset({"AGENTS.md", "CLAUDE.md", "GEMINI.md", "SKILL.md", "COPILOT.md"})
_AGENT_DIR_NAMES = frozenset({".github", ".agents", ".claude", ".gemini", ".codex"})
_NON_DOC_PREFIXES = ("scripts/", "src/", "tools/", "tests/")


def _docs(path: str) -> bool:
    parts = Path(path).parts
    if not parts or parts[-1] in _AGENT_DOC_NAMES:
        return False
    if any(part in _AGENT_DIR_NAMES for part in parts[:-1]):
        return False
    return path.endswith((".md", ".txt")) and not path.startswith(_NON_DOC_PREFIXES)


def inspect_worktree(
    worktree_path: Path | str,
    base_ref: str | None = None,
    *,
    head_ref: str | None = None,
    repo: str | None = None,
) -> Data:
    def git(*args: str, optional: bool = False) -> bytes:
        result = run_bounded(
            [
                "/usr/bin/git",
                "-C",
                os.fspath(worktree_path),
                "--no-optional-locks",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "protocol.allow=never",
                "--no-replace-objects",
                *args,
            ],
            env={**base_git_env(os.devnull), "PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            out_cap=bounded.MAX_BYTES,
            err_cap=0,
            timeout=10,
        )
        if result.timed_out or result.out_capped:
            raise Refusal("Git inspection exceeded the time or output limit.")
        if optional and result.rc == 1:
            return b""
        if result.rc != 0:
            raise Refusal("Cannot inspect Git state or resolve the PR base.")
        return result.out

    def diff(*args: str) -> tuple[list[str], bool]:
        raw = git(
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--ignore-submodules=none",
            "--no-renames",
            "--raw",
            "-z",
            *args,
            "--",
        )
        entries = raw.split(b"\0")
        if entries.pop() or len(entries) % 2:
            raise Refusal("Malformed Git diff.")
        paths = []
        docs = True
        for i in range(0, len(entries), 2):
            old, new, _, _, status = entries[i].split()
            path = entries[i + 1].decode()
            paths.append(path)
            if not _docs(path) or (old, new, status) not in (
                (b":000000", b"100644", b"A"),
                (b":100644", b"100644", b"M"),
                (b":100644", b"000000", b"D"),
            ):
                docs = False
        return paths, docs

    def check_head(expected: str) -> None:
        if not re.fullmatch(r"[\w][\w./-]*", expected) or ".." in expected or expected == "HEAD":
            raise Refusal("Invalid PR head branch.")
        raw_head_ref = git("symbolic-ref", "--quiet", "HEAD", optional=True).strip()
        if not raw_head_ref.startswith(b"refs/heads/"):
            raise Refusal("PR head requires a checked-out local branch.")
        try:
            checked_out = raw_head_ref.removeprefix(b"refs/heads/").decode("utf-8")
        except UnicodeDecodeError:
            raise Refusal("PR head does not match the checked-out branch.") from None
        if checked_out != expected:
            raise Refusal("PR head does not match the checked-out branch.")

    def check_repo(expected: str) -> None:
        parts = expected.split("/")
        if (
            len(parts) != 2
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", parts[0]) is None
            or re.fullmatch(r"[A-Za-z0-9._-]+", parts[1]) is None
            or parts[1] in (".", "..")
            or parts[1].startswith("-")
            or ".." in expected
            or expected.endswith(".git")
        ):
            raise Refusal("Invalid PR repository.")
        raw_urls = git("config", "--get-all", "-z", "remote.origin.url", optional=True)
        if not raw_urls or not raw_urls.endswith(b"\0"):
            raise Refusal("PR repository does not match the worktree origin remote.")
        urls = raw_urls[:-1].split(b"\0")
        raw_push = git("config", "--get-all", "-z", "remote.origin.pushurl", optional=True)
        if raw_push:
            if not raw_push.endswith(b"\0"):
                raise Refusal("Malformed origin push URL configuration.")
            urls.extend(raw_push[:-1].split(b"\0"))
        for raw_url in urls:
            try:
                url = raw_url.decode("utf-8")
            except UnicodeDecodeError:
                raise Refusal("PR repository does not match the worktree origin remote.") from None
            if not remote_url_is_repo(url, expected, "github.com"):
                raise Refusal("PR repository does not match the worktree origin remote.")

    if base_ref is None:
        if git("symbolic-ref", "--quiet", "refs/remotes/origin/HEAD", optional=True).strip() != (
            b"refs/remotes/origin/main"
        ):
            raise Refusal("Specify the PR base explicitly when the default is unknown or differs from main.")
        base_ref = "origin/main"
    if head_ref is not None:
        check_head(head_ref)
    if repo is not None:
        check_repo(repo)
    branch = base_ref.removeprefix("origin/")
    if not re.fullmatch(r"[\w][\w./-]*", branch) or ".." in branch or branch == "HEAD":
        raise Refusal("Invalid base reference.")
    remote = "refs/remotes/origin/" + branch
    base = git("rev-parse", "--verify", "--quiet", remote, optional=True)
    if base:
        base_ref = "origin/" + branch
    elif base_ref.startswith("origin/"):
        raise Refusal("Missing remote base reference.")
    else:
        base = git("rev-parse", "--verify", "refs/heads/" + branch)
    base_sha = base.strip().decode()
    head = git("rev-parse", "--verify", "HEAD").strip().decode()
    tree = git("rev-parse", "--verify", "HEAD^{tree}").strip().decode()
    if not all(re.fullmatch("[a-f0-9]{40}(?:[a-f0-9]{24})?", h) for h in (head, tree, base_sha)):
        raise Refusal("Invalid Git object ID.")
    changed, docs = diff(base_sha + "...HEAD")
    if not diff("--cached", "HEAD")[1] or not diff()[1]:
        raise Refusal("Commit or restore tracked code changes before review.")
    if head != git("rev-parse", "--verify", "HEAD").strip().decode():
        raise Refusal("HEAD changed during inspection.")
    if head_ref is not None:
        check_head(head_ref)
    return {
        "head_sha": head,
        "tree_hash": tree,
        "changed_files": changed,
        "docs_only": docs,
        "base_ref": base_ref,
        "base_sha": base_sha,
    }


def _broker() -> bool:
    mode = os.environ.get("SAFO_REVIEW_GATE_BROKER", "0")
    if mode not in ("0", "1"):
        raise Refusal("Invalid broker mode.")
    return mode == "1"


def _receipts(directory: Path | None) -> Path:
    return directory or Path(
        os.environ.get("SAFO_REVIEW_RECEIPTS_DIR", Path.home() / ".local/state/safo/review-receipts")
    )


@contextmanager
def _directory(path: Path, *, create: bool = False, receipts: bool = False) -> Iterator[int]:
    broker = _broker()
    if broker and (create or not path.is_absolute()):
        raise Refusal("Broker evidence requires absolute, read-only paths.")
    path = Path(path).absolute()
    flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
    fd = os.open(path.anchor, flags)
    try:
        root_owner = os.fstat(fd).st_uid
        for part in path.parts[1:]:
            # The filesystem root may have an unmapped UID in a user namespace.
            parent = os.fstat(fd)
            if broker and (parent.st_uid != 0 or parent.st_mode & trust.GROUP_OR_OTHER_WRITE):
                raise Refusal("Broker paths require protected root-owned ancestors.")
            if parent.st_uid != root_owner or (
                parent.st_mode & trust.GROUP_OR_OTHER_WRITE and not parent.st_mode & stat.S_ISVTX
            ):
                trust._check_directory(fd, allow_private_group=True)
            if part == "..":
                raise Refusal("Invalid receipt directory.")
            try:
                child = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(part, 0o700, dir_fd=fd)
                child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        if info.st_uid != (0 if broker else trust.effective_uid()) or info.st_mode & trust.GROUP_OR_OTHER_WRITE:
            raise Refusal("Unsafe evidence directory ownership or permissions.")
        if receipts and stat.S_IMODE(info.st_mode) not in ((0o750, 0o700) if broker else (0o700,)):
            raise Refusal("Use a private receipt directory.")
        yield fd
    finally:
        os.close(fd)


def _read(
    path: Path | str, limit: int, directory: int | None = None, *, receipt: bool = False
) -> tuple[bytes, os.stat_result]:
    broker = _broker()
    if broker and directory is None:
        with _directory(Path(path).parent) as parent:
            return _read(Path(path).name, limit, parent)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        info = trust._check_file(fd, allow_root=broker)
        if broker and info.st_uid != 0:
            raise Refusal("Broker evidence must be root-owned.")
        if info.st_nlink != 1:
            raise Refusal("Expected single-link evidence.")
        if receipt and stat.S_IMODE(info.st_mode) not in ((0o640, 0o600) if broker else (0o600,)):
            raise Refusal("Unsafe receipt permissions.")
        raw = stream.read(limit + 1)
        if len(raw) > limit or len(raw) != info.st_size or trust._snapshot(info) != trust._snapshot(os.fstat(fd)):
            raise Refusal("Oversized or unstable review file.")
        return raw, info


def _verified_report(
    state: Data, ledger_path: Path | None, *, path: Path | str | None = None, run_id: str | None = None
) -> Data:
    ledger = ledger_path or Path(
        os.environ.get("SAFO_CODEX_RUNS_LEDGER", Path.home() / ".local/state/safo/codex-runs.jsonl")
    )
    try:
        with _directory(ledger.parent) as parent:
            rows, _ = _read(ledger.name, bounded.MAX_FILE_BYTES, parent)
    except (OSError, SafoError) as error:
        raise Refusal("Cannot read the security run ledger.") from error
    requested = _read(path, 262144) if path is not None else None
    for line in reversed(rows.splitlines()):
        if not line.strip():
            continue
        row = bounded.loads(line)
        if not isinstance(row, dict):
            raise Refusal("Invalid run ledger entry.")
        identifier = row.get("run", row.get("run_id"))
        out = row.get("out")
        if (
            not isinstance(identifier, str)
            or not identifier
            or (run_id is not None and identifier != run_id)
            or row.get("status", "finished") != "finished"
            or row.get("class", row.get("cls")) != "security"
            or row.get("cls", "security") != "security"
            or type(row.get("exit")) is not int
            or row["exit"] != 0
            or not isinstance(out, str)
            or not os.path.isabs(out)
        ):
            continue
        if requested is not None:
            raw, info = requested
            try:
                current = os.stat(out, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if not os.path.samestat(info, current) or trust._snapshot(info) != trust._snapshot(current):
                continue
        else:
            raw, _ = _read(out, 262144)
        reviewed_commit = row.get("reviewed_commit")
        if not isinstance(reviewed_commit, str) or len(state["head_sha"]) != 40 or reviewed_commit != state["head_sha"]:
            raise Refusal("Ledger commit does not match the current commit.")
        return {
            **parse_daybreak_report(raw.decode(), state=state),
            "ledger_run_id": identifier,
            "ledger_out": out,
            "report_sha256": hashlib.sha256(raw).hexdigest(),
        }
    raise Refusal("No successful security run matches the report.")


def _checksum(fields: Data) -> str:
    """Detect edits to otherwise valid fields. This is not a signature."""
    return hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest()


def record_receipt(
    worktree_path: Path | str,
    run_out_path: Path | str,
    *,
    receipts_dir: Path | None = None,
    base_ref: str | None = None,
    ledger_path: Path | None = None,
) -> Data:
    if _broker():
        raise Refusal("Broker evidence is read-only.")
    state = inspect_worktree(worktree_path, base_ref)
    report = _verified_report(state, ledger_path, path=run_out_path)
    receipt = {
        **state,
        **report,
        "recorded_at": datetime.now(UTC).isoformat(),
    }
    receipt["receipt_sha256"] = _checksum(receipt)
    encoded = json.dumps(receipt, sort_keys=True).encode()
    if len(encoded) > LIMIT:
        raise Refusal("Receipt exceeds size limit.")
    with _directory(_receipts(receipts_dir), create=True, receipts=True) as directory:
        temp = ".review-" + secrets.token_hex(16)
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, "wb") as handle:
                os.fchmod(fd, 0o600)
                handle.write(encoded)
                handle.flush()
                os.fsync(fd)
            os.replace(temp, receipt["tree_hash"] + ".json", src_dir_fd=directory, dst_dir_fd=directory)
        except BaseException:
            os.unlink(temp, dir_fd=directory)
            raise
        os.fsync(directory)
    return receipt


def framework_prompt(worktree_path: Path | str, *, base_ref: str | None = None) -> Data:
    """Compute required security frameworks and the Daybreak prompt block for the current diff."""
    state = inspect_worktree(worktree_path, base_ref)
    if state["docs_only"]:
        return {"docs_only": True, "required_frameworks": [], "prompt": ""}
    req = _required_frameworks_for_state(state)
    if not req:
        return {"docs_only": False, "required_frameworks": [], "prompt": ""}
    try:
        prompt_block = frameworks.format_framework_prompt(state["changed_files"])
    except frameworks.FrameworkError:
        raise Refusal("Cannot build framework prompt for changed paths.") from None
    return {"docs_only": False, "required_frameworks": list(req), "prompt": prompt_block}


def check_worktree(
    worktree_path: Path | str,
    *,
    receipts_dir: Path | None = None,
    base_ref: str | None = None,
    head_ref: str | None = None,
    repo: str | None = None,
    ledger_path: Path | None = None,
) -> Data:
    state = inspect_worktree(worktree_path, base_ref, head_ref=head_ref, repo=repo)
    if state["docs_only"]:
        return {"cleared": True, "reason": "Documentation only.", "tree_hash": state["tree_hash"]}
    expected_frameworks = list(_required_frameworks_for_state(state))
    with _directory(_receipts(receipts_dir), receipts=True) as directory:
        receipt = bounded.loads(_read(state["tree_hash"] + ".json", LIMIT, directory, receipt=True)[0], LIMIT)
    if (
        not isinstance(receipt, dict)
        or any(receipt.get(k) != v for k, v in state.items())
        or receipt.get("docs_only") is not False
        or (expected_frameworks and receipt.get("required_frameworks") != expected_frameworks)
    ):
        raise Refusal("Receipt does not match the current commit and diff.")
    _eligible(receipt)
    checksum = receipt.pop("receipt_sha256", None)
    if checksum != _checksum(receipt):
        raise Refusal("Review receipt checksum mismatch.")
    digest = receipt.get("report_sha256")
    stamp = receipt.get("recorded_at")
    if (
        not isinstance(digest, str)
        or not re.fullmatch("[0-9a-f]{64}", digest)
        or not isinstance(stamp, str)
        or datetime.fromisoformat(stamp).tzinfo is None
    ):
        raise Refusal("Malformed review receipt.")
    run_id = receipt.get("ledger_run_id")
    if not isinstance(run_id, str) or not run_id:
        raise Refusal("Missing security run ID.")
    verified = _verified_report(state, ledger_path, run_id=run_id)
    if any(receipt.get(k) != v for k, v in verified.items()):
        raise Refusal("The recorded security report has changed.")
    return {"cleared": True, "tree_hash": state["tree_hash"], "reason": "Daybreak receipt verified."}


def _pr_options(args: list[str | None]) -> tuple[str | None, str | None, str | None]:
    base: str | None = None
    head: str | None = None
    repo: str | None = None
    words = iter(args)
    for arg in words:
        if arg is None or arg == "--" or arg.startswith("-C"):
            raise Refusal("Use a literal PR target.")
        if arg in ("--base", "-B"):
            value = next(words, None)
            if base is not None or not value or value.startswith("origin/"):
                raise Refusal("Specify a single literal base branch.")
            base = value
        elif arg.startswith("--base="):
            value = arg[7:]
            if base is not None or not value or value.startswith("origin/"):
                raise Refusal("Specify a single literal base branch.")
            base = value
        elif arg.startswith("-B"):
            value = arg[2:].removeprefix("=")
            if base is not None or not value or value.startswith("origin/"):
                raise Refusal("Specify a single literal base branch.")
            base = value
        elif arg in ("--head", "-H"):
            value = next(words, None)
            if head is not None or not value:
                raise Refusal("Specify a single literal head branch.")
            head = value
        elif arg.startswith("--head="):
            value = arg[7:]
            if head is not None or not value:
                raise Refusal("Specify a single literal head branch.")
            head = value
        elif arg.startswith("-H"):
            value = arg[2:]
            if head is not None or not value:
                raise Refusal("Specify a single literal head branch.")
            head = value
        elif arg in ("--repo", "-R"):
            value = next(words, None)
            if repo is not None or not value:
                raise Refusal("Specify a single literal repository.")
            repo = value
        elif arg.startswith("--repo="):
            value = arg[7:]
            if repo is not None or not value:
                raise Refusal("Specify a single literal repository.")
            repo = value
        elif arg.startswith("-R"):
            value = arg[2:]
            if repo is not None or not value:
                raise Refusal("Specify a single literal repository.")
            repo = value
        elif arg.startswith(("--base", "--head", "--repo")) or re.match(r"^-[^-]*[BHRC]", arg):
            raise Refusal("Ambiguous PR options.")
    return base, head, repo


# Keep path punctuation inside words. Quotes also delimit arguments in embedded commands.
_API_BOUNDARY = r"""[\s;&|()<>'"]"""
_API_MUTATION = re.compile(
    rf"(?:^|{_API_BOUNDARY})(?:"
    rf"(?:-X=?|--method=)?(?i:post)(?=$|{_API_BOUNDARY})"
    rf"|-[fF]|--(?:raw-field|field|input)(?==|$|{_API_BOUNDARY}))"
)


def _api_creation(command: str, tokens: set[str]) -> bool:
    if not {"gh", "api"} <= tokens:
        return False
    return "createpullrequest" in tokens or bool({"pulls", "graphql"} & tokens and _API_MUTATION.search(command))


def _gh_args(arguments: list[shellunits.Word]) -> list[str | None]:
    args = [word.value for word in arguments]
    # An unquoted query separator looks like a glob. Only recover a repository
    # endpoint for a default GET, optionally followed by a literal jq filter.
    if args[:2] == ["api", None] and (len(args) == 2 or (len(args) == 4 and args[2] in ("--jq", "-q"))):
        endpoint = arguments[1].raw
        if re.fullmatch(r"/?repos/[\w.-]+/[\w.-]+/[\w./-]+\?[\w.-]+=[\w.-]+", endpoint) and not re.search(
            r"\b(?:pulls|graphql)\b", endpoint, re.I
        ):
            args[1] = endpoint
    return args


def _api_args_creation(args: list[str | None]) -> bool:
    if None in args:
        return True
    words = [arg for arg in args if arg]
    tokens = set(re.findall(r"\b\w+\b", " ".join(words).lower()))
    return "createpullrequest" in tokens or bool(
        {"pulls", "graphql"} & tokens
        and any(
            arg.lower() in ("post", "--method=post") or (arg.startswith("-") and _API_MUTATION.match(arg))
            for arg in words
        )
    )


def _wrapped_creation(call: shellunits.Eff) -> bool:
    # A wrapper option's operand or timeout duration can mask the effective
    # command. Inspect the original parsed words, including nested wrappers.
    if not call.wrapped:
        return False
    words = iter(call.unit.words)
    for word in words:
        if word.value and Path(word.value).name == "gh":
            break
    else:
        return False
    args = _gh_args(list(words))
    if "pr" in args and ("create" in args or None in args):
        return True
    if "api" not in args:
        return False
    return _api_args_creation(args)


def _target(command: str, cwd: object) -> tuple[Path, str | None, str | None, str | None] | None:
    """Resolve one static target. Never execute or expand shell input."""
    ambiguous = Refusal("Use a literal gh pr create command in the intended worktree.")
    counter = shellunits._Counter()
    calls: list[shellunits.Eff] = []
    try:
        units = shellunits.parse(command, counter, shellunits._no_tick)
        for unit in units:
            shellunits.effective(unit, counter, shellunits._no_tick, 0, calls)
    except shellunits.Unreadable:
        if re.search(r"\bgh\b|\bpr\b.*create", command, re.S | re.I):
            raise ambiguous from None
        return None

    tokens = set(re.findall(r"\b\w+\b", command.lower()))
    creates = {"gh", "pr", "create"} <= tokens
    posts = _api_creation(command, tokens)
    wrapped = any(
        shellunits._INTERPRETER.fullmatch(c.cmd)
        or c.cmd in shellunits.SHELLS
        or c.cmd == "eval"
        or any(w.value and Path(w.value).name == "xargs" for w in c.unit.words)
        for c in calls
    )
    if posts and wrapped:
        raise ambiguous
    if creates and any(shellunits._INTERPRETER.fullmatch(c.cmd) for c in calls):
        raise ambiguous
    found: tuple[Path, str | None, str | None, str | None] | None = None
    for index, call in enumerate(calls):
        if _wrapped_creation(call):
            raise ambiguous
        if call.cmd != "gh":
            continue
        args = _gh_args(call.args)
        if posts and None in args:
            raise ambiguous
        if "api" in args:
            if _api_args_creation(args):
                raise ambiguous
            continue
        if args and args[0] and not args[0].startswith("-") and args[0] != "pr":
            continue
        if "pr" not in args and None not in args:
            continue
        if "create" not in args and None not in args:
            continue
        if len(args) >= 2 and args[0] == "pr" and args[1] and args[1].isalpha() and args[1] != "create":
            continue
        if found is not None or None in args or not isinstance(cwd, str) or not os.path.isabs(cwd):
            raise ambiguous
        target = Path(cwd)
        prior = calls[:index]
        if index != len(calls) - 1 or len(calls) != len(units) or index > 1:
            raise ambiguous
        # Match the original quoted words, so only the gap between units can be an operator.
        cursor = 0
        literal = command.strip(" \t\n")
        for position, unit in enumerate(units):
            if position:
                if not literal.startswith("&&", cursor):
                    raise ambiguous
                cursor += 2
            for word in unit.words:
                while cursor < len(literal) and literal[cursor] in " \t":
                    cursor += 1
                if not literal.startswith(word.raw, cursor):
                    raise ambiguous
                cursor += len(word.raw)
            while cursor < len(literal) and literal[cursor] in " \t":
                cursor += 1
        if cursor != len(literal) or call.wrapped or Path(call.unit.words[0].value or "").name != "gh":
            raise ambiguous
        if prior:
            if prior[0].cmd != "cd" or prior[0].wrapped or prior[0].unit.words[0].value != "cd":
                raise ambiguous
            values = [w.value for w in prior[0].args]
            if values[:1] == ["--"]:
                values = values[1:]
            if len(values) != 1 or not values[0] or not Path(values[0]).is_absolute():
                raise ambiguous
            target = Path(values[0])
        if args[:1] == ["-C"] and len(args) > 2 and args[1]:
            target /= args[1]
            args = args[2:]
        if (
            args[:2] != ["pr", "create"]
            or re.search(r"\b(?:GH_REPO|GH_HOST|GIT_\w+|CDPATH)=", command)
            or any(os.environ.get(name) for name in AMBIENT_TARGET_ENV)
            or any(k.startswith("GIT_CONFIG") and v for k, v in os.environ.items())
        ):
            raise ambiguous
        base, head, repo = _pr_options(args[2:])
        found = target, base, head, repo
    if found is None and creates and wrapped:
        raise ambiguous
    return found


def _reason(error: Exception) -> str:
    detail = str(error) if isinstance(error, Refusal) else "Cannot verify the hook input, Git state or review receipt."
    return f"{detail} {REMEDY}"


def _decision(allowed: bool, reason: str) -> Data:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow" if allowed else "deny",
            "permissionDecisionReason": reason,
        }
    }


def evaluate_hook_event(payload: Data, *, receipts_dir: Path | None = None) -> Data | None:
    try:
        if not isinstance(payload, dict):
            raise Refusal("Invalid hook event.")
        if payload.get("tool_name", "Bash") != "Bash":
            return None
        inputs = payload.get("tool_input")
        command = inputs.get("command") if isinstance(inputs, dict) else None
        if not isinstance(command, str) or not command.strip() or "\0" in command:
            raise Refusal("Invalid Bash command.")
        target = _target(command, payload.get("cwd"))
        if target is None:
            return None
        status = check_worktree(
            target[0],
            receipts_dir=receipts_dir,
            base_ref=target[1],
            head_ref=target[2],
            repo=target[3],
        )
        return _decision(True, status["reason"])
    except ERRORS as error:
        return _decision(False, _reason(error))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="safo-review-gate", description=__doc__)
    modes = parser.add_subparsers(dest="mode")
    modes.add_parser("hook", help="read a Bash PreToolUse event (default)")
    for name in ("check", "record", "prompt"):
        sub = modes.add_parser(name)
        sub.add_argument("--worktree", type=Path, required=True)
        sub.add_argument("--base", help="Explicit PR base branch")
        if name == "record":
            sub.add_argument("--report", type=Path, required=True)
    args = parser.parse_args(argv)
    result: Data | None
    code = 0
    try:
        if args.mode == "record":
            receipt = record_receipt(args.worktree, args.report, base_ref=args.base)
            result = {
                "recorded": True,
                "tree_hash": receipt["tree_hash"],
                "stop_rule": receipt["stop_rule"],
                "required_frameworks": receipt.get("required_frameworks", []),
            }
        elif args.mode == "check":
            result = check_worktree(args.worktree, base_ref=args.base)
        elif args.mode == "prompt":
            result = framework_prompt(args.worktree, base_ref=args.base)
        else:
            raw = read_bounded_stdin(sys.stdin, deadline=time.monotonic() + 5)
            result = evaluate_hook_event(bounded.loads(raw))
    except ERRORS as error:
        if args.mode in ("record", "check", "prompt"):
            result = {"cleared": False, "reason": _reason(error)}
            code = 2
        else:
            result = _decision(False, _reason(error))
    if result is not None:
        output.write(sys.stdout, json.dumps(result))
    return code


def run() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    run()
