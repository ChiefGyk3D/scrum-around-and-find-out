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
from urllib.parse import unquote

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

    def __init__(self, message: str, *, reason_code: str = "review_gate_refusal", line: int | None = None) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.line = line


_BINDING_PREFIX_RE = re.compile(r"(?i)^[ \t]*(?:\*\*)?(?:Reviewed-)?(?:Commit|Tree)(?:\*\*)?[ \t]*:")
_BINDING_FULL_RE = re.compile(
    r"^(?:(?:Reviewed-)?(Commit|Tree):|\*\*(?:Reviewed-)?(Commit|Tree):\*\*|\*\*(?:Reviewed-)?(Commit|Tree)\*\*:)"
    r"[ \t]+(?:([0-9a-f]{40})|`([0-9a-f]{40})`|\*\*([0-9a-f]{40})\*\*)$"
)
BINDING_PREFIX_RE = _BINDING_PREFIX_RE
BINDING_FULL_RE = _BINDING_FULL_RE
_FRAMEWORKS_NEAR_RE = re.compile(r"(?i)^[ \t]*[*`_]*frameworks_covered[*`_]*[ \t]*:")
_PRE_TABLE_HEADING_RE = re.compile(
    r"^#{1,3}[ \t]+(?:Findings|Findings Table|Review Results|Security Review)[ \t]*$", re.I
)
_POST_TABLE_HEADING_RE = re.compile(r"^#{1,3}[ \t]+(?:Coverage|Review Coverage)[ \t]*$", re.I)
_HORIZONTAL_RULE_RE = re.compile(r"^(?:-{3,}|\*{3,}|_{3,})$")
_VERDICT_LINE_RE = re.compile(r"^verdict\s*:", re.I)
_FRAMEWORK_LINE_ERR_RE = re.compile(r"^Line (\d+):")
_COVERED_ENTRY_RE = re.compile(
    r"(F1|S1|O1|L1|P1|B1|E1|K1|T1|D1|G1|X1)"
    r"(?:[ \t]*:[ \t]*(?i:CLEAR|FOUND|N/A)|[ \t]*\([ \t]*(?i:CLEAR|FOUND|N/A)[ \t]*\))?"
)
_COVERED_SEP_RE = re.compile(r"[ \t]*[,;][ \t]*|[ \t]+")


def _validate_covered_classes(covered_text: str, line_no: int | None) -> None:
    text = covered_text.strip()
    if not text:
        raise Refusal(
            "Missing complete 12-class review coverage (F1 through X1) on COVERED line.",
            reason_code="missing_class_coverage",
            line=line_no,
        )
    seen: set[str] = set()
    pos = 0
    length = len(text)
    while pos < length:
        entry = _COVERED_ENTRY_RE.match(text, pos)
        if entry is None:
            raise Refusal(
                "COVERED line must list only the 12 class IDs (F1-X1) with optional CLEAR, FOUND, or N/A status.",
                reason_code="incomplete_class_coverage",
                line=line_no,
            )
        cls_id = entry.group(1)
        if cls_id in seen:
            raise Refusal(
                f"Duplicate class {cls_id} on COVERED line.",
                reason_code="duplicate_class_coverage",
                line=line_no,
            )
        seen.add(cls_id)
        pos = entry.end()
        if pos < length:
            sep = _COVERED_SEP_RE.match(text, pos)
            if sep is None or sep.end() >= length:
                raise Refusal(
                    "COVERED line must list only the 12 class IDs (F1-X1) with optional CLEAR, FOUND, or N/A status.",
                    reason_code="incomplete_class_coverage",
                    line=line_no,
                )
            pos = sep.end()
    if seen != CLASSES:
        raise Refusal(
            "Missing complete 12-class review coverage (F1 through X1) on COVERED line.",
            reason_code="missing_class_coverage",
            line=line_no,
        )


def _eligible(report: Data) -> None:
    msg = "Review requires S1 (zero Critical, High or Medium) or S2 (zero Critical or High) and complete coverage."
    if report.get("stop_rule") not in ("S1", "S2"):
        raise Refusal(msg, reason_code="ineligible_stop_rule")
    if report.get("not_covered") != "":
        raise Refusal(msg, reason_code="uncovered_scope")
    counts = report.get("open_findings")
    if (
        not isinstance(counts, dict)
        or set(counts) != set(SEVERITIES)
        or any(type(n) is not int or n < 0 for n in counts.values())
    ):
        raise Refusal(msg, reason_code="invalid_finding_counts")
    if counts["Critical"] or counts["High"] or (report.get("stop_rule") == "S1" and counts["Medium"]):
        raise Refusal(msg, reason_code="open_blocking_findings")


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
    """Parse a Daybreak security report strictly and fail closed on any unstructured prose.

    Security boundary (#1338):
    - Free-form prose and unstructured 'Verdict: CLEAR' summaries are ALWAYS refused so
      hidden findings, incomplete 12-class sweeps, missing Stage-2 framework declarations,
      cutoffs, or refusals cannot bypass the gate.
    - Only a closed set of non-finding structural Markdown wrappers (exact canonical headings
      such as '## Findings' / '## Coverage', horizontal rules '---', and bold/backtick
      formatting around an exact lowercase-hex Reviewed-Commit binding) are tolerated.
    - Every refusal carries a machine-readable `reason_code` and offending 1-indexed `line`
      when applicable, without ever echoing raw report excerpts or secrets.
    """
    bound = False
    has_frameworks = False
    counts = dict.fromkeys(SEVERITIES, 0)
    fields: dict[str, str] = {}
    field_lines: dict[str, int] = {}
    header: list[str] = []
    separated = False
    finding_rows = 0
    empty_sentinel = False
    table_ended = False
    for line_no, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if stripped.startswith(("```", "~~~")):
            raise Refusal(
                f"Markdown code fence at line {line_no} is not allowed; emit the raw report without fences.",
                reason_code="fenced_report",
                line=line_no,
            )
        if _BINDING_PREFIX_RE.match(raw):
            binding = _BINDING_FULL_RE.fullmatch(stripped)
            if not binding or (header and not separated):
                raise Refusal(
                    f"Malformed review binding at line {line_no}.",
                    reason_code="malformed_binding",
                    line=line_no,
                )
            if bound:
                raise Refusal(
                    f"Repeated review binding at line {line_no}.",
                    reason_code="repeated_binding",
                    line=line_no,
                )
            kind = binding[1] or binding[2] or binding[3]
            digest = binding[4] or binding[5] or binding[6]
            key = "head_sha" if kind == "Commit" else "tree_hash"
            if state is not None and digest != state[key]:
                raise Refusal(
                    f"Review binding at line {line_no} does not match the current commit or tree.",
                    reason_code="binding_mismatch",
                    line=line_no,
                )
            bound = True
            continue
        if raw.startswith("FRAMEWORKS_COVERED:"):
            if has_frameworks or (header and not separated):
                raise Refusal(
                    f"Malformed or repeated FRAMEWORKS_COVERED line at line {line_no}.",
                    reason_code="malformed_frameworks_line",
                    line=line_no,
                )
            has_frameworks = True
            if separated:
                table_ended = True
            continue
        if _FRAMEWORKS_NEAR_RE.match(raw):
            raise Refusal(
                f"FRAMEWORKS_COVERED at line {line_no} must start at column 1 with exact uppercase prefix.",
                reason_code="malformed_frameworks_line",
                line=line_no,
            )
        line = stripped.replace("**", "").replace("`", "")
        if not line:
            continue
        if not fields and not (header and not separated):
            if _HORIZONTAL_RULE_RE.fullmatch(stripped):
                if separated:
                    table_ended = True
                continue
            if not header and _PRE_TABLE_HEADING_RE.fullmatch(stripped):
                continue
            if separated and _POST_TABLE_HEADING_RE.fullmatch(stripped):
                table_ended = True
                continue
        match = re.fullmatch(r"(COVERED|NOT COVERED|Stop rule)\s*:\s*(.*)", line, re.I)
        if match:
            key = match[1].lower()
            if not separated:
                raise Refusal(
                    f"Missing findings table before {match[1]} at line {line_no}.",
                    reason_code="missing_findings_table",
                    line=line_no,
                )
            if key in fields:
                raise Refusal(
                    f"Repeated report field at line {line_no}.",
                    reason_code="repeated_report_field",
                    line=line_no,
                )
            fields[key] = match[2].strip()
            field_lines[key] = line_no
        elif "|" in line:
            cells = [s.strip().lower() for s in line.removeprefix("|").removesuffix("|").split("|")]
            if fields or table_ended:
                raise Refusal(
                    f"Unexpected table after coverage at line {line_no}.",
                    reason_code="unexpected_table_after_coverage",
                    line=line_no,
                )
            if not header:
                if cells.count("severity") != 1 or len(set(cells)) != len(cells):
                    raise Refusal(
                        f"Expected a findings table with one severity column at line {line_no}.",
                        reason_code="invalid_findings_header",
                        line=line_no,
                    )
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
                raise Refusal(
                    f"Malformed findings row at line {line_no}.",
                    reason_code="malformed_findings_row",
                    line=line_no,
                )
            if not separated:
                if not all(re.fullmatch(":?-+:?", s) for s in cells):
                    raise Refusal(
                        f"Missing Markdown table separator at line {line_no}.",
                        reason_code="missing_table_separator",
                        line=line_no,
                    )
                separated = True
                continue
            severity = cells[header.index("severity")].capitalize()
            if severity not in SEVERITIES:
                raise Refusal(
                    f"Unknown finding severity at line {line_no}.",
                    reason_code="unknown_severity",
                    line=line_no,
                )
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
        elif _VERDICT_LINE_RE.match(line):
            raise Refusal(
                f"Unstructured Verdict summary at line {line_no} is not accepted; emit Reviewed-Commit, "
                "FRAMEWORKS_COVERED, the findings table, COVERED (F1-X1), NOT COVERED, and Stop rule (S1/S2).",
                reason_code="unstructured_verdict_clear",
                line=line_no,
            )
        else:
            raise Refusal(
                f"Unexpected text outside the findings table at line {line_no}.",
                reason_code="prose_outside_table",
                line=line_no,
            )
    if state is not None and not bound:
        raise Refusal(
            "Report must include Reviewed-Commit or Reviewed-Tree with the full SHA.",
            reason_code="missing_reviewed_commit",
        )
    if not separated:
        raise Refusal(
            "Report is missing a Markdown findings table with header and separator.",
            reason_code="missing_findings_table",
        )
    if finding_rows == 0 and not empty_sentinel:
        raise Refusal(
            "Findings table has no rows and no empty sentinel ('None' or '| No findings. | ... |').",
            reason_code="empty_findings_table",
        )
    _validate_covered_classes(fields.get("covered", ""), field_lines.get("covered"))
    if "not covered" not in fields:
        raise Refusal("Missing NOT COVERED line in review report.", reason_code="missing_not_covered")
    if "stop rule" not in fields or not fields["stop rule"]:
        raise Refusal("Missing Stop rule line in review report (expected S1 or S2).", reason_code="missing_stop_rule")
    missing = fields["not covered"].lower()
    report: Data = {
        "stop_rule": fields["stop rule"],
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
            fw_line_match = _FRAMEWORK_LINE_ERR_RE.match(verdict.errors[0])
            fw_line = int(fw_line_match[1]) if fw_line_match else None
            raise Refusal(
                f"Framework coverage check failed: {verdict.errors[0]}",
                reason_code="framework_coverage_failed",
                line=fw_line,
            )
        report["required_frameworks"] = list(req)
    elif has_frameworks:
        verdict = frameworks.validate_framework_coverage(text, ("CIA",))
        if not verdict.ok:
            fw_line_match = _FRAMEWORK_LINE_ERR_RE.match(verdict.errors[0])
            fw_line = int(fw_line_match[1]) if fw_line_match else None
            raise Refusal(
                f"Framework coverage check failed: {verdict.errors[0]}",
                reason_code="framework_coverage_failed",
                line=fw_line,
            )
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
            raise Refusal("Ledger commit does not match the current commit.", reason_code="ledger_commit_mismatch")
        return {
            **parse_daybreak_report(raw.decode(), state=state),
            "ledger_run_id": identifier,
            "ledger_out": out,
            "report_sha256": hashlib.sha256(raw).hexdigest(),
        }
    raise Refusal("No successful security run matches the report.", reason_code="no_matching_security_run")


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
        raise Refusal(
            "Cannot build framework prompt for changed paths.", reason_code="framework_prompt_error"
        ) from None
    contract = (
        "\n\nSAFO REVIEW GATE OUTPUT CONTRACT (MANDATORY):\n"
        "Emit ONLY the machine-parseable report below with no preamble, trailing prose, "
        "code fences, or prose 'Verdict: CLEAR' summary.\n"
        f"Reviewed-Commit: {state['head_sha']}\n"
        "FRAMEWORKS_COVERED: " + ", ".join(req) + "\n"
        "Follow with the Markdown findings table (Severity column: Critical, High, Medium, Low; "
        "separator row; finding rows or one empty sentinel row 'None' or '| No findings. | ... |'), then:\n"
        "COVERED: F1 S1 O1 L1 P1 B1 E1 K1 T1 D1 G1 X1\n"
        "NOT COVERED: none\n"
        "Stop rule: S1\n"
    )
    return {"docs_only": False, "required_frameworks": list(req), "prompt": prompt_block + contract}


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
_API_BOOL_FLAGS = frozenset(
    {"--allow-escape-sequences", "-i", "--include", "--paginate", "--silent", "--slurp", "--verbose", "--help"}
)
_API_READONLY_VALUE_FLAGS = frozenset(
    {"--cache", "-H", "--header", "--hostname", "-q", "--jq", "-p", "--preview", "-t", "--template"}
)
_API_READONLY_LONG_PREFIXES = ("--cache=", "--header=", "--hostname=", "--jq=", "--preview=", "--template=")
_API_READONLY_SHORT_PREFIXES = ("-H", "-q", "-p", "-t")
_READONLY_API_PATH_RE = re.compile(
    r"/?(?:repos|users|orgs|search|gists|installation)/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*"
)
_READONLY_API_QUERY_RE = re.compile(r"[A-Za-z0-9._-]+=[A-Za-z0-9._,:+%-]+")
_NONCREATING_PULL_SUBRESOURCE_RE = re.compile(
    r"/?repos/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/pulls/[0-9]+/"
    r"(?:comments(?:/[0-9]+/replies)?|reviews|requested_reviewers|update-branch)"
)
_SINGLE_PULL_ENDPOINT_RE = re.compile(r"/?repos/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/pulls/[0-9]+")
_GRAPHQL_MUTATION_RE = re.compile(r"\bmutation\b|createpullrequest", re.I)
_PR_VALUE_FLAGS = frozenset(
    {
        "-a",
        "--assignee",
        "-B",
        "--base",
        "-b",
        "--body",
        "-F",
        "--body-file",
        "-H",
        "--head",
        "-l",
        "--label",
        "-m",
        "--milestone",
        "-p",
        "--project",
        "-R",
        "--repo",
        "-r",
        "--reviewer",
        "-T",
        "--template",
        "-t",
        "--title",
    }
)
_HEREDOC_TAIL_AFTER_RE = re.compile(
    r"^<<(?P<dash>-?)[ \t]*(?P<q>['\"])(?P<delim>[A-Za-z_][A-Za-z0-9_]*)(?P=q)(?:[ \t]+2>&1)?$"
)
_HEREDOC_TAIL_BEFORE_RE = re.compile(
    r"^2>&1[ \t]+<<(?P<dash>-?)[ \t]*(?P<q>['\"])(?P<delim>[A-Za-z_][A-Za-z0-9_]*)(?P=q)$"
)


def _api_creation(command: str, tokens: set[str]) -> bool:
    if not {"gh", "api"} <= tokens:
        return False
    if "createpullrequest" in tokens:
        return True
    if not _API_MUTATION.search(command):
        return False
    return bool({"pulls", "graphql"} & tokens or "%" in command or ".." in command)


def _is_recoverable_api_query(word: shellunits.Word) -> bool:
    if word.value is not None or word.expands or word.subs:
        return False
    raw = word.raw
    path_part, sep, query_part = raw.partition("?")
    if sep != "?" or "?" in query_part or ".." in path_part or "%" in path_part:
        return False
    if re.search(r"\bgraphql\b", path_part, re.I):
        return False
    return bool(_READONLY_API_PATH_RE.fullmatch(path_part) and _READONLY_API_QUERY_RE.fullmatch(query_part))


def _gh_args(arguments: list[shellunits.Word]) -> list[str | None]:
    args = [word.value for word in arguments]
    # An unquoted query separator looks like a glob in shellunits. Recover a single
    # safe read-only GitHub REST query-string endpoint ONLY when every other flag is
    # a static read-only `gh api` option (and any explicit method is GET).
    if args[:1] != ["api"] or None not in args[1:]:
        return args
    recovered_index: int | None = None
    endpoints = 0
    method_seen = False
    i = 1
    while i < len(arguments):
        word = arguments[i]
        val = word.value
        if val is None:
            if recovered_index is not None or not _is_recoverable_api_query(word):
                return args
            recovered_index = i
            endpoints += 1
            i += 1
            continue
        if val in _API_BOOL_FLAGS:
            i += 1
            continue
        if val in _API_READONLY_VALUE_FLAGS:
            if i + 1 >= len(arguments) or arguments[i + 1].value is None:
                return args
            i += 2
            continue
        if val.startswith(_API_READONLY_LONG_PREFIXES) or (
            val.startswith(_API_READONLY_SHORT_PREFIXES) and len(val) > 2
        ):
            i += 1
            continue
        if val in ("-X", "--method"):
            if method_seen or i + 1 >= len(arguments):
                return args
            mval = arguments[i + 1].value
            if mval is None or mval.upper() != "GET":
                return args
            method_seen = True
            i += 2
            continue
        if val.startswith("--method="):
            if method_seen or val[9:].upper() != "GET":
                return args
            method_seen = True
            i += 1
            continue
        if val.startswith("-X") and len(val) > 2:
            if method_seen or val[2:].removeprefix("=").upper() != "GET":
                return args
            method_seen = True
            i += 1
            continue
        if val.startswith("-"):
            return args
        endpoints += 1
        i += 1
    if recovered_index is not None and endpoints == 1:
        args[recovered_index] = arguments[recovered_index].raw
    return args


def _parse_api_args(
    api_args: list[str],
) -> tuple[list[str], str | None, list[tuple[str, bool]], bool] | None:
    endpoints: list[str] = []
    method: str | None = None
    fields: list[tuple[str, bool]] = []
    has_input = False
    after_dd = False
    i = 0
    while i < len(api_args):
        arg = api_args[i]
        if after_dd:
            endpoints.append(arg)
            i += 1
            continue
        if arg == "--":
            after_dd = True
            i += 1
            continue
        if arg in _API_BOOL_FLAGS:
            i += 1
            continue
        if arg in _API_READONLY_VALUE_FLAGS:
            if i + 1 >= len(api_args):
                return None
            i += 2
            continue
        if arg.startswith(_API_READONLY_LONG_PREFIXES) or (
            arg.startswith(_API_READONLY_SHORT_PREFIXES) and len(arg) > 2
        ):
            i += 1
            continue
        if arg in ("-X", "--method"):
            if method is not None or i + 1 >= len(api_args) or not api_args[i + 1]:
                return None
            method = api_args[i + 1].upper()
            i += 2
            continue
        if arg.startswith("--method="):
            val = arg[9:]
            if method is not None or not val:
                return None
            method = val.upper()
            i += 1
            continue
        if arg.startswith("-X") and len(arg) > 2:
            val = arg[2:].removeprefix("=")
            if method is not None or not val:
                return None
            method = val.upper()
            i += 1
            continue
        if arg in ("-f", "--raw-field"):
            if i + 1 >= len(api_args):
                return None
            fields.append((api_args[i + 1], False))
            i += 2
            continue
        if arg.startswith("--raw-field="):
            fields.append((arg[12:], False))
            i += 1
            continue
        if arg.startswith("-f") and len(arg) > 2:
            fields.append((arg[2:].removeprefix("="), False))
            i += 1
            continue
        if arg in ("-F", "--field"):
            if i + 1 >= len(api_args):
                return None
            fields.append((api_args[i + 1], True))
            i += 2
            continue
        if arg.startswith("--field="):
            fields.append((arg[8:], True))
            i += 1
            continue
        if arg.startswith("-F") and len(arg) > 2:
            fields.append((arg[2:].removeprefix("="), True))
            i += 1
            continue
        if arg == "--input":
            if i + 1 >= len(api_args):
                return None
            has_input = True
            i += 2
            continue
        if arg.startswith("--input="):
            has_input = True
            i += 1
            continue
        if arg.startswith("-"):
            return None
        endpoints.append(arg)
        i += 1
    return endpoints, method, fields, has_input


def _is_readonly_graphql_query(query: str) -> bool:
    if _GRAPHQL_MUTATION_RE.search(query):
        return False
    pos = 0
    length = len(query)
    while pos < length:
        while pos < length and query[pos] in " \t\r\n,":
            pos += 1
        if pos < length and query[pos] == "#":
            nl = query.find("\n", pos)
            pos = length if nl < 0 else nl + 1
            continue
        break
    rest = query[pos:]
    if not rest:
        return False
    if rest.startswith("{"):
        return True
    return bool(re.match(r"query(?:[\s({]|$)", rest))


def _unquote_bounded(value: str) -> str:
    cur = value
    for _ in range(3):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _api_args_creation(args: list[str | None]) -> bool:
    if None in args:
        return True
    words = [arg for arg in args if arg]
    if any("createpullrequest" in word.lower() for word in words):
        return True
    if not words or words[0] != "api":
        tokens = set(re.findall(r"\b\w+\b", " ".join(words).lower()))
        return bool(
            {"pulls", "graphql"} & tokens
            and any(
                arg.lower() in ("post", "--method=post") or (arg.startswith("-") and _API_MUTATION.match(arg))
                for arg in words
            )
        )
    parsed = _parse_api_args(words[1:])
    if parsed is None:
        return True
    endpoints, method, fields, has_input = parsed
    has_mutation = has_input or bool(fields) or (method is not None and method != "GET")
    if len(endpoints) != 1:
        return bool(endpoints) or has_mutation
    endpoint = endpoints[0]
    unquoted_endpoint = _unquote_bounded(endpoint)
    if has_mutation and ("%" in endpoint or ".." in endpoint or ".." in unquoted_endpoint):
        return True
    clean = endpoint.strip("/")
    is_graphql = clean.lower() == "graphql" or bool(re.search(r"\bgraphql\b", unquoted_endpoint, re.I))
    if is_graphql:
        if clean.lower() != "graphql" or "?" in endpoint or "%" in endpoint or ".." in endpoint:
            return True
        if not has_mutation:
            return False
        if has_input or method not in (None, "POST") or not fields:
            return True
        queries: list[str] = []
        for kv, is_typed in fields:
            if "=" not in kv:
                return True
            key, val = kv.split("=", 1)
            if is_typed and val.startswith("@"):
                return True
            if _GRAPHQL_MUTATION_RE.search(val):
                return True
            if key == "query":
                queries.append(val)
        return len(queries) != 1 or not _is_readonly_graphql_query(queries[0])
    if re.search(r"\bpulls\b", unquoted_endpoint, re.I):
        if not has_mutation:
            return False
        if has_input or ".." in endpoint or "%" in endpoint:
            return True
        if method == "GET" and all(not (is_typed and kv.partition("=")[2].startswith("@")) for kv, is_typed in fields):
            return False
        if _NONCREATING_PULL_SUBRESOURCE_RE.fullmatch(endpoint):
            return False
        return not (method == "PATCH" and _SINGLE_PULL_ENDPOINT_RE.fullmatch(endpoint))
    return False


def _static_shell_wrapped_api_only(calls: list[shellunits.Eff]) -> bool:
    """True when the only wrapper is a plain `sh|bash -c <static>` already parsed by shellunits containing `gh api`."""
    has_gh_api = False
    for call in calls:
        if (
            shellunits._INTERPRETER.fullmatch(call.cmd)
            or call.cmd == "eval"
            or any(w.value and Path(w.value).name == "xargs" for w in call.unit.words)
        ):
            return False
        if call.cmd in shellunits.SHELLS and (
            call.wrapped
            or call.unit.redirs
            or call.unit.heredocs
            or call.unit.herestrings
            or not call.unit.words
            or Path(call.unit.words[0].value or "").name != call.cmd
            or len(call.args) != 2
            or call.args[0].value != "-c"
            or call.args[1].value is None
        ):
            return False
        if call.cmd == "gh":
            args = _gh_args(call.args)
            if "api" in args:
                has_gh_api = True
    return has_gh_api


def _uses_stdin_body_file(pr_args: list[str | None]) -> bool:
    i = 0
    while i < len(pr_args):
        arg = pr_args[i]
        if arg is None:
            return False
        if arg in ("--body-file=-", "-F-"):
            return True
        if arg in ("--body-file", "-F"):
            if i + 1 < len(pr_args) and pr_args[i + 1] == "-":
                return True
            i += 2
            continue
        if arg in _PR_VALUE_FLAGS:
            i += 2
            continue
        i += 1
    return False


def _consume_pr_tail(
    literal: str, cursor: int, unit: shellunits.Unit, pr_args: list[str | None]
) -> tuple[int, str] | None:
    """Validate optional trailing `2>&1` and/or a single quoted stdin heredoc on `gh pr create`."""
    tail = literal[cursor:]
    if not unit.heredocs:
        if not tail:
            return cursor, literal
        if tail == "2>&1":
            return len(literal), literal
        return None
    if len(unit.heredocs) != 1 or not _uses_stdin_body_file(pr_args):
        return None
    hd = unit.heredocs[0]
    if not hd.quoted or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", hd.delim):
        return None
    header_tail, sep, body_and_end = tail.partition("\n")
    if sep != "\n":
        return None
    header_clean = header_tail.strip(" \t")
    matched = _HEREDOC_TAIL_AFTER_RE.fullmatch(header_clean) or _HEREDOC_TAIL_BEFORE_RE.fullmatch(header_clean)
    if matched is None or bool(matched.group("dash")) != hd.strip or matched.group("delim") != hd.delim:
        return None
    body_lines = body_and_end.split("\n")
    if not body_lines:
        return None
    closing = body_lines[-1]
    closing_norm = closing.lstrip("\t") if hd.strip else closing
    if closing_norm != hd.delim:
        return None
    for prior_line in body_lines[:-1]:
        prior_norm = prior_line.lstrip("\t") if hd.strip else prior_line
        if prior_norm == hd.delim:
            return None
    if "\n".join(body_lines[:-1]) != hd.body:
        return None
    command_head = literal[: cursor + len(header_tail)]
    return len(literal), command_head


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
    if posts and wrapped and not _static_shell_wrapped_api_only(calls):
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
        literal = command.lstrip(" \t\n").rstrip("\n") if units[-1].heredocs else command.strip(" \t\n")
        for position, unit in enumerate(units):
            if position < len(units) - 1 and (unit.redirs or unit.heredocs or unit.herestrings):
                raise ambiguous
            if position == len(units) - 1 and (unit.redirs or unit.herestrings or len(unit.heredocs) > 1):
                raise ambiguous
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
        pr_args = args[4:] if args[:1] == ["-C"] and len(args) > 2 else args[2:]
        consumed = _consume_pr_tail(literal, cursor, units[-1], pr_args)
        if consumed is None:
            raise ambiguous
        cursor, command_head = consumed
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
            or re.search(r"\b(?:GH_REPO|GH_HOST|GIT_\w+|CDPATH)=", command_head)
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


def _reason_code(error: Exception) -> str:
    return error.reason_code if isinstance(error, Refusal) else "verification_error"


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
            result = {
                "cleared": False,
                "reason": _reason(error),
                "reason_code": _reason_code(error),
            }
            if isinstance(error, Refusal) and error.line is not None:
                result["line"] = error.line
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
