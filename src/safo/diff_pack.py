# SPDX-License-Identifier: Apache-2.0
"""Semantic diff packing and cross-round finding deduplication (#1306, Gaps 41-42).

Tier-0 deterministic offline module:
- Semantic diff packing: parses unified diffs (preserving mode, rename, copy, and binary metadata),
  classifies files by security risk using `safo.frameworks.required_frameworks`, orders
  security-critical paths first, compresses lockfiles and generated artifacts to one-line metadata
  summaries, groups hunks by file and symbol, and enforces a deterministic offline heuristic token
  budget over the complete rendered output (failing closed if `strict_security_budget=True` and any
  critical/high security section or hunk cannot fit).
- Cross-round finding deduplication: standalone engine and `safo-eval diff-pack dedup` CLI that
  computes deterministic canonical SHA-256 fingerprints over
  `(normalized_path, symbol_or_line_bucket, severity, rule_class)` across monotonically advancing
  review rounds and tools, tracking `new`, `repeat`, `fixed`, `reopened`, and `s3_repeat` lifecycle
  states in a SHA-256 sealed 0600 store.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import os
import re
import sys
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safo import bounded, eval_diff, frameworks, output
from safo.errors import ConfigError
from safo.trace import _clean_str, format_json_payload, open_safe_regular

DIFF_PACK_FORMAT = "safo-diff-pack-1"
FINDING_STORE_FORMAT = "safo-finding-store-1"

MAX_DIFF_BYTES = 4 * 1024 * 1024
MAX_DIFF_FILES = 500
MAX_DIFF_HUNKS = 4_000
MAX_FINDINGS = 5_000
MAX_STORE_BYTES = 8 * 1024 * 1024
DEFAULT_TOKEN_BUDGET = 24_000
MIN_TOKEN_BUDGET = 128
MAX_TOKEN_BUDGET = 500_000
S3_REPEAT_ROUNDS = 3

VALID_SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
VALID_FINDING_STATUSES: tuple[str, ...] = ("open", "fixed", "closed", "resolved")

_DIFF_GIT_RE = re.compile(r"^diff --git a/(.+?) b/(.+?)$")
_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@ ?(.*)$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_SYMBOL_TOKEN_RE = re.compile(
    r"(?:(?:async\s+)?def|class|fn|func|function|struct|enum|interface|type)\s+([A-Za-z_][A-Za-z0-9_.:-]{0,96})"
)
_TOKEN_PIECE_RE = re.compile(r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_]")
_MODE_HEADER_RE = re.compile(r"^(old|new|new file|deleted file) mode [0-7]{6}$")
_SIMILARITY_HEADER_RE = re.compile(r"^(similarity|dissimilarity) index \d{1,3}%$")
_GIT_BINARY_CHUNK_RE = re.compile(r"^(?:literal|delta) (\d{1,12})$")
_GIT_BASE85_CHARS = frozenset("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~")


def _is_valid_git_base85_line(line: str) -> bool:
    """Validate one Git RFC-1924/base85 binary patch payload line strictly."""
    if not line:
        return False
    lead = line[0]
    if "A" <= lead <= "Z":
        raw_len = ord(lead) - ord("A") + 1
    elif "a" <= lead <= "z":
        raw_len = ord(lead) - ord("a") + 27
    else:
        return False
    expected_body = ((raw_len + 3) // 4) * 5
    if len(line) != 1 + expected_body:
        return False
    return all(ch in _GIT_BASE85_CHARS for ch in line[1:])


def _record_meta_header(seen: set[str], metadata_lines: list[str], kind: str, text_line: str, file_path: str) -> None:
    if kind in seen:
        raise DiffPackError(f"duplicate {kind!r} header in {file_path!r}")
    seen.add(kind)
    metadata_lines.append(text_line)


_LOCKFILE_BASENAMES = frozenset(
    {
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "cargo.lock",
        "poetry.lock",
        "uv.lock",
        "pipfile.lock",
        "composer.lock",
        "gemfile.lock",
        "go.sum",
        "flake.lock",
    }
)
_GENERATED_SUFFIXES = (
    ".min.js",
    ".min.css",
    ".map",
    ".pb.go",
    ".pb.py",
    "_pb2.py",
    ".generated.ts",
    ".generated.py",
    ".snap",
    ".svg",
)
_REQUIREMENTS_LOCK_RE = re.compile(r"^requirements(?:-[a-z0-9._-]+)?\.txt$", re.IGNORECASE)

_FINDING_KEYS = frozenset(
    {
        "path",
        "symbol",
        "line_start",
        "line_end",
        "severity",
        "rule_class",
        "message",
        "round",
        "tool",
        "status",
    }
)


class DiffPackError(ConfigError):
    """Invalid, untrusted, oversized, or truncated diff-pack / finding-store input (exit 2)."""


@dataclass(frozen=True)
class DiffHunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    symbol: str
    header: str
    lines: tuple[str, ...]
    added: int
    removed: int

    def text(self) -> str:
        return "\n".join((self.header, *self.lines))


@dataclass(frozen=True)
class DiffFile:
    path: str
    risk_tier: int  # 0=critical, 1=high, 2=standard, 3=tests/docs, 4=lockfile/generated
    risk_label: str
    frameworks_required: tuple[str, ...]
    compressed: bool
    added: int
    removed: int
    content_sha256: str
    hunks: tuple[DiffHunk, ...]
    symbols: tuple[str, ...]
    metadata_lines: tuple[str, ...] = ()


@dataclass(frozen=True)
class ReviewFinding:
    path: str
    symbol: str
    line_start: int
    line_end: int
    severity: str
    rule_class: str
    message: str
    round_num: int = 1
    tool: str = "reviewer"
    status: str = "open"


def _token_stats(text: str) -> tuple[int, int]:
    """Return `(utf8_bytes, piece_count)` for additive heuristic token budgeting across newline joins."""
    if not text:
        return 0, 0
    return len(text.encode("utf-8", "replace")), len(_TOKEN_PIECE_RE.findall(text))


def _tokens_from_stats(utf8_bytes: int, piece_count: int) -> int:
    if utf8_bytes == 0:
        return 0
    return max(1, math.ceil(utf8_bytes / 4), piece_count)


def estimate_tokens(text: str) -> int:
    """Deterministic offline heuristic token estimator (not an exact model tokenizer).

    Counts the maximum of `ceil(utf8_bytes / 4)` and punctuation/word pieces so punctuation-heavy
    source code is conservatively budgeted without requiring a model-specific tokenizer.
    """
    byte_len, piece_count = _token_stats(text)
    return _tokens_from_stats(byte_len, piece_count)


def _normalize_repo_path(raw: str, label: str = "path") -> str:
    if not isinstance(raw, str):
        raise DiffPackError(f"{label} must be a string")
    text = raw.strip()
    while text.startswith("./"):
        text = text[2:]
    if (
        not text
        or len(text) > 512
        or _CTRL_RE.search(text)
        or any(unicodedata.category(ch) == "Cf" for ch in text)
        or "\\" in text
        or text.startswith(("/", "~"))
        or _WINDOWS_DRIVE_RE.match(text)
    ):
        raise DiffPackError(f"{label} must be a safe repo-relative POSIX path")
    nfkc = unicodedata.normalize("NFKC", text)
    if nfkc != text:
        raise DiffPackError(f"{label} must be NFKC-normalized")
    parts = [p for p in text.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise DiffPackError(f"{label} must not contain '.' or '..' segments")
    return "/".join(parts)


def is_lockfile(path: str) -> bool:
    """True when `path` is a pure auto-generated dependency lockfile safe to compress."""
    low = path.lower()
    if low.startswith(".github/"):
        return False
    base = low.rsplit("/", 1)[-1]
    return base in _LOCKFILE_BASENAMES


def is_generated_artifact(path: str) -> bool:
    """True when `path` is a non-security generated artifact (minified bundles, snapshots, SVGs)."""
    low = path.lower()
    if any(low.endswith(suf) for suf in _GENERATED_SUFFIXES):
        return True
    return "/generated/" in f"/{low}/" or "/dist/" in f"/{low}/"


def is_lockfile_or_generated(path: str) -> bool:
    """True when `path` is a lockfile or generated artifact."""
    return is_lockfile(path) or is_generated_artifact(path)


def classify_diff_path(path: str) -> tuple[int, str, tuple[str, ...]]:
    """Classify a repo-relative path using `safo.frameworks.required_frameworks` first.

    Security-critical and security-elevated paths (tiers 0-1, including `requirements*.txt`
    and any `STRIDE` path) are NEVER compressed even if placed under `generated/` or `dist/`.
    Only pure auto-generated lockfiles without `STRIDE` risk and non-security generated
    artifacts are classified as tier 4 (`generated-or-lockfile`).
    """
    norm = _normalize_repo_path(path)
    try:
        req = frameworks.required_frameworks([norm])
    except frameworks.FrameworkError:
        req = ("CIA",)
    req_set = set(req)
    if is_lockfile(norm) and "STRIDE" not in req_set:
        return 4, "generated-or-lockfile", req
    low = norm.lower()
    if (low.startswith("docs/") and low.endswith(".md")) or (low.startswith("tests/") and low.endswith(".py")):
        return 3, "tests-or-docs", req
    if "STRIDE" in req_set or "OWASP_CICD" in req_set:
        return 0, "security-critical", req
    if req_set & {"MITRE_ATTACK", "MITRE_ATLAS", "OWASP_LLM", "OWASP_WEB_API"}:
        return 1, "security-elevated", req
    if low.startswith(("tests/", "docs/")) or low.endswith((".md", ".txt")):
        return 3, "tests-or-docs", req
    if is_generated_artifact(norm):
        return 4, "generated-or-lockfile", req
    return 2, "standard-code", req


def _extract_symbol(hunk_tail: str, lines: Sequence[str]) -> str:
    tail = hunk_tail.strip()
    match = _SYMBOL_TOKEN_RE.search(tail)
    if match:
        return _clean_str(match.group(1), 96)
    if tail:
        return _clean_str(tail, 96)
    for ln in lines[:12]:
        if ln.startswith(("+", " ")):
            m = _SYMBOL_TOKEN_RE.search(ln[1:].strip())
            if m:
                return _clean_str(m.group(1), 96)
    return "<module>"


def parse_unified_diff(diff_text: str) -> list[DiffFile]:
    """Parse bounded unified git diff text into structured, classified `DiffFile` objects."""
    if not isinstance(diff_text, str):
        raise DiffPackError("diff input must be a string")
    if "\x00" in diff_text:
        raise DiffPackError("diff input must not contain NUL bytes")
    raw_bytes = diff_text.encode("utf-8", "strict")
    if len(raw_bytes) > MAX_DIFF_BYTES:
        raise DiffPackError(f"diff exceeds maximum byte cap ({MAX_DIFF_BYTES})")
    if not diff_text.strip():
        raise DiffPackError("diff input is empty")

    files_raw: list[tuple[str, str, list[str]]] = []
    cur_old_path: str | None = None
    cur_new_path: str | None = None
    cur_lines: list[str] = []

    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            m = _DIFF_GIT_RE.match(line)
            if m is None or m.group(1).startswith('"') or m.group(2).startswith('"'):
                raise DiffPackError("malformed or quoted 'diff --git' header")
            if cur_old_path is not None and cur_new_path is not None:
                files_raw.append((cur_old_path, cur_new_path, cur_lines))
            cur_old_path = _normalize_repo_path(m.group(1), "diff old path")
            cur_new_path = _normalize_repo_path(m.group(2), "diff path")
            cur_lines = []
            if len(files_raw) >= MAX_DIFF_FILES:
                raise DiffPackError(f"diff exceeds maximum file count ({MAX_DIFF_FILES})")
        elif cur_new_path is not None:
            cur_lines.append(line)
    if cur_old_path is not None and cur_new_path is not None:
        files_raw.append((cur_old_path, cur_new_path, cur_lines))
    if not files_raw:
        raise DiffPackError("no 'diff --git' file sections found in diff input")

    total_hunks = 0
    parsed_files: list[DiffFile] = []
    for old_path, path, body_lines in files_raw:
        tier, label, req = classify_diff_path(path)
        if old_path != path:
            old_tier, old_label, old_req = classify_diff_path(old_path)
            if old_tier < tier:
                tier, label = old_tier, old_label
            req = tuple(k for k in frameworks.FRAMEWORKS if k in set(req) | set(old_req))
        compressed = tier == 4
        hunks: list[DiffHunk] = []
        added_total = 0
        removed_total = 0

        cur_header = ""
        cur_meta: tuple[int, int, int, int, str] | None = None
        hunk_lines: list[str] = []

        def _build_hunk(
            meta: tuple[int, int, int, int, str], header_line: str, lines_buf: list[str], file_path: str
        ) -> DiffHunk:
            o_start, o_cnt, n_start, n_cnt, tail = meta
            add_c = 0
            rem_c = 0
            ctx_c = 0
            for ln in lines_buf:
                if ln.startswith("\\ No newline"):
                    continue
                if ln.startswith("+"):
                    add_c += 1
                elif ln.startswith("-"):
                    rem_c += 1
                elif ln.startswith(" "):
                    ctx_c += 1
                else:
                    raise DiffPackError(f"malformed line inside unified diff hunk in {file_path!r}")
            seen_old = ctx_c + rem_c
            seen_new = ctx_c + add_c
            if seen_old != o_cnt or seen_new != n_cnt:
                raise DiffPackError(
                    f"hunk line count mismatch in {file_path!r}: "
                    f"header -{o_cnt},+{n_cnt} vs body -{seen_old},+{seen_new}"
                )
            sym = _extract_symbol(tail, lines_buf)
            return DiffHunk(
                old_start=o_start,
                old_count=o_cnt,
                new_start=n_start,
                new_count=n_cnt,
                symbol=sym,
                header=header_line,
                lines=tuple(lines_buf),
                added=add_c,
                removed=rem_c,
            )

        saw_text_file_headers = False
        is_binary_section = False
        in_git_binary_patch = False
        saw_binary_chunk_header = False
        active_binary_chunk_needs_data = False
        seen_meta_kinds: set[str] = set()
        metadata_lines: list[str] = []

        for ln in body_lines:
            if in_git_binary_patch:
                if ln == "":
                    if active_binary_chunk_needs_data:
                        raise DiffPackError(f"'GIT binary patch' chunk in {path!r} missing base85 payload")
                    continue
                if (chunk_m := _GIT_BINARY_CHUNK_RE.fullmatch(ln)) is not None:
                    if active_binary_chunk_needs_data:
                        raise DiffPackError(f"'GIT binary patch' chunk in {path!r} missing base85 payload")
                    saw_binary_chunk_header = True
                    active_binary_chunk_needs_data = int(chunk_m.group(1)) > 0
                    continue
                if saw_binary_chunk_header and _is_valid_git_base85_line(ln):
                    active_binary_chunk_needs_data = False
                    continue
                raise DiffPackError(f"malformed line inside 'GIT binary patch' section in {path!r}")
            if ln.startswith("@@"):
                if is_binary_section:
                    raise DiffPackError(f"mixed binary and text hunk headers in {path!r}")
                hm = _HUNK_HEADER_RE.match(ln)
                if hm is None:
                    raise DiffPackError(f"malformed unified diff hunk header in {path!r}")
                if cur_meta is not None:
                    total_hunks += 1
                    if total_hunks > MAX_DIFF_HUNKS:
                        raise DiffPackError(f"diff exceeds maximum hunk count ({MAX_DIFF_HUNKS})")
                    hunks.append(_build_hunk(cur_meta, cur_header, hunk_lines, path))
                cur_header = ln
                cur_meta = (
                    int(hm.group(1)),
                    int(hm.group(2) or "1"),
                    int(hm.group(3)),
                    int(hm.group(4) or "1"),
                    hm.group(5) or "",
                )
                hunk_lines = []
            elif cur_meta is not None:
                hunk_lines.append(ln)
                if ln.startswith("+"):
                    added_total += 1
                elif ln.startswith("-"):
                    removed_total += 1
            elif ln == "GIT binary patch":
                if saw_text_file_headers or hunks or is_binary_section:
                    raise DiffPackError(f"conflicting 'GIT binary patch' header in {path!r}")
                is_binary_section = True
                in_git_binary_patch = True
                _record_meta_header(seen_meta_kinds, metadata_lines, "GIT binary patch", "GIT binary patch", path)
            elif ln.startswith("Binary files "):
                if saw_text_file_headers or hunks or is_binary_section:
                    raise DiffPackError(f"conflicting 'Binary files' header in {path!r}")
                is_binary_section = True
                _record_meta_header(seen_meta_kinds, metadata_lines, "Binary files", _clean_str(ln, 512), path)
            elif (mode_m := _MODE_HEADER_RE.fullmatch(ln)) is not None:
                _record_meta_header(seen_meta_kinds, metadata_lines, f"{mode_m.group(1)} mode", ln, path)
            elif (sim_m := _SIMILARITY_HEADER_RE.fullmatch(ln)) is not None:
                _record_meta_header(seen_meta_kinds, metadata_lines, f"{sim_m.group(1)} index", ln, path)
            elif ln.startswith(("rename from ", "copy from ")):
                prefix = "rename from " if ln.startswith("rename from ") else "copy from "
                target_from = ln[len(prefix) :]
                if (
                    target_from.startswith('"')
                    or _normalize_repo_path(target_from, f"diff {prefix.strip()}") != old_path
                ):
                    raise DiffPackError(f"{prefix.strip()!r} path disagrees with 'diff --git' header for {path!r}")
                _record_meta_header(seen_meta_kinds, metadata_lines, prefix.strip(), f"{prefix}{old_path}", path)
            elif ln.startswith(("rename to ", "copy to ")):
                prefix = "rename to " if ln.startswith("rename to ") else "copy to "
                target_to = ln[len(prefix) :]
                if target_to.startswith('"') or _normalize_repo_path(target_to, f"diff {prefix.strip()}") != path:
                    raise DiffPackError(f"{prefix.strip()!r} path disagrees with 'diff --git' header for {path!r}")
                _record_meta_header(seen_meta_kinds, metadata_lines, prefix.strip(), f"{prefix}{path}", path)
            elif ln.startswith("--- "):
                if is_binary_section:
                    raise DiffPackError(f"mixed binary and text file headers in {path!r}")
                saw_text_file_headers = True
                hdr_target = ln[4:].split("\t", 1)[0]
                if hdr_target != "/dev/null":
                    if hdr_target.startswith('"') or not hdr_target.startswith("a/"):
                        raise DiffPackError(f"malformed or quoted '---' header in {path!r}")
                    if _normalize_repo_path(hdr_target[2:], "diff --- path") != old_path:
                        raise DiffPackError(f"'---' header path disagrees with 'diff --git' header for {path!r}")
            elif ln.startswith("+++ "):
                if is_binary_section:
                    raise DiffPackError(f"mixed binary and text file headers in {path!r}")
                saw_text_file_headers = True
                hdr_target = ln[4:].split("\t", 1)[0]
                if hdr_target != "/dev/null":
                    if hdr_target.startswith('"') or not hdr_target.startswith("b/"):
                        raise DiffPackError(f"malformed or quoted '+++' header in {path!r}")
                    if _normalize_repo_path(hdr_target[2:], "diff +++ path") != path:
                        raise DiffPackError(f"'+++' header path disagrees with 'diff --git' header for {path!r}")
            elif ln.startswith(("+", "-")) and not ln.startswith(("+++", "---")):
                raise DiffPackError(f"diff change line outside valid hunk header in {path!r}")
        if cur_meta is not None:
            total_hunks += 1
            if total_hunks > MAX_DIFF_HUNKS:
                raise DiffPackError(f"diff exceeds maximum hunk count ({MAX_DIFF_HUNKS})")
            hunks.append(_build_hunk(cur_meta, cur_header, hunk_lines, path))
        if in_git_binary_patch and (not saw_binary_chunk_header or active_binary_chunk_needs_data):
            raise DiffPackError(f"'GIT binary patch' section in {path!r} missing literal/delta payload")
        if ("rename from" in seen_meta_kinds) != ("rename to" in seen_meta_kinds):
            raise DiffPackError(f"unpaired rename metadata headers in {path!r}")
        if ("copy from" in seen_meta_kinds) != ("copy to" in seen_meta_kinds):
            raise DiffPackError(f"unpaired copy metadata headers in {path!r}")
        if ("old mode" in seen_meta_kinds) != ("new mode" in seen_meta_kinds):
            raise DiffPackError(f"unpaired mode metadata headers in {path!r}")
        if "new file mode" in seen_meta_kinds and "deleted file mode" in seen_meta_kinds:
            raise DiffPackError(f"conflicting new/deleted file mode headers in {path!r}")
        if ("rename from" in seen_meta_kinds) and ("copy from" in seen_meta_kinds):
            raise DiffPackError(f"conflicting rename and copy headers in {path!r}")
        if saw_text_file_headers and not hunks and not is_binary_section:
            raise DiffPackError(f"diff section for {path!r} declared text changes but produced zero parsed hunks")
        if not hunks and not metadata_lines:
            raise DiffPackError(f"diff section for {path!r} produced neither hunks nor metadata changes")

        sha = hashlib.sha256("\n".join(body_lines).encode("utf-8")).hexdigest()
        symbols = tuple(dict.fromkeys(h.symbol for h in hunks))
        parsed_files.append(
            DiffFile(
                path=path,
                risk_tier=tier,
                risk_label=label,
                frameworks_required=req,
                compressed=compressed,
                added=added_total,
                removed=removed_total,
                content_sha256=sha,
                hunks=tuple(() if compressed else hunks),
                symbols=symbols,
                metadata_lines=tuple(metadata_lines),
            )
        )

    # Order strictly by risk tier ascending (critical first), then path ascending for determinism.
    parsed_files.sort(key=lambda item: (item.risk_tier, item.path))
    return parsed_files


def pack_diff(
    diff_text: str,
    *,
    token_budget: int = DEFAULT_TOKEN_BUDGET,
    strict_security_budget: bool = True,
) -> dict[str, Any]:
    """Pack a unified diff semantically under a heuristic token budget, security-critical sections first.

    Admission checks account for the complete rendered output including inter-file (`\\n\\n`) and
    intra-file (`\\n`) separators so `estimate_tokens(result['rendered']) == result['used_tokens'] <= token_budget`.
    """
    if type(token_budget) is not int or not MIN_TOKEN_BUDGET <= token_budget <= MAX_TOKEN_BUDGET:
        raise DiffPackError(f"token_budget must be an integer in [{MIN_TOKEN_BUDGET}, {MAX_TOKEN_BUDGET}]")

    files = parse_unified_diff(diff_text)
    used_bytes = 0
    used_pieces = 0
    security_truncated = False
    truncated_files: list[str] = []
    packed_files: list[dict[str, Any]] = []
    rendered_parts: list[str] = []

    for df in files:
        part_sep_bytes = 2 if rendered_parts else 0
        if df.compressed:
            meta_suffix = f", meta={'; '.join(df.metadata_lines)}" if df.metadata_lines else ""
            summary_line = (
                f"### [COMPRESSED:{df.risk_label}] {df.path} "
                f"(+{df.added}/-{df.removed} lines, sha256={df.content_sha256[:16]}{meta_suffix})"
            )
            s_bytes, s_pieces = _token_stats(summary_line)
            cand_bytes = used_bytes + part_sep_bytes + s_bytes
            cand_pieces = used_pieces + s_pieces
            cand_tokens = _tokens_from_stats(cand_bytes, cand_pieces)
            included = cand_tokens <= token_budget
            if included:
                used_bytes = cand_bytes
                used_pieces = cand_pieces
                rendered_parts.append(summary_line)
            else:
                truncated_files.append(df.path)
            packed_files.append(
                {
                    "path": df.path,
                    "risk_tier": df.risk_tier,
                    "risk_label": df.risk_label,
                    "frameworks": list(df.frameworks_required),
                    "compressed": True,
                    "included": included,
                    "truncated": not included,
                    "added": df.added,
                    "removed": df.removed,
                    "tokens": estimate_tokens(summary_line) if included else 0,
                    "symbols": list(df.symbols),
                    "metadata": list(df.metadata_lines),
                    "summary": summary_line,
                }
            )
            continue

        file_header = (
            f"### [{df.risk_label.upper()}] {df.path} "
            f"(+{df.added}/-{df.removed}, frameworks={','.join(df.frameworks_required)})"
        )
        header_block = "\n".join((file_header, *df.metadata_lines))
        hb_bytes, hb_pieces = _token_stats(header_block)
        cand_bytes = used_bytes + part_sep_bytes + hb_bytes
        cand_pieces = used_pieces + hb_pieces
        if _tokens_from_stats(cand_bytes, cand_pieces) > token_budget:
            if df.risk_tier <= 1:
                security_truncated = True
            truncated_files.append(df.path)
            packed_files.append(
                {
                    "path": df.path,
                    "risk_tier": df.risk_tier,
                    "risk_label": df.risk_label,
                    "frameworks": list(df.frameworks_required),
                    "compressed": False,
                    "included": False,
                    "truncated": True,
                    "added": df.added,
                    "removed": df.removed,
                    "tokens": 0,
                    "symbols": list(df.symbols),
                    "metadata": list(df.metadata_lines),
                    "hunks_included": 0,
                    "hunks_total": len(df.hunks),
                }
            )
            continue

        used_bytes = cand_bytes
        used_pieces = cand_pieces
        kept_hunks: list[dict[str, Any]] = []
        file_lines = [header_block]
        file_truncated = False

        for hunk in df.hunks:
            htext = hunk.text()
            h_bytes, h_pieces = _token_stats(htext)
            next_bytes = used_bytes + 1 + h_bytes
            next_pieces = used_pieces + h_pieces
            if _tokens_from_stats(next_bytes, next_pieces) > token_budget:
                file_truncated = True
                if df.risk_tier <= 1:
                    security_truncated = True
                break
            used_bytes = next_bytes
            used_pieces = next_pieces
            file_lines.append(htext)
            kept_hunks.append(
                {
                    "symbol": hunk.symbol,
                    "old_start": hunk.old_start,
                    "new_start": hunk.new_start,
                    "added": hunk.added,
                    "removed": hunk.removed,
                    "tokens": _tokens_from_stats(h_bytes, h_pieces),
                }
            )

        if file_truncated:
            truncated_files.append(df.path)
        file_rendered = "\n".join(file_lines)
        rendered_parts.append(file_rendered)
        packed_files.append(
            {
                "path": df.path,
                "risk_tier": df.risk_tier,
                "risk_label": df.risk_label,
                "frameworks": list(df.frameworks_required),
                "compressed": False,
                "included": True,
                "truncated": file_truncated,
                "added": df.added,
                "removed": df.removed,
                "tokens": estimate_tokens(file_rendered),
                "symbols": list(df.symbols),
                "metadata": list(df.metadata_lines),
                "hunks_included": len(kept_hunks),
                "hunks_total": len(df.hunks),
                "hunks": kept_hunks,
            }
        )

    if strict_security_budget and security_truncated:
        raise DiffPackError(
            f"security-critical diff hunk truncated under token_budget={token_budget}; increase budget or split PR"
        )

    rendered = "\n\n".join(rendered_parts)
    used_tokens = estimate_tokens(rendered)
    pack_doc: dict[str, Any] = {
        "format": DIFF_PACK_FORMAT,
        "token_budget": token_budget,
        "used_tokens": used_tokens,
        "within_budget": used_tokens <= token_budget,
        "security_truncated": security_truncated,
        "truncated_files": truncated_files,
        "file_count": len(packed_files),
        "compressed_count": sum(1 for f in packed_files if f["compressed"]),
        "files": packed_files,
        "rendered": rendered,
    }
    raw_digest = json.dumps(pack_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode(
        "utf-8"
    )
    pack_doc["pack_sha256"] = hashlib.sha256(raw_digest).hexdigest()
    return pack_doc


# -- Gap 42: Canonical finding fingerprinting & cross-round deduplication -------------------------------------


def parse_finding(doc: Any) -> ReviewFinding:
    """Strictly parse one finding record (unknown keys rejected)."""
    if not isinstance(doc, Mapping):
        raise DiffPackError("finding record must be a JSON object")
    unknown = set(doc) - _FINDING_KEYS
    if unknown:
        raise DiffPackError(f"finding contains unknown fields: {', '.join(sorted(map(str, unknown))[:8])}")
    raw_path = doc.get("path")
    if not isinstance(raw_path, str):
        raise DiffPackError("finding.path must be a string")
    path = _normalize_repo_path(raw_path, "finding.path")
    raw_sym = doc.get("symbol", "")
    if not isinstance(raw_sym, str):
        raise DiffPackError("finding.symbol must be a string")
    symbol = _clean_str(raw_sym, 128)
    line_start = doc.get("line_start", 0)
    line_end = doc.get("line_end", line_start)
    if type(line_start) is not int or line_start < 0 or line_start > 10_000_000:
        raise DiffPackError("finding.line_start must be a bounded non-negative integer")
    if type(line_end) is not int or line_end < line_start or line_end > 10_000_000:
        raise DiffPackError("finding.line_end must be >= line_start")
    raw_sev = doc.get("severity")
    if not isinstance(raw_sev, str):
        raise DiffPackError("finding.severity must be a string")
    severity = raw_sev.strip().lower()
    if severity not in VALID_SEVERITIES:
        raise DiffPackError(f"finding.severity must be one of {VALID_SEVERITIES}")
    raw_rc = doc.get("rule_class")
    if not isinstance(raw_rc, str):
        raise DiffPackError("finding.rule_class must be a string")
    rule_class = _clean_str(raw_rc, 64).upper()
    if not rule_class:
        raise DiffPackError("finding.rule_class must be non-empty")
    raw_msg = doc.get("message", "")
    if not isinstance(raw_msg, str):
        raise DiffPackError("finding.message must be a string")
    message = _clean_str(raw_msg, 1000)
    round_num = doc.get("round", 1)
    if type(round_num) is not int or not 1 <= round_num <= 100:
        raise DiffPackError("finding.round must be an integer in [1, 100]")
    raw_tool = doc.get("tool", "reviewer")
    if not isinstance(raw_tool, str):
        raise DiffPackError("finding.tool must be a string")
    tool = _clean_str(raw_tool, 64) or "reviewer"
    raw_status = doc.get("status", "open")
    if not isinstance(raw_status, str):
        raise DiffPackError("finding.status must be a string")
    status = raw_status.strip().lower()
    if status not in VALID_FINDING_STATUSES:
        raise DiffPackError(f"finding.status must be one of {VALID_FINDING_STATUSES}")
    return ReviewFinding(
        path=path,
        symbol=symbol,
        line_start=line_start,
        line_end=line_end,
        severity=severity,
        rule_class=rule_class,
        message=message,
        round_num=round_num,
        tool=tool,
        status=status,
    )


def finding_fingerprint(finding: ReviewFinding) -> str:
    """Deterministic SHA-256 fingerprint over `(path, symbol_or_line_bucket, severity, rule_class)`."""
    norm_path = _normalize_repo_path(finding.path, "finding.path")
    norm_sym = finding.symbol.strip().lower()
    if norm_sym and norm_sym != "<module>":
        locator = f"sym:{norm_sym}"
    else:
        bucket = (finding.line_start // 5) * 5
        locator = f"line:{bucket}"
    canonical = json.dumps(
        [norm_path, locator, finding.severity.lower(), finding.rule_class.strip().upper()],
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _store_digest(doc: Mapping[str, Any]) -> str:
    body = {k: v for k, v in doc.items() if k != "store_sha256"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def deduplicate_findings(
    findings: Sequence[ReviewFinding],
    *,
    prior_store: Mapping[str, Any] | None = None,
    current_round: int = 1,
) -> dict[str, Any]:
    """Deduplicate findings across rounds/tools and track new/repeat/fixed/reopened/s3_repeat states."""
    if type(current_round) is not int or not 1 <= current_round <= 100:
        raise DiffPackError("current_round must be an integer in [1, 100]")
    if len(findings) > MAX_FINDINGS:
        raise DiffPackError(f"finding count exceeds cap ({MAX_FINDINGS})")

    records: dict[str, dict[str, Any]] = {}
    if prior_store is not None:
        if prior_store.get("format") != FINDING_STORE_FORMAT:
            raise DiffPackError(f"prior_store must declare format {FINDING_STORE_FORMAT!r}")
        expected_sha = prior_store.get("store_sha256")
        if (
            not isinstance(expected_sha, str)
            or not _SHA256_RE.fullmatch(expected_sha)
            or not hmac.compare_digest(expected_sha, _store_digest(prior_store))
        ):
            raise DiffPackError("prior_store SHA-256 integrity check failed")
        prior_round = prior_store.get("current_round")
        if type(prior_round) is not int or not 1 <= prior_round <= 100:
            raise DiffPackError("prior_store current_round must be an integer in [1, 100]")
        if current_round <= prior_round:
            raise DiffPackError(
                f"current_round ({current_round}) must advance strictly beyond prior_store round ({prior_round})"
            )
        raw_entries = prior_store.get("entries")
        if not isinstance(raw_entries, Mapping) or len(raw_entries) > MAX_FINDINGS:
            raise DiffPackError("prior_store missing bounded 'entries' mapping")
        for fp, entry in raw_entries.items():
            if not isinstance(fp, str) or not _SHA256_RE.fullmatch(fp) or not isinstance(entry, Mapping):
                raise DiffPackError("prior_store contains malformed entry")
            if (
                not isinstance(entry.get("rounds_seen"), list)
                or not all(type(x) is int and 1 <= x <= prior_round for x in entry["rounds_seen"])
                or not isinstance(entry.get("tools"), list)
                or not all(isinstance(x, str) for x in entry["tools"])
                or any(type(entry.get(k)) is not int for k in ("line_start", "line_end", "first_round", "last_round"))
                or not 1 <= int(entry["first_round"]) <= int(entry["last_round"]) <= prior_round
            ):
                raise DiffPackError("prior_store contains malformed entry field types")
            records[fp] = {
                "fingerprint": fp,
                "path": str(entry["path"]),
                "symbol": str(entry["symbol"]),
                "line_start": int(entry["line_start"]),
                "line_end": int(entry["line_end"]),
                "severity": str(entry["severity"]),
                "rule_class": str(entry["rule_class"]),
                "message": str(entry["message"]),
                "first_round": int(entry["first_round"]),
                "last_round": int(entry["last_round"]),
                "rounds_seen": list(entry["rounds_seen"]),
                "tools": list(entry["tools"]),
                "state": str(entry["state"]),
            }

    prior_states: dict[str, str] = {fp: str(rec["state"]) for fp, rec in records.items()}
    seen_open_this_round: set[str] = set()
    seen_closed_this_round: set[str] = set()
    collapsed_duplicates = 0

    for item in findings:
        fp = finding_fingerprint(item)
        is_closed = item.status in ("fixed", "closed", "resolved")
        if is_closed:
            seen_closed_this_round.add(fp)
            if fp in seen_open_this_round:
                # Open findings take precedence over fixed/closed/resolved within the same round.
                rec = records[fp]
                if item.tool not in rec["tools"]:
                    rec["tools"] = sorted({*rec["tools"], item.tool})
                continue
            if fp in records:
                rec = records[fp]
                rec["last_round"] = max(int(rec["last_round"]), current_round)
                if item.tool not in rec["tools"]:
                    rec["tools"] = sorted({*rec["tools"], item.tool})
                rec["state"] = "fixed"
            continue

        if fp in seen_open_this_round:
            collapsed_duplicates += 1
            rec = records[fp]
            if item.tool not in rec["tools"]:
                rec["tools"] = sorted({*rec["tools"], item.tool})
            continue

        seen_open_this_round.add(fp)
        seen_closed_this_round.discard(fp)
        if fp not in records:
            records[fp] = {
                "fingerprint": fp,
                "path": item.path,
                "symbol": item.symbol,
                "line_start": item.line_start,
                "line_end": item.line_end,
                "severity": item.severity,
                "rule_class": item.rule_class,
                "message": item.message,
                "first_round": current_round,
                "last_round": current_round,
                "rounds_seen": [current_round],
                "tools": [item.tool],
                "state": "new",
            }
        else:
            rec = records[fp]
            prev_state = prior_states.get(fp, rec["state"])
            rounds_seen = sorted({*rec["rounds_seen"], current_round})
            rec["rounds_seen"] = rounds_seen
            rec["last_round"] = max(int(rec["last_round"]), current_round)
            rec["tools"] = sorted({*rec["tools"], item.tool})
            rec["message"] = item.message or rec["message"]
            if prev_state == "fixed":
                rec["state"] = "reopened"
            elif len(rounds_seen) >= S3_REPEAT_ROUNDS:
                rec["state"] = "s3_repeat"
            else:
                rec["state"] = "repeat"

    # Findings that were open in an earlier round and did not reappear in this round are now fixed.
    if prior_store is not None:
        for fp, rec in records.items():
            if (
                fp not in seen_open_this_round
                and fp not in seen_closed_this_round
                and rec["state"] in ("new", "repeat", "reopened", "s3_repeat")
                and int(rec["last_round"]) < current_round
            ):
                rec["state"] = "fixed"

    ordered = dict(sorted(records.items()))
    counts = {
        "unique_total": len(ordered),
        "input_total": len(findings),
        "collapsed_duplicates": collapsed_duplicates,
        "new": sum(1 for r in ordered.values() if r["state"] == "new"),
        "repeat": sum(1 for r in ordered.values() if r["state"] == "repeat"),
        "reopened": sum(1 for r in ordered.values() if r["state"] == "reopened"),
        "s3_repeat": sum(1 for r in ordered.values() if r["state"] == "s3_repeat"),
        "fixed": sum(1 for r in ordered.values() if r["state"] == "fixed"),
    }
    store: dict[str, Any] = {
        "format": FINDING_STORE_FORMAT,
        "current_round": current_round,
        "counts": counts,
        "entries": ordered,
    }
    store["store_sha256"] = _store_digest(store)
    return store


def load_finding_store(path: Path) -> dict[str, Any]:
    """Load and SHA-256 verify a persisted finding-dedup store via O_NOFOLLOW."""
    abs_path = path if path.is_absolute() else Path(os.path.abspath(path))
    if ".." in path.parts:
        raise DiffPackError("finding store path must not contain parent traversal")
    try:
        raw = open_safe_regular(abs_path, max_bytes=MAX_STORE_BYTES, allow_missing=False)
    except ConfigError as exc:
        raise DiffPackError(str(exc)) from None
    if raw is None:
        raise DiffPackError("finding store not found")
    try:
        doc = bounded.loads(raw, MAX_STORE_BYTES)
    except (ValueError, UnicodeError) as exc:
        raise DiffPackError(f"invalid finding store JSON: {exc}") from None
    if not isinstance(doc, Mapping) or doc.get("format") != FINDING_STORE_FORMAT:
        raise DiffPackError(f"finding store must declare format {FINDING_STORE_FORMAT!r}")
    expected = doc.get("store_sha256")
    if (
        not isinstance(expected, str)
        or not _SHA256_RE.fullmatch(expected)
        or not hmac.compare_digest(expected, _store_digest(doc))
    ):
        raise DiffPackError("finding store SHA-256 integrity check failed")
    return dict(doc)


def save_finding_store(path: Path, store: Mapping[str, Any], *, overwrite: bool = True) -> None:
    """Atomically save a SHA-256 sealed finding store (mode 0600, O_NOFOLLOW)."""
    if store.get("format") != FINDING_STORE_FORMAT:
        raise DiffPackError(f"finding store must declare format {FINDING_STORE_FORMAT!r}")
    expected = store.get("store_sha256")
    if (
        not isinstance(expected, str)
        or not _SHA256_RE.fullmatch(expected)
        or not hmac.compare_digest(expected, _store_digest(store))
    ):
        raise DiffPackError("refusing to save finding store with invalid digest")
    payload = json.dumps(store, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n"
    if len(payload.encode("utf-8")) > MAX_STORE_BYTES:
        raise DiffPackError(f"serialized finding store exceeds byte cap ({MAX_STORE_BYTES})")
    try:
        eval_diff.write_text_private(path, payload, overwrite=overwrite)
    except eval_diff.EvalDiffError as exc:
        raise DiffPackError(str(exc)) from None


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m safo.diff_pack",
        description="Semantic diff packing and cross-round finding deduplication.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    pk = sub.add_parser("pack", help="pack a unified diff ordered by security risk within a token budget")
    pk.add_argument("--diff-file", required=True, type=Path, help="unified git diff file path")
    pk.add_argument("--budget", type=int, default=DEFAULT_TOKEN_BUDGET)
    pk.add_argument("--allow-security-truncation", action="store_true")
    pk.add_argument("--out", type=Path, default=None)
    pk.add_argument("--overwrite", action="store_true")
    pk.add_argument("--json", dest="as_json", action="store_true")

    dd = sub.add_parser("dedup", help="deduplicate review findings across rounds and tools")
    dd.add_argument("--findings", required=True, type=Path, help="JSON list of findings")
    dd.add_argument("--store", type=Path, default=None, help="optional prior/persisted finding store path")
    dd.add_argument("--round", dest="round_num", type=int, default=1)
    dd.add_argument("--json", dest="as_json", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "pack":
            if ".." in args.diff_file.parts:
                raise DiffPackError("diff_file path must not contain parent traversal")
            diff_path = args.diff_file if args.diff_file.is_absolute() else Path(os.path.abspath(args.diff_file))
            raw = open_safe_regular(diff_path, max_bytes=MAX_DIFF_BYTES, allow_missing=False)
            if raw is None:
                raise DiffPackError("diff file not found")
            result = pack_diff(
                raw.decode("utf-8"),
                token_budget=args.budget,
                strict_security_budget=not bool(args.allow_security_truncation),
            )
            if args.out is not None:
                payload = json.dumps(result, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n"
                eval_diff.write_text_private(args.out, payload, overwrite=bool(args.overwrite))
            if args.as_json:
                output.write(sys.stdout, format_json_payload("safo diff-pack", result, ok=True))
            else:
                output.write(
                    sys.stdout,
                    f"diff-pack: files={result['file_count']} compressed={result['compressed_count']} "
                    f"tokens={result['used_tokens']}/{result['token_budget']} "
                    f"security_truncated={result['security_truncated']}",
                )
            return 0

        if args.cmd == "dedup":
            if ".." in args.findings.parts:
                raise DiffPackError("findings path must not contain parent traversal")
            f_path = args.findings if args.findings.is_absolute() else Path(os.path.abspath(args.findings))
            raw = open_safe_regular(f_path, max_bytes=MAX_STORE_BYTES, allow_missing=False)
            if raw is None:
                raise DiffPackError("findings file not found")
            loaded = bounded.loads(raw, MAX_STORE_BYTES)
            if not isinstance(loaded, list):
                raise DiffPackError("findings file must contain a JSON array")
            parsed = [parse_finding(item) for item in loaded]
            prior = None
            if args.store is not None:
                if ".." in args.store.parts:
                    raise DiffPackError("store path must not contain parent traversal")
                store_path = args.store if args.store.is_absolute() else Path(os.path.abspath(args.store))
                if store_path.exists() or store_path.is_symlink():
                    prior = load_finding_store(store_path)
            store = deduplicate_findings(parsed, prior_store=prior, current_round=args.round_num)
            if args.store is not None:
                save_finding_store(args.store, store, overwrite=True)
            if args.as_json:
                output.write(sys.stdout, format_json_payload("safo diff-pack dedup", store, ok=True))
            else:
                c = store["counts"]
                output.write(
                    sys.stdout,
                    f"findings round {args.round_num}: unique={c['unique_total']} new={c['new']} "
                    f"repeat={c['repeat']} s3_repeat={c['s3_repeat']} fixed={c['fixed']} "
                    f"collapsed={c['collapsed_duplicates']}",
                )
            return 0
    except (DiffPackError, eval_diff.EvalDiffError, ConfigError, UnicodeError, ValueError) as exc:
        output.write(sys.stderr, f"safo-diff-pack: {exc}")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
