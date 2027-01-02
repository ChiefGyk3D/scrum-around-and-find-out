# SPDX-License-Identifier: Apache-2.0
"""Measure and cap worker hand-back report size (#528, epic #518).

Pure-stdlib module with zero external dependencies. Keeps lead context bounded
by measuring UTF-8 byte length and estimated tokens, and by trimming oversized
reports while preserving structured evidence lines verbatim (PR/issue URLs,
40-char commit SHAs, review-gate receipts, cleanup declarations, and DoIA
headers). When required evidence alone exceeds the cap, the cap fails closed
by preserving all evidence lines and marking ``evidence_exceeded_cap=True``.
"""

from __future__ import annotations

import math
import os
import re
import stat
from dataclasses import dataclass
from typing import Literal

DEFAULT_WARN_BYTES = 2500
DEFAULT_MAX_BYTES = 4000
MIN_WARN_BYTES = 256
MAX_CAP_BYTES = 1_048_576
MAX_SCAN_LINES = 20_000
MAX_EVIDENCE_LINE_CHARS = 4096

ReportCapMode = Literal["measure", "warn", "cap"]
ReportStatus = Literal["ok", "warn", "over_cap"]

_VALID_MODES: tuple[ReportCapMode, ...] = ("measure", "warn", "cap")
_OMIT_MARKER = "\n[... omitted ...]\n"

# Linear-time, ReDoS-safe patterns for required structured evidence lines.
_GITHUB_URL_RE = re.compile(
    r"https://github\.com/[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}/(?:pull|issues)/\d{1,10}\b"
)
_COMMIT_SHA_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])")
_RECEIPT_RE = re.compile(r'(?:"tree_hash"|"stop_rule"|\btree_hash\s*[=:]|\bstop_rule\s*[=:])')
_CLEANUP_RE = re.compile(r"^\s*(?:[-*]\s+)?(?:removed|kept|cleanup)\s*:", re.IGNORECASE)
_DOIA_HEADER_RE = re.compile(r"^\s*(?:ROLE|HEAD|BASE|VERDICT|TIER|STOP_RULE|FRAMEWORKS_COVERED)\s*:")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")


@dataclass(frozen=True, slots=True)
class ReportCapConfig:
    """Configuration for report size measurement and capping."""

    warn_bytes: int = DEFAULT_WARN_BYTES
    max_bytes: int = DEFAULT_MAX_BYTES
    mode: ReportCapMode = "warn"

    def __post_init__(self) -> None:
        if type(self.warn_bytes) is not int or self.warn_bytes < MIN_WARN_BYTES:
            raise ValueError(f"warn_bytes must be an int >= {MIN_WARN_BYTES}")
        if type(self.max_bytes) is not int or self.max_bytes < self.warn_bytes or self.max_bytes > MAX_CAP_BYTES:
            raise ValueError(f"max_bytes must be an int in [{self.warn_bytes}, {MAX_CAP_BYTES}]")
        if self.mode not in _VALID_MODES:
            raise ValueError(f"mode must be one of {_VALID_MODES}")


@dataclass(frozen=True, slots=True)
class ReportMetrics:
    """Counts-only size measurement of a hand-back report."""

    bytes: int
    chars: int
    lines: int
    estimated_tokens: int
    status: ReportStatus


@dataclass(frozen=True, slots=True)
class CappedReport:
    """Result of capping a hand-back report."""

    text: str
    original_bytes: int
    kept_bytes: int
    truncated: bool
    evidence_lines: int
    evidence_exceeded_cap: bool
    metrics: ReportMetrics


def _status_for_bytes(byte_count: int, cfg: ReportCapConfig) -> ReportStatus:
    if byte_count > cfg.max_bytes:
        return "over_cap"
    if byte_count > cfg.warn_bytes:
        return "warn"
    return "ok"


def measure_report(text: str, config: ReportCapConfig | None = None) -> ReportMetrics:
    """Measure UTF-8 bytes, characters, lines, estimated tokens, and cap status."""
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    cfg = ReportCapConfig() if config is None else config
    byte_count = len(text.encode("utf-8"))
    char_count = len(text)
    line_count = len(text.splitlines()) if text else 0
    est_tokens = math.ceil(char_count / 4)
    return ReportMetrics(
        bytes=byte_count,
        chars=char_count,
        lines=line_count,
        estimated_tokens=est_tokens,
        status=_status_for_bytes(byte_count, cfg),
    )


def measure_report_file(
    path: str,
    config: ReportCapConfig | None = None,
    *,
    max_read_bytes: int = MAX_CAP_BYTES,
) -> ReportMetrics | None:
    """Safely measure a regular report file without following symlinks or blocking on FIFOs."""
    cfg = ReportCapConfig() if config is None else config
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_size > max_read_bytes:
            return ReportMetrics(
                bytes=st.st_size,
                chars=st.st_size,
                lines=0,
                estimated_tokens=math.ceil(st.st_size / 4),
                status=_status_for_bytes(st.st_size, cfg),
            )
        with os.fdopen(os.dup(fd), "rb") as handle:
            raw = handle.read(max_read_bytes + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    if len(raw) > max_read_bytes:
        size = len(raw)
        return ReportMetrics(
            bytes=size,
            chars=size,
            lines=0,
            estimated_tokens=math.ceil(size / 4),
            status=_status_for_bytes(size, cfg),
        )
    try:
        text = raw.decode("utf-8")
        return measure_report(text, cfg)
    except UnicodeDecodeError:
        text = raw.decode("utf-8", "replace")
        metrics = measure_report(text, cfg)
        raw_len = len(raw)
        return ReportMetrics(
            bytes=raw_len,
            chars=metrics.chars,
            lines=metrics.lines,
            estimated_tokens=metrics.estimated_tokens,
            status=_status_for_bytes(raw_len, cfg),
        )


def _is_evidence_line(line: str) -> bool:
    if not line or len(line) > MAX_EVIDENCE_LINE_CHARS:
        return False
    return bool(
        _DOIA_HEADER_RE.search(line)
        or _CLEANUP_RE.search(line)
        or _GITHUB_URL_RE.search(line)
        or _COMMIT_SHA_RE.search(line)
        or _RECEIPT_RE.search(line)
    )


def _slice_utf8_prefix(text: str, max_bytes: int) -> str:
    if max_bytes <= 0 or not text:
        return ""
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    cut = raw[:max_bytes]
    for trim in range(4):
        end = len(cut) - trim
        if end <= 0:
            return ""
        try:
            return cut[:end].decode("utf-8")
        except UnicodeDecodeError:
            continue
    return ""


def _slice_utf8_suffix(text: str, max_bytes: int) -> str:
    if max_bytes <= 0 or not text:
        return ""
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    tail = raw[len(raw) - max_bytes :]
    for start in range(4):
        if start >= len(tail):
            return ""
        try:
            return tail[start:].decode("utf-8")
        except UnicodeDecodeError:
            continue
    return ""


def _sanitize_path(full_path: str | None) -> str | None:
    if full_path is None:
        return None
    cleaned = _CONTROL_CHARS_RE.sub(" ", full_path).strip()
    if len(cleaned) > 512:
        cleaned = cleaned[:512]
    return cleaned or None


def _build_footer(original_bytes: int, kept_bytes: int, safe_path: str | None, *, exceeded: bool = False) -> str:
    suffix = " evidence_exceeded_cap=true" if exceeded else ""
    path_part = f" full={safe_path}" if safe_path else ""
    return f"[report capped: original={original_bytes}B kept={kept_bytes}B{path_part}{suffix}]"


def _fit_prose(prose: str, budget_bytes: int) -> str:
    if budget_bytes <= 0 or not prose:
        return ""
    prose_bytes = len(prose.encode("utf-8"))
    if prose_bytes <= budget_bytes:
        return prose
    marker_bytes = len(_OMIT_MARKER.encode("utf-8"))
    if budget_bytes <= marker_bytes + 16:
        return _slice_utf8_prefix(prose, budget_bytes)
    usable = budget_bytes - marker_bytes
    head_budget = (usable * 3) // 5
    tail_budget = usable - head_budget
    head = _slice_utf8_prefix(prose, head_budget).rstrip("\n")
    tail = _slice_utf8_suffix(prose, tail_budget).lstrip("\n")
    if not head and not tail:
        return ""
    if not tail:
        return head
    if not head:
        return tail
    return f"{head}{_OMIT_MARKER}{tail}"


def _finalize_with_footer(
    body: str, original_bytes: int, safe_path: str | None, *, exceeded: bool = False
) -> tuple[str, int]:
    seed = _build_footer(original_bytes, len(body.encode("utf-8")), safe_path, exceeded=exceeded)
    est_kept = len(body.encode("utf-8")) + len(seed.encode("utf-8")) + (1 if body else 0)
    final_text = ""
    for _ in range(3):
        footer = _build_footer(original_bytes, est_kept, safe_path, exceeded=exceeded)
        final_text = f"{body}\n{footer}" if body else footer
        est_kept = len(final_text.encode("utf-8"))
    return final_text, est_kept


def cap_report(
    text: str,
    *,
    full_path: str | None = None,
    config: ReportCapConfig | None = None,
) -> CappedReport:
    """Cap a report to ``config.max_bytes`` UTF-8 bytes while preserving required evidence lines verbatim."""
    cfg = ReportCapConfig() if config is None else config
    metrics = measure_report(text, cfg)
    if metrics.bytes <= cfg.max_bytes:
        return CappedReport(
            text=text,
            original_bytes=metrics.bytes,
            kept_bytes=metrics.bytes,
            truncated=False,
            evidence_lines=0,
            evidence_exceeded_cap=False,
            metrics=metrics,
        )

    all_lines = text.splitlines()
    if len(all_lines) > MAX_SCAN_LINES:
        half = MAX_SCAN_LINES // 2
        scanned_lines = all_lines[:half] + all_lines[-half:]
    else:
        scanned_lines = all_lines

    evidence: list[str] = []
    prose_lines: list[str] = []
    for line in scanned_lines:
        if _is_evidence_line(line):
            evidence.append(line)
        else:
            prose_lines.append(line)

    safe_path = _sanitize_path(full_path)
    evidence_block = "\n".join(evidence)
    evidence_bytes = len(evidence_block.encode("utf-8"))

    # Reserve exact worst-case footer size (with max_bytes digit width).
    sample_footer = _build_footer(metrics.bytes, cfg.max_bytes, safe_path)
    footer_budget = len(sample_footer.encode("utf-8")) + 1  # leading newline

    # Fail-closed evidence guarantee: never silently drop required evidence lines.
    if evidence and (evidence_bytes + footer_budget > cfg.max_bytes):
        final_text, kept_bytes = _finalize_with_footer(evidence_block, metrics.bytes, safe_path, exceeded=True)
        return CappedReport(
            text=final_text,
            original_bytes=metrics.bytes,
            kept_bytes=kept_bytes,
            truncated=True,
            evidence_lines=len(evidence),
            evidence_exceeded_cap=True,
            metrics=metrics,
        )

    sep_bytes = 2 if evidence else 0  # "\n\n" between evidence block and prose
    prose_budget = max(0, cfg.max_bytes - evidence_bytes - footer_budget - sep_bytes)
    prose_chunk = _fit_prose("\n".join(prose_lines), prose_budget)
    body = "\n\n".join(p for p in (evidence_block, prose_chunk) if p)
    final_text, kept_bytes = _finalize_with_footer(body, metrics.bytes, safe_path)

    # Guard against any edge case where footer digits grew by 1 byte.
    if kept_bytes > cfg.max_bytes and prose_chunk:
        overflow = kept_bytes - cfg.max_bytes
        trimmed_prose = _fit_prose(prose_chunk, max(0, len(prose_chunk.encode("utf-8")) - overflow - 4))
        body = "\n\n".join(p for p in (evidence_block, trimmed_prose) if p)
        final_text, kept_bytes = _finalize_with_footer(body, metrics.bytes, safe_path)

    return CappedReport(
        text=final_text,
        original_bytes=metrics.bytes,
        kept_bytes=kept_bytes,
        truncated=True,
        evidence_lines=len(evidence),
        evidence_exceeded_cap=False,
        metrics=metrics,
    )
