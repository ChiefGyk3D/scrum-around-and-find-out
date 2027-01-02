# SPDX-License-Identifier: Apache-2.0
"""Measure and cap worker hand-back report size (#528, epic #518).

Pure-stdlib module with zero external dependencies. Keeps lead context bounded
by measuring UTF-8 byte length and estimated tokens, and by trimming oversized
reports (when ``config.mode == "cap"``) while preserving structured evidence
lines verbatim (PR/issue URLs, 40-char commit SHAs, review-gate receipts,
cleanup declarations, and DoIA headers). When required evidence alone exceeds
the cap or input exceeds scan bounds, the cap fails closed and marks
``evidence_exceeded_cap=True``.
"""

from __future__ import annotations

import math
import re
from collections import deque
from dataclasses import dataclass
from typing import Literal

DEFAULT_WARN_BYTES = 2500
DEFAULT_MAX_BYTES = 4000
MIN_WARN_BYTES = 256
MAX_CAP_BYTES = 1_048_576
MAX_SCAN_LINES = 20_000
MAX_SCAN_BYTES = 4 * 1024 * 1024
_OVERSIZED_LINE_PROBE_CHARS = 2048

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
# Strip ASCII C0/DEL, C1 controls (including NEL U+0085), and Unicode LS/PS (U+2028, U+2029).
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")
_LINE_BREAK_RE = re.compile(r"\r\n|[\n\r\x0b\x0c\x1c-\x1e\x85\u2028\u2029]")
_UTF8_CHUNK_CHARS = 65_536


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
    approximate: bool = False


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


def _utf8_byte_len(text: str) -> int:
    """Compute exact UTF-8 byte length without allocating a single giant bytes buffer."""
    n = len(text)
    if n <= _UTF8_CHUNK_CHARS:
        return len(text.encode("utf-8"))
    return sum(len(text[i : i + _UTF8_CHUNK_CHARS].encode("utf-8")) for i in range(0, n, _UTF8_CHUNK_CHARS))


def _count_lines(text: str) -> int:
    """Count logical lines using the same Unicode line-break definition as the scanner."""
    if not text:
        return 0
    count = 0
    last_end = 0
    for match in _LINE_BREAK_RE.finditer(text):
        count += 1
        last_end = match.end()
    if last_end < len(text):
        count += 1
    return count


def measure_report(text: str, config: ReportCapConfig | None = None) -> ReportMetrics:
    """Measure UTF-8 bytes, characters, logical lines, estimated tokens, and cap status."""
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    cfg = ReportCapConfig() if config is None else config
    byte_count = _utf8_byte_len(text)
    char_count = len(text)
    line_count = _count_lines(text)
    est_tokens = math.ceil(char_count / 4)
    return ReportMetrics(
        bytes=byte_count,
        chars=char_count,
        lines=line_count,
        estimated_tokens=est_tokens,
        status=_status_for_bytes(byte_count, cfg),
        approximate=False,
    )


def _is_evidence_line(line: str) -> bool:
    if not line:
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


def _sanitize_path(full_path: str | None, max_bytes: int) -> str | None:
    if full_path is None or max_bytes <= 0:
        return None
    cleaned = _CONTROL_CHARS_RE.sub(" ", full_path).strip()
    if not cleaned:
        return None
    if len(cleaned.encode("utf-8")) <= max_bytes:
        return cleaned
    if max_bytes <= 4:
        return None
    return "..." + _slice_utf8_suffix(cleaned, max_bytes - 3)


def _build_footer(
    original_bytes: int,
    kept_bytes: int,
    safe_path: str | None,
    *,
    exceeded: bool = False,
    scan_truncated: bool = False,
) -> str:
    parts = [f"original={original_bytes}B", f"kept={kept_bytes}B"]
    if safe_path:
        parts.append(f"full={safe_path}")
    if scan_truncated:
        parts.append("scan_truncated=true")
    if exceeded:
        parts.append("evidence_exceeded_cap=true")
    return f"[report capped: {' '.join(parts)}]"


def _finalize_with_footer(
    body: str,
    original_bytes: int,
    safe_path: str | None,
    *,
    exceeded: bool = False,
    scan_truncated: bool = False,
) -> tuple[str, int]:
    body_bytes = len(body.encode("utf-8"))
    seed = _build_footer(original_bytes, body_bytes, safe_path, exceeded=exceeded, scan_truncated=scan_truncated)
    est_kept = body_bytes + len(seed.encode("utf-8")) + (1 if body else 0)
    final_text = ""
    for _ in range(3):
        footer = _build_footer(original_bytes, est_kept, safe_path, exceeded=exceeded, scan_truncated=scan_truncated)
        final_text = f"{body}\n{footer}" if body else footer
        est_kept = len(final_text.encode("utf-8"))
    return final_text, est_kept


def _fit_prose(head_text: str, tail_text: str, budget_bytes: int) -> str:
    if budget_bytes <= 0 or (not head_text and not tail_text):
        return ""
    if head_text == tail_text and len(head_text.encode("utf-8")) <= budget_bytes:
        return head_text
    marker_bytes = len(_OMIT_MARKER.encode("utf-8"))
    if budget_bytes <= marker_bytes + 16:
        return _slice_utf8_prefix(head_text or tail_text, budget_bytes)
    usable = budget_bytes - marker_bytes
    head_budget = (usable * 3) // 5
    tail_budget = usable - head_budget
    head = _slice_utf8_prefix(head_text, head_budget).rstrip("\n")
    tail = _slice_utf8_suffix(tail_text, tail_budget).lstrip("\n")
    if not head and not tail:
        return ""
    if not tail:
        return head
    if not head:
        return tail
    return f"{head}{_OMIT_MARKER}{tail}"


def _probe_oversized_line(text: str, line_start: int, evidence: list[str]) -> int:
    """Extract bounded head and tail evidence from an oversized single line; return next search pos."""
    n = len(text)
    head_end = min(n, line_start + _OVERSIZED_LINE_PROBE_CHARS)
    head_probe = text[line_start:head_end]
    if _is_evidence_line(head_probe):
        evidence.append(head_probe)

    # Locate the end of this oversized line only within the last 64 KiB if needed, or via bounded tail probe.
    tail_window_start = max(head_end, n - min(65_536, n))
    line_end_match = _LINE_BREAK_RE.search(text, tail_window_start)
    if line_end_match is None:
        # The oversized line extends all the way to EOF; probe its last 2,048 chars.
        tail_probe_start = max(head_end, n - _OVERSIZED_LINE_PROBE_CHARS)
        tail_probe = text[tail_probe_start:n]
        if tail_probe and _is_evidence_line(tail_probe):
            evidence.append(tail_probe)
        return n

    # Check the last 2,048 chars immediately before the first line break in the tail window.
    seg_end = line_end_match.start()
    tail_probe_start = max(head_end, seg_end - _OVERSIZED_LINE_PROBE_CHARS)
    tail_probe = text[tail_probe_start:seg_end]
    if tail_probe and _is_evidence_line(tail_probe):
        evidence.append(tail_probe)
    return line_end_match.end()


def _scan_tail_evidence(text: str, start_limit: int, evidence: list[str]) -> None:
    """Scan at most the last 64 KiB of characters for trailing evidence lines."""
    n = len(text)
    if start_limit >= n:
        return
    tail_start = max(start_limit, n - min(65_536, n))
    if tail_start > start_limit:
        sync = _LINE_BREAK_RE.search(text, tail_start)
        tail_pos = n if sync is None else sync.end()
    else:
        tail_pos = start_limit
    while tail_pos < n:
        match = _LINE_BREAK_RE.search(text, tail_pos)
        tend = n if match is None else match.start()
        tline = text[tail_pos:tend]
        tail_pos = n if match is None else match.end()
        if _is_evidence_line(tline):
            evidence.append(tline)


def _scan_lines_bounded(text: str, prose_limit_bytes: int) -> tuple[list[str], str, str, bool]:
    """Stream lines across all Unicode line breaks without copying or encoding past MAX_SCAN_BYTES."""
    evidence: list[str] = []
    head_chunks: list[str] = []
    head_bytes = 0
    tail_chunks: deque[tuple[str, int]] = deque()
    tail_bytes = 0
    scanned_lines = 0
    scanned_bytes = 0
    scan_truncated = False

    n = len(text)
    pos = 0
    while pos < n:
        remaining = MAX_SCAN_BYTES - scanned_bytes
        if scanned_lines >= MAX_SCAN_LINES or remaining <= 0:
            scan_truncated = True
            _scan_tail_evidence(text, pos, evidence)
            break

        # Bound search window BEFORE slicing or UTF-8 encoding so one giant line cannot exhaust memory.
        window_end = min(n, pos + remaining + 1)
        match = _LINE_BREAK_RE.search(text, pos, window_end)
        if match is None and window_end < n:
            scan_truncated = True
            after_oversized = _probe_oversized_line(text, pos, evidence)
            _scan_tail_evidence(text, after_oversized, evidence)
            break

        end = n if match is None else match.start()
        line = text[pos:end]
        next_pos = n if match is None else match.end()

        line_bytes = len(line.encode("utf-8")) + 1
        scanned_lines += 1
        scanned_bytes += line_bytes
        if scanned_bytes > MAX_SCAN_BYTES:
            scan_truncated = True
            after_oversized = _probe_oversized_line(text, pos, evidence)
            _scan_tail_evidence(text, after_oversized, evidence)
            break

        pos = next_pos
        if _is_evidence_line(line):
            evidence.append(line)
        else:
            if head_bytes < prose_limit_bytes:
                head_chunks.append(line)
                head_bytes += line_bytes
            tail_chunks.append((line, line_bytes))
            tail_bytes += line_bytes
            while tail_bytes > prose_limit_bytes and len(tail_chunks) > 1:
                _, dropped = tail_chunks.popleft()
                tail_bytes -= dropped

    return evidence, "\n".join(head_chunks), "\n".join(c for c, _ in tail_chunks), scan_truncated


def cap_report(
    text: str,
    *,
    full_path: str | None = None,
    config: ReportCapConfig | None = None,
) -> CappedReport:
    """Cap a report when ``config.mode == 'cap'`` and byte length exceeds ``config.max_bytes``."""
    cfg = ReportCapConfig() if config is None else config
    metrics = measure_report(text, cfg)
    if cfg.mode != "cap" or metrics.bytes <= cfg.max_bytes:
        return CappedReport(
            text=text,
            original_bytes=metrics.bytes,
            kept_bytes=metrics.bytes,
            truncated=False,
            evidence_lines=0,
            evidence_exceeded_cap=False,
            metrics=metrics,
        )

    evidence, prose_head, prose_tail, scan_truncated = _scan_lines_bounded(text, cfg.max_bytes)

    # Bound full_path so the footer alone can never exceed cfg.max_bytes.
    base_footer = _build_footer(metrics.bytes, cfg.max_bytes, None, scan_truncated=scan_truncated)
    max_path_bytes = min(512, max(0, cfg.max_bytes - len(base_footer.encode("utf-8")) - 24))
    safe_path = _sanitize_path(full_path, max_path_bytes)

    evidence_block = "\n".join(evidence)
    evidence_bytes = len(evidence_block.encode("utf-8"))
    sample_footer = _build_footer(metrics.bytes, cfg.max_bytes, safe_path, scan_truncated=scan_truncated)
    footer_budget = len(sample_footer.encode("utf-8")) + 1  # leading newline

    # Fail-closed guarantee: never silently drop required evidence lines or unscanned middle.
    if scan_truncated or (evidence and evidence_bytes + footer_budget > cfg.max_bytes):
        if evidence and evidence_bytes + footer_budget > cfg.max_bytes:
            body = evidence_block
        else:
            sep_bytes = 2 if evidence else 0
            prose_budget = max(0, cfg.max_bytes - evidence_bytes - footer_budget - sep_bytes - 32)
            prose_chunk = _fit_prose(prose_head, prose_tail, prose_budget)
            body = "\n\n".join(p for p in (evidence_block, prose_chunk) if p)
        final_text, kept_bytes = _finalize_with_footer(
            body, metrics.bytes, safe_path, exceeded=True, scan_truncated=scan_truncated
        )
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
    prose_chunk = _fit_prose(prose_head, prose_tail, prose_budget)
    body = "\n\n".join(p for p in (evidence_block, prose_chunk) if p)
    final_text, kept_bytes = _finalize_with_footer(body, metrics.bytes, safe_path)

    if kept_bytes > cfg.max_bytes and prose_chunk:
        overflow = kept_bytes - cfg.max_bytes
        trimmed_prose = _fit_prose(prose_chunk, prose_chunk, max(0, len(prose_chunk.encode("utf-8")) - overflow - 4))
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


from safo.report_cap_io import MAX_STREAM_BYTES, measure_report_file, write_capped_digest  # noqa: E402

__all__ = [
    "DEFAULT_MAX_BYTES",
    "DEFAULT_WARN_BYTES",
    "MAX_CAP_BYTES",
    "MAX_SCAN_BYTES",
    "MAX_SCAN_LINES",
    "MAX_STREAM_BYTES",
    "MIN_WARN_BYTES",
    "CappedReport",
    "ReportCapConfig",
    "ReportCapMode",
    "ReportMetrics",
    "ReportStatus",
    "cap_report",
    "measure_report",
    "measure_report_file",
    "write_capped_digest",
]
