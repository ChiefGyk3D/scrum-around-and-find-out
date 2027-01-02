# SPDX-License-Identifier: Apache-2.0
"""Safe file I/O companions for ``safo.report_cap`` (#528, epic #518).

Streams regular report files in bounded 64 KiB chunks (O(1) memory, never
following symlinks or blocking on FIFOs) and writes atomic 0600 sibling capped
digests for over-cap reports without altering the full audit file on disk.
"""

from __future__ import annotations

import codecs
import math
import os
import stat

from safo.report_cap import (
    _LINE_BREAK_RE,
    MAX_CAP_BYTES,
    MAX_SCAN_BYTES,
    ReportCapConfig,
    ReportMetrics,
    _status_for_bytes,
    cap_report,
)

MAX_STREAM_BYTES = 16 * 1024 * 1024
_READ_CHUNK_BYTES = 65_536


def _count_chunk_breaks(chunk: str, prev_cr: bool, prev_ended_break: bool) -> tuple[int, bool, bool]:
    """Count logical line breaks in a streamed text chunk, handling split CRLF."""
    if not chunk:
        return 0, prev_cr, prev_ended_break
    start = 1 if (prev_cr and chunk[0] == "\n") else 0
    if start == len(chunk):
        return 0, False, True
    count = 0
    last_end = start
    for match in _LINE_BREAK_RE.finditer(chunk, start):
        count += 1
        last_end = match.end()
    ended_break = last_end == len(chunk)
    return count, chunk.endswith("\r"), ended_break


def measure_report_file(
    path: str,
    config: ReportCapConfig | None = None,
    *,
    max_read_bytes: int = MAX_CAP_BYTES,
    max_stream_bytes: int = MAX_STREAM_BYTES,
) -> ReportMetrics | None:
    """Safely stream-measure a regular report file in O(1) memory without following symlinks or FIFOs."""
    cfg = ReportCapConfig() if config is None else config
    stream_cap = max(max_read_bytes, max_stream_bytes)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_size > stream_cap:
            return ReportMetrics(
                bytes=st.st_size,
                chars=st.st_size,
                lines=0,
                estimated_tokens=math.ceil(st.st_size / 4),
                status=_status_for_bytes(st.st_size, cfg),
                approximate=True,
            )
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        total_bytes = 0
        total_chars = 0
        total_lines = 0
        prev_cr = False
        ended_break = False
        with os.fdopen(os.dup(fd), "rb") as handle:
            while raw := handle.read(_READ_CHUNK_BYTES):
                total_bytes += len(raw)
                if total_bytes > stream_cap:
                    return ReportMetrics(
                        bytes=total_bytes,
                        chars=total_chars or total_bytes,
                        lines=total_lines,
                        estimated_tokens=math.ceil((total_chars or total_bytes) / 4),
                        status=_status_for_bytes(total_bytes, cfg),
                        approximate=True,
                    )
                text_chunk = decoder.decode(raw, final=False)
                total_chars += len(text_chunk)
                breaks, prev_cr, ended_break = _count_chunk_breaks(text_chunk, prev_cr, ended_break)
                total_lines += breaks
        tail_chunk = decoder.decode(b"", final=True)
        if tail_chunk:
            total_chars += len(tail_chunk)
            breaks, prev_cr, ended_break = _count_chunk_breaks(tail_chunk, prev_cr, ended_break)
            total_lines += breaks
        if total_chars > 0 and not ended_break:
            total_lines += 1
        return ReportMetrics(
            bytes=total_bytes,
            chars=total_chars,
            lines=total_lines,
            estimated_tokens=math.ceil(total_chars / 4),
            status=_status_for_bytes(total_bytes, cfg),
            approximate=False,
        )
    except OSError:
        return None
    finally:
        os.close(fd)


def _digest_path_for(result_path: str) -> str:
    stem, _ext = os.path.splitext(result_path)
    return f"{stem}.capped.txt"


def write_capped_digest(
    result_path: str,
    metrics: ReportMetrics | None,
    config: ReportCapConfig | None = None,
    *,
    max_read_bytes: int = MAX_SCAN_BYTES,
) -> str | None:
    """Write an atomic 0600 sibling ``<stem>.capped.txt`` when ``metrics.status == 'over_cap'``.

    Leaves the original full report at ``result_path`` untouched. Returns the
    digest path on success, or ``None`` if no digest is needed or I/O fails.
    """
    if metrics is None or metrics.status != "over_cap":
        return None
    base_cfg = ReportCapConfig() if config is None else config
    cap_cfg = ReportCapConfig(warn_bytes=base_cfg.warn_bytes, max_bytes=base_cfg.max_bytes, mode="cap")

    try:
        fd = os.open(result_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        with os.fdopen(os.dup(fd), "rb") as handle:
            raw = handle.read(max_read_bytes + 1)
    except OSError:
        return None
    finally:
        os.close(fd)

    text = raw.decode("utf-8", "replace")
    capped = cap_report(text, full_path=result_path, config=cap_cfg)
    digest_path = _digest_path_for(result_path)
    payload = (capped.text + "\n").encode("utf-8")
    try:
        out_fd = os.open(
            digest_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            stat.S_IRUSR | stat.S_IWUSR,
        )
    except OSError:
        return None
    try:
        with os.fdopen(out_fd, "wb") as out_handle:
            out_handle.write(payload)
            out_handle.flush()
    except OSError:
        return None
    return digest_path
