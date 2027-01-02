# SPDX-License-Identifier: Apache-2.0
"""Offline, counts-only parent-to-child trace and cost rollup aggregator (#1283).

Correlates Antigravity (`agy-runs.jsonl`), Codex (`codex-runs.jsonl`), and `llm-local` (`calls.jsonl`) ledgers
into deterministic parent-to-child trace trees and session/issue rollups without exposing prompts, file paths,
hostnames, or titles.
"""

from __future__ import annotations

import datetime as dt
import errno
import math
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, NamedTuple

from safo import bounded

SCHEMA_VERSION = 1
RunnerName = Literal["antigravity", "codex", "llm_local"]
RUNNERS: tuple[RunnerName, ...] = ("antigravity", "codex", "llm_local")
WEIGHTS: dict[str, float] = {"input": 1.0, "output": 5.0, "cache_read": 0.1, "cache_write": 1.25}
MAX_FILE_BYTES, MAX_LINE_BYTES, MAX_LINES = 8 * 1024 * 1024, 64 * 1024, 50_000

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_:-]{0,127}$")
_ISSUE_RE = re.compile(r"^[A-Za-z0-9-]+/[A-Za-z0-9._-]+#[0-9]{1,9}$")
_ISSUE_URL_RE = re.compile(r"^https://github\.com/([A-Za-z0-9-]+/[A-Za-z0-9._-]+)/(?:issues|pull)/([0-9]{1,9})$")
_DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_OPEN_ERR = {errno.ELOOP: "symlink", errno.ENXIO: "not_regular_file", errno.EISDIR: "not_regular_file"}
_OPEN_ERR[errno.ENOTDIR] = "not_regular_file"
_SEC_KEYS = (("seconds", 1.0), ("duration_s", 1.0), ("elapsed_s", 1.0), ("duration_ms", 1000.0), ("ms", 1000.0))


class SourceStatus(NamedTuple):
    status: str
    rows_read: int = 0
    skipped_lines: int = 0
    truncated: bool = False


@dataclass(slots=True)
class RunRecord:
    runner: RunnerName
    run_id: str
    parent_run_id: str = ""
    session_id: str = ""
    issue: str = ""
    saw_started: bool = False
    saw_finished: bool = False
    ts_start: dt.datetime | None = None
    ts_end: dt.datetime | None = None
    finished_seconds: float | None = None
    tokens: tuple[int, int, int, int] = (0, 0, 0, 0)  # input, cache_read, cache_write, output
    has_finished_tokens: bool = False
    orphan: bool = False
    orphan_reason: str = ""

    @property
    def incomplete(self) -> bool:
        return self.saw_started and not self.saw_finished

    @property
    def wall_seconds(self) -> float:
        if self.finished_seconds is not None and self.finished_seconds > 0.0:
            return round(self.finished_seconds, 3)
        if self.ts_start is not None and self.ts_end is not None and self.ts_end >= self.ts_start:
            return round((self.ts_end - self.ts_start).total_seconds(), 3)
        return round(self.finished_seconds, 3) if self.finished_seconds is not None else 0.0


@dataclass(slots=True)
class RollupMetrics:
    tokens: list[int] = field(default_factory=lambda: [0, 0, 0, 0])
    wall_seconds: float = 0.0
    worker_counts_by_runner: dict[RunnerName, int] = field(default_factory=lambda: {r: 0 for r in RUNNERS})
    run_count: int = 0
    orphan_count: int = 0
    incomplete_count: int = 0

    def add_metrics(self, other: RollupMetrics) -> None:
        self.tokens = [a + b for a, b in zip(self.tokens, other.tokens, strict=True)]
        self.wall_seconds = round(self.wall_seconds + other.wall_seconds, 3)
        for r in RUNNERS:
            self.worker_counts_by_runner[r] += other.worker_counts_by_runner[r]
        self.run_count += other.run_count
        self.orphan_count += other.orphan_count
        self.incomplete_count += other.incomplete_count

    def add_run(self, run: RunRecord) -> None:
        c: dict[RunnerName, int] = {r: int(r == run.runner) for r in RUNNERS}
        self.add_metrics(RollupMetrics(list(run.tokens), run.wall_seconds, c, 1, int(run.orphan), int(run.incomplete)))

    def to_dict(self, *, skipped_lines: int | None = None, refused_files: int | None = None) -> dict[str, Any]:
        out: dict[str, Any] = {
            **_token_fields(self.tokens),
            "wall_seconds": round(self.wall_seconds, 3),
            "worker_counts_by_runner": dict(self.worker_counts_by_runner),
            "run_count": self.run_count,
            "orphan_count": self.orphan_count,
            "incomplete_count": self.incomplete_count,
        }
        if skipped_lines is not None:
            out["skipped_lines"] = skipped_lines
        if refused_files is not None:
            out["refused_files"] = refused_files
        return out


@dataclass(slots=True)
class TreeNode:
    run: RunRecord
    children: list[TreeNode] = field(default_factory=list)
    subtree_metrics: RollupMetrics = field(default_factory=RollupMetrics)


class RollupResult(NamedTuple):
    sources: dict[RunnerName, SourceStatus]
    totals: RollupMetrics
    skipped_lines: int
    refused_files: int
    trees: list[TreeNode]
    by_session: dict[str, tuple[RollupMetrics, list[str]]]
    by_issue: dict[str, tuple[RollupMetrics, list[str]]]
    orphans: list[RunRecord]
    incomplete_runs: list[RunRecord]


def weighted_tokens(inp: int, out: int, cr: int, cw: int = 0) -> float:
    return round(
        inp * WEIGHTS["input"] + out * WEIGHTS["output"] + cr * WEIGHTS["cache_read"] + cw * WEIGHTS["cache_write"], 2
    )


def _token_fields(tokens: tuple[int, int, int, int] | list[int]) -> dict[str, Any]:
    i, cr, cw, o = tokens
    return {
        "weighted_tokens": weighted_tokens(i, o, cr, cw),
        "input_tokens": i,
        "cache_read_tokens": cr,
        "cache_write_tokens": cw,
        "output_tokens": o,
    }


def _sanitize_id(value: Any) -> str:
    return value.strip() if isinstance(value, str) and _ID_RE.fullmatch(value.strip()) else ""


def _normalize_issue(value: Any) -> str:
    if not isinstance(value, str) or not (text := value.strip()):
        return ""
    return (
        f"{m.group(1)}#{m.group(2)}"
        if (m := _ISSUE_URL_RE.fullmatch(text))
        else (text if _ISSUE_RE.fullmatch(text) else "")
    )


def _parse_ts(value: Any) -> dt.datetime | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        return (
            dt.datetime.fromtimestamp(float(value), tz=dt.UTC)
            if math.isfinite(value) and 0 <= value <= 253_402_300_799
            else None
        )
    if not isinstance(value, str) or not (text := value.strip()) or len(text) > 64:
        return None
    try:
        iso = f"{text}T00:00:00+00:00" if _DATE_RE.fullmatch(text) else text
        parsed = dt.datetime.fromisoformat(iso[:-1] + "+00:00" if iso.endswith(("Z", "z")) else iso)
    except ValueError:
        return None
    return parsed.replace(tzinfo=dt.UTC) if parsed.tzinfo is None else parsed.astimezone(dt.UTC)


def _first_int(srcs: tuple[dict[str, Any], ...], keys: tuple[str, ...]) -> int | None:
    for src in srcs:
        for k in keys:
            if k in src and (n := bounded.number(src[k])) is not None and n.is_integer():
                return int(n)
    return None


def _extract_tokens(row: dict[str, Any]) -> tuple[tuple[int, int, int, int], bool]:
    usage = row.get("usage")
    srcs = (row, usage) if isinstance(usage, dict) else (row,)
    inp = _first_int(srcs, ("input_tokens", "prompt_tokens", "prompt_eval_count"))
    cr = _first_int(srcs, ("cache_read_tokens", "cache_read_input_tokens", "cached_input_tokens"))
    cw = _first_int(srcs, ("cache_write_tokens", "cache_creation_input_tokens"))
    out = _first_int(srcs, ("output_tokens", "completion_tokens", "eval_count"))
    if inp is None and cr is None and cw is None and out is None:
        tot = _first_int(srcs, ("tokens",))
        return ((tot, 0, 0, 0), True) if tot is not None else ((0, 0, 0, 0), False)
    return (inp or 0, cr or 0, cw or 0, out or 0), True


def _extract_seconds(row: dict[str, Any]) -> float | None:
    for key, div in _SEC_KEYS:
        if key in row and (num := bounded.number(row[key])) is not None:
            return round(num / div, 3)
    return None


def _read_jsonl_safe(
    path: Path | None, *, max_file_bytes: int, max_line_bytes: int, max_lines: int
) -> tuple[SourceStatus, list[tuple[int, dict[str, Any]]]]:
    if path is None:
        return SourceStatus("missing"), []
    try:
        fd = os.open(path, _FILE_FLAGS)
    except FileNotFoundError:
        return SourceStatus("missing"), []
    except OSError as exc:
        return SourceStatus(f"refused:{_OPEN_ERR.get(exc.errno or 0, 'unreadable')}"), []
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return SourceStatus("refused:not_regular_file"), []
        if info.st_size > max_file_bytes:
            return SourceStatus("refused:oversized_file"), []
        chunks, total = [], 0
        while chunk := os.read(fd, min(65_536, max_file_bytes + 1 - total)):
            chunks.append(chunk)
            if (total := total + len(chunk)) > max_file_bytes:
                return SourceStatus("refused:oversized_file"), []
        raw = b"".join(chunks)
    except OSError:
        return SourceStatus("refused:unreadable"), []
    finally:
        os.close(fd)

    rows: list[tuple[int, dict[str, Any]]] = []
    skipped, truncated = 0, False
    for line_no, raw_line in enumerate(raw.splitlines(), 1):
        if not raw_line.strip():
            continue
        if len(rows) >= max_lines:
            truncated, skipped = True, skipped + 1
            continue
        try:
            parsed = bounded.loads(raw_line, limit=max_line_bytes)
        except (ValueError, UnicodeError):
            parsed = None
        if isinstance(parsed, dict):
            rows.append((line_no, parsed))
        else:
            skipped += 1
    return SourceStatus("ok", len(rows), skipped, truncated), rows


def _ingest_runner_rows(
    runner: RunnerName,
    rows: list[tuple[int, dict[str, Any]]],
    merged: dict[tuple[RunnerName, str], RunRecord],
    order: list[tuple[RunnerName, str]],
) -> int:
    skipped = 0
    for line_no, row in rows:
        if runner == "llm_local":
            if (kind := row.get("kind")) == "outcome":
                continue
            if kind not in (None, "call"):
                skipped += 1
                continue
        raw_id = row["run_id"] if "run_id" in row else row.get("run")
        if runner == "llm_local" and raw_id is None:
            raw_id = row.get("id")
        run_id = f"llm_local-line-{line_no}" if (raw_id is None and runner == "llm_local") else _sanitize_id(raw_id)
        if not run_id:
            skipped += 1
            continue
        key: tuple[RunnerName, str] = (runner, run_id)
        if key not in merged:
            merged[key] = RunRecord(runner=runner, run_id=run_id)
            order.append(key)
        rec = merged[key]
        rec.parent_run_id = rec.parent_run_id or _sanitize_id(row.get("parent_run_id"))
        rec.session_id = rec.session_id or _sanitize_id(row.get("session_id"))
        for fld in ("issue", "brief", "task_id"):
            rec.issue = rec.issue or _normalize_issue(row.get(fld))
        ts, secs, (toks, has_tok) = _parse_ts(row.get("ts")), _extract_seconds(row), _extract_tokens(row)
        if isinstance(row.get("status"), str) and row["status"].strip().lower() == "started":
            rec.saw_started = True
            if ts is not None and (rec.ts_start is None or ts < rec.ts_start):
                rec.ts_start = ts
            if has_tok and not rec.has_finished_tokens:
                rec.tokens = toks
        else:
            rec.saw_finished = True
            if ts is not None and (rec.ts_end is None or ts > rec.ts_end):
                rec.ts_end = ts
            if secs is not None:
                rec.finished_seconds = secs
            if has_tok:
                rec.tokens, rec.has_finished_tokens = toks, True
    return skipped


def _build_forest(runs: list[RunRecord]) -> list[TreeNode]:
    by_run_id = {r.run_id: r for r in reversed(runs)}
    nodes = {(r.runner, r.run_id): TreeNode(run=r) for r in runs}
    parent_of: dict[tuple[RunnerName, str], tuple[RunnerName, str]] = {}
    for run in runs:
        if not run.parent_run_id:
            continue
        if run.parent_run_id == run.run_id:
            run.orphan, run.orphan_reason = True, "cycle"
        elif (parent := by_run_id.get(run.parent_run_id)) is None:
            run.orphan, run.orphan_reason = True, "missing_parent"
        else:
            parent_of[(run.runner, run.run_id)] = (parent.runner, parent.run_id)

    cycle_keys: set[tuple[RunnerName, str]] = set()
    for key in list(parent_of):
        seen: dict[tuple[RunnerName, str], int] = {}
        path: list[tuple[RunnerName, str]] = []
        curr: tuple[RunnerName, str] | None = key
        while curr is not None and curr in parent_of and curr not in cycle_keys:
            if curr in seen:
                cycle_keys.update(path[seen[curr] :])
                break
            seen[curr] = len(path)
            path.append(curr)
            curr = parent_of.get(curr)
    for key in cycle_keys:
        parent_of.pop(key, None)
        nodes[key].run.orphan, nodes[key].run.orphan_reason = True, "cycle"
    roots = [n for k, n in nodes.items() if k not in parent_of and not n.run.orphan]
    for k, pkey in parent_of.items():
        nodes[pkey].children.append(nodes[k])

    post: list[tuple[TreeNode, bool]] = [(r, False) for r in reversed(roots)]
    while post:
        node, expanded = post.pop()
        if not expanded:
            post.append((node, True))
            for c in reversed(node.children):
                c.run.session_id = c.run.session_id or node.run.session_id
                c.run.issue = c.run.issue or node.run.issue
                post.append((c, False))
        else:
            node.subtree_metrics.add_run(node.run)
            for c in node.children:
                node.subtree_metrics.add_metrics(c.subtree_metrics)
    return roots


def _group_add(table: dict[str, tuple[RollupMetrics, list[str]]], key: str, run: RunRecord, tag: str) -> None:
    if key:
        metrics, tags = table.setdefault(key, (RollupMetrics(), []))
        metrics.add_run(run)
        if tag and tag not in tags:
            tags.append(tag)


def aggregate_ledgers(
    *,
    agy_path: Path | None = None,
    codex_path: Path | None = None,
    llm_local_path: Path | None = None,
    max_file_bytes: int = MAX_FILE_BYTES,
    max_line_bytes: int = MAX_LINE_BYTES,
    max_lines: int = MAX_LINES,
) -> RollupResult:
    """Safely read and correlate SAFO ledgers into counts-only trace trees and rollups."""
    sources: dict[RunnerName, SourceStatus] = {}
    merged: dict[tuple[RunnerName, str], RunRecord] = {}
    order: list[tuple[RunnerName, str]] = []
    skipped_lines = refused_files = 0
    for runner, path in zip(RUNNERS, (agy_path, codex_path, llm_local_path), strict=True):
        st, rows = _read_jsonl_safe(
            path, max_file_bytes=max_file_bytes, max_line_bytes=max_line_bytes, max_lines=max_lines
        )
        refused_files += int(st.status.startswith("refused:"))
        src_skip = st.skipped_lines + _ingest_runner_rows(runner, rows, merged, order)
        sources[runner] = SourceStatus(st.status, st.rows_read, src_skip, st.truncated)
        skipped_lines += src_skip

    runs = [merged[k] for k in order]
    trees = _build_forest(runs)
    totals = RollupMetrics()
    by_session: dict[str, tuple[RollupMetrics, list[str]]] = {}
    by_issue: dict[str, tuple[RollupMetrics, list[str]]] = {}
    root_ids = {node.run.run_id for node in trees}
    for run in runs:
        totals.add_run(run)
        _group_add(by_session, run.session_id, run, run.run_id if run.run_id in root_ids else "")
        _group_add(by_issue, run.issue, run, run.session_id)
    orphans, incomplete = [r for r in runs if r.orphan], [r for r in runs if r.incomplete]
    return RollupResult(sources, totals, skipped_lines, refused_files, trees, by_session, by_issue, orphans, incomplete)


def _id_fields(r: RunRecord) -> dict[str, Any]:
    return {
        "run_id": r.run_id,
        "parent_run_id": r.parent_run_id,
        "session_id": r.session_id,
        "issue": r.issue,
        "runner": r.runner,
    }


def _run_fields(r: RunRecord) -> dict[str, Any]:
    return {**_id_fields(r), "incomplete": r.incomplete, "wall_seconds": r.wall_seconds, **_token_fields(r.tokens)}


def _serialize_tree(root: TreeNode) -> dict[str, Any]:
    out_map: dict[int, dict[str, Any]] = {}
    stack: list[tuple[TreeNode, bool]] = [(root, False)]
    while stack:
        node, expanded = stack.pop()
        if not expanded:
            stack.append((node, True))
            stack.extend((c, False) for c in reversed(node.children))
        else:
            out_map[id(node)] = {
                **_run_fields(node.run),
                "subtree_metrics": node.subtree_metrics.to_dict(),
                "children": [out_map[id(c)] for c in node.children],
            }
    return out_map[id(root)]


def export_fafo_rollup_json(result: RollupResult) -> dict[str, Any]:
    """Export a versioned, counts-only JSON dict (`schema_version: 1`) for read-only FAFO consumption."""
    return {
        "schema_version": SCHEMA_VERSION,
        "weights": dict(WEIGHTS),
        "sources": {r: result.sources[r]._asdict() for r in RUNNERS},
        "totals": result.totals.to_dict(skipped_lines=result.skipped_lines, refused_files=result.refused_files),
        "trees": [_serialize_tree(root) for root in result.trees],
        "by_session": {
            s: {**m.to_dict(), "root_run_ids": sorted(r)} for s, (m, r) in sorted(result.by_session.items())
        },
        "by_issue": {i: {**m.to_dict(), "session_ids": sorted(s)} for i, (m, s) in sorted(result.by_issue.items())},
        "orphans": [{**_run_fields(run), "orphan_reason": run.orphan_reason} for run in result.orphans],
        "incomplete_runs": [{**_id_fields(r), "orphan": r.orphan} for r in result.incomplete_runs],
    }
