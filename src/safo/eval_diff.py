# SPDX-License-Identifier: Apache-2.0
"""Side-by-side immutable experiment snapshots and deterministic diffs for `safo-eval diff` (#1307, #1290).

Compares two `safo-eval` experiment snapshots (sealed JSON `safo-eval-snapshot-1` or raw `runs.jsonl`) entirely
in code: score/pass-rate deltas, per-fixture regressions and improvements, latency/throughput deltas, context
window deltas, and token/cost deltas.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import errno
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import stat
import statistics
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safo import bounded
from safo.errors import ConfigError
from safo.trace import ObservabilityError, _clean_str, format_json_payload, open_safe_regular

SNAPSHOT_FORMAT = "safo-eval-snapshot-1"
MAX_SNAPSHOT_BYTES = 16 * 1024 * 1024
MAX_CASES = 20_000
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class EvalDiffError(ObservabilityError):
    """Invalid, tampered, symlinked, or unreadable evaluation snapshot."""


@dataclass(frozen=True)
class CaseRecord:
    case_id: str
    task: str
    passed: bool
    status: str
    recall: float | None
    latency_s: float | None
    eval_tokens: int | None
    call_seconds: float | None
    cost_usd: float | None
    reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "task": self.task,
            "passed": self.passed,
            "status": self.status,
            "recall": self.recall,
            "latency_s": self.latency_s,
            "eval_tokens": self.eval_tokens,
            "call_seconds": self.call_seconds,
            "cost_usd": self.cost_usd,
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class EvalSnapshot:
    label: str
    model: str
    quantization: str
    context_length: int | None
    prompt_sha256: str
    created_at: str
    content_sha256: str
    runs_sha256: str
    cases: tuple[CaseRecord, ...]

    def summary(self) -> dict[str, Any]:
        ok = [c for c in self.cases if c.status == "ok"]
        failed = [c for c in self.cases if c.status == "failed"]
        busy = [c for c in self.cases if c.status == "busy"]
        scored = len(ok) + len(failed)
        passed = sum(1 for c in ok if c.passed)
        recalls = [c.recall for c in ok if c.recall is not None]
        latencies = [c.latency_s for c in ok if c.latency_s is not None]
        rates = [
            c.eval_tokens / c.call_seconds
            for c in ok
            if c.eval_tokens is not None and c.call_seconds is not None and c.call_seconds > 0
        ]
        tokens = [c.eval_tokens for c in ok if c.eval_tokens is not None]
        costs = [c.cost_usd for c in self.cases if c.cost_usd is not None]
        return {
            "runs": len(self.cases),
            "scored": scored,
            "passed": passed,
            "busy": len(busy),
            "failed": len(failed),
            "pass_rate": round(passed / scored, 4) if scored else None,
            "mean_recall": round(statistics.fmean(recalls), 4) if recalls else None,
            "median_latency_s": round(statistics.median(latencies), 3) if latencies else None,
            "median_tok_per_s": round(statistics.median(rates), 2) if rates else None,
            "mean_eval_tokens": round(statistics.fmean(tokens), 2) if tokens else None,
            "total_eval_tokens": sum(tokens) if tokens else None,
            "total_cost_usd": round(sum(costs), 6) if costs else None,
        }

    def metadata(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "model": self.model,
            "quantization": self.quantization,
            "context_length": self.context_length,
            "prompt_sha256": self.prompt_sha256,
            "created_at": self.created_at,
            "content_sha256": self.content_sha256,
            "runs_sha256": self.runs_sha256,
        }


def _finite_float(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    val = float(value)
    return val if math.isfinite(val) else None


def _nonneg_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _snapshot_digest(doc: Mapping[str, Any]) -> str:
    body = {k: v for k, v in doc.items() if k != "snapshot_sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode(
        "utf-8"
    )
    return hashlib.sha256(canonical).hexdigest()


def _normalize_run_case(row: Mapping[str, Any], index: int) -> CaseRecord:
    fixture = _clean_str(row.get("fixture") or row.get("case_id"), 128) or f"case-{index}"
    repeat = _nonneg_int(row.get("repeat"))
    case_id = f"{fixture}#r{repeat}" if repeat is not None and repeat > 0 and "#r" not in fixture else fixture
    task = _clean_str(row.get("task"), 64) or (fixture.split("/", 1)[0] if "/" in fixture else "unknown")
    status = _clean_str(row.get("status"), 16) or "ok"
    raw_score = row.get("score")
    score: Mapping[str, Any] = raw_score if isinstance(raw_score, Mapping) else {}
    raw_passed = row.get("passed") if "passed" in row else score.get("passed")
    passed = bool(raw_passed is True) and status == "ok"
    recall = _finite_float(row.get("recall") if "recall" in row else score.get("recall"))
    latency = _finite_float(row.get("latency_s"))
    eval_tokens = _nonneg_int(row.get("eval_tokens"))
    call_seconds = _finite_float(row.get("call_seconds"))
    cost_usd = _finite_float(row.get("cost_usd"))
    raw_reasons = row.get("reasons") if "reasons" in row else score.get("reasons")
    reasons = (
        tuple(_clean_str(r, 64) for r in raw_reasons[:16] if isinstance(r, str))
        if isinstance(raw_reasons, list)
        else ()
    )
    return CaseRecord(
        case_id=case_id,
        task=task,
        passed=passed,
        status=status,
        recall=recall,
        latency_s=latency,
        eval_tokens=eval_tokens,
        call_seconds=call_seconds,
        cost_usd=cost_usd,
        reasons=reasons,
    )


def _select_model(rows: Sequence[Mapping[str, Any]], model_filter: str) -> tuple[str, list[Mapping[str, Any]]]:
    models = sorted({_clean_str(r.get("model"), 128) for r in rows if _clean_str(r.get("model"), 128)})
    if model_filter:
        picked = [r for r in rows if _clean_str(r.get("model"), 128) == model_filter]
        if not picked:
            raise EvalDiffError(f"no runs found for model {model_filter!r}")
        return model_filter, picked
    if len(models) > 1:
        raise EvalDiffError(
            f"input contains multiple models ({', '.join(models)}); "
            "specify --model-a / --model-b or build per-model snapshots"
        )
    return (models[0] if models else "unknown"), list(rows)


def load_snapshot(path: Path, *, model_filter: str = "") -> EvalSnapshot:
    """Load an immutable `safo-eval-snapshot-1` JSON file or a `safo-eval` runs JSONL file safely."""
    abs_path = path if path.is_absolute() else Path(os.path.abspath(path))
    if ".." in path.parts:
        raise EvalDiffError("snapshot path must not contain parent traversal")
    try:
        raw = open_safe_regular(abs_path, max_bytes=MAX_SNAPSHOT_BYTES, allow_missing=False)
    except ConfigError as exc:
        raise EvalDiffError(str(exc)) from None
    if raw is None:
        raise EvalDiffError("snapshot file not found")
    content_sha = hashlib.sha256(raw).hexdigest()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise EvalDiffError("snapshot file is not valid UTF-8") from None

    stripped = text.strip()
    if not stripped:
        raise EvalDiffError("snapshot file is empty")

    # Try single JSON object first (sealed snapshot JSON)
    if stripped.startswith("{"):
        try:
            doc = bounded.loads(raw, MAX_SNAPSHOT_BYTES)
        except ValueError:
            doc = None
        if isinstance(doc, dict) and any(
            key in doc for key in ("format", "snapshot_sha256", "cases", "runs", "metadata")
        ):
            return _parse_snapshot_json(doc, path.stem, content_sha, model_filter=model_filter)

    # Otherwise parse as JSONL runs file
    rows: list[dict[str, Any]] = []
    for line_no, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            parsed = bounded.loads(line, 1_048_576)
        except ValueError:
            raise EvalDiffError(f"invalid JSONL at line {line_no}") from None
        if not isinstance(parsed, dict):
            raise EvalDiffError(f"expected JSON object at line {line_no}")
        if any(key in parsed for key in ("format", "snapshot_sha256", "cases", "runs")):
            raise EvalDiffError("unsealed or malformed snapshot JSON object is not a valid runs JSONL record")
        if not (isinstance(parsed.get("fixture"), str) and isinstance(parsed.get("task"), str)):
            raise EvalDiffError(f"runs JSONL line {line_no} missing required 'fixture' or 'task'")
        if len(rows) >= MAX_CASES:
            raise EvalDiffError(f"snapshot exceeds case limit ({MAX_CASES})")
        rows.append(parsed)
    if not rows:
        raise EvalDiffError("no run records found in snapshot")
    model, selected = _select_model(rows, model_filter)
    cases = _validate_unique_cases(tuple(_normalize_run_case(row, idx) for idx, row in enumerate(selected, 1)))
    return EvalSnapshot(
        label=path.stem,
        model=model,
        quantization="",
        context_length=None,
        prompt_sha256="",
        created_at="",
        content_sha256=content_sha,
        runs_sha256=content_sha,
        cases=cases,
    )


def _validate_unique_cases(cases: tuple[CaseRecord, ...]) -> tuple[CaseRecord, ...]:
    seen: set[str] = set()
    for case in cases:
        if case.case_id in seen:
            raise EvalDiffError(f"duplicate case_id {case.case_id!r} in snapshot")
        seen.add(case.case_id)
    return cases


def _parse_snapshot_json(
    doc: Mapping[str, Any],
    fallback_label: str,
    content_sha: str,
    *,
    model_filter: str = "",
) -> EvalSnapshot:
    if doc.get("format") != SNAPSHOT_FORMAT:
        raise EvalDiffError(f"snapshot JSON must declare format {SNAPSHOT_FORMAT!r}")
    expected = doc.get("snapshot_sha256")
    if (
        not isinstance(expected, str)
        or not _SHA256_HEX_RE.fullmatch(expected)
        or not hmac.compare_digest(expected, _snapshot_digest(doc))
    ):
        raise EvalDiffError("snapshot integrity check failed (missing or invalid snapshot_sha256)")
    raw_meta = doc.get("metadata")
    meta: Mapping[str, Any] = raw_meta if isinstance(raw_meta, Mapping) else doc
    raw_items = doc.get("cases") if isinstance(doc.get("cases"), list) else doc.get("runs")
    if not isinstance(raw_items, list) or not raw_items:
        raise EvalDiffError("snapshot JSON must contain a non-empty 'cases' or 'runs' list")
    if len(raw_items) > MAX_CASES:
        raise EvalDiffError(f"snapshot exceeds case limit ({MAX_CASES})")
    dict_items: list[Mapping[str, Any]] = []
    for idx, item in enumerate(raw_items, 1):
        if not isinstance(item, Mapping):
            raise EvalDiffError(f"invalid case entry at index {idx}")
        dict_items.append(item)

    model = _clean_str(meta.get("model"), 128)
    if model_filter and model and model != model_filter:
        raise EvalDiffError(f"snapshot model {model!r} does not match requested {model_filter!r}")
    if not model:
        model, dict_items = _select_model(dict_items, model_filter)
    cases = _validate_unique_cases(tuple(_normalize_run_case(item, idx) for idx, item in enumerate(dict_items, 1)))
    return EvalSnapshot(
        label=_clean_str(meta.get("label"), 128) or fallback_label,
        model=model or "unknown",
        quantization=_clean_str(meta.get("quantization"), 64),
        context_length=_nonneg_int(meta.get("context_length")),
        prompt_sha256=_clean_str(meta.get("prompt_sha256"), 64),
        created_at=_clean_str(meta.get("created_at"), 64),
        content_sha256=content_sha,
        runs_sha256=_clean_str(meta.get("runs_sha256"), 64) or content_sha,
        cases=cases,
    )


def build_snapshot_doc(
    runs_path: Path,
    *,
    model: str = "",
    quantization: str = "",
    context_length: int | None = None,
    prompt_sha256: str = "",
    label: str = "",
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Build a sealed immutable `safo-eval-snapshot-1` document from a `runs.jsonl` file."""
    snap = load_snapshot(runs_path, model_filter=model)
    created = (now or dt.datetime.now(dt.UTC)).astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc: dict[str, Any] = {
        "format": SNAPSHOT_FORMAT,
        "metadata": {
            "label": _clean_str(label, 128) or snap.model,
            "model": snap.model,
            "quantization": _clean_str(quantization, 64),
            "context_length": context_length if isinstance(context_length, int) and context_length > 0 else None,
            "prompt_sha256": _clean_str(prompt_sha256, 64),
            "created_at": created,
            "runs_sha256": snap.runs_sha256,
        },
        "summary": snap.summary(),
        "cases": [case.to_dict() for case in snap.cases],
    }
    doc["snapshot_sha256"] = _snapshot_digest(doc)
    return doc


def _open_or_create_private_dir(parent: Path) -> int:
    """Walk `parent` component-by-component with O_NOFOLLOW, creating missing leaf dirs mode 0700."""
    if not parent.is_absolute() or ".." in parent.parts or not parent.parts:
        raise EvalDiffError("output parent must be an absolute path without parent traversal")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    dfd = os.open(parent.parts[0], dir_flags)
    try:
        from safo.trace import _check_ancestor_dir

        _check_ancestor_dir(dfd)
        for part in parent.parts[1:]:
            try:
                nxt = os.open(part, dir_flags, dir_fd=dfd)
            except FileNotFoundError:
                os.mkdir(part, 0o700, dir_fd=dfd)
                nxt = os.open(part, dir_flags, dir_fd=dfd)
                os.fchmod(nxt, stat.S_IRWXU)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise EvalDiffError("refusing symlink or non-directory on output path") from None
                raise EvalDiffError(f"cannot open output directory: {exc.strerror}") from None
            os.close(dfd)
            dfd = nxt
            _check_ancestor_dir(dfd)
        result = dfd
        dfd = -1
        return result
    except ConfigError as exc:
        raise EvalDiffError(str(exc)) from None
    finally:
        if dfd >= 0:
            os.close(dfd)


def write_text_private(path: Path, text: str, *, overwrite: bool = False) -> None:
    """Write text atomically with mode 0600 via O_NOFOLLOW directory descriptor, refusing symlinks.

    When `overwrite` is False (default), installation uses no-clobber `os.link` so existing files are never replaced.
    """
    if ".." in path.parts or not path.name:
        raise EvalDiffError("output path must not contain parent traversal")
    abs_path = path if path.is_absolute() else Path(os.path.abspath(path))
    dfd = _open_or_create_private_dir(abs_path.parent)
    tmp_name = f".{abs_path.name}.{secrets.token_hex(8)}.tmp"
    created_tmp = False
    try:
        try:
            existing = os.lstat(abs_path.name, dir_fd=dfd)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            if not stat.S_ISREG(existing.st_mode):
                raise EvalDiffError("refusing to overwrite a symlink or non-regular file")
            if not overwrite:
                raise EvalDiffError("refusing to overwrite existing immutable snapshot (pass --overwrite to replace)")
        try:
            fd = os.open(
                tmp_name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600,
                dir_fd=dfd,
            )
        except OSError as exc:
            raise EvalDiffError(f"cannot create private output file: {exc.strerror}") from None
        created_tmp = True
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(text.encode("utf-8"))
            handle.flush()
            os.fsync(handle.fileno())
        if not overwrite:
            try:
                os.link(tmp_name, abs_path.name, src_dir_fd=dfd, dst_dir_fd=dfd, follow_symlinks=False)
            except FileExistsError:
                raise EvalDiffError(
                    "refusing to overwrite existing immutable snapshot (pass --overwrite to replace)"
                ) from None
            os.unlink(tmp_name, dir_fd=dfd)
            created_tmp = False
        else:
            try:
                recheck = os.lstat(abs_path.name, dir_fd=dfd)
            except FileNotFoundError:
                recheck = None
            if recheck is not None and not stat.S_ISREG(recheck.st_mode):
                raise EvalDiffError("refusing to overwrite a symlink or non-regular file")
            os.replace(tmp_name, abs_path.name, src_dir_fd=dfd, dst_dir_fd=dfd)
            created_tmp = False
        os.fsync(dfd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise EvalDiffError("refusing symlink on output path") from None
        raise EvalDiffError(f"failed writing output file: {exc.strerror}") from None
    finally:
        if created_tmp:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name, dir_fd=dfd)
        os.close(dfd)


def write_snapshot(path: Path, doc: Mapping[str, Any], *, overwrite: bool = False) -> None:
    """Write a sealed snapshot atomically with mode 0600, refusing symlinks and existing files unless overwrite=True."""
    payload = json.dumps(doc, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n"
    write_text_private(path, payload, overwrite=overwrite)


def _delta(left: float | int | None, right: float | int | None, digits: int = 4) -> float | None:
    if left is None or right is None:
        return None
    return round(float(right) - float(left), digits)


def diff_snapshots(baseline: EvalSnapshot, candidate: EvalSnapshot) -> dict[str, Any]:
    """Compare two immutable evaluation snapshots side-by-side in code."""
    _validate_unique_cases(baseline.cases)
    _validate_unique_cases(candidate.cases)
    base_sum = baseline.summary()
    cand_sum = candidate.summary()

    deltas = {
        "pass_rate_delta": _delta(base_sum["pass_rate"], cand_sum["pass_rate"], 4),
        "mean_recall_delta": _delta(base_sum["mean_recall"], cand_sum["mean_recall"], 4),
        "median_latency_delta_s": _delta(base_sum["median_latency_s"], cand_sum["median_latency_s"], 3),
        "median_tok_per_s_delta": _delta(base_sum["median_tok_per_s"], cand_sum["median_tok_per_s"], 2),
        "mean_eval_tokens_delta": _delta(base_sum["mean_eval_tokens"], cand_sum["mean_eval_tokens"], 2),
        "total_cost_delta_usd": _delta(base_sum["total_cost_usd"], cand_sum["total_cost_usd"], 6),
        "context_length_delta": (
            candidate.context_length - baseline.context_length
            if baseline.context_length is not None and candidate.context_length is not None
            else None
        ),
    }

    base_map = {c.case_id: c for c in baseline.cases}
    cand_map = {c.case_id: c for c in candidate.cases}
    all_ids = sorted(set(base_map) | set(cand_map))

    cases_out: list[dict[str, Any]] = []
    regressions: list[dict[str, Any]] = []
    improvements: list[dict[str, Any]] = []
    task_base: dict[str, list[CaseRecord]] = defaultdict(list)
    task_cand: dict[str, list[CaseRecord]] = defaultdict(list)

    for c in baseline.cases:
        task_base[c.task].append(c)
    for c in candidate.cases:
        task_cand[c.task].append(c)

    for cid in all_ids:
        b_case = base_map.get(cid)
        c_case = cand_map.get(cid)
        if b_case is not None and c_case is not None:
            if b_case.status == "busy" or c_case.status == "busy":
                status = "inconclusive"
            elif b_case.passed and not c_case.passed:
                status = "regressed"
            elif not b_case.passed and c_case.passed:
                status = "improved"
            elif b_case.passed and c_case.passed:
                status = "both_pass"
            else:
                status = "both_fail"
            entry: dict[str, Any] = {
                "case_id": cid,
                "task": b_case.task or c_case.task,
                "status": status,
                "baseline_passed": b_case.passed,
                "candidate_passed": c_case.passed,
                "baseline_recall": b_case.recall,
                "candidate_recall": c_case.recall,
                "recall_delta": _delta(b_case.recall, c_case.recall, 4),
                "baseline_latency_s": b_case.latency_s,
                "candidate_latency_s": c_case.latency_s,
                "latency_delta_s": _delta(b_case.latency_s, c_case.latency_s, 3),
                "eval_tokens_delta": _delta(b_case.eval_tokens, c_case.eval_tokens, 2),
                "baseline_reasons": list(b_case.reasons),
                "candidate_reasons": list(c_case.reasons),
            }
            if status == "regressed":
                regressions.append(entry)
            elif status == "improved":
                improvements.append(entry)
        elif b_case is not None:
            entry = {
                "case_id": cid,
                "task": b_case.task,
                "status": "only_baseline",
                "baseline_passed": b_case.passed,
                "candidate_passed": None,
                "baseline_recall": b_case.recall,
                "candidate_recall": None,
                "recall_delta": None,
                "baseline_latency_s": b_case.latency_s,
                "candidate_latency_s": None,
                "latency_delta_s": None,
                "eval_tokens_delta": None,
                "baseline_reasons": list(b_case.reasons),
                "candidate_reasons": [],
            }
        elif c_case is not None:
            entry = {
                "case_id": cid,
                "task": c_case.task,
                "status": "only_candidate",
                "baseline_passed": None,
                "candidate_passed": c_case.passed,
                "baseline_recall": None,
                "candidate_recall": c_case.recall,
                "recall_delta": None,
                "baseline_latency_s": None,
                "candidate_latency_s": c_case.latency_s,
                "latency_delta_s": None,
                "eval_tokens_delta": None,
                "baseline_reasons": [],
                "candidate_reasons": list(c_case.reasons),
            }
        cases_out.append(entry)

    by_task: dict[str, dict[str, Any]] = {}
    for task in sorted(set(task_base) | set(task_cand)):
        b_snap = EvalSnapshot("", baseline.model, "", None, "", "", "", "", tuple(task_base[task])).summary()
        c_snap = EvalSnapshot("", candidate.model, "", None, "", "", "", "", tuple(task_cand[task])).summary()
        by_task[task] = {
            "baseline_pass_rate": b_snap["pass_rate"],
            "candidate_pass_rate": c_snap["pass_rate"],
            "pass_rate_delta": _delta(b_snap["pass_rate"], c_snap["pass_rate"], 4),
            "baseline_recall": b_snap["mean_recall"],
            "candidate_recall": c_snap["mean_recall"],
            "recall_delta": _delta(b_snap["mean_recall"], c_snap["mean_recall"], 4),
            "latency_delta_s": _delta(b_snap["median_latency_s"], c_snap["median_latency_s"], 3),
        }

    return {
        "baseline": {**baseline.metadata(), "summary": base_sum},
        "candidate": {**candidate.metadata(), "summary": cand_sum},
        "deltas": deltas,
        "counts": {
            "total_cases": len(cases_out),
            "regressions": len(regressions),
            "improvements": len(improvements),
            "inconclusive": sum(1 for c in cases_out if c["status"] == "inconclusive"),
            "both_pass": sum(1 for c in cases_out if c["status"] == "both_pass"),
            "both_fail": sum(1 for c in cases_out if c["status"] == "both_fail"),
            "only_baseline": sum(1 for c in cases_out if c["status"] == "only_baseline"),
            "only_candidate": sum(1 for c in cases_out if c["status"] == "only_candidate"),
        },
        "by_task": by_task,
        "regressions": regressions,
        "improvements": improvements,
        "cases": cases_out,
    }


def _fmt_opt(value: float | int | None, fmt: str = ".3f", signed: bool = False) -> str:
    if value is None:
        return "n/a"
    spec = ("+" if signed else "") + fmt
    return format(value, spec)


def render_diff_text(diff: Mapping[str, Any]) -> list[str]:
    base = diff["baseline"]
    cand = diff["candidate"]
    deltas = diff["deltas"]
    counts = diff["counts"]
    b_sum = base["summary"]
    c_sum = cand["summary"]
    lines = [
        f"safo-eval diff: {base['model']} ({base['label']}) -> {cand['model']} ({cand['label']})",
        f"  baseline sha256:  {base['content_sha256'][:16]}  "
        f"ctx={base['context_length'] or 'n/a'}  quant={base['quantization'] or 'n/a'}",
        f"  candidate sha256: {cand['content_sha256'][:16]}  "
        f"ctx={cand['context_length'] or 'n/a'}  quant={cand['quantization'] or 'n/a'}",
        f"  pass rate: {_fmt_opt(b_sum['pass_rate'], '.2f')} -> {_fmt_opt(c_sum['pass_rate'], '.2f')} "
        f"(delta {_fmt_opt(deltas['pass_rate_delta'], '.3f', signed=True)})",
        f"  mean recall: {_fmt_opt(b_sum['mean_recall'], '.2f')} -> {_fmt_opt(c_sum['mean_recall'], '.2f')} "
        f"(delta {_fmt_opt(deltas['mean_recall_delta'], '.3f', signed=True)})",
        f"  median latency s: {_fmt_opt(b_sum['median_latency_s'], '.2f')} -> "
        f"{_fmt_opt(c_sum['median_latency_s'], '.2f')} "
        f"(delta {_fmt_opt(deltas['median_latency_delta_s'], '.3f', signed=True)})",
        f"  context delta: {_fmt_opt(deltas['context_length_delta'], '.0f', signed=True)}  "
        f"tok/s delta: {_fmt_opt(deltas['median_tok_per_s_delta'], '.1f', signed=True)}  "
        f"cost delta USD: {_fmt_opt(deltas['total_cost_delta_usd'], '.4f', signed=True)}",
        f"  cases: total={counts['total_cases']}, regressions={counts['regressions']}, "
        f"improvements={counts['improvements']}, both_pass={counts['both_pass']}, both_fail={counts['both_fail']}",
    ]
    if diff["by_task"]:
        lines.append("  by task:")
        for task, stats in sorted(diff["by_task"].items()):
            lines.append(
                f"    {task}: pass {_fmt_opt(stats['baseline_pass_rate'], '.2f')} -> "
                f"{_fmt_opt(stats['candidate_pass_rate'], '.2f')} "
                f"(delta {_fmt_opt(stats['pass_rate_delta'], '.3f', signed=True)}, "
                f"latency {_fmt_opt(stats['latency_delta_s'], '.3f', signed=True)}s)"
            )
    if diff["regressions"]:
        lines.append("  regressions:")
        for item in diff["regressions"]:
            why = ", ".join(item["candidate_reasons"]) or "failed"
            r_delta = _fmt_opt(item["recall_delta"], ".3f", signed=True)
            lines.append(f"    - {item['case_id']} (recall delta {r_delta}, {why})")
    if diff["improvements"]:
        lines.append("  improvements:")
        for item in diff["improvements"]:
            lines.append(f"    + {item['case_id']} (recall delta {_fmt_opt(item['recall_delta'], '.3f', signed=True)})")
    return lines


def format_diff_json(diff: Mapping[str, Any], *, now: dt.datetime | None = None, ok: bool = True) -> str:
    return format_json_payload("safo-eval diff", diff, now=now, ok=ok)
