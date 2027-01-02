# SPDX-License-Identifier: Apache-2.0
"""Provider and denial-breaker scanners for spend burn analytics (#1280)."""

from __future__ import annotations

import datetime as dt
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from safo import denialbreaker
from safo.agy_fs import ClockCheck, parse_moment
from safo.errors import ConfigError
from safo.spend_burn_fs import (
    CHARS_PER_TOKEN,
    MAX_CALL_MAP_PER_FILE,
    MAX_EVENTS_PER_FILE,
    MAX_FILE_BYTES,
    MAX_LINE_BYTES,
    MAX_MCP_BUCKETS,
    MAX_SOAK_LOG_BYTES,
    MAX_SOAK_LOG_LINES,
    MAX_TOOL_BUCKETS,
    REASONING_KEYS,
    BurnBoundError,
    BurnSummary,
    PayloadBucket,
    extract_mcp_server,
    in_week,
    iter_jsonl_rows,
    iter_opened_jsonl,
    local_day,
    open_regular_nofollow,
    payload_bytes_of,
    sanitize_name,
    strict_count,
    utc_day,
)

AGY_TOOL_RESULT_TYPES: frozenset[str] = frozenset({"TOOL_RESULT", "TOOL_RESPONSE", "TOOL_OUTPUT", "FUNCTION_RESPONSE"})
AGY_ERROR_STATUSES: frozenset[str] = frozenset({"ERROR", "FAILED", "DENIED"})


def _add_bucket(
    buckets: dict[str, PayloadBucket], cap: int, name: str, *, calls: int = 0, size: int | None = None, err: int = 0
) -> None:
    key = name if (name in buckets or len(buckets) < cap) else "other"
    cell = buckets.setdefault(key, PayloadBucket())
    cell.calls += calls
    if size is not None:
        cell.payload_bytes += size
        cell.measured_payloads += 1
    else:
        cell.unmeasured_payloads += 1
    cell.errors += err


def _extract_reasoning_pair(mapping: Mapping[str, Any]) -> tuple[int, int] | None:
    for key in REASONING_KEYS:
        if key in mapping and mapping[key] is not None:
            r_tok = strict_count(mapping[key])
            out_raw = mapping.get("output_tokens")
            if out_raw is None:
                raise ValueError("reasoning tokens present without output_tokens")
            return r_tok, strict_count(out_raw)
    return None


def _add_reasoning(summary: BurnSummary, provider: str, mapping: Mapping[str, Any]) -> None:
    try:
        pair = _extract_reasoning_pair(mapping)
    except ValueError:
        summary.skips.malformed += 1
        return
    if pair is not None:
        pr = summary.reasoning[provider]
        pr.records_with_field += 1
        pr.reasoning_tokens += pair[0]
        pr.output_tokens += pair[1]


def _record_tool_call(
    summary: BurnSummary, raw_name: Any, explicit_mcp: Any, size: int | None, last_err: str | None, turn_out: int | None
) -> str | None:
    name = sanitize_name(raw_name)
    mcp = extract_mcp_server(raw_name, explicit_mcp)
    summary.transcript_tool_rows += 1
    _add_bucket(summary.tool_buckets, MAX_TOOL_BUCKETS, name, calls=1, size=size)
    if mcp is not None:
        _add_bucket(summary.mcp_buckets, MAX_MCP_BUCKETS, mcp, calls=1, size=size)
    if last_err is not None and name != "other" and last_err == name:
        summary.tool_error_retries += 1
        if turn_out is not None:
            summary.retry_burn_tokens += turn_out
            summary.retry_token_records += 1
        if size is not None:
            summary.retry_burn_estimated_tokens += round(size / CHARS_PER_TOKEN)
            summary.retry_measured_payloads += 1
        else:
            summary.retry_unmeasured_payloads += 1
        return None
    return last_err


def _record_tool_result(
    summary: BurnSummary, name: str, mcp: str | None, size: int | None, is_err: bool, last_err: str | None
) -> str | None:
    summary.transcript_tool_rows += 1
    err_inc = 1 if is_err else 0
    _add_bucket(summary.tool_buckets, MAX_TOOL_BUCKETS, name, size=size, err=err_inc)
    if mcp is not None:
        _add_bucket(summary.mcp_buckets, MAX_MCP_BUCKETS, mcp, size=size, err=err_inc)
    if is_err:
        summary.tool_errors += 1
        return name if name != "other" else None
    return None


def scan_codex_burn(root: Path, week: str, summary: BurnSummary, clock: ClockCheck) -> None:
    for handle, mtime in iter_opened_jsonl(root, week, summary.skips, clock):
        day: dt.date | None = None
        latest_usage: dict[str, Any] | None = None
        call_map: dict[str, tuple[str, str | None]] = {}
        events: list[tuple[str, Any, Any, int | None, bool]] = []
        with handle:
            for row in iter_jsonl_rows(handle, MAX_FILE_BYTES, MAX_LINE_BYTES, summary.skips, clock):
                payload = row.get("payload")
                if not isinstance(payload, dict):
                    continue
                ptype = payload.get("type")
                if row.get("type") == "session_meta" and day is None:
                    day = utc_day(payload.get("timestamp") or row.get("timestamp"))
                elif ptype == "token_count":
                    info = payload.get("info")
                    total = info.get("total_token_usage") if isinstance(info, dict) else None
                    if isinstance(total, dict):
                        latest_usage = total
                elif ptype == "function_call":
                    if len(events) >= MAX_EVENTS_PER_FILE:
                        raise BurnBoundError(f"spend-burn: Codex file exceeds {MAX_EVENTS_PER_FILE} tool events")
                    raw_name = payload.get("name")
                    call_id = payload.get("call_id")
                    if type(call_id) is str and call_id and len(call_map) < MAX_CALL_MAP_PER_FILE:
                        call_map[call_id] = (sanitize_name(raw_name), extract_mcp_server(raw_name))
                    arg_size = payload_bytes_of(payload["arguments"]) if "arguments" in payload else None
                    events.append(("call", raw_name, None, arg_size, False))
                elif ptype == "function_call_output":
                    if len(events) >= MAX_EVENTS_PER_FILE:
                        raise BurnBoundError(f"spend-burn: Codex file exceeds {MAX_EVENTS_PER_FILE} tool events")
                    call_id = payload.get("call_id")
                    cname, cmcp = call_map.get(call_id, ("other", None)) if type(call_id) is str else ("other", None)
                    is_err = payload.get("is_error") is True or payload.get("status") == "error"
                    out_size = payload_bytes_of(payload["output"]) if "output" in payload else None
                    events.append(("result", cname, cmcp, out_size, is_err))
        if not in_week(week, day or dt.datetime.fromtimestamp(mtime, dt.UTC).date()):
            continue
        if latest_usage is not None:
            _add_reasoning(summary, "codex", latest_usage)
        last_err: str | None = None
        for kind, raw_name, mcp, psize, is_err in events:
            if kind == "call":
                last_err = _record_tool_call(summary, raw_name, mcp, psize, last_err, None)
            else:
                last_err = _record_tool_result(summary, str(raw_name), mcp, psize, is_err, last_err)


def scan_antigravity_burn(root: Path, week: str, summary: BurnSummary, clock: ClockCheck) -> None:
    for handle, mtime in iter_opened_jsonl(root, week, summary.skips, clock, antigravity=True):
        fallback_day = dt.datetime.fromtimestamp(mtime, dt.UTC).date()
        first_day: dt.date | None = None
        last_err: str | None = None
        best_reasoning: dict[str, tuple[int, int]] = {}
        anon_idx = 0
        with handle:
            for row in iter_jsonl_rows(handle, MAX_FILE_BYTES, MAX_LINE_BYTES, summary.skips, clock):
                when = parse_moment(row.get("created_at") or row.get("timestamp"))
                day = when.date() if when is not None else None
                if first_day is None and day is not None:
                    first_day = day
                if not in_week(week, day or first_day or fallback_day):
                    continue
                usage_src: Mapping[str, Any] = row["usage"] if isinstance(row.get("usage"), dict) else row
                try:
                    pair = _extract_reasoning_pair(usage_src)
                except ValueError:
                    summary.skips.malformed += 1
                    pair = None
                if pair is not None:
                    rid = row.get("response_id") or row.get("message_id")
                    step = row.get("step_index")
                    rkey = (
                        f"r:{rid}"
                        if type(rid) is str and rid
                        else f"s:{step}"
                        if type(step) is int
                        else f"n:{anon_idx}"
                    )
                    anon_idx += 1
                    prev = best_reasoning.get(rkey)
                    if prev is None:
                        if len(best_reasoning) >= MAX_EVENTS_PER_FILE:
                            raise BurnBoundError(
                                f"spend-burn: Antigravity file exceeds {MAX_EVENTS_PER_FILE} reasoning records"
                            )
                        best_reasoning[rkey] = pair
                    elif (pair[1], pair[0]) >= (prev[1], prev[0]):
                        best_reasoning[rkey] = pair
                turn_out: int | None = None
                if "output_tokens" in row and row["output_tokens"] is not None:
                    try:
                        turn_out = strict_count(row["output_tokens"])
                    except ValueError:
                        turn_out = None
                calls = row.get("tool_calls")
                if isinstance(calls, list):
                    for tc in calls:
                        if not isinstance(tc, dict):
                            continue
                        raw_b = tc.get("payload_bytes")
                        psize: int | None
                        if raw_b is not None:
                            try:
                                psize = strict_count(raw_b)
                            except ValueError:
                                summary.skips.malformed += 1
                                psize = None
                        elif "args" in tc:
                            psize = payload_bytes_of(tc["args"])
                        elif "arguments" in tc:
                            psize = payload_bytes_of(tc["arguments"])
                        elif "input" in tc:
                            psize = payload_bytes_of(tc["input"])
                        else:
                            psize = None
                        last_err = _record_tool_call(
                            summary, tc.get("name"), tc.get("mcp_server"), psize, last_err, turn_out
                        )
                rtype = row.get("type")
                if (isinstance(rtype, str) and rtype in AGY_TOOL_RESULT_TYPES) or row.get("tool_error") is True:
                    raw_name = row.get("tool_name") or row.get("name")
                    raw_b = row.get("payload_bytes")
                    if raw_b is not None:
                        try:
                            psize = strict_count(raw_b)
                        except ValueError:
                            summary.skips.malformed += 1
                            psize = None
                    elif "output" in row:
                        psize = payload_bytes_of(row["output"])
                    elif "result" in row:
                        psize = payload_bytes_of(row["result"])
                    elif "content" in row:
                        psize = payload_bytes_of(row["content"])
                    else:
                        psize = None
                    status = row.get("status")
                    is_err = (
                        (isinstance(status, str) and status.upper() in AGY_ERROR_STATUSES)
                        or row.get("is_error") is True
                        or row.get("tool_error") is True
                        or row.get("error") not in (None, False, "")
                    )
                    last_err = _record_tool_result(
                        summary,
                        sanitize_name(raw_name),
                        extract_mcp_server(raw_name, row.get("mcp_server")),
                        psize,
                        is_err,
                        last_err,
                    )
        pr = summary.reasoning["antigravity"]
        for r_tok, out_tok in best_reasoning.values():
            pr.records_with_field += 1
            pr.reasoning_tokens += r_tok
            pr.output_tokens += out_tok


def scan_claude_burn(root: Path, week: str, summary: BurnSummary, clock: ClockCheck) -> None:
    for handle, mtime in iter_opened_jsonl(root, week, summary.skips, clock):
        fallback_day = dt.datetime.fromtimestamp(mtime, dt.UTC).date()
        first_day: dt.date | None = None
        call_map: dict[str, tuple[str, str | None]] = {}
        last_err: str | None = None
        best_reasoning: dict[str, tuple[int, int]] = {}
        anon_idx = 0
        with handle:
            for row in iter_jsonl_rows(handle, MAX_FILE_BYTES, MAX_LINE_BYTES, summary.skips, clock):
                day = utc_day(row.get("timestamp"))
                if first_day is None and day is not None:
                    first_day = day
                if not in_week(week, day or first_day or fallback_day):
                    continue
                message = row.get("message")
                if not isinstance(message, dict):
                    continue
                turn_out: int | None = None
                if row.get("type") == "assistant" and isinstance(message.get("usage"), dict):
                    usage = message["usage"]
                    try:
                        pair = _extract_reasoning_pair(usage)
                    except ValueError:
                        summary.skips.malformed += 1
                        pair = None
                    if pair is not None:
                        ident = message.get("id")
                        rkey = f"m:{ident}" if type(ident) is str and ident else f"n:{anon_idx}"
                        anon_idx += 1
                        prev = best_reasoning.get(rkey)
                        if prev is None:
                            if len(best_reasoning) >= MAX_EVENTS_PER_FILE:
                                raise BurnBoundError(
                                    f"spend-burn: Claude file exceeds {MAX_EVENTS_PER_FILE} reasoning records"
                                )
                            best_reasoning[rkey] = pair
                        elif (pair[1], pair[0]) >= (prev[1], prev[0]):
                            best_reasoning[rkey] = pair
                    if "output_tokens" in usage and usage["output_tokens"] is not None:
                        try:
                            turn_out = strict_count(usage["output_tokens"])
                        except ValueError:
                            turn_out = None
                content = message.get("content")
                if not isinstance(content, list):
                    continue
                for block in content:
                    if not isinstance(block, dict):
                        continue
                    btype = block.get("type")
                    if btype == "tool_use":
                        raw_name = block.get("name")
                        bid = block.get("id")
                        if type(bid) is str and bid and len(call_map) < MAX_CALL_MAP_PER_FILE:
                            call_map[bid] = (sanitize_name(raw_name), extract_mcp_server(raw_name))
                        in_size = payload_bytes_of(block["input"]) if "input" in block else None
                        last_err = _record_tool_call(summary, raw_name, None, in_size, last_err, turn_out)
                    elif btype == "tool_result":
                        bid = block.get("tool_use_id")
                        cname, cmcp = call_map.get(bid, ("other", None)) if type(bid) is str else ("other", None)
                        res_size = payload_bytes_of(block["content"]) if "content" in block else None
                        last_err = _record_tool_result(
                            summary,
                            cname,
                            cmcp,
                            res_size,
                            block.get("is_error") is True,
                            last_err,
                        )
        pr = summary.reasoning["claude"]
        for r_tok, out_tok in best_reasoning.values():
            pr.records_with_field += 1
            pr.reasoning_tokens += r_tok
            pr.output_tokens += out_tok


def scan_denial_burn(
    hook_found: bool,
    hook_rows: list[dict[str, Any]],
    soak_path: Path | None,
    soak_explicit: bool,
    env: Mapping[str, str],
    week: str,
    summary: BurnSummary,
    clock: ClockCheck,
) -> None:
    cfg = denialbreaker.parse_config(env)
    summary.breaker_mode = cfg.mode
    if hook_found:
        summary.guard_log_found = True
        in_week_rows: list[object] = []
        for row in hook_rows:
            if not in_week(week, local_day(row.get("ts"))):
                continue
            in_week_rows.append(row)
            decision = row.get("decision")
            if decision == "deny":
                summary.guard_denials += 1
            elif decision == "warn":
                summary.guard_warnings += 1
            rules = row.get("rules")
            if isinstance(rules, list) and "denial-breaker" in rules:
                summary.guard_breaker_rules += 1
        rep = denialbreaker.replay(in_week_rows, cfg)
        summary.guard_decisions = rep.decisions
        summary.breaker_streak_bursts = rep.streak_trips
        summary.breaker_window_bursts = rep.window_trips
    if soak_path is None:
        return
    try:
        handle, size = open_regular_nofollow(soak_path)
    except FileNotFoundError:
        if soak_explicit:
            raise ConfigError("the denial-breaker soak log was not found") from None
        return
    except OSError:
        raise ConfigError("the denial-breaker soak log is a symlink, not a regular file, or cannot be opened") from None
    summary.soak_log_found = True
    with handle:
        if size > MAX_SOAK_LOG_BYTES:
            raise BurnBoundError("spend-burn: the denial-breaker soak log exceeds the size cap")
        for row in iter_jsonl_rows(
            handle, MAX_SOAK_LOG_BYTES, MAX_LINE_BYTES, summary.skips, clock, MAX_SOAK_LOG_LINES
        ):
            try:
                ts_int = strict_count(row.get("ts"))
                day = dt.datetime.fromtimestamp(ts_int, dt.UTC).date()
            except (ValueError, OverflowError, OSError):
                summary.skips.malformed += 1
                continue
            if not in_week(week, day):
                continue
            event = row.get("event")
            if event == "would-trip":
                summary.soak_would_trip += 1
            elif event == "state-corrupt":
                summary.soak_state_corrupt += 1
