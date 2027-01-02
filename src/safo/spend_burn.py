# SPDX-License-Identifier: Apache-2.0
"""Counts-only reasoning-token share, tool/MCP payload buckets, and retry/denial burn (#1280).

Read-only analytics joined into `safo spend`. Emits strictly numeric counts, ratios, fixed
status strings (`"available"` / `"unavailable"`), and ASCII-sanitized tool/MCP names. Never
stores or emits tool arguments, prompts, file paths, or error prose.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from safo import denialbreaker
from safo.agy_fs import ClockCheck
from safo.spend_burn_fs import (
    CHARS_PER_TOKEN,
    PROVIDERS,
    BurnBoundError,
    BurnSkips,
    BurnSummary,
    PayloadBucket,
    ProviderReasoning,
    extract_mcp_server,
    open_regular_nofollow,
    payload_bytes_of,
    sanitize_name,
    strict_count,
)
from safo.spend_burn_scan import (
    scan_antigravity_burn,
    scan_claude_burn,
    scan_codex_burn,
    scan_denial_burn,
)

UNAVAILABLE = "unavailable"
TOP_BUCKETS = 20

__all__ = [
    "CHARS_PER_TOKEN",
    "PROVIDERS",
    "TOP_BUCKETS",
    "UNAVAILABLE",
    "BurnBoundError",
    "BurnSkips",
    "BurnSummary",
    "PayloadBucket",
    "ProviderReasoning",
    "build_burn_report",
    "burn_text_lines",
    "collect_burn",
    "default_soak_path",
    "extract_mcp_server",
    "open_regular_nofollow",
    "payload_bytes_of",
    "sanitize_name",
    "scan_antigravity_burn",
    "scan_claude_burn",
    "scan_codex_burn",
    "scan_denial_burn",
    "strict_count",
]


def default_soak_path(home: Path, env: Mapping[str, str]) -> Path:
    folder = denialbreaker.state_folder(env)
    return (
        (folder / denialbreaker.SOAK_LOG)
        if folder is not None
        else (home / ".local/state/safo/denial-breaker" / denialbreaker.SOAK_LOG)
    )


def _serialize_buckets(buckets: Mapping[str, PayloadBucket]) -> dict[str, dict[str, int | str]]:
    ranked = sorted(buckets.items(), key=lambda kv: (-kv[1].payload_bytes, -kv[1].calls, kv[0]))
    top = dict(ranked[:TOP_BUCKETS])
    if len(ranked) > TOP_BUCKETS:
        other = top.get("other", PayloadBucket())
        merged = PayloadBucket(
            other.calls, other.payload_bytes, other.measured_payloads, other.unmeasured_payloads, other.errors
        )
        for _, cell in ranked[TOP_BUCKETS:]:
            merged.calls += cell.calls
            merged.payload_bytes += cell.payload_bytes
            merged.measured_payloads += cell.measured_payloads
            merged.unmeasured_payloads += cell.unmeasured_payloads
            merged.errors += cell.errors
        top["other"] = merged
    return {
        name: {
            "calls": cell.calls,
            "payload_bytes": (
                cell.payload_bytes if cell.measured_payloads > 0 and cell.unmeasured_payloads == 0 else UNAVAILABLE
            ),
            "estimated_tokens": (
                round(cell.payload_bytes / CHARS_PER_TOKEN)
                if cell.measured_payloads > 0 and cell.unmeasured_payloads == 0
                else UNAVAILABLE
            ),
            "errors": cell.errors,
        }
        for name, cell in top.items()
    }


def build_burn_report(summary: BurnSummary) -> dict[str, Any]:
    """Serialize BurnSummary into strictly counts-only JSON with explicit 'unavailable' markers."""
    by_provider: dict[str, Any] = {}
    any_reasoning = False
    for provider in PROVIDERS:
        pr = summary.reasoning[provider]
        if pr.records_with_field == 0:
            by_provider[provider] = {"status": UNAVAILABLE}
            continue
        any_reasoning = True
        ratio_val: float | str = (
            round(pr.reasoning_tokens / pr.output_tokens, 4) if pr.output_tokens > 0 else UNAVAILABLE
        )
        by_provider[provider] = {
            "status": "available",
            "records_with_field": pr.records_with_field,
            "reasoning_tokens": pr.reasoning_tokens,
            "output_tokens": pr.output_tokens,
            "reasoning_to_output_ratio": ratio_val,
        }
    reasoning_section: dict[str, Any] = {
        "status": "available" if any_reasoning else UNAVAILABLE,
        "by_provider": by_provider,
    }

    if summary.tool_buckets:
        total_calls = sum(b.calls for b in summary.tool_buckets.values())
        total_measured = sum(b.measured_payloads for b in summary.tool_buckets.values())
        total_unmeasured = sum(b.unmeasured_payloads for b in summary.tool_buckets.values())
        total_bytes = sum(b.payload_bytes for b in summary.tool_buckets.values())
        complete = total_measured > 0 and total_unmeasured == 0
        tool_section: dict[str, Any] = {
            "status": "available",
            "bytes_per_token": CHARS_PER_TOKEN,
            "total_calls": total_calls,
            "total_payload_bytes": total_bytes if complete else UNAVAILABLE,
            "total_estimated_tokens": round(total_bytes / CHARS_PER_TOKEN) if complete else UNAVAILABLE,
            "by_tool": _serialize_buckets(summary.tool_buckets),
            "by_mcp_server": _serialize_buckets(summary.mcp_buckets) if summary.mcp_buckets else UNAVAILABLE,
        }
    else:
        tool_section = {"status": UNAVAILABLE, "by_tool": UNAVAILABLE, "by_mcp_server": UNAVAILABLE}

    if summary.transcript_tool_rows > 0:
        tool_retries: dict[str, Any] = {
            "status": "available",
            "tool_errors": summary.tool_errors,
            "tool_error_retries": summary.tool_error_retries,
            "retry_burn_tokens": summary.retry_burn_tokens if summary.retry_token_records > 0 else UNAVAILABLE,
            "retry_burn_estimated_tokens": (
                summary.retry_burn_estimated_tokens
                if summary.retry_measured_payloads > 0 and summary.retry_unmeasured_payloads == 0
                else UNAVAILABLE
            ),
        }
    else:
        tool_retries = {"status": UNAVAILABLE}

    if summary.guard_log_found or summary.soak_log_found:
        guard_denials: dict[str, Any] = {
            "status": "available",
            "breaker_mode": summary.breaker_mode,
            "guard_decisions": summary.guard_decisions if summary.guard_log_found else UNAVAILABLE,
            "guard_denials": summary.guard_denials if summary.guard_log_found else UNAVAILABLE,
            "guard_warnings": summary.guard_warnings if summary.guard_log_found else UNAVAILABLE,
            "breaker_rule_hits": summary.guard_breaker_rules if summary.guard_log_found else UNAVAILABLE,
            "breaker_streak_bursts": summary.breaker_streak_bursts if summary.guard_log_found else UNAVAILABLE,
            "breaker_window_bursts": summary.breaker_window_bursts if summary.guard_log_found else UNAVAILABLE,
            "soak_would_trip": summary.soak_would_trip if summary.soak_log_found else UNAVAILABLE,
            "soak_state_corrupt": summary.soak_state_corrupt if summary.soak_log_found else UNAVAILABLE,
        }
    else:
        guard_denials = {"status": UNAVAILABLE}

    retry_section: dict[str, Any] = {
        "status": (
            "available"
            if (tool_retries["status"] == "available" or guard_denials["status"] == "available")
            else UNAVAILABLE
        ),
        "tool_retries": tool_retries,
        "guard_denials": guard_denials,
    }
    return {
        "reasoning_share": reasoning_section,
        "tool_payload_buckets": tool_section,
        "retry_and_denial_burn": retry_section,
    }


def collect_burn(
    *,
    week: str,
    claude_path: Path | None,
    codex_path: Path | None,
    agy_path: Path | None,
    hook_found: bool,
    hook_rows: list[dict[str, Any]],
    soak_path: Path | None,
    soak_explicit: bool,
    env: Mapping[str, str],
    clock: ClockCheck,
) -> dict[str, Any]:
    """Run all three counts-only burn analytics sections and return their report dictionary."""
    summary = BurnSummary()
    for path, scanner in (
        (codex_path, scan_codex_burn),
        (agy_path, scan_antigravity_burn),
        (claude_path, scan_claude_burn),
    ):
        if path is None:
            continue
        try:
            scanner(path, week, summary, clock)
        except FileNotFoundError:
            continue
        except OSError:
            summary.skips.refused += 1
    scan_denial_burn(hook_found, hook_rows, soak_path, soak_explicit, env, week, summary, clock)
    return build_burn_report(summary)


def burn_text_lines(burn: Mapping[str, Any]) -> list[str]:
    """Render the three counts-only burn sections as plain Markdown lines (ASCII, no '::')."""
    out: list[str] = ["", "## Reasoning token share", ""]
    rs = burn.get("reasoning_share", {})
    if rs.get("status") != "available":
        out.append("- reasoning/thinking token share: unavailable")
    else:
        for provider in PROVIDERS:
            cell = rs.get("by_provider", {}).get(provider, {})
            if cell.get("status") != "available":
                out.append(f"- {provider}: unavailable")
            else:
                ratio_val = cell.get("reasoning_to_output_ratio")
                ratio_str = f"{ratio_val * 100:.1f}%" if isinstance(ratio_val, int | float) else UNAVAILABLE
                out.append(
                    f"- {provider}: reasoning {cell['reasoning_tokens']:,}, output {cell['output_tokens']:,}, "
                    f"ratio {ratio_str} ({cell['records_with_field']} records)"
                )

    out += ["", "## Tool and MCP payload buckets", ""]
    tb = burn.get("tool_payload_buckets", {})
    if tb.get("status") != "available":
        out.append("- tool and MCP payload buckets: unavailable")
    else:
        tb_bytes = f"{tb['total_payload_bytes']:,}" if isinstance(tb["total_payload_bytes"], int) else UNAVAILABLE
        tb_toks = f"{tb['total_estimated_tokens']:,}" if isinstance(tb["total_estimated_tokens"], int) else UNAVAILABLE
        out.append(
            f"- total: {tb['total_calls']:,} calls, {tb_bytes} bytes, "
            f"est. {tb_toks} tokens ({tb['bytes_per_token']:g} bytes/token)"
        )
        by_tool = tb.get("by_tool", {})
        if isinstance(by_tool, dict):
            for name, cell in list(by_tool.items())[:10]:
                c_bytes = f"{cell['payload_bytes']:,}" if isinstance(cell["payload_bytes"], int) else UNAVAILABLE
                c_toks = f"{cell['estimated_tokens']:,}" if isinstance(cell["estimated_tokens"], int) else UNAVAILABLE
                out.append(
                    f"- tool {name}: {cell['calls']:,} calls, {c_bytes} bytes, "
                    f"est. {c_toks} tokens, {cell['errors']:,} errors"
                )
        by_mcp = tb.get("by_mcp_server")
        if isinstance(by_mcp, dict):
            for server, cell in list(by_mcp.items())[:10]:
                c_bytes = f"{cell['payload_bytes']:,}" if isinstance(cell["payload_bytes"], int) else UNAVAILABLE
                c_toks = f"{cell['estimated_tokens']:,}" if isinstance(cell["estimated_tokens"], int) else UNAVAILABLE
                out.append(
                    f"- mcp {server}: {cell['calls']:,} calls, {c_bytes} bytes, "
                    f"est. {c_toks} tokens, {cell['errors']:,} errors"
                )
        else:
            out.append("- mcp servers: unavailable")

    out += ["", "## Retry and denial burn", ""]
    rd = burn.get("retry_and_denial_burn", {})
    if rd.get("status") != "available":
        out.append("- retry and denial burn: unavailable")
    else:
        tr = rd.get("tool_retries", {})
        if tr.get("status") != "available":
            out.append("- tool-error retries: unavailable")
        else:
            out.append(
                f"- tool-error retries: {tr['tool_errors']:,} errors, {tr['tool_error_retries']:,} retries, "
                f"retry tokens {tr['retry_burn_tokens']}, est. retry payload tokens {tr['retry_burn_estimated_tokens']}"
            )
        gd = rd.get("guard_denials", {})
        if gd.get("status") != "available":
            out.append("- guard-denial bursts: unavailable")
        else:
            out.append(
                f"- guard-denial bursts (breaker mode {gd['breaker_mode']}): "
                f"denials {gd['guard_denials']}, warnings {gd['guard_warnings']}, "
                f"streak bursts {gd['breaker_streak_bursts']}, window bursts {gd['breaker_window_bursts']}, "
                f"soak would-trip {gd['soak_would_trip']}, soak corrupt {gd['soak_state_corrupt']}"
            )
    return out
