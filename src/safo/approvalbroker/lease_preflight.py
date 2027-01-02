# SPDX-License-Identifier: Apache-2.0
"""Read-only pre-lease cost, stacked commitment, and live-balance headroom check."""

from __future__ import annotations

import json
import math
import os
import re
import stat
import time
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any

from safo import bounded, kimi_overflow, openrouter_config, trust
from safo.approvalbroker import leases
from safo.approvalbroker.leases import LeaseError

MILLION, MAX_TTL_SECONDS = 1_000_000, 43_200
MAX_CONFIG_BYTES = MAX_CACHE_BYTES = 65_536
MAX_ACCOUNTS, MAX_BALANCE_MAGNITUDE, MAX_RATE_MICROUSD = 64, 1e12, 10**12
_MAX_BALANCE_DECIMAL = Decimal(int(MAX_BALANCE_MAGNITUDE))
STALE_BALANCE_SECONDS, FUTURE_CLOCK_SKEW_SECONDS = 1_800, 300
LOW_BALANCE_WARNING_USD, CRITICAL_BALANCE_WARNING_USD = 5.00, 1.00
TYPICAL_TOKENS, WORST_CASE_TOKENS = (10_000, 2_000), (65_536, 4_096)

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_MODEL_RE = re.compile(r"[A-Za-z0-9._:/-]{1,64}", re.ASCII)
_CURRENCY_RE = re.compile(r"[A-Z]{3}", re.ASCII)
_SUBQ_FLOORS: dict[str, tuple[int, int]] = {
    "subq-savant-1.5": (100_000, 500_000),
    "subq-savant-1.4": (100_000, 500_000),
}
_KIMI_FLOORS: dict[str, tuple[int, int]] = {
    m: (u, o) for m, (u, _c, o) in kimi_overflow.VERIFIED_MODEL_PRICE_FLOORS_MICROUSD_PER_1M.items()
}


@dataclass(frozen=True)
class _OverflowSpec:
    config_file: str
    default_model: str
    verified_floors: Mapping[str, tuple[int, int]]
    balance_provider: str | None


OVERFLOW_SPECS: Mapping[str, _OverflowSpec] = {
    "kimi-api-overflow": _OverflowSpec("kimi.json", "kimi-k3.2-flash", _KIMI_FLOORS, "moonshot"),
    "openrouter-api-overflow": _OverflowSpec(
        "openrouter.json", openrouter_config.DEFAULT_MODEL, openrouter_config.PRICE_FLOORS, "openrouter"
    ),
    "subq-api-overflow": _OverflowSpec("subq.json", "subq-savant-1.5", _SUBQ_FLOORS, None),
}


class _FileReadError(ValueError):
    """Fixed-reason refusal for an untrusted or unreadable local file."""


@dataclass(frozen=True)
class BalanceSnapshot:
    provider: str
    currency: str
    available: float
    captured_at: int
    age_seconds: int
    key_limit: bool = False


@dataclass(frozen=True)
class ScopePreflight:
    scope: str
    effective_worst_case_microusd: int
    active_lease_count: int
    existing_committed_microusd: int
    total_committed_microusd: int
    model: str | None = None
    rate_source: str | None = None
    input_rate_microusd: int | None = None
    output_rate_microusd: int | None = None
    typical_call_microusd: int | None = None
    worst_case_call_microusd: int | None = None
    typical_calls_supported: int | None = None
    balance: BalanceSnapshot | None = None
    projected_balance_usd: float | None = None
    notes: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class PreflightReport:
    scopes: tuple[ScopePreflight, ...]
    ttl_text: str
    ttl_seconds: int
    max_ttl_seconds: int
    budget_microusd: int
    max_calls: int
    hourly_ceiling_usd: float
    warnings: tuple[str, ...]


def _usd_str(microusd: int) -> str:
    whole, frac = divmod(abs(microusd), MILLION)
    return f"{'-' if microusd < 0 else ''}${whole}.{frac:06d}"


def _cost_microusd(input_rate: int, output_rate: int, tokens: tuple[int, int]) -> int:
    return (input_rate * tokens[0] + output_rate * tokens[1] + MILLION - 1) // MILLION


def default_balance_cache_path(home: Path, env: Mapping[str, str] | None = None) -> Path:
    """Return ${XDG_CACHE_HOME:-~/.cache}/safo/api-balance.json without trusting relative or traversal paths."""
    raw = (env or {}).get("XDG_CACHE_HOME", "").strip()
    if raw and "\x00" not in raw:
        candidate = Path(raw)
        if candidate.is_absolute() and ".." not in candidate.parts:
            return candidate / "safo" / "api-balance.json"
    return home / ".cache" / "safo" / "api-balance.json"


def _snap(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mode, info.st_uid, info.st_mtime_ns, info.st_ctime_ns)


def _read_strict_0600_file(path: Path, limit: int) -> bytes | None:
    """Read a regular, owner-only 0600 file via descriptor walk. Returns None if absent."""
    if ".." in path.parts or "\x00" in os.fspath(path) or not path.name or path.name in (".", ".."):
        raise _FileReadError("unsafe file path")
    parts = path.absolute().parts
    if len(parts) < 2:
        raise _FileReadError("unsafe file path")
    dir_fd = file_fd = None
    try:
        dir_fd = os.open(parts[0], _DIR_FLAGS)
        if not trust.trusted_directory(os.fstat(dir_fd)):
            raise _FileReadError("untrusted ancestor directory")
        for part in parts[1:-1]:
            nxt = os.open(part, _DIR_FLAGS, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = nxt
            if not trust.trusted_directory(os.fstat(dir_fd)):
                raise _FileReadError("untrusted ancestor directory")
        file_fd = os.open(parts[-1], _FILE_READ_FLAGS, dir_fd=dir_fd)
        before = os.fstat(file_fd)
        if not stat.S_ISREG(before.st_mode):
            raise _FileReadError("not a regular file")
        if before.st_uid != trust.effective_uid() or stat.S_IMODE(before.st_mode) != 0o600:
            raise _FileReadError("file owner or mode 0600 check failed")
        if before.st_size > limit:
            raise _FileReadError("file exceeds size limit")
        chunks, total = [], 0
        while chunk := os.read(file_fd, min(65_536, limit + 1 - total)):
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                raise _FileReadError("file exceeds size limit")
        if _snap(before) != _snap(os.fstat(file_fd)) or total != before.st_size:
            raise _FileReadError("file changed during read")
        return b"".join(chunks)
    except FileNotFoundError:
        return None
    except _FileReadError:
        raise
    except OSError:
        raise _FileReadError("file unreadable or symlink rejected") from None
    finally:
        for fd in (file_fd, dir_fd):
            if fd is not None:
                os.close(fd)


def _load_scope_rates(spec: _OverflowSpec, config_dir: Path | None) -> tuple[str, int, int, str, list[str], str | None]:
    if spec.balance_provider == "openrouter":
        try:
            raw = _read_strict_0600_file(config_dir / spec.config_file, MAX_CONFIG_BYTES) if config_dir else None
            config = openrouter_config.parse_config(raw)
        except ValueError:
            raise LeaseError("invalid or untrusted openrouter.json (requires owner mode 0600)") from None
        source = spec.config_file if raw is not None else "default rate cap"
        label = f"{config.model} ({source})"
        return config.model, config.input_rate, config.output_rate, label, [], config.selector_tag

    def_in, def_out = spec.verified_floors[spec.default_model]
    def_src = f"{spec.default_model} (default verified floor)"

    def fb(reason: str | None = None) -> tuple[str, int, int, str, list[str], None]:
        warns = [f"WARNING: {spec.config_file} {reason}; using {def_src}"] if reason else []
        return spec.default_model, def_in, def_out, def_src, warns, None

    if config_dir is None:
        return fb()
    try:
        raw = _read_strict_0600_file(config_dir / spec.config_file, MAX_CONFIG_BYTES)
    except _FileReadError as exc:
        return fb(f"untrusted or unreadable ({exc})")
    if raw is None:
        return fb()
    try:
        data = bounded.loads(raw, MAX_CONFIG_BYTES)
    except (ValueError, UnicodeError):
        return fb("contains invalid JSON")
    model = data.get("model") if isinstance(data, dict) else None
    prices = data.get("prices") if isinstance(data, dict) else None
    entry = prices.get(model) if isinstance(model, str) and isinstance(prices, dict) else None
    if not (isinstance(model, str) and _MODEL_RE.fullmatch(model) and isinstance(entry, dict)):
        return fb("missing valid model rates")
    if set(entry) != {"input", "output"}:
        return fb("missing valid model rates")
    inp, out = entry["input"], entry["output"]
    if (
        type(inp) is not int
        or type(out) is not int
        or not (1 <= inp <= MAX_RATE_MICROUSD and 1 <= out <= MAX_RATE_MICROUSD)
    ):
        return fb("has out-of-range rates")
    floor = spec.verified_floors.get(model)
    if floor is None:
        return fb("uses unverified model")
    if inp < floor[0] or out < floor[1]:
        return fb("rates below verified floor")
    return model, inp, out, f"{model} ({spec.config_file})", [], None


def _evaluate_balance(
    provider: str,
    cache_path: Path | None,
    total_microusd: int,
    now: int,
    selector: str | None,
    fallback_cache_path: Path | None = None,
) -> tuple[BalanceSnapshot | None, float | None, list[str]]:
    refresh = "safo-openrouter-balance" if provider == "openrouter" else "safo-kimi-balance"

    def fail(reason: str) -> tuple[None, None, list[str]]:
        return None, None, [f"WARNING: {provider} balance cache {reason}; run {refresh} to refresh"]

    if cache_path is None:
        return fail("path not configured")
    try:
        raw = _read_strict_0600_file(cache_path, MAX_CACHE_BYTES)
        if raw is None and fallback_cache_path is not None and fallback_cache_path != cache_path:
            return _evaluate_balance(provider, fallback_cache_path, total_microusd, now, selector)
    except _FileReadError as exc:
        return fail(f"unreadable ({exc})")
    if raw is None:
        return fail("missing")
    try:
        bounded.loads(raw, MAX_CACHE_BYTES)
        payload = json.loads(raw.decode("utf-8"), parse_float=Decimal)
    except (ValueError, UnicodeError, ArithmeticError):
        return fail("contains invalid JSON")
    accounts = payload.get("accounts") if isinstance(payload, dict) else None
    if not isinstance(accounts, list) or len(accounts) > MAX_ACCOUNTS:
        return fail("has unexpected schema or exceeds account limit")
    matched = None
    for entry in accounts:
        if not isinstance(entry, dict) or not isinstance(name := entry.get("provider"), str):
            continue
        if provider == "openrouter" and (metadata := openrouter_config.parse_cache_provider(name)):
            source, tag = metadata
            matched = {**entry, "source": source, "selector_tag": tag}
            break
        if name.casefold() == provider and matched is None:
            matched = entry
    if matched is None:
        # The XDG and home caches can contain different providers.
        if fallback_cache_path is not None and fallback_cache_path != cache_path:
            return _evaluate_balance(provider, fallback_cache_path, total_microusd, now, selector)
        return fail("missing provider entry")
    if selector is not None:
        if "selector_tag" not in matched:
            return fail("has no OpenRouter config selector")
        if matched["selector_tag"] != selector:
            return fail("is from a different OpenRouter config selector")
    avail, cap_at, cur = matched.get("available"), matched.get("captured_at"), matched.get("currency", "USD")
    if isinstance(avail, bool) or not isinstance(avail, int | Decimal):
        return fail("has invalid fields")
    available = Decimal(avail) if isinstance(avail, int) else avail
    if not available.is_finite() or abs(available) > _MAX_BALANCE_DECIMAL:
        return fail("has invalid fields")
    try:
        avail_f = float(available)
    except (OverflowError, ValueError):
        return fail("has invalid fields")
    if not (math.isfinite(avail_f) and type(cap_at) is int and cap_at >= 0):
        return fail("has invalid fields")
    if not isinstance(cur, str) or not _CURRENCY_RE.fullmatch(cur):
        return fail("has invalid fields")
    age, warns = now - cap_at, []
    if age > STALE_BALANCE_SECONDS:
        warns.append(
            f"WARNING: {provider} balance cache is stale ({age}s old > {STALE_BALANCE_SECONDS}s); "
            f"run {refresh} to refresh"
        )
    elif age < -FUTURE_CLOCK_SKEW_SECONDS:
        warns.append(f"WARNING: {provider} balance cache timestamp is in the future; verify clock and refresh")
    key_limit = provider == "openrouter" and matched.get("source") == "key"
    if key_limit:
        warns.append("WARNING: OpenRouter reports remaining key allowance only. Account credits may be lower.")
    bal = BalanceSnapshot(provider, cur, avail_f, cap_at, age, key_limit)
    if cur != "USD":
        warns.append(
            f"WARNING: {provider} balance currency is {cur}, not USD; "
            "skipping USD headroom thresholds, verify balance manually"
        )
        return bal, None, warns
    total_usd = Decimal(total_microusd) / MILLION
    proj = available - total_usd
    label = "key allowance" if key_limit else "balance"
    if total_usd > available:
        exhausted = "key allowance" if key_limit else "credits"
        warns.append(
            f"WARNING: total stacked commitment ({_usd_str(total_microusd)}) exceeds "
            f"available {provider} {label} (${available:.6f}); will exhaust {exhausted}!"
        )
    elif proj < Decimal(str(CRITICAL_BALANCE_WARNING_USD)):
        warns.append(f"WARNING: projected post-commitment {provider} {label} (${proj:.6f}) is critically low (< $1.00)")
    elif proj < Decimal(str(LOW_BALANCE_WARNING_USD)):
        warns.append(f"WARNING: projected post-commitment {provider} {label} (${proj:.6f}) is low (< $5.00)")
    return bal, float(proj), warns


def _stacked_commitment(active_leases: list[dict[str, Any]], scope: str, now: int) -> tuple[int, int]:
    count = remaining = 0
    for rec in active_leases:
        if not isinstance(rec, dict) or rec.get("revoked_at") is not None:
            continue
        exp, scopes = rec.get("expires_at"), rec.get("scope")
        if type(exp) is not int or exp <= now or not isinstance(scopes, list) or scope not in scopes:
            continue
        cap, spent = rec.get("budget_usd_cap"), rec.get("budget_usd_spent")
        if type(cap) is int and type(spent) is int and 0 <= spent <= cap:
            count += 1
            remaining += cap - spent
    return count, remaining


def _validate_scopes(scopes: list[str]) -> list[str]:
    if type(scopes) is not list or not 1 <= len(scopes) <= 128:
        raise LeaseError("expected lease scopes")
    for scope in scopes:
        if type(scope) is not str or scope in leases.FORBIDDEN_LEASE_SCOPES:
            raise LeaseError("forbidden or unknown lease scope")
        if not (leases.is_allowed_lease_scope(scope) or scope in OVERFLOW_SPECS):
            raise LeaseError("forbidden or unknown lease scope")
    return sorted(set(scopes))


def build_preflight_report(
    *,
    scopes: list[str],
    ttl: str,
    budget_usd: str,
    max_calls: int,
    active_leases: list[dict[str, Any]] | None = None,
    config_dir: Path | None = None,
    balance_cache_path: Path | None = None,
    fallback_balance_cache_path: Path | None = None,
    now: int | None = None,
    max_ttl_seconds: int = MAX_TTL_SECONDS,
    active_leases_warning: str | None = None,
) -> PreflightReport:
    """Compute cost, stacked lease commitment, and balance headroom without mutating state."""
    clean_scopes, ttl_seconds = _validate_scopes(scopes), leases._seconds(ttl)
    if type(max_ttl_seconds) is not int or not 0 < ttl_seconds <= max_ttl_seconds:
        raise LeaseError("lease TTL outside policy")
    budget_microusd = leases._usd(budget_usd)
    if type(max_calls) is not int or not 1 <= max_calls <= leases._MAX:
        raise LeaseError("invalid lease call limit")
    ts = int(time.time()) if now is None else now
    hourly = (budget_microusd / MILLION) / (ttl_seconds / 3600.0)
    rows = active_leases if isinstance(active_leases, list) else []
    top_warns = (f"WARNING: {active_leases_warning}",) if active_leases_warning else ()
    items: list[ScopePreflight] = []
    for scope in clean_scopes:
        cnt, existing = _stacked_commitment(rows, scope, ts)
        total, spec = existing + budget_microusd, OVERFLOW_SPECS.get(scope)
        if spec is None:
            items.append(ScopePreflight(scope, budget_microusd, cnt, existing, total))
            continue
        model, inp_r, out_r, src, warns, selector = _load_scope_rates(spec, config_dir)
        if not leases.is_allowed_lease_scope(scope):
            warns.append(
                f"WARNING: scope {scope} is not enabled in broker ALLOWED_LEASE_SCOPES; "
                "safo approve grant will refuse it until broker support is enabled"
            )
        typ = _cost_microusd(inp_r, out_r, TYPICAL_TOKENS)
        worst = _cost_microusd(inp_r, out_r, WORST_CASE_TOKENS)
        bal: BalanceSnapshot | None = None
        proj: float | None = None
        notes: tuple[str, ...] = ()
        if spec.balance_provider is not None:
            bal, proj, bwarns = _evaluate_balance(
                spec.balance_provider, balance_cache_path, total, ts, selector, fallback_balance_cache_path
            )
            warns.extend(bwarns)
        elif scope == "subq-api-overflow":
            notes = ("SubQ has no public balance API; verify remaining credits in console.subq.ai Billing.",)
        items.append(
            ScopePreflight(
                scope,
                min(budget_microusd, max_calls * worst),
                cnt,
                existing,
                total,
                model,
                src,
                inp_r,
                out_r,
                typ,
                worst,
                budget_microusd // typ if typ > 0 else 0,
                bal,
                proj,
                notes,
                tuple(warns),
            )
        )
    return PreflightReport(
        tuple(items), ttl, ttl_seconds, max_ttl_seconds, budget_microusd, max_calls, hourly, top_warns
    )


def format_preflight_report(report: PreflightReport) -> list[str]:
    """Render a deterministic, terminal-safe preflight report."""
    hrs, max_hrs = report.ttl_seconds / 3600.0, report.max_ttl_seconds // 3600
    lines = [
        "Lease preflight summary:",
        f"  window: {report.ttl_text} ({report.ttl_seconds}s / {hrs:.2f}h, "
        f"policy max {max_hrs}h / {report.max_ttl_seconds}s)",
        f"  budget cap: {_usd_str(report.budget_microusd)} "
        f"(hourly ceiling: ${report.hourly_ceiling_usd:.6f}/h, max_calls: {report.max_calls})",
        *report.warnings,
    ]
    for it in report.scopes:
        lines.append(f"  scope: {it.scope}")
        if it.rate_source and it.typical_call_microusd is not None and it.worst_case_call_microusd is not None:
            lines.append(
                f"    model: {it.rate_source} "
                f"(rates: in={it.input_rate_microusd} out={it.output_rate_microusd} microUSD/1M)"
            )
            lines.append(
                f"    call cost (illustrative, default max_tokens=4096): typical(10k/2k)="
                f"{_usd_str(it.typical_call_microusd)} "
                f"default-max(65536/4096)={_usd_str(it.worst_case_call_microusd)}"
            )
            lines.append(
                f"    capacity ({it.model}): ~{it.typical_calls_supported} typical calls supported "
                f"(requested max_calls={report.max_calls}, "
                f"illustrative ceiling={_usd_str(it.effective_worst_case_microusd)}, "
                "hard cap=--budget-usd; JSON escaping, higher --max-tokens, or --model/--tier can debit more per call)"
            )
        lines.append(
            f"    stacked commitment: {it.active_lease_count} active lease(s) "
            f"({_usd_str(it.existing_committed_microusd)} uncommitted) + "
            f"{_usd_str(report.budget_microusd)} new = {_usd_str(it.total_committed_microusd)} total"
        )
        if it.balance is not None:
            label = "key allowance" if it.balance.key_limit else "live balance"
            if it.projected_balance_usd is not None:
                lines.append(
                    f"    {label} ({it.balance.provider}, {it.balance.currency}, age={it.balance.age_seconds}s): "
                    f"available=${it.balance.available:.6f}, projected post-commitment=${it.projected_balance_usd:.6f}"
                )
            else:
                lines.append(
                    f"    {label} ({it.balance.provider}, {it.balance.currency}, age={it.balance.age_seconds}s): "
                    f"available={it.balance.available:.6f} {it.balance.currency} (USD headroom check skipped)"
                )
        lines.extend(f"    note: {note}" for note in it.notes)
        lines.extend(it.warnings)
    return lines
