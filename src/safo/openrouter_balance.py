# SPDX-License-Identifier: Apache-2.0
"""Refresh OpenRouter account credits or, when unavailable, the configured key's spending limit."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
import time
from decimal import Decimal
from pathlib import Path
from typing import Any

from safo import bounded, kimi_balance, openrouter_config, openrouter_transport
from safo.approvalbroker.lease_preflight import default_balance_cache_path
from safo.context import LocalContext
from safo.modes.budgets import account_home

PROVIDER = "openrouter"
_MAX_BALANCE = Decimal(int(kimi_balance.MAX_BALANCE_MAGNITUDE))


class UnknownResetPeriod(ValueError):
    """Lifetime usage cannot establish the remaining allowance for a resetting key."""


def _data(raw: bytes) -> dict[str, Any]:
    bounded.loads(raw, openrouter_transport.MAX_BALANCE_RESPONSE)
    try:
        payload = json.loads(raw.decode("utf-8"), parse_float=Decimal)
    except (ValueError, UnicodeError, ArithmeticError) as exc:
        raise ValueError from exc
    if not isinstance(payload, dict) or "error" in payload:
        raise ValueError
    data = payload.get("data")
    if not isinstance(data, dict):
        raise ValueError
    return data


def _parse_decimal(value: object, *, allow_negative: bool) -> Decimal:
    if isinstance(value, bool) or not isinstance(value, int | Decimal):
        raise ValueError
    amount = Decimal(value) if isinstance(value, int) else value
    if not amount.is_finite() or abs(amount) > _MAX_BALANCE:
        raise ValueError
    if not allow_negative and amount < 0:
        raise ValueError
    return amount


def _difference(total: object, usage: object) -> float:
    credits = _parse_decimal(total, allow_negative=False)
    spent = _parse_decimal(usage, allow_negative=False)
    return float(credits - spent)


def _available(key: str) -> tuple[float, str]:
    status, raw = openrouter_transport.get("/credits", key)
    if status == 200:
        data = _data(raw)
        return _difference(data.get("total_credits"), data.get("total_usage")), "credits"
    if status not in (401, 403):
        raise ValueError

    # Some keys cannot inspect account credits. Unlimited keys have no numeric fallback.
    status, raw = openrouter_transport.get("/key", key)
    if status != 200:
        raise ValueError
    data = _data(raw)
    if data.get("limit_remaining") is not None:
        return float(_parse_decimal(data["limit_remaining"], allow_negative=True)), "key"
    if data.get("limit") is None:
        raise ValueError
    if "limit_reset" not in data or data["limit_reset"] is not None:
        raise UnknownResetPeriod
    return _difference(data["limit"], data.get("usage")), "key"


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--cache-path", type=Path, help="cache file path (default ${XDG_CACHE_HOME:-~/.cache}/safo/api-balance.json)"
    )
    parser.add_argument("--no-write", action="store_true", help="fetch and print without writing cache")
    parser.add_argument("--json", action="store_true", dest="as_json", help="emit balance record as JSON")


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    try:
        home = account_home()
        config = openrouter_config.load_config(home / ".config" / "safo")
        key = openrouter_transport.get_key(config.project, config.config, config.secret)
        if not key:
            raise ValueError
        try:
            available, source = _available(key)
        except UnknownResetPeriod:
            ctx.warn("OpenRouter balance failed: need numeric limit_remaining when limit_reset is set or missing")
            return 2
        except ValueError:
            ctx.warn("OpenRouter balance failed: no valid numeric account credits or remaining key allowance")
            return 2
        # FAFO accepts only its six account fields. Encode provenance in the provider name on disk.
        tag = config.selector_tag
        provider = openrouter_config.cache_provider(source, tag)
        record = kimi_balance.BalanceRecord(provider, "USD", available, available, 0.0, int(time.time()))
        if not args.no_write and not ctx.dry_run:
            cache = args.cache_path or default_balance_cache_path(home, ctx.env)
            kimi_balance.write_balance_cache(cache, record)
        if args.as_json:
            output = {**record.to_dict(), "provider": PROVIDER, "source": source, "selector_tag": tag}
            ctx.say(json.dumps(output, separators=(",", ":")))
        else:
            label = "account credits" if source == "credits" else "remaining key limit"
            ctx.say(f"openrouter balance (USD): available={available:.6f} ({label})")
        return 0
    except Exception:
        ctx.warn("OpenRouter balance failed")
        return 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="safo-openrouter-balance", allow_abbrev=False)
    add_arguments(parser)
    ctx = LocalContext(sys.stdout, os.environ, dt.datetime.now(dt.UTC), err=sys.stderr)
    return run(ctx, parser.parse_args(argv))
