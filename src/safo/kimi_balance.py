# SPDX-License-Identifier: Apache-2.0
"""Fetch Moonshot API balance into a strict 0600 local cache for FAFO api_balance."""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import errno
import fcntl
import json
import math
import os
import re
import secrets
import stat
import sys
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safo import bounded, kimi_transport, openrouter_config, trust
from safo.context import LocalContext
from safo.errors import ConfigError
from safo.modes.budgets import account_home

PROVIDER = "moonshot"
DEFAULT_DOPPLER_PROJECT = "ai-keys"
MAX_CONFIG_BYTES = 65536
MAX_CACHE_BYTES = 65_536
MAX_ACCOUNTS = 64
MAX_BALANCE_MAGNITUDE = 1e12
LOCK_TIMEOUT_SECONDS = 5.0
_PROJECT_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
_CURRENCY_RE = re.compile(r"[A-Z]{3}")
_ALLOWED_CONFIG_KEYS = frozenset({"model", "prices", "base", "allowed_bases", "doppler_project"})
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_LOCK_OPEN_FLAGS = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
_TEMP_WRITE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


class BalanceError(ValueError):
    """Fixed-reason balance fetch or cache write refusal."""


@dataclass(frozen=True)
class BalanceConfig:
    base: str
    project: str


@dataclass(frozen=True)
class BalanceRecord:
    provider: str
    currency: str
    available: float
    cash: float
    voucher: float
    captured_at: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "currency": self.currency,
            "available": self.available,
            "cash": self.cash,
            "voucher": self.voucher,
            "captured_at": self.captured_at,
        }


def _default_cache_path() -> Path:
    return account_home() / ".cache" / "safo" / "api-balance.json"


def _read_optional_config_bytes(path: Path) -> bytes | None:
    """Return raw bytes if kimi.json exists and is trusted, None if genuinely absent, else raise BalanceError."""
    if ".." in path.parts:
        raise BalanceError("untrusted configuration path")
    parts = path.absolute().parts
    dir_fd: int | None = None
    try:
        dir_fd = os.open(parts[0], _DIR_FLAGS)
        if not trust.trusted_directory(os.fstat(dir_fd)):
            raise BalanceError("untrusted configuration directory")
        for part in parts[1:-1]:
            try:
                nxt = os.open(part, _DIR_FLAGS, dir_fd=dir_fd)
            except FileNotFoundError:
                return None
            os.close(dir_fd)
            dir_fd = nxt
            if not trust.trusted_directory(os.fstat(dir_fd)):
                raise BalanceError("untrusted configuration directory")
        try:
            probe_fd = os.open(parts[-1], _FILE_READ_FLAGS, dir_fd=dir_fd)
        except FileNotFoundError:
            return None
        os.close(probe_fd)
    except BalanceError:
        raise
    except OSError:
        raise BalanceError("untrusted configuration path") from None
    finally:
        if dir_fd is not None:
            os.close(dir_fd)
    try:
        return trust.read_trusted_regular_file(path, MAX_CONFIG_BYTES)
    except ConfigError:
        raise BalanceError("untrusted configuration file") from None


def load_config(directory: Path) -> BalanceConfig:
    """Load optional kimi.json; fall back to Moonshot defaults only when the file is absent."""
    raw = _read_optional_config_bytes(directory / "kimi.json")
    if raw is None:
        return BalanceConfig(base=kimi_transport.DEFAULT_BASE, project=DEFAULT_DOPPLER_PROJECT)
    try:
        data = bounded.loads(raw, MAX_CONFIG_BYTES)
    except (ValueError, UnicodeError):
        raise BalanceError("invalid kimi.json") from None
    if not isinstance(data, dict) or data.keys() - _ALLOWED_CONFIG_KEYS:
        raise BalanceError("invalid kimi.json")
    base = data.get("base", kimi_transport.DEFAULT_BASE)
    allowed = data.get("allowed_bases", [kimi_transport.DEFAULT_BASE])
    if not isinstance(allowed, list) or not all(isinstance(item, str) for item in allowed):
        raise BalanceError("invalid kimi.json")
    try:
        kimi_transport.validate_base(base, tuple(allowed))
    except ValueError:
        raise BalanceError("unapproved Moonshot base URL") from None
    project = data.get("doppler_project", DEFAULT_DOPPLER_PROJECT)
    if not isinstance(project, str) or not _PROJECT_RE.fullmatch(project):
        raise BalanceError("invalid Doppler project")
    return BalanceConfig(base=base, project=project)


def resolve_currency(base: str, override: str | None) -> str:
    if override is not None:
        if not isinstance(override, str) or not _CURRENCY_RE.fullmatch(override):
            raise BalanceError("invalid currency code")
        return override
    host = kimi_transport._host(base)
    return "CNY" if host.endswith(".cn") else "USD"


def _parse_amount(value: Any, *, allow_negative: bool) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise BalanceError("invalid balance response")
    try:
        result = float(value)
    except (ValueError, OverflowError):
        raise BalanceError("invalid balance response") from None
    if not math.isfinite(result) or abs(result) > MAX_BALANCE_MAGNITUDE:
        raise BalanceError("invalid balance response")
    if not allow_negative and result < 0:
        raise BalanceError("invalid balance response")
    return result


def parse_balance_response(status: int, raw: bytes, *, currency: str, captured_at: int) -> BalanceRecord:
    if status != 200:
        raise BalanceError("Moonshot balance request returned non-200 status")
    try:
        payload = bounded.loads(raw, kimi_transport.MAX_BALANCE_RESPONSE)
    except (ValueError, UnicodeError):
        raise BalanceError("invalid balance response") from None
    if not isinstance(payload, dict):
        raise BalanceError("invalid balance response")
    if type(payload.get("code")) is not int or payload.get("code") != 0 or payload.get("status") is not True:
        raise BalanceError("Moonshot balance API reported error")
    data = payload.get("data")
    if not isinstance(data, dict):
        raise BalanceError("invalid balance response")
    available = _parse_amount(data.get("available_balance"), allow_negative=True)
    cash = _parse_amount(data.get("cash_balance"), allow_negative=True)
    voucher = _parse_amount(data.get("voucher_balance"), allow_negative=False)
    return BalanceRecord(
        provider=PROVIDER,
        currency=currency,
        available=available,
        cash=cash,
        voucher=voucher,
        captured_at=captured_at,
    )


def _open_or_create_private_dir(parent: Path) -> int:
    """Walk and open parent without following symlinks, creating missing tail dirs as 0700."""
    if ".." in parent.parts:
        raise BalanceError("unsafe cache directory path")
    parts = parent.absolute().parts
    if len(parts) < 2:
        raise BalanceError("unsafe cache directory path")
    uid = trust.effective_uid()
    dir_fd: int | None = None
    try:
        dir_fd = os.open(parts[0], _DIR_FLAGS)
        if not trust.trusted_directory(os.fstat(dir_fd)):
            raise BalanceError("untrusted cache directory ancestor")
        for index, part in enumerate(parts[1:], start=1):
            is_final = index == len(parts) - 1
            created = False
            try:
                nxt = os.open(part, _DIR_FLAGS, dir_fd=dir_fd)
            except FileNotFoundError:
                try:
                    os.mkdir(part, stat.S_IRWXU, dir_fd=dir_fd)
                    created = True
                except FileExistsError:
                    created = False
                nxt = os.open(part, _DIR_FLAGS, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = nxt
            info = os.fstat(dir_fd)
            if created:
                # stat.S_IRWXU is 0o700: owner-only, no group or other bits (directories need x).
                os.fchmod(dir_fd, stat.S_IRWXU)
                info = os.fstat(dir_fd)
            if is_final:
                if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
                    raise BalanceError("cache parent directory must be owned by user with mode 0700")
            elif not trust.trusted_directory(info):
                raise BalanceError("untrusted cache directory ancestor")
        result = dir_fd
        dir_fd = None
        return result
    except BalanceError:
        raise
    except OSError:
        raise BalanceError("unable to open or create private cache directory") from None
    finally:
        if dir_fd is not None:
            os.close(dir_fd)


def _read_existing_other_accounts(dir_fd: int, name: str, provider: str) -> list[dict[str, Any]]:
    """Read the existing 0600 cache and keep rows for all other providers."""
    try:
        fd = os.open(name, _FILE_READ_FLAGS, dir_fd=dir_fd)
    except FileNotFoundError:
        return []
    except OSError:
        raise BalanceError("existing cache target is not a trusted regular file") from None
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != trust.effective_uid()
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            raise BalanceError("existing cache file has unsafe type, ownership or mode")
        if info.st_size > MAX_CACHE_BYTES:
            raise BalanceError("existing cache file exceeds size limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65_536, MAX_CACHE_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_CACHE_BYTES:
                raise BalanceError("existing cache file exceeds size limit")
    except BalanceError:
        raise
    except OSError:
        raise BalanceError("unable to read existing cache file") from None
    finally:
        os.close(fd)
    try:
        existing = bounded.loads(b"".join(chunks), MAX_CACHE_BYTES)
    except (ValueError, UnicodeError):
        raise BalanceError("existing cache file contains invalid JSON") from None
    if not isinstance(existing, dict) or not isinstance(existing.get("accounts"), list):
        raise BalanceError("existing cache file has unexpected schema")
    if len(existing["accounts"]) > MAX_ACCOUNTS:
        raise BalanceError("existing cache file exceeds account limit")
    others: list[dict[str, Any]] = []
    replace_openrouter = openrouter_config.parse_cache_provider(provider) is not None
    for item in existing["accounts"]:
        if not isinstance(item, dict) or not isinstance(item.get("provider"), str):
            raise BalanceError("existing cache file has unexpected schema")
        existing_provider = item["provider"].casefold()
        if replace_openrouter and (
            existing_provider == "openrouter" or openrouter_config.parse_cache_provider(existing_provider) is not None
        ):
            continue
        if existing_provider != provider.casefold():
            others.append(item)
    return others


@contextlib.contextmanager
def _cache_lock(dir_fd: int, name: str, *, timeout: float = LOCK_TIMEOUT_SECONDS) -> Iterator[None]:
    """Acquire an exclusive advisory lock on a sibling lockfile inside dir_fd with a bounded wait."""
    lock_name = f".{name}.lock"
    try:
        lock_fd = os.open(lock_name, _LOCK_OPEN_FLAGS, 0o600, dir_fd=dir_fd)
    except OSError:
        raise BalanceError("unable to open cache lock file") from None
    locked = False
    try:
        info = os.fstat(lock_fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != trust.effective_uid():
            raise BalanceError("cache lock file has unsafe type or ownership")
        os.fchmod(lock_fd, 0o600)
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except OSError as exc:
                if exc.errno not in (errno.EACCES, errno.EAGAIN):
                    raise BalanceError("unable to lock cache file") from None
                if time.monotonic() >= deadline:
                    raise BalanceError("timed out waiting for cache lock") from None
                time.sleep(0.02)
        yield
    finally:
        if locked:
            with contextlib.suppress(OSError):
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def write_balance_cache(cache_path: Path, record: BalanceRecord) -> None:
    """Atomically write a strict 0600 balance cache, preserving other providers."""
    expanded = cache_path.expanduser()
    if ".." in cache_path.parts or ".." in expanded.parts or not expanded.name or expanded.name in (".", ".."):
        raise BalanceError("unsafe cache file path")
    absolute = expanded.absolute()
    dir_fd = _open_or_create_private_dir(absolute.parent)
    tmp_name: str | None = None
    try:
        with _cache_lock(dir_fd, absolute.name):
            others = _read_existing_other_accounts(dir_fd, absolute.name, record.provider)
            accounts = [*others, record.to_dict()]
            if len(accounts) > MAX_ACCOUNTS:
                raise BalanceError("cache payload exceeds account limit")
            payload = {"accounts": accounts}
            encoded = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
            if len(encoded) > MAX_CACHE_BYTES:
                raise BalanceError("cache payload exceeds size limit")
            tmp_name = f".{absolute.name}.tmp.{secrets.token_hex(8)}"
            tmp_fd = os.open(tmp_name, _TEMP_WRITE_FLAGS, 0o600, dir_fd=dir_fd)
            try:
                os.fchmod(tmp_fd, 0o600)
                view = memoryview(encoded)
                written = 0
                while written < len(view):
                    written += os.write(tmp_fd, view[written:])
                os.fsync(tmp_fd)
            finally:
                os.close(tmp_fd)
            os.replace(tmp_name, absolute.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            tmp_name = None
            os.fsync(dir_fd)
    except BalanceError:
        raise
    except OSError:
        raise BalanceError("unable to write balance cache") from None
    finally:
        if tmp_name is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name, dir_fd=dir_fd)
        os.close(dir_fd)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--cache-path",
        type=Path,
        default=None,
        help="cache file path (default ~/.cache/safo/api-balance.json)",
    )
    parser.add_argument(
        "--currency",
        default=None,
        help="3-letter uppercase currency override (default USD, or CNY for .cn hosts)",
    )
    parser.add_argument("--no-write", action="store_true", help="fetch and print balance without writing cache")
    parser.add_argument("--json", action="store_true", dest="as_json", help="emit balance record as JSON")


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    try:
        config_dir = account_home() / ".config" / "safo"
        config = load_config(config_dir)
        currency = resolve_currency(config.base, args.currency)
        key = kimi_transport.get_key(config.project)
        if not key:
            raise BalanceError("Moonshot API key unavailable")
        status, raw = kimi_transport.get_balance(config.base, key)
        captured_at = int(time.time())
        record = parse_balance_response(status, raw, currency=currency, captured_at=captured_at)
        if not args.no_write and not ctx.dry_run:
            target = args.cache_path if args.cache_path is not None else _default_cache_path()
            write_balance_cache(target, record)
        if args.as_json:
            ctx.say(json.dumps(record.to_dict(), separators=(",", ":")))
        else:
            ctx.say(
                f"moonshot balance ({record.currency}): "
                f"available={record.available:.6f} cash={record.cash:.6f} voucher={record.voucher:.6f}"
            )
        return 0
    except BalanceError as exc:
        ctx.warn(f"Moonshot balance failed: {exc}")
        return 2
    except OSError:
        ctx.warn("Moonshot balance failed: API key or HTTPS request failed")
        return 2
    except Exception:
        ctx.warn("Moonshot balance failed")
        return 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="safo-kimi-balance", allow_abbrev=False)
    add_arguments(parser)
    ctx = LocalContext(sys.stdout, os.environ, dt.datetime.now(dt.UTC), err=sys.stderr)
    return run(ctx, parser.parse_args(argv))
