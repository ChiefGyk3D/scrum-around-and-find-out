# SPDX-License-Identifier: Apache-2.0
"""Unit tests for Moonshot API balance cache producer (safo-kimi-balance)."""

from __future__ import annotations

import fcntl
import json
import os
import stat
import threading
import time
from pathlib import Path
from typing import Any
from unittest.mock import Mock, patch

import pytest

from safo import cli, kimi_balance, kimi_transport
from test_key_ux import mapped_system_owners as mapped_system_owners

KEY = "fixture-only-moonshot-secret-key"


def _ok_payload(
    available: Any = 24.999079,
    cash: Any = 19.999538,
    voucher: Any = 4.99954,
    *,
    code: Any = 0,
    status: Any = True,
) -> bytes:
    return json.dumps(
        {
            "code": code,
            "status": status,
            "data": {
                "available_balance": available,
                "cash_balance": cash,
                "voucher_balance": voucher,
            },
        }
    ).encode("utf-8")


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.setattr(kimi_balance, "account_home", lambda: tmp_path)
    monkeypatch.setattr(time, "time", lambda: 1800000000.9)
    get_key = Mock(return_value=KEY)
    get_balance = Mock(return_value=(200, _ok_payload()))
    monkeypatch.setattr(kimi_transport, "get_key", get_key)
    monkeypatch.setattr(kimi_transport, "get_balance", get_balance)
    return {"home": tmp_path, "get_key": get_key, "get_balance": get_balance}


def test_default_config_and_cache_write(env: dict[str, Any], capsys: pytest.CaptureFixture[str]) -> None:
    rc = kimi_balance.main([])
    assert rc == 0
    env["get_key"].assert_called_once_with("ai-keys")
    env["get_balance"].assert_called_once_with(kimi_transport.DEFAULT_BASE, KEY)

    cache = env["home"] / ".cache" / "safo" / "api-balance.json"
    assert cache.exists()
    assert stat.S_IMODE(cache.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(cache.stat().st_mode) == 0o600

    doc = json.loads(cache.read_text(encoding="utf-8"))
    assert doc == {
        "accounts": [
            {
                "provider": "moonshot",
                "currency": "USD",
                "available": 24.999079,
                "cash": 19.999538,
                "voucher": 4.99954,
                "captured_at": 1800000000,
            }
        ]
    }
    out = capsys.readouterr()
    assert "moonshot balance (USD):" in out.out
    assert KEY not in out.out + out.err


def test_json_output_and_no_write(env: dict[str, Any], capsys: pytest.CaptureFixture[str]) -> None:
    rc = kimi_balance.main(["--no-write", "--json"])
    assert rc == 0
    cache = env["home"] / ".cache" / "safo" / "api-balance.json"
    assert not cache.exists()
    parsed = json.loads(capsys.readouterr().out)
    assert parsed == {
        "provider": "moonshot",
        "currency": "USD",
        "available": 24.999079,
        "cash": 19.999538,
        "voucher": 4.99954,
        "captured_at": 1800000000,
    }


def test_cn_host_defaults_to_cny_and_currency_override(env: dict[str, Any], capsys: pytest.CaptureFixture[str]) -> None:
    cfg_dir = env["home"] / ".config" / "safo"
    cfg_dir.mkdir(parents=True, mode=0o700)
    cfg = cfg_dir / "kimi.json"
    cn_base = "https://api.moonshot.cn/v1"
    cfg.write_text(
        json.dumps({"base": cn_base, "allowed_bases": [cn_base], "doppler_project": "custom-proj"}),
        encoding="utf-8",
    )
    cfg.chmod(0o600)

    assert kimi_balance.main(["--no-write", "--json"]) == 0
    env["get_key"].assert_called_once_with("custom-proj")
    env["get_balance"].assert_called_once_with(cn_base, KEY)
    assert json.loads(capsys.readouterr().out)["currency"] == "CNY"

    assert kimi_balance.main(["--no-write", "--json", "--currency", "EUR"]) == 0
    assert json.loads(capsys.readouterr().out)["currency"] == "EUR"


@pytest.mark.parametrize("bad_currency", ["usd", "US", "USDD", "123", "US$"])
def test_invalid_currency_refused(env: dict[str, Any], bad_currency: str) -> None:
    assert kimi_balance.main(["--no-write", "--currency", bad_currency]) == 2
    env["get_key"].assert_not_called()
    env["get_balance"].assert_not_called()


def test_negative_cash_balance_accepted(env: dict[str, Any], capsys: pytest.CaptureFixture[str]) -> None:
    env["get_balance"].return_value = (200, _ok_payload(available=1.5, cash=-3.5, voucher=5.0))
    assert kimi_balance.main(["--no-write", "--json"]) == 0
    record = json.loads(capsys.readouterr().out)
    assert record["available"] == 1.5
    assert record["cash"] == -3.5
    assert record["voucher"] == 5.0


@pytest.mark.parametrize(
    "status,raw",
    [
        (401, _ok_payload()),
        (500, b"internal error " + KEY.encode()),
        (200, b"not-json"),
        (200, _ok_payload(code=1)),
        (200, _ok_payload(code=False)),
        (200, _ok_payload(status=False)),
        (200, _ok_payload(status=1)),
        (200, b'{"code": 0, "status": true, "data": null}'),
        (
            200,
            b'{"code":0,"status":true,"data":{"available_balance":NaN,"cash_balance":1,"voucher_balance":0}}',
        ),
        (
            200,
            b'{"code":0,"status":true,"data":{"available_balance":Infinity,"cash_balance":1,"voucher_balance":0}}',
        ),
        (200, _ok_payload(available=True)),
        (200, _ok_payload(cash="1")),
        (200, _ok_payload(voucher=-0.01)),
        (
            200,
            b'{"code":0,"code":0,"status":true,"data":{"available_balance":1,"cash_balance":1,"voucher_balance":0}}',
        ),
    ],
)
def test_invalid_responses_fail_closed_and_preserve_cache(
    env: dict[str, Any], status: int, raw: bytes, capsys: pytest.CaptureFixture[str]
) -> None:
    cache = env["home"] / ".cache" / "safo" / "api-balance.json"
    cache.parent.mkdir(parents=True, mode=0o700)
    original = json.dumps({"accounts": [{"provider": "moonshot", "currency": "USD", "available": 9.0}]})
    cache.write_text(original, encoding="utf-8")
    cache.chmod(0o600)

    env["get_balance"].return_value = (status, raw)
    assert kimi_balance.main([]) == 2
    assert cache.read_text(encoding="utf-8") == original
    out = capsys.readouterr()
    assert out.out == ""
    assert KEY not in out.err


def test_preserves_other_providers_and_updates_moonshot(env: dict[str, Any]) -> None:
    cache = env["home"] / ".cache" / "safo" / "api-balance.json"
    cache.parent.mkdir(parents=True, mode=0o700)
    initial = {
        "accounts": [
            {"provider": "subq", "currency": "USD", "available": 12.5, "captured_at": 1700000000},
            {"provider": "moonshot", "currency": "USD", "available": 1.0, "captured_at": 1700000000},
        ]
    }
    cache.write_text(json.dumps(initial), encoding="utf-8")
    cache.chmod(0o600)

    assert kimi_balance.main([]) == 0
    doc = json.loads(cache.read_text(encoding="utf-8"))
    assert len(doc["accounts"]) == 2
    assert doc["accounts"][0] == initial["accounts"][0]
    assert doc["accounts"][1]["provider"] == "moonshot"
    assert doc["accounts"][1]["available"] == 24.999079
    assert stat.S_IMODE(cache.stat().st_mode) == 0o600


def test_refuses_symlink_target_and_parent(env: dict[str, Any]) -> None:
    target = env["home"] / "real.json"
    target.write_text("keep-me", encoding="utf-8")
    target.chmod(0o600)

    cache_dir = env["home"] / ".cache" / "safo"
    cache_dir.mkdir(parents=True, mode=0o700)
    link_file = cache_dir / "api-balance.json"
    link_file.symlink_to(target)
    assert kimi_balance.main(["--cache-path", str(link_file)]) == 2
    assert target.read_text(encoding="utf-8") == "keep-me"

    real_dir = env["home"] / "real-dir"
    real_dir.mkdir(mode=0o700)
    link_dir = env["home"] / "link-dir"
    link_dir.symlink_to(real_dir)
    assert kimi_balance.main(["--cache-path", str(link_dir / "api-balance.json")]) == 2
    assert not (real_dir / "api-balance.json").exists()


@pytest.mark.parametrize("dir_mode", [0o777, 0o755, 0o750])
def test_refuses_unsafe_parent_dir_and_existing_cache_mode(env: dict[str, Any], dir_mode: int) -> None:
    bad_dir = env["home"] / f"bad-dir-{dir_mode:o}"
    bad_dir.mkdir(mode=0o700)
    bad_dir.chmod(dir_mode)
    assert kimi_balance.main(["--cache-path", str(bad_dir / "api-balance.json")]) == 2
    assert not (bad_dir / "api-balance.json").exists()

    good_dir = env["home"] / f"good-dir-{dir_mode:o}"
    good_dir.mkdir(mode=0o700)
    loose_file = good_dir / "api-balance.json"
    loose_file.write_text('{"accounts":[]}', encoding="utf-8")
    loose_file.chmod(0o644)
    assert kimi_balance.main(["--cache-path", str(loose_file)]) == 2
    assert loose_file.read_text(encoding="utf-8") == '{"accounts":[]}'


def test_concurrent_writers_serialized_by_shared_lock(env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    cache_dir = env["home"] / ".cache" / "safo"
    cache_dir.mkdir(parents=True, mode=0o700)
    cache = cache_dir / "api-balance.json"
    lock_path = cache_dir / ".api-balance.json.lock"

    # Holding the shared lock blocks another writer until the lock is released, preserving the first writer's entry.
    lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(lock_fd, fcntl.LOCK_EX)
    try:
        cache.write_text(
            json.dumps({"accounts": [{"provider": "subq", "currency": "USD", "available": 10.0}]}),
            encoding="utf-8",
        )
        cache.chmod(0o600)

        results: list[int] = []

        def worker() -> None:
            results.append(kimi_balance.main(["--cache-path", str(cache)]))

        thread = threading.Thread(target=worker)
        thread.start()
        time.sleep(0.08)
        assert thread.is_alive()
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)

    thread.join(timeout=5.0)
    assert results == [0]
    doc = json.loads(cache.read_text(encoding="utf-8"))
    providers = [row["provider"] for row in doc["accounts"]]
    assert providers == ["subq", "moonshot"]

    # Bounded timeout fails closed when the lock stays held.
    monkeypatch.setattr(kimi_balance, "LOCK_TIMEOUT_SECONDS", 0.05)
    lock_fd2 = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(lock_fd2, fcntl.LOCK_EX)
    try:
        assert kimi_balance.main(["--cache-path", str(cache)]) == 2
    finally:
        fcntl.flock(lock_fd2, fcntl.LOCK_UN)
        os.close(lock_fd2)


def test_dir_fsync_failure_propagates(env: dict[str, Any]) -> None:
    cache = env["home"] / ".cache" / "safo" / "api-balance.json"
    real_fsync = os.fsync
    calls = 0

    def fail_second_fsync(fd: int) -> None:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("simulated dir fsync failure")
        real_fsync(fd)

    with patch.object(os, "fsync", side_effect=fail_second_fsync):
        assert kimi_balance.main(["--cache-path", str(cache)]) == 2
    assert calls == 2


def test_refuses_symlink_kimi_json(env: dict[str, Any]) -> None:
    cfg_dir = env["home"] / ".config" / "safo"
    cfg_dir.mkdir(parents=True, mode=0o700)
    outside = env["home"] / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    outside.chmod(0o600)
    (cfg_dir / "kimi.json").symlink_to(outside)
    assert kimi_balance.main(["--no-write"]) == 2
    env["get_key"].assert_not_called()


def test_transport_error_does_not_leak_key_or_touch_cache(
    env: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    cache = env["home"] / ".cache" / "safo" / "api-balance.json"
    cache.parent.mkdir(parents=True, mode=0o700)
    cache.write_text('{"accounts":[]}', encoding="utf-8")
    cache.chmod(0o600)

    env["get_balance"].side_effect = OSError(f"boom {KEY}")
    assert kimi_balance.main([]) == 2
    assert cache.read_text(encoding="utf-8") == '{"accounts":[]}'
    out = capsys.readouterr()
    assert out.out == ""
    assert KEY not in out.err


def test_safo_overflow_kimi_balance_subcommand(env: dict[str, Any], capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli.main(["overflow", "kimi-balance", "--no-write", "--json"])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["provider"] == "moonshot"


def test_deduplicates_moonshot_case_insensitively(env: dict[str, Any]) -> None:
    cache = env["home"] / ".cache" / "safo" / "api-balance.json"
    cache.parent.mkdir(parents=True, mode=0o700)
    initial = {
        "accounts": [
            {"provider": "subq", "currency": "USD", "available": 12.5, "captured_at": 1700000000},
            {"provider": "Moonshot", "currency": "USD", "available": 1.0, "captured_at": 1700000000},
            {"provider": "MOONSHOT", "currency": "USD", "available": 2.0, "captured_at": 1700000000},
        ]
    }
    cache.write_text(json.dumps(initial), encoding="utf-8")
    cache.chmod(0o600)

    assert kimi_balance.main([]) == 0
    doc = json.loads(cache.read_text(encoding="utf-8"))
    assert len(doc["accounts"]) == 2
    assert doc["accounts"][0]["provider"] == "subq"
    assert doc["accounts"][1]["provider"] == "moonshot"
    assert doc["accounts"][1]["available"] == 24.999079


def test_enforces_account_and_byte_caps(env: dict[str, Any]) -> None:
    cache = env["home"] / ".cache" / "safo" / "api-balance.json"
    cache.parent.mkdir(parents=True, mode=0o700)

    # 64 existing non-moonshot accounts + 1 new moonshot = 65 > MAX_ACCOUNTS (64)
    full_accounts = [{"provider": f"p{i}", "currency": "USD", "available": 1.0} for i in range(64)]
    original_full = json.dumps({"accounts": full_accounts})
    cache.write_text(original_full, encoding="utf-8")
    cache.chmod(0o600)
    assert kimi_balance.main([]) == 2
    assert cache.read_text(encoding="utf-8") == original_full

    # Existing cache over 64 KiB cap is refused without overwriting.
    oversized = json.dumps({"accounts": [{"provider": "big", "pad": "x" * 70_000}]})
    cache.write_text(oversized, encoding="utf-8")
    cache.chmod(0o600)
    assert kimi_balance.main([]) == 2
    assert cache.read_text(encoding="utf-8") == oversized

    # Existing cache under 64 KiB that would exceed 64 KiB after adding moonshot is refused.
    near_cap = json.dumps({"accounts": [{"provider": "near", "pad": "x" * (65_536 - 100)}]})
    cache.write_text(near_cap, encoding="utf-8")
    cache.chmod(0o600)
    assert kimi_balance.main([]) == 2
    assert cache.read_text(encoding="utf-8") == near_cap


def test_first_run_mkdir_race_handled_cleanly(env: dict[str, Any]) -> None:
    target = env["home"] / "race-cache" / "safo" / "api-balance.json"
    real_mkdir = os.mkdir

    def racing_mkdir(path: str, mode: int = 0o777, *, dir_fd: int | None = None) -> None:
        real_mkdir(path, mode, dir_fd=dir_fd)
        raise FileExistsError

    with patch.object(os, "mkdir", side_effect=racing_mkdir):
        assert kimi_balance.main(["--cache-path", str(target)]) == 0
    assert target.exists()
    assert stat.S_IMODE(target.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_tilde_expansion_on_cache_path(env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(env["home"]))
    assert kimi_balance.main(["--cache-path", "~/.cache/safo/custom-balance.json"]) == 0
    expected = env["home"] / ".cache" / "safo" / "custom-balance.json"
    assert expected.exists()
    assert stat.S_IMODE(expected.stat().st_mode) == 0o600
