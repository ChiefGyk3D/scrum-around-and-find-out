# SPDX-License-Identifier: Apache-2.0
"""Offline OpenRouter refresh and shared provider cache checks."""

import json
import stat
from pathlib import Path
from unittest.mock import Mock, call

import pytest

from safo import cli, kimi_balance, openrouter_balance, openrouter_config, openrouter_transport
from safo.approvalbroker import lease_preflight
from test_key_ux import mapped_system_owners as mapped_system_owners

KEY = "test-only-openrouter-credential"
CREDITS = b'{"data":{"total_credits":10,"total_usage":1.25}}'


@pytest.fixture
def probe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Mock:
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    monkeypatch.setattr(openrouter_balance, "account_home", lambda: tmp_path)
    monkeypatch.setattr(openrouter_transport, "get_key", Mock(return_value=KEY))
    get = Mock(return_value=(200, CREDITS))
    monkeypatch.setattr(openrouter_transport, "get", get)
    return get


def test_shared_cache(tmp_path: Path, probe: Mock, capsys: pytest.CaptureFixture[str]) -> None:
    assert openrouter_balance.main(["--json"]) == 0
    probe.assert_called_once_with("/credits", KEY)
    cache = tmp_path / ".cache" / "safo" / "api-balance.json"
    assert stat.S_IMODE(cache.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(cache.stat().st_mode) == 0o600
    record = json.loads(capsys.readouterr().out)
    assert record == {
        "provider": "openrouter",
        "currency": "USD",
        "available": 8.75,
        "cash": 8.75,
        "voucher": 0,
        "captured_at": record["captured_at"],
        "source": "credits",
        "selector_tag": openrouter_config.parse_config(None).selector_tag,
    }
    assert record["captured_at"] > 0
    cached = {
        "provider": f"openrouter-c-{record['selector_tag']}",
        "currency": "USD",
        "available": 8.75,
        "cash": 8.75,
        "voucher": 0,
        "captured_at": record["captured_at"],
    }
    assert json.loads(cache.read_bytes()) == {"accounts": [cached]}
    moon = kimi_balance.BalanceRecord("moonshot", "USD", 1, 1, 0, 123)
    kimi_balance.write_balance_cache(cache, moon)
    assert json.loads(cache.read_bytes()) == {"accounts": [cached, moon.to_dict()]}
    other = {**cached, "provider": "openrouter-other"}
    cache.write_text(json.dumps({"accounts": [cached, moon.to_dict(), other, {"provider": "OpenRouter"}]}))
    cfg = tmp_path / ".config" / "safo" / "openrouter.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text('{"doppler_secret":"CUSTOM"}')
    cfg.chmod(0o600)
    probe.side_effect = [(403, b""), (200, b'{"data":{"limit_remaining":8.75}}')]
    assert openrouter_balance.main([]) == 0
    rows = json.loads(cache.read_bytes())["accounts"]
    tag = openrouter_config.parse_config(cfg.read_bytes()).selector_tag
    assert len(rows) == 3 and rows[:2] == [moon.to_dict(), other]
    assert rows[2] == {**cached, "provider": f"openrouter-k-{tag}", "captured_at": rows[2]["captured_at"]}


@pytest.mark.parametrize(
    "first,raw,expected",
    [
        ((403, b""), b'{"data":{"limit_remaining":0}}', 0),
        ((403, b""), b'{"data":{"limit_remaining":-0.5}}', -0.5),
        ((401, b""), b'{"data":{"limit_remaining":3.2}}', 3.2),
        ((403, b""), b'{"data":{"limit":4,"usage":5,"limit_reset":null}}', -1),
        ((403, b""), b'{"data":{"limit_remaining":null,"limit":7,"usage":2,"limit_reset":null}}', 5),
        ((403, b""), b'{"data":{"limit_remaining":3,"limit":7,"usage":20,"limit_reset":"monthly"}}', 3),
    ],
)
def test_key_limit(
    tmp_path: Path,
    probe: Mock,
    capsys: pytest.CaptureFixture[str],
    first: tuple[int, bytes],
    raw: bytes,
    expected: float,
) -> None:
    probe.side_effect = [first, (200, raw)]
    assert cli.main(["overflow", "openrouter-balance", "--no-write", "--json"]) == 0
    assert probe.call_args_list == [call("/credits", KEY), call("/key", KEY)]
    record = json.loads(capsys.readouterr().out)
    assert record["source"] == "key" and record["available"] == expected
    assert record["selector_tag"] == openrouter_config.parse_config(None).selector_tag
    assert not (tmp_path / ".cache").exists()


@pytest.mark.parametrize(
    "replies",
    [
        [(200, b'{"data":{"total_credits":0.30,"total_usage":0.20}}')],
        [(403, b""), (200, b'{"data":{"limit":0.30,"usage":0.20,"limit_reset":null}}')],
    ],
)
def test_decimal_subtraction(tmp_path: Path, probe: Mock, replies: list[tuple[int, bytes]]) -> None:
    probe.side_effect = replies
    cache = tmp_path / "cache"
    assert openrouter_balance.main(["--cache-path", str(cache)]) == 0
    record = json.loads(cache.read_bytes())["accounts"][0]
    assert record["available"] == record["cash"] == 0.10
    item = lease_preflight.build_preflight_report(
        scopes=["openrouter-api-overflow"],
        ttl="1h",
        budget_usd="0.10",
        max_calls=1,
        config_dir=tmp_path,
        balance_cache_path=cache,
    ).scopes[0]
    assert item.projected_balance_usd == 0
    assert not any("will exhaust" in warning for warning in item.warnings)


@pytest.mark.parametrize(
    "replies",
    [
        [(200, b'{"data":{"total_credits":20000000000.000001,"total_usage":20000000000.0}}')],
        [(403, b""), (200, b'{"data":{"limit":20000000000.000001,"usage":20000000000.0,"limit_reset":null}}')],
    ],
)
def test_large_balance_preserves_microdollar_precision(
    probe: Mock, capsys: pytest.CaptureFixture[str], replies: list[tuple[int, bytes]]
) -> None:
    probe.side_effect = replies
    assert openrouter_balance.main(["--no-write", "--json"]) == 0
    record = json.loads(capsys.readouterr().out)
    assert record["available"] == 0.000001


@pytest.mark.parametrize("extra", [{}, {"limit_reset": "monthly"}, {"limit_reset": "daily", "limit_remaining": None}])
def test_key_requires_known_period(probe: Mock, capsys: pytest.CaptureFixture[str], extra: dict[str, object]) -> None:
    raw = json.dumps({"data": {"limit": 7, "usage": 2, **extra}}).encode()
    probe.side_effect = [(403, b""), (200, raw)]
    assert openrouter_balance.main(["--no-write"]) == 2
    assert "limit_reset" in capsys.readouterr().err


@pytest.mark.parametrize(
    "replies",
    [
        [(302, CREDITS)],
        [(404, CREDITS)],
        [(429, CREDITS)],
        [(503, KEY.encode())],
        [OSError(KEY)],
        [(200, b'{"data":{"total_credits":10}}')],
        [(200, b'{"data":{"total_usage":2}}')],
        [(200, b'{"data":{"total_credits":null,"total_usage":2}}')],
        [(200, b'{"data":{"total_credits":10,"total_usage":"2"}}')],
        [(200, b'{"data":')],
        [(200, b'{"data":{"total_credits":true,"total_usage":1}}')],
        [(200, b'{"data":{"total_credits":10,"total_usage":-1}}')],
        [(200, b'{"data":{"total_credits":10,"total_usage":1e999}}')],
        [(200, b'{"data":{},"data":{}}')],
        [(200, b'{"error":true,"data":{}}')],
        [(200, b"{}" + b" " * 65536)],
        [(403, b""), (403, KEY.encode())],
        [(403, b""), (200, b'{"data":{"limit_remaining":null,"limit":null,"usage":2}}')],
        [(403, b""), (200, b'{"data":{"limit_remaining":"1","limit":5,"usage":0,"limit_reset":null}}')],
        [(403, b""), (200, b'{"data":{"limit_remaining":true}}')],
        [(403, b""), (200, b'{"data":{"limit":4,"usage":NaN,"limit_reset":null}}')],
        [(403, b""), (200, b'{"data":{"limit":4,"usage":-1,"limit_reset":null}}')],
        [(403, b""), (200, b'{"data":{"limit":-1,"usage":0,"limit_reset":null}}')],
    ],
)
def test_failure_preserves_cache(
    tmp_path: Path, probe: Mock, capsys: pytest.CaptureFixture[str], replies: list[object]
) -> None:
    cache = tmp_path / "cache"
    original = b'{"accounts":[]}'
    cache.write_bytes(original)
    cache.chmod(0o600)
    probe.side_effect = replies
    assert openrouter_balance.main(["--cache-path", str(cache)]) == 2
    assert probe.call_count == len(replies)
    assert cache.read_bytes() == original
    out = capsys.readouterr()
    assert not out.out and out.err and KEY not in out.err


def test_config_and_xdg_cache(tmp_path: Path, probe: Mock, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = tmp_path / ".config" / "safo" / "openrouter.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text('{"doppler_project":"test","doppler_config":"dev_test","doppler_secret":"CUSTOM"}')
    cfg.chmod(0o644)
    assert openrouter_balance.main([]) == 2
    probe.assert_not_called()
    cfg.chmod(0o600)
    key = Mock(return_value=KEY)
    monkeypatch.setattr(openrouter_transport, "get_key", key)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "other"))
    assert openrouter_balance.main([]) == 0
    key.assert_called_once_with("test", "dev_test", "CUSTOM")
    cache = tmp_path / "other" / "safo" / "api-balance.json"
    tag = openrouter_config.parse_config(cfg.read_bytes()).selector_tag
    assert json.loads(cache.read_bytes())["accounts"][0]["provider"] == f"openrouter-c-{tag}"
    assert tag != openrouter_config.parse_config(None).selector_tag


def test_no_balance_diagnostic(probe: Mock, capsys: pytest.CaptureFixture[str]) -> None:
    probe.side_effect = [(403, b""), (200, b'{"data":{"limit_remaining":null,"limit":null}}')]
    assert openrouter_balance.main(["--no-write"]) == 2
    assert "no valid numeric account credits or remaining key allowance" in capsys.readouterr().err
