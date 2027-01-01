# SPDX-License-Identifier: Apache-2.0
"""Tests for provider-qualified usage readers, multi-pool balancing, and unified class markers (#1105)."""

from __future__ import annotations

import json
import os
from contextlib import ExitStack
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from safo import multipool, pace, poolguard
from safo.cyber_tier import CYBER_CLASSES, may_use_cyber_tier

RESETS = 1_800_000_000.0


def at(elapsed_pct: float) -> float:
    return RESETS - pace.WEEK_SECONDS + pace.WEEK_SECONDS * elapsed_pct / 100.0


def iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=UTC).isoformat().replace("+00:00", "Z")


def make_reading(
    pool: str,
    *,
    weekly_used: float,
    five_used: float = 20.0,
    elapsed_pct: float = 50.0,
    mode: str | None = None,
    reason: str = "ok",
    available: bool = True,
) -> multipool.PoolReading:
    now = at(elapsed_pct)
    weekly_pace = round(weekly_used / max(elapsed_pct, pace.ELAPSED_FLOOR_PCT), 9)
    any_full = weekly_used >= 100.0 or five_used >= 100.0
    computed_mode = pace._raw_mode(weekly_pace, weekly_used, elapsed_pct, any_full) if mode is None else mode
    provider = {
        "claude-code": "claude",
        "codex-general": "codex",
        "codex-cyber": "codex",
        "agy-gemini": "antigravity",
        "agy-sonnet-3p": "antigravity",
        "llm-local": "local",
        "kimi": "kimi",
    }[pool]
    return multipool.PoolReading(
        pool=pool,
        provider=provider,
        family=multipool.POOL_FAMILIES[pool],
        mode=computed_mode,
        reason=reason,
        five_hour=multipool.WindowUsage(five_used, now + 3600, multipool.FIVE_HOUR_SECONDS, now),
        weekly=multipool.WindowUsage(weekly_used, RESETS, pace.WEEK_SECONDS, now),
        weekly_pace=weekly_pace,
        weekly_elapsed=elapsed_pct,
        age=0.0,
        available=available and computed_mode not in ("unknown", "lockdown"),
    )


def write_claude_cache(
    path: Path,
    *,
    weekly_used: float,
    five_used: float = 20.0,
    now: float,
    captured_ago: float = 0.0,
    resets: float = RESETS,
) -> Path:
    doc = {
        "captured_at": now - captured_ago,
        "windows": [
            {"label": "wk", "used_percent": weekly_used, "resets_at": resets},
            {"label": "5h", "used_percent": five_used, "resets_at": now + 3600},
        ],
    }
    path.write_text(json.dumps(doc), encoding="utf-8")
    path.chmod(0o600)
    return path


def write_codex_rollout(
    codex_home: Path,
    *,
    five_used: float,
    weekly_used: float,
    now: float,
    captured_ago: float = 0.0,
    resets_wk: float = RESETS,
    resets_5h: float | None = None,
    name: str = "rollout-2026-12-16-001.jsonl",
    prefix_bytes: bytes = b"",
) -> Path:
    day_dir = codex_home / "sessions" / "2026" / "12" / "16"
    day_dir.mkdir(parents=True, exist_ok=True)
    record = {
        "timestamp": iso(now - captured_ago),
        "payload": {
            "rate_limits": {
                "primary": {
                    "window_minutes": 300,
                    "used_percent": five_used,
                    "resets_at": (now + 3600) if resets_5h is None else resets_5h,
                },
                "secondary": {
                    "window_minutes": 10080,
                    "used_percent": weekly_used,
                    "resets_at": resets_wk,
                },
            }
        },
    }
    path = day_dir / name
    path.write_bytes(prefix_bytes + json.dumps(record).encode("utf-8") + b"\n")
    path.chmod(0o600)
    return path


def agy_payload_bytes(
    *,
    gemini_5h_rem: float = 0.8,
    gemini_wk_rem: float = 0.7,
    third_5h_rem: float = 0.6,
    third_wk_rem: float = 0.5,
    now: float,
    captured_at: float | None = None,
    resets_wk: float = RESETS,
) -> bytes:
    doc: dict[str, Any] = {
        "status": "SUCCESS",
        "command": {
            "name": "usage",
            "data": {
                "groups": [
                    {
                        "buckets": [
                            {
                                "id": "gemini-5h",
                                "remaining_fraction": gemini_5h_rem,
                                "reset_time": iso(now + 3600),
                            },
                            {
                                "id": "gemini-weekly",
                                "remaining_fraction": gemini_wk_rem,
                                "reset_time": iso(resets_wk),
                            },
                        ]
                    },
                    {
                        "buckets": [
                            {
                                "id": "3p-5h",
                                "remaining_fraction": third_5h_rem,
                                "reset_time": iso(now + 3600),
                            },
                            {
                                "id": "3p-weekly",
                                "remaining_fraction": third_wk_rem,
                                "reset_time": iso(resets_wk),
                            },
                        ]
                    },
                ]
            },
        },
    }
    if captured_at is not None:
        doc["captured_at"] = captured_at
    return json.dumps(doc).encode("utf-8")


def test_only_fresh_windows_with_resets_use_history(tmp_path: Path) -> None:
    now = at(50)
    stale = now - pace.STALE_SECONDS - 1
    weekly = multipool.WindowUsage(6, RESETS, pace.WEEK_SECONDS, now)
    with patch("safo.multipool.highwater.clamp", return_value=100) as clamp:
        for five in (
            multipool.WindowUsage(6, now + 3600, multipool.FIVE_HOUR_SECONDS, stale),
            multipool.WindowUsage(6, None, multipool.FIVE_HOUR_SECONDS, now),
        ):
            reading = multipool.evaluate_pool_reading(
                "codex-general", "codex", weekly=weekly, five_hour=five, now=now, state_dir=tmp_path
            )
            assert reading.mode == "lockdown" and not reading.available
            clamp.assert_called_once_with(tmp_path, "codex-general", "weekly", 6, RESETS, now, captured_at=now)
            clamp.reset_mock()
        reading = multipool.evaluate_pool_reading(
            "codex-general",
            "codex",
            weekly=multipool.WindowUsage(6, RESETS, pace.WEEK_SECONDS, stale),
            five_hour=None,
            now=now,
            state_dir=tmp_path,
        )
        assert reading.reason == "stale"
        clamp.assert_not_called()


def test_claude_readers_share_weekly_and_five_hour_history() -> None:
    now = at(50)
    path = pace.default_cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    write_claude_cache(path, weekly_used=38, five_used=100, now=now)
    assert pace.read_decision(now=now).mode == "lockdown"
    write_claude_cache(path, weekly_used=6, five_used=3, now=now)
    usage = poolguard.read_pool_usage(poolguard.Config(), now, str(Path.home()))
    assert usage["claude-code"] == {"weekly": 38, "five_hour": 100, "resets_in_s": RESETS - now}
    reading = multipool.read_claude_usage(now=now)
    assert reading.weekly is not None and reading.weekly.used_percent == 38
    assert reading.mode == "lockdown"


def test_antigravity_epoch_reset() -> None:
    now = at(50)
    doc = json.loads(agy_payload_bytes(now=now, captured_at=now))
    bucket = doc["command"]["data"]["groups"][0]["buckets"][1]
    del bucket["reset_time"]
    bucket["resets_at"] = RESETS
    result = multipool.parse_antigravity_usage(json.dumps(doc).encode(), now)["agy-gemini"]
    assert result.weekly is not None and result.weekly.resets_at == RESETS


def test_usage_high_water_precedes_pool_decisions(tmp_path: Path) -> None:
    claude = tmp_path / "claude.json"
    codex = tmp_path / "codex"
    cyber = tmp_path / "cyber.json"
    agy = tmp_path / "agy.json"
    start = at(20)
    for delta, used, expected in [(0, 38, 38), (0, 6, 38), (-60, 6, 38), (60, 6, 38), (pace.WEEK_SECONDS, 2, 2)]:
        now = start + delta
        resets = RESETS + delta
        write_claude_cache(claude, weekly_used=used, five_used=used + 1, now=now, resets=resets)
        write_claude_cache(cyber, weekly_used=used, five_used=used + 1, now=now, resets=resets)
        write_codex_rollout(codex, weekly_used=used, five_used=used + 1, now=now, resets_wk=resets)
        agy.write_bytes(
            agy_payload_bytes(
                gemini_5h_rem=1 - (used + 1) / 100,
                gemini_wk_rem=1 - used / 100,
                now=now,
                captured_at=now,
                resets_wk=resets,
            )
        )
        agy.chmod(0o600)
        readings = multipool.collect_pool_readings(
            claude_cache=claude, codex_home=codex, codex_cyber_cache=cyber, agy_cache=agy, now=now
        )
        for pool in ("claude-code", "codex-general", "codex-cyber", "agy-gemini"):
            reading = readings[pool]
            assert reading.weekly is not None and reading.weekly.used_percent == expected
            assert reading.five_hour is not None and reading.five_hour.used_percent == expected + 1
            assert reading.weekly_pace == expected / 20
            assert reading.mode == pace._raw_mode(expected / 20, expected, 20, False)
        third = readings["agy-sonnet-3p"]
        assert third.weekly is not None and third.weekly.used_percent == 50


# -- Claude reader ----------------------------------------------------------------------------------------------------


def test_claude_reader_reads_5h_and_weekly(tmp_path: Path) -> None:
    now = at(50)
    cache = write_claude_cache(tmp_path / "claude-usage.json", weekly_used=35, five_used=40, now=now, captured_ago=30)
    reading = multipool.read_claude_usage(cache, now=now)
    assert (reading.pool, reading.provider, reading.family) == ("claude-code", "claude", "anthropic")
    assert (reading.mode, reading.reason, reading.available) == ("normal", "ok", True)
    assert reading.weekly is not None and reading.weekly.used_percent == 35.0
    assert reading.five_hour is not None and reading.five_hour.used_percent == 40.0
    assert reading.weekly_pace == pytest.approx(0.7)


def test_claude_reader_missing_never_fabricates_zero(tmp_path: Path) -> None:
    reading = multipool.read_claude_usage(tmp_path / "missing.json", now=at(50))
    assert (reading.mode, reading.reason, reading.available) == ("unknown", "no-cache", False)
    assert reading.weekly is None and reading.five_hour is None


def test_claude_reader_third_window_at_100_triggers_lockdown_even_with_5h_present() -> None:
    now = at(50)
    data = {
        "captured_at": now - 10,
        "windows": [
            {"label": "wk", "used_percent": 10, "resets_at": RESETS},
            {"label": "5h", "used_percent": 5, "resets_at": now + 3600},
            {"label": "sonnet", "used_percent": 100, "resets_at": now + 7200},
        ],
    }
    reading = multipool.parse_claude_usage(data, now)
    assert (reading.mode, reading.reason, reading.available) == ("lockdown", "ok", False)
    assert reading.weekly is not None and reading.weekly.used_percent == 10.0
    assert reading.five_hour is not None and reading.five_hour.used_percent == 5.0


# -- Codex rollout reader (#1105 Codex lead validation) ---------------------------------------------------------------


def test_codex_rollout_reader_computes_mode_and_decision(tmp_path: Path) -> None:
    now = at(50)
    codex_home = tmp_path / "codex"
    write_codex_rollout(codex_home, five_used=25, weekly_used=55, now=now, captured_ago=60)
    reading = multipool.read_codex_usage(codex_home, now=now)
    assert (reading.pool, reading.provider, reading.family) == ("codex-general", "codex", "openai")
    assert (reading.mode, reading.reason, reading.available) == ("lean", "ok", True)
    assert reading.five_hour is not None and reading.five_hour.used_percent == 25.0
    assert reading.weekly is not None and reading.weekly.used_percent == 55.0
    assert reading.weekly_pace == pytest.approx(1.1)

    decision = multipool.pool_reading_to_decision(reading)
    assert (decision.mode, decision.reason, decision.used, decision.age) == ("lean", "ok", 55.0, 60.0)


@pytest.mark.parametrize("source", ["document", "payload", "limits", "window"])
def test_codex_rollout_repeated_capture_cannot_lower_weekly_clamp(tmp_path: Path, source: str) -> None:
    codex_home = tmp_path / "codex"
    with ExitStack() as stack:
        fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
        stack.callback(os.close, fd)
        stack.enter_context(patch("safo.highwater._directory", return_value=fd))
        stack.enter_context(patch("safo.highwater._boot_id", return_value="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"))
        clock = stack.enter_context(patch("safo.highwater.time.monotonic"))
        for now in (999, 1000, 1450, 1900):
            clock.return_value = now
            rollout = write_codex_rollout(
                codex_home,
                five_used=15,
                weekly_used=80 if now == 999 else 1,
                now=now,
                resets_wk=1000 + pace.WEEK_SECONDS / 2,
                resets_5h=4600,
            )
            record = json.loads(rollout.read_bytes())
            limits = record["payload"]["rate_limits"]
            provider = {
                "document": record,
                "payload": record["payload"],
                "limits": limits,
                "window": limits["secondary"],
            }[source]
            provider["captured_at"] = 1000
            rollout.write_bytes(json.dumps(record).encode() + b"\n")
            reading = multipool.read_codex_usage(codex_home, now=now, env={"HOME": str(tmp_path)})
            assert reading.weekly is not None and reading.weekly.used_percent == 80
            assert reading.weekly.captured_at == 1000
        assert reading.age == 900


def test_codex_rollout_bounded_tail_read_never_exceeds_64kib_or_reads_prompt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = at(50)
    codex_home = tmp_path / "codex"
    sentinel_prompt = b'{"role":"user","content":"SECRET-PROMPT-SHOULD-NEVER-BE-READ"}\n'
    filler = b'{"event":"noop","pad":"' + (b"x" * 1000) + b'"}\n'
    prefix = sentinel_prompt + (filler * 90)  # > 90 KiB ahead of the rate_limits record
    write_codex_rollout(codex_home, five_used=15, weekly_used=30, now=now, prefix_bytes=prefix)

    bytes_read: list[int] = []
    real_pread = os.pread

    def spy_pread(fd: int, size: int, offset: int) -> bytes:
        chunk = real_pread(fd, size, offset)
        bytes_read.append(len(chunk))
        assert b"SECRET-PROMPT-SHOULD-NEVER-BE-READ" not in chunk
        return chunk

    monkeypatch.setattr(os, "pread", spy_pread)
    reading = multipool.read_codex_usage(codex_home, now=now)
    assert sum(bytes_read) <= multipool.CODEX_TAIL_BYTES
    assert (reading.mode, reading.reason, reading.available) == ("normal", "ok", True)
    assert reading.weekly is not None and reading.weekly.used_percent == 30.0
    assert reading.five_hour is not None and reading.five_hour.used_percent == 15.0


def test_codex_rollout_picks_newest_file_and_handles_stale_lower_bound(tmp_path: Path) -> None:
    now = at(50)
    codex_home = tmp_path / "codex"
    old = write_codex_rollout(
        codex_home, five_used=10, weekly_used=10, now=now, captured_ago=4000, name="rollout-old.jsonl"
    )
    new = write_codex_rollout(
        codex_home, five_used=30, weekly_used=70, now=now, captured_ago=3600, name="rollout-new.jsonl"
    )
    os.utime(old, (now - 5000, now - 5000))
    os.utime(new, (now - 10, now - 10))
    reading = multipool.read_codex_usage(codex_home, now=now)
    assert (reading.mode, reading.reason, reading.available) == ("hard", "stale-lower-bound", False)

    # Stale low reading stays unknown, never normal/0%.
    codex_home_low = tmp_path / "codex-low"
    write_codex_rollout(codex_home_low, five_used=5, weekly_used=10, now=now, captured_ago=3600)
    low = multipool.read_codex_usage(codex_home_low, now=now)
    assert (low.mode, low.reason, low.available) == ("unknown", "stale", False)


def test_codex_rollout_missing_record_timestamp_rejected_despite_fresh_mtime(tmp_path: Path) -> None:
    now = at(50)
    codex_home = tmp_path / "codex-notime"
    day_dir = codex_home / "sessions" / "2026" / "12" / "16"
    day_dir.mkdir(parents=True, exist_ok=True)
    record = {
        "payload": {
            "rate_limits": {
                "primary": {"window_minutes": 300, "used_percent": 10, "resets_at": now + 3600},
                "secondary": {"window_minutes": 10080, "used_percent": 15, "resets_at": RESETS},
            }
        }
    }
    rollout = day_dir / "rollout-notime.jsonl"
    rollout.write_bytes(json.dumps(record).encode() + b"\n")
    rollout.chmod(0o600)
    os.utime(rollout, (now, now))
    reading = multipool.read_codex_usage(codex_home, now=now)
    assert (reading.mode, reading.available) == ("unknown", False)


def test_codex_dedicated_prompt_free_cache_avoids_rollout_files(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    now = at(50)
    codex_cache = tmp_path / "codex-usage.json"
    doc = {
        "captured_at": now - 15,
        "windows": [
            {"label": "wk", "used_percent": 25, "resets_at": RESETS},
            {"label": "5h", "used_percent": 12, "resets_at": now + 3600},
        ],
    }
    codex_cache.write_text(json.dumps(doc), encoding="utf-8")
    # Non-0600 dedicated cache is refused.
    codex_cache.chmod(0o644)
    refused = multipool.read_codex_usage(tmp_path / "nonexistent-home", codex_cache=codex_cache, now=now)
    assert (refused.mode, refused.reason, refused.available) == ("unknown", "untrusted-path", False)

    # Strict 0600 dedicated cache succeeds without touching codex_home at all.
    codex_cache.chmod(0o600)
    reading = multipool.read_codex_usage(tmp_path / "nonexistent-home", codex_cache=codex_cache, now=now)
    assert (reading.pool, reading.provider, reading.mode, reading.reason, reading.available) == (
        "codex-general",
        "codex",
        "normal",
        "ok",
        True,
    )
    assert reading.weekly is not None and reading.weekly.used_percent == 25.0
    assert reading.five_hour is not None and reading.five_hour.used_percent == 12.0

    # CLI --codex-cache works end-to-end.
    assert (
        pace.run(
            [
                "--client",
                "codex",
                "--codex-home",
                str(tmp_path / "nonexistent-home"),
                "--codex-cache",
                str(codex_cache),
                "--json",
            ],
            now=now,
        )
        == 0
    )
    cli_out = json.loads(capsys.readouterr().out)
    assert (cli_out["pool"], cli_out["mode"], cli_out["reason"]) == ("codex-general", "normal", "ok")


# -- Antigravity dual-bucket reader -----------------------------------------------------------------------------------


def test_antigravity_dual_bucket_pure_parser_produces_two_independent_pools() -> None:
    now = at(50)
    raw = agy_payload_bytes(
        gemini_5h_rem=0.9,  # 10% used
        gemini_wk_rem=0.8,  # 20% used -> 0.4x -> normal
        third_5h_rem=0.1,  # 90% used (5h hot)
        third_wk_rem=0.1,  # 90% used -> hard
        now=now,
        captured_at=now - 120,
    )
    pools = multipool.parse_antigravity_usage(raw, now)
    assert set(pools) == {"agy-gemini", "agy-sonnet-3p"}

    gem = pools["agy-gemini"]
    assert (gem.pool, gem.provider, gem.family, gem.mode, gem.reason, gem.available) == (
        "agy-gemini",
        "antigravity",
        "google",
        "normal",
        "ok",
        True,
    )
    assert gem.five_hour is not None and gem.five_hour.used_percent == 10.0
    assert gem.weekly is not None and gem.weekly.used_percent == 20.0
    assert gem.weekly_pace == pytest.approx(0.4)

    sonnet = pools["agy-sonnet-3p"]
    assert (sonnet.pool, sonnet.provider, sonnet.family, sonnet.mode, sonnet.reason, sonnet.available) == (
        "agy-sonnet-3p",
        "antigravity",
        "anthropic",
        "hard",
        "ok",
        True,
    )
    assert sonnet.five_hour is not None and sonnet.five_hour.used_percent == 90.0
    assert sonnet.weekly is not None and sonnet.weekly.used_percent == 90.0


@pytest.mark.parametrize("field", ["captured_at", "as_of"])
def test_antigravity_repeated_bucket_cannot_lower_weekly_clamp(tmp_path: Path, field: str) -> None:
    now = at(50)
    doc = json.loads(agy_payload_bytes(now=now))
    weekly = doc["command"]["data"]["groups"][0]["buckets"][1]
    with ExitStack() as stack:
        fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
        stack.callback(os.close, fd)
        stack.enter_context(patch("safo.highwater._directory", return_value=fd))
        stack.enter_context(patch("safo.highwater._boot_id", return_value="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"))
        clock = stack.enter_context(patch("safo.highwater.time.monotonic"))
        for offset in (-1, 0, 450, 900):
            clock.return_value = 1000 + offset
            doc[field] = now + offset
            weekly["captured_at"] = now + min(offset, 0)
            weekly["remaining_fraction"] = 0.1 if offset < 0 else 0.9
            pools = multipool.parse_antigravity_usage(json.dumps(doc).encode(), now + offset, state_dir=tmp_path)
            reading = pools["agy-gemini"]
            assert reading.weekly is not None and reading.weekly.used_percent == 90
    assert reading.age == 900
    assert reading.five_hour is not None and not reading.five_hour.inferred_time


def test_antigravity_invalid_bucket_capture_does_not_inherit_document_time() -> None:
    now = at(50)
    doc = json.loads(agy_payload_bytes(now=now, captured_at=now))
    doc["command"]["data"]["groups"][0]["buckets"][1]["captured_at"] = False
    pools = multipool.parse_antigravity_usage(json.dumps(doc).encode(), now)
    assert pools["agy-gemini"].reason == "bad-schema"
    assert pools["agy-sonnet-3p"].reason == "ok"


def test_antigravity_strict_0600_cache_file(tmp_path: Path) -> None:
    now = at(50)
    cache = tmp_path / "antigravity-usage.json"
    cache.write_bytes(agy_payload_bytes(now=now, captured_at=now - 10))
    cache.chmod(0o644)
    refused = multipool.read_antigravity_usage(cache, now=now)
    assert all(r.mode == "unknown" and r.reason == "untrusted-path" for r in refused.values())

    cache.chmod(0o660)
    refused_group = multipool.read_antigravity_usage(cache, now=now)
    assert all(r.mode == "unknown" and r.reason == "untrusted-path" for r in refused_group.values())

    cache.chmod(0o600)
    accepted = multipool.read_antigravity_usage(cache, now=now)
    assert accepted["agy-gemini"].mode == "normal"
    assert accepted["agy-sonnet-3p"].mode == "lean"


def test_antigravity_stale_lower_bound_vs_stale_unknown() -> None:
    now = at(50)
    raw = agy_payload_bytes(
        gemini_5h_rem=0.8,
        gemini_wk_rem=0.8,  # 20% -> stale low -> unknown
        third_5h_rem=0.3,
        third_wk_rem=0.25,  # 75% -> 1.5x -> stale-lower-bound hard
        now=now,
        captured_at=now - 4000,
    )
    pools = multipool.parse_antigravity_usage(raw, now)
    assert (pools["agy-gemini"].mode, pools["agy-gemini"].reason) == ("unknown", "stale")
    assert (pools["agy-sonnet-3p"].mode, pools["agy-sonnet-3p"].reason) == ("hard", "stale-lower-bound")


# -- Hostile input tests ----------------------------------------------------------------------------------------------


def test_hostile_symlinks_rejected_across_all_readers(tmp_path: Path) -> None:
    now = at(50)
    # Claude symlink
    real_claude = write_claude_cache(tmp_path / "real-claude.json", weekly_used=10, now=now)
    link_claude = tmp_path / "link-claude.json"
    link_claude.symlink_to(real_claude)
    assert multipool.read_claude_usage(link_claude, now=now).reason == "untrusted-path"

    # Antigravity symlink
    real_agy = tmp_path / "real-agy.json"
    real_agy.write_bytes(agy_payload_bytes(now=now, captured_at=now))
    real_agy.chmod(0o600)
    link_agy = tmp_path / "link-agy.json"
    link_agy.symlink_to(real_agy)
    agy_res = multipool.read_antigravity_usage(link_agy, now=now)
    assert all(r.mode == "unknown" and r.reason == "untrusted-path" for r in agy_res.values())

    # Codex symlinked sessions dir
    real_sessions = tmp_path / "real-codex"
    write_codex_rollout(real_sessions, five_used=10, weekly_used=10, now=now)
    linked_home = tmp_path / "linked-codex"
    linked_home.mkdir()
    (linked_home / "sessions").symlink_to(real_sessions / "sessions")
    assert multipool.read_codex_usage(linked_home, now=now).reason == "untrusted-path"

    # Codex symlinked rollout file
    symlink_file_home = tmp_path / "symlink-file-codex"
    day = symlink_file_home / "sessions" / "2026" / "12" / "16"
    day.mkdir(parents=True)
    target_rollout = next((real_sessions / "sessions").rglob("rollout-*.jsonl"))
    (day / "rollout-link.jsonl").symlink_to(target_rollout)
    assert multipool.read_codex_usage(symlink_file_home, now=now).reason == "untrusted-path"
    assert multipool.read_codex_rollout_file(day / "rollout-link.jsonl", now=now).reason == "untrusted-path"


def test_hostile_fifos_rejected_without_hanging(tmp_path: Path) -> None:
    now = at(50)
    fifo_claude = tmp_path / "claude.fifo"
    os.mkfifo(fifo_claude, 0o600)
    assert multipool.read_claude_usage(fifo_claude, now=now).reason == "untrusted-path"

    fifo_agy = tmp_path / "agy.fifo"
    os.mkfifo(fifo_agy, 0o600)
    agy_res = multipool.read_antigravity_usage(fifo_agy, now=now)
    assert all(r.mode == "unknown" and r.reason == "untrusted-path" for r in agy_res.values())

    codex_home = tmp_path / "codex-fifo"
    day = codex_home / "sessions" / "2026" / "12" / "16"
    day.mkdir(parents=True)
    fifo_rollout = day / "rollout-fifo.jsonl"
    os.mkfifo(fifo_rollout, 0o600)
    assert multipool.read_codex_usage(codex_home, now=now).reason == "untrusted-path"
    assert multipool.read_codex_rollout_file(fifo_rollout, now=now).reason == "untrusted-path"


def test_hostile_oversize_caches_rejected(tmp_path: Path) -> None:
    now = at(50)
    big_agy = tmp_path / "big-agy.json"
    big_agy.write_bytes(b" " * (multipool.AGY_MAX_BYTES + 1))
    big_agy.chmod(0o600)
    agy_res = multipool.read_antigravity_usage(big_agy, now=now)
    assert all(r.mode == "unknown" and r.reason == "too-large" for r in agy_res.values())

    # Pure parser oversize rejection
    pure_big = multipool.parse_antigravity_usage(b" " * (multipool.AGY_MAX_BYTES + 1), now)
    assert all(r.mode == "unknown" and r.reason == "too-large" for r in pure_big.values())

    # Oversize single line in Codex rollout (> 64 KiB) is dropped
    codex_home = tmp_path / "codex-oversize-line"
    day = codex_home / "sessions" / "2026" / "12" / "16"
    day.mkdir(parents=True)
    huge_line = b'{"payload":{"rate_limits":{},"pad":"' + (b"a" * (multipool.CODEX_TAIL_BYTES + 100)) + b'"}}\n'
    rollout = day / "rollout-huge.jsonl"
    rollout.write_bytes(huge_line)
    rollout.chmod(0o600)
    assert multipool.read_codex_usage(codex_home, now=now).mode == "unknown"


@pytest.mark.parametrize("bad_num", ["NaN", "Infinity", "-Infinity"])
def test_hostile_nan_and_inf_rejected(tmp_path: Path, bad_num: str) -> None:
    now = at(50)
    # Antigravity
    bad_agy = (
        '{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[{"buckets":['
        f'{{"id":"gemini-weekly","remaining_fraction":{bad_num},"reset_time":"{iso(RESETS)}"}}'
        "]}]}}}"
    ).encode()
    agy_res = multipool.parse_antigravity_usage(bad_agy, now)
    assert all(r.mode == "unknown" and r.reason == "unreadable" for r in agy_res.values())

    # Codex
    bad_codex = (
        f'{{"timestamp":"{iso(now)}","payload":{{"rate_limits":{{"secondary":'
        f'{{"window_minutes":10080,"used_percent":{bad_num},"resets_at":{RESETS}}}}}}}}}\n'
    ).encode()
    assert multipool.parse_codex_rollout_tail(bad_codex, now, partial_first=False) is None

    # Claude cache
    claude_path = tmp_path / f"claude-{bad_num}.json"
    claude_path.write_text(
        f'{{"captured_at":{now},"windows":[{{"label":"wk","used_percent":{bad_num},"resets_at":{RESETS}}}]}}',
        encoding="utf-8",
    )
    claude_path.chmod(0o600)
    assert multipool.read_claude_usage(claude_path, now=now).mode == "unknown"


def test_hostile_duplicate_json_keys_rejected(tmp_path: Path) -> None:
    now = at(50)
    dup_agy = (
        '{"status":"SUCCESS","status":"SUCCESS","command":{"name":"usage","data":{"groups":[{"buckets":['
        f'{{"id":"gemini-weekly","remaining_fraction":0.5,"reset_time":"{iso(RESETS)}"}}'
        "]}]}}}"
    ).encode()
    agy_res = multipool.parse_antigravity_usage(dup_agy, now)
    assert all(r.mode == "unknown" and r.reason == "unreadable" for r in agy_res.values())

    dup_codex = (
        f'{{"timestamp":"{iso(now)}","payload":{{"rate_limits":{{"secondary":'
        f'{{"window_minutes":10080,"used_percent":10,"used_percent":99,"resets_at":{RESETS}}}}}}}}}\n'
    ).encode()
    assert multipool.parse_codex_rollout_tail(dup_codex, now, partial_first=False) is None

    dup_claude = tmp_path / "dup-claude.json"
    dup_claude.write_text(
        f'{{"captured_at":{now},"windows":[{{"label":"wk","used_percent":10,"used_percent":90,"resets_at":{RESETS}}}]}}',
        encoding="utf-8",
    )
    dup_claude.chmod(0o600)
    assert multipool.read_claude_usage(dup_claude, now=now).reason == "unreadable"


# -- Multi-pool balancer select_pool ----------------------------------------------------------------------------------


def test_pool_families_and_network_capabilities() -> None:
    assert multipool.POOL_FAMILIES == {
        "llm-local": "local",
        "agy-gemini": "google",
        "agy-sonnet-3p": "anthropic",
        "codex-general": "openai",
        "claude-code": "anthropic",
        "kimi": "moonshot",
        "codex-cyber": "openai",
    }
    assert multipool.POOL_SPECS["codex-general"].allows_network is False
    assert multipool.POOL_SPECS["llm-local"].allows_network is False
    assert multipool.POOL_SPECS["codex-cyber"].allows_network is False
    assert multipool.POOL_SPECS["kimi"].allows_network is False
    assert multipool.POOL_SPECS["agy-gemini"].allows_network is True
    assert multipool.POOL_SPECS["agy-sonnet-3p"].allows_network is True
    assert multipool.POOL_SPECS["claude-code"].allows_network is True


def test_text_local_prefers_llm_local_when_available() -> None:
    readings = {
        "llm-local": multipool.PoolReading("llm-local", "local", "local", "normal", "ok", available=True),
        "codex-general": make_reading("codex-general", weekly_used=5, five_used=5),
    }
    decision = multipool.select_pool("text-local", readings, data_class="public")
    assert (decision.pool, decision.family, decision.reason) == ("llm-local", "local", "local-preferred")


@pytest.mark.parametrize("task", ["public-copy", "design-judgment", "mechanical", "text-local"])
@pytest.mark.parametrize("classification", ["private", "sensitive"])
def test_sensitive_data_precedes_cloud_preferences(task: str, classification: str) -> None:
    readings = {"codex-general": make_reading("codex-general", weekly_used=5, five_used=5)}
    decision = multipool.select_pool(task, readings, data_class=classification, local_available=True)
    assert decision.pool == "llm-local" and decision.candidates == ("llm-local",)
    unavailable = multipool.select_pool(task, readings, data_class=classification)
    assert unavailable.pool is None and not unavailable.candidates


def test_private_default_cannot_fall_through_to_a_network_or_review_pool() -> None:
    readings = {"claude-code": make_reading("claude-code", weekly_used=5, five_used=5)}
    for task in ("web-read", "second-review", "security-review", "implementer-specified"):
        decision = multipool.select_pool(task, readings, author_family="openai", local_available=True)
        assert decision.pool is None and decision.reason == "local-only-unsupported"


def test_implementer_network_never_routes_to_no_network_pool() -> None:
    readings = {
        "codex-general": make_reading("codex-general", weekly_used=2, five_used=2),
        "llm-local": multipool.PoolReading("llm-local", "local", "local", "normal", "ok", available=True),
        "kimi": make_reading("kimi", weekly_used=1, five_used=1),
        "agy-gemini": make_reading("agy-gemini", weekly_used=35, five_used=20),
        "agy-sonnet-3p": make_reading("agy-sonnet-3p", weekly_used=50, five_used=30),
        "claude-code": make_reading("claude-code", weekly_used=60, five_used=25),
    }
    for net_cls in ("implementer-network", "live-host"):
        decision = multipool.select_pool(net_cls, readings, data_class="public", allow_kimi=True)
        assert decision.pool == "agy-gemini"
        assert multipool.POOL_SPECS[decision.pool].allows_network is True
        skipped = dict(decision.skipped)
        assert skipped["codex-general"] == "no-network"
        assert skipped["kimi"] == "no-network"

    # When ONLY no-network pools exist, fail closed instead of routing to a no-network worker.
    no_net_only = {
        "codex-general": make_reading("codex-general", weekly_used=1, five_used=1),
        "llm-local": multipool.PoolReading("llm-local", "local", "local", "normal", "ok", available=True),
        "kimi": make_reading("kimi", weekly_used=1, five_used=1),
    }
    refused = multipool.select_pool("implementer-network", no_net_only, data_class="public", allow_kimi=True)
    assert (refused.pool, refused.mode, refused.reason) == (None, "unknown", "no-eligible-pool")


def test_balancer_checks_5h_headroom_first_then_lowest_weekly_pace() -> None:
    # codex-general has lowest weekly pace (0.2x) but 5h is hot (90% >= 85%): skip it for cooler agy-gemini.
    readings = {
        "codex-general": make_reading("codex-general", weekly_used=10, five_used=90),
        "agy-gemini": make_reading("agy-gemini", weekly_used=25, five_used=30),
        "agy-sonnet-3p": make_reading("agy-sonnet-3p", weekly_used=40, five_used=10),
        "claude-code": make_reading("claude-code", weekly_used=60, five_used=20),
    }
    decision = multipool.select_pool("implementer-specified", readings, data_class="public")
    assert (decision.pool, decision.family, decision.reason) == ("agy-gemini", "google", "balanced")
    assert dict(decision.skipped)["codex-general"] == "five-hour-hot"

    # When codex-general 5h is cool, its lower weekly pace wins cleanly.
    readings["codex-general"] = make_reading("codex-general", weekly_used=10, five_used=20)
    decision_cool = multipool.select_pool("implementer-specified", readings, data_class="public")
    assert (decision_cool.pool, decision_cool.family) == ("codex-general", "openai")

    # When agy-gemini is in 5h lockdown, agy-sonnet-3p handles Antigravity spillover independently.
    readings["codex-general"] = make_reading("codex-general", weekly_used=80, five_used=95)
    readings["agy-gemini"] = make_reading("agy-gemini", weekly_used=15, five_used=100)
    decision_spill = multipool.select_pool("implementer-specified", readings, data_class="public")
    # At the weekly stop (40%) 3P is excluded even under Gemini pressure.
    assert decision_spill.pool == "codex-general"
    assert "weekly" in dict(decision_spill.skipped)["agy-sonnet-3p"]
    readings["agy-sonnet-3p"] = make_reading("agy-sonnet-3p", weekly_used=39, five_used=10)
    decision_spill = multipool.select_pool("implementer-specified", readings, data_class="public")
    assert decision_spill.pool == "agy-sonnet-3p"
    assert dict(decision_spill.skipped)["agy-gemini"] == "lockdown"


def test_confirmed_cool_5h_beats_unknown_5h_which_beats_hot_5h() -> None:
    now = at(50)
    # Pool A has very low weekly (5%) but missing/expired 5h (five_hour=None): must NOT be treated as 0% cool.
    unknown_5h = multipool.evaluate_pool_reading(
        "codex-general",
        "codex",
        five_hour=multipool.WindowUsage(10.0, now - 60, multipool.FIVE_HOUR_SECONDS, now - 10),
        weekly=multipool.WindowUsage(5.0, RESETS, pace.WEEK_SECONDS, now - 10),
        now=now,
        captured_at=now - 10,
    )
    assert unknown_5h.five_hour is None and unknown_5h.available is True

    confirmed_cool = make_reading("agy-gemini", weekly_used=30, five_used=20)
    hot_5h = make_reading("agy-sonnet-3p", weekly_used=10, five_used=90)

    # Tier 0 (confirmed cool 5h) beats Tier 1 (unknown 5h) and Tier 2 (hot 5h).
    d_cool = multipool.select_pool(
        "implementer-specified",
        {"codex-general": unknown_5h, "agy-gemini": confirmed_cool, "agy-sonnet-3p": hot_5h},
        data_class="public",
    )
    assert d_cool.pool == "agy-gemini"
    assert dict(d_cool.skipped)["codex-general"] == "five-hour-unknown"
    assert dict(d_cool.skipped)["agy-sonnet-3p"] == "five-hour-hot"

    # When no Tier 0 pool exists, Tier 1 (unknown 5h) beats Tier 2 (hot 5h).
    d_unknown = multipool.select_pool(
        "implementer-specified",
        {"codex-general": unknown_5h, "agy-sonnet-3p": hot_5h},
        data_class="public",
    )
    assert d_unknown.pool == "codex-general"
    assert dict(d_unknown.skipped)["agy-sonnet-3p"] == "five-hour-hot"


def test_security_review_pinned_to_codex_cyber_except_openai_author() -> None:
    readings = {
        "codex-cyber": make_reading("codex-cyber", weekly_used=10, five_used=10),
        "codex-general": make_reading("codex-general", weekly_used=5, five_used=5),
        "agy-gemini": make_reading("agy-gemini", weekly_used=30, five_used=20),
        "agy-sonnet-3p": make_reading("agy-sonnet-3p", weekly_used=20, five_used=15),
        "claude-code": make_reading("claude-code", weekly_used=50, five_used=10),
    }
    for author in ("anthropic", "google", "local", "moonshot"):
        decision = multipool.select_pool("security-review", readings, author_family=author, data_class="public")
        assert (decision.pool, decision.family, decision.reason) == ("codex-cyber", "openai", "cyber-tier-pinned")

    # OpenAI author triggers cross-family adversarial independence: refuse codex-cyber & codex-general!
    cross = multipool.select_pool("security-review", readings, author_family="openai", data_class="public")
    assert (cross.pool, cross.family, cross.reason) == (None, None, "no-independent-cyber-reviewer")
    skipped = dict(cross.skipped)
    assert skipped["codex-cyber"] == "same-author-family"
    assert skipped["codex-general"] == "same-author-family"

    # Fail closed with unknown/no-independent-reviewer when no non-OpenAI pool is available.
    openai_only = {
        "codex-general": make_reading("codex-general", weekly_used=5, five_used=5),
        "codex-cyber": make_reading("codex-cyber", weekly_used=5, five_used=5),
        "llm-local": multipool.PoolReading("llm-local", "local", "local", "normal", "ok", available=True),
        "kimi": make_reading("kimi", weekly_used=1, five_used=1),
    }
    closed = multipool.select_pool(
        "security-review", openai_only, author_family="openai", data_class="public", allow_kimi=True
    )
    assert (closed.pool, closed.mode, closed.reason) == (None, "unknown", "no-independent-cyber-reviewer")


def test_security_review_fails_closed_when_codex_cyber_missing_stale_or_lockdown() -> None:
    now = at(50)
    other_pools = {
        "codex-general": make_reading("codex-general", weekly_used=5, five_used=5),
        "agy-gemini": make_reading("agy-gemini", weekly_used=10, five_used=10),
        "claude-code": make_reading("claude-code", weekly_used=10, five_used=10),
    }

    # Missing codex-cyber fails closed; never downgrades non-OpenAI security-review to another pool.
    missing = multipool.select_pool("security-review", other_pools, author_family="anthropic", data_class="public")
    assert (missing.pool, missing.mode, missing.reason) == (None, "unknown", "cyber-pool-unavailable")

    # Stale-lower-bound codex-cyber fails closed.
    stale_cyber = multipool.evaluate_pool_reading(
        "codex-cyber",
        "codex",
        five_hour=multipool.WindowUsage(20.0, now + 3600, multipool.FIVE_HOUR_SECONDS, now - 4000),
        weekly=multipool.WindowUsage(70.0, RESETS, pace.WEEK_SECONDS, now - 4000),
        now=now,
        captured_at=now - 4000,
    )
    assert (stale_cyber.mode, stale_cyber.reason, stale_cyber.available) == ("hard", "stale-lower-bound", False)
    stale_res = multipool.select_pool(
        "security-review", {**other_pools, "codex-cyber": stale_cyber}, author_family="google", data_class="public"
    )
    assert (stale_res.pool, stale_res.mode, stale_res.reason) == (None, "unknown", "cyber-pool-unavailable")

    # Locked-down codex-cyber fails closed with cyber-pool-lockdown.
    locked_cyber = make_reading("codex-cyber", weekly_used=10, five_used=100)
    locked_res = multipool.select_pool(
        "security-review", {**other_pools, "codex-cyber": locked_cyber}, author_family="anthropic", data_class="public"
    )
    assert (locked_res.pool, locked_res.mode, locked_res.reason) == (None, "unknown", "cyber-pool-lockdown")


@pytest.mark.parametrize("review_class", ["security-review", "adversarial-review", "second-review"])
@pytest.mark.parametrize("bad_author", [None, "", "   ", "unknown-vendor", "OpenAI-invalid"])
def test_review_classes_require_valid_author_family(review_class: str, bad_author: str | None) -> None:
    readings = {
        "codex-cyber": make_reading("codex-cyber", weekly_used=10, five_used=10),
        "codex-general": make_reading("codex-general", weekly_used=10, five_used=10),
        "agy-gemini": make_reading("agy-gemini", weekly_used=10, five_used=10),
        "claude-code": make_reading("claude-code", weekly_used=10, five_used=10),
    }
    decision = multipool.select_pool(review_class, readings, author_family=bad_author)
    assert (decision.pool, decision.mode, decision.reason) == (None, "unknown", "author-family-required")


def test_stale_lower_bound_pool_is_skipped_by_select_pool() -> None:
    now = at(50)
    stale_codex = multipool.evaluate_pool_reading(
        "codex-general",
        "codex",
        five_hour=multipool.WindowUsage(10.0, now + 3600, multipool.FIVE_HOUR_SECONDS, now - 4000),
        weekly=multipool.WindowUsage(46.0, RESETS, pace.WEEK_SECONDS, now - 4000),
        now=now,
        captured_at=now - 4000,
    )
    assert (stale_codex.mode, stale_codex.reason, stale_codex.available) == ("shift", "stale-lower-bound", False)

    readings = {
        "codex-general": stale_codex,
        "agy-gemini": make_reading("agy-gemini", weekly_used=60, five_used=20),
    }
    decision = multipool.select_pool("implementer-specified", readings, data_class="public")
    assert decision.pool == "agy-gemini"
    assert dict(decision.skipped)["codex-general"] == "stale-lower-bound"

    # When ONLY a stale-lower-bound pool exists, fail closed.
    only_stale = multipool.select_pool("implementer-specified", {"codex-general": stale_codex}, data_class="public")
    assert (only_stale.pool, only_stale.mode, only_stale.reason) == (None, "unknown", "no-eligible-pool")


def test_second_review_enforces_cross_family_independence() -> None:
    readings = {
        "claude-code": make_reading("claude-code", weekly_used=10, five_used=10),
        "agy-sonnet-3p": make_reading("agy-sonnet-3p", weekly_used=15, five_used=10),
        "agy-gemini": make_reading("agy-gemini", weekly_used=40, five_used=10),
        "codex-general": make_reading("codex-general", weekly_used=30, five_used=10),
    }
    for_anthropic = multipool.select_pool("second-review", readings, author_family="anthropic", data_class="public")
    assert for_anthropic.pool == "codex-general"
    assert "claude-code" not in for_anthropic.candidates
    assert dict(for_anthropic.skipped)["agy-sonnet-3p"] == "same-author-family"

    for_openai = multipool.select_pool("second-review", readings, author_family="openai", data_class="public")
    assert for_openai.pool == "agy-sonnet-3p"
    assert dict(for_openai.skipped)["codex-general"] == "same-author-family"


def test_kimi_refused_unless_public_and_explicitly_enabled() -> None:
    readings = {
        "kimi": make_reading("kimi", weekly_used=1, five_used=1),
        "agy-gemini": make_reading("agy-gemini", weekly_used=60, five_used=20),
    }
    # Default disabled, even on public data
    d1 = multipool.select_pool("public-copy", readings, data_class="public")
    assert d1.pool == "agy-gemini"
    assert dict(d1.skipped)["kimi"] == "disabled"

    # Non-sensitive internal work can use approved cloud pools, excluding Kimi.
    d2 = multipool.select_pool("implementer-specified", readings, data_class="internal", allow_kimi=True)
    assert d2.pool == "agy-gemini"
    assert dict(d2.skipped)["kimi"] == "public-data-only"
    # Private data stays local-only and refuses cloud pools including Kimi.
    d2_priv = multipool.select_pool("implementer-specified", readings, data_class="private", allow_kimi=True)
    assert (d2_priv.pool, d2_priv.reason) == (None, "local-only-unsupported")

    # Enabled + public -> kimi wins with lowest pace
    d3 = multipool.select_pool("public-copy", readings, data_class="public", allow_kimi=True)
    assert (d3.pool, d3.family, d3.reason) == ("kimi", "moonshot", "balanced")


# -- Unified class marker (#1105) -------------------------------------------------------------------------------------


def test_parse_class_marker_canonical_legacy_new_classes_and_fences() -> None:
    assert "implementer-network" in pace.VALID_CLASSES
    assert "implementer-security" in pace.VALID_CLASSES
    assert "implementer-network" in pace._ROUTES
    assert "implementer-security" in pace._ROUTES
    for mode in pace.MODES:
        assert pace.route("implementer-network", mode) == "C"
        assert pace.route("implementer-security", mode) != "D"
    assert not may_use_cyber_tier("implementer-network")
    assert not may_use_cyber_tier("implementer-security")

    assert multipool.parse_class_marker("class: implementer-network\nwork") == "implementer-network"
    assert multipool.parse_class_marker("  TASK-CLASS: Implementer-Security  ") == "implementer-security"
    assert multipool.parse_class_marker("class: security-review\ntask-class: security-review") == "security-review"
    assert multipool.parse_class_marker("```\nclass: text-local\n```\nclass: mechanical") == "mechanical"
    assert multipool.parse_class_marker("no marker at all") is None
    for cls in CYBER_CLASSES:
        assert multipool.parse_class_marker(f"class: {cls}") == cls


def test_parse_class_marker_rejects_conflicts_unknowns_and_oversize() -> None:
    with pytest.raises(multipool.ClassMarkerError, match="conflicting"):
        multipool.parse_class_marker("class: implementer-specified\ntask-class: implementer-network")
    with pytest.raises(multipool.ClassMarkerError, match="conflicting"):
        multipool.parse_class_marker("class: text-local\nclass: mechanical")
    with pytest.raises(multipool.ClassMarkerError, match="unknown"):
        multipool.parse_class_marker("class: nonexistent-class")
    with pytest.raises(multipool.ClassMarkerError, match="unknown"):
        multipool.parse_class_marker("task-class: ")
    with pytest.raises(multipool.ClassMarkerError, match="size limit"):
        multipool.parse_class_marker("x" * (pace.MAX_CLASS_MARKER_BYTES + 1))


def test_1372_bare_implementer_class_marker_gives_static_valid_classes_guidance() -> None:
    with pytest.raises(multipool.ClassMarkerError) as exc_info:
        multipool.parse_class_marker("class: implementer\nDo work.")
    msg = str(exc_info.value)
    assert "implementer-specified" in msg
    assert "implementer-network" in msg
    assert "implementer-security" in msg

    secret = "secret-untrusted-class-999"
    with pytest.raises(multipool.ClassMarkerError) as exc_info2:
        multipool.parse_class_marker(f"class: {secret}\nDo work.")
    assert secret not in str(exc_info2.value)
    assert "implementer-specified" in str(exc_info2.value)

    with pytest.raises(ValueError, match="implementer-specified") as exc_info3:
        multipool.select_pool(secret, {})
    assert secret not in str(exc_info3.value)


# -- CLI integration (safo-pace --client / --balance) -----------------------------------------------------------------


def test_cli_client_codex_and_antigravity(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    now = at(50)
    codex_home = tmp_path / "codex"
    write_codex_rollout(codex_home, five_used=20, weekly_used=40, now=now, captured_ago=30)
    assert pace.run(["--client", "codex", "--codex-home", str(codex_home), "--json"], now=now) == 0
    codex_out = json.loads(capsys.readouterr().out)
    assert (codex_out["pool"], codex_out["mode"], codex_out["reason"]) == ("codex-general", "normal", "ok")

    agy_cache = tmp_path / "agy.json"
    agy_cache.write_bytes(agy_payload_bytes(gemini_wk_rem=0.8, third_wk_rem=0.2, now=now, captured_at=now - 10))
    agy_cache.chmod(0o600)
    assert pace.run(["--client", "antigravity", "--agy-cache", str(agy_cache), "--json"], now=now) == 0
    agy_out = json.loads(capsys.readouterr().out)
    assert agy_out["agy-gemini"]["mode"] == "normal"
    assert agy_out["agy-sonnet-3p"]["mode"] == "hard"


@pytest.fixture
def ready_workers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        poolguard, "pool_readiness", lambda home, now: dict.fromkeys(poolguard.WORKER_POOLS, poolguard.READY)
    )


@pytest.mark.usefixtures("ready_workers")
def test_cli_balance_end_to_end(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    now = at(50)
    claude_cache = write_claude_cache(tmp_path / "claude.json", weekly_used=70, five_used=40, now=now)
    codex_home = tmp_path / "codex"
    write_codex_rollout(codex_home, five_used=10, weekly_used=15, now=now)
    agy_cache = tmp_path / "agy.json"
    agy_cache.write_bytes(agy_payload_bytes(gemini_wk_rem=0.7, third_wk_rem=0.4, now=now, captured_at=now))
    agy_cache.chmod(0o600)

    common = [
        "--data-class",
        "public",
        "--cache",
        str(claude_cache),
        "--codex-home",
        str(codex_home),
        "--agy-cache",
        str(agy_cache),
    ]

    # Specified implementer picks codex-general (lowest weekly pace: 0.3x).
    assert pace.run(["--balance", "--task-class", "implementer-specified", *common, "--json"], now=now) == 0
    out_spec = json.loads(capsys.readouterr().out)
    assert out_spec["pool"] == "codex-general"

    # Network implementer skips codex-general and picks agy-gemini (0.6x < 1.2x < 1.4x).
    assert pace.run(["--balance", "--task-class", "implementer-network", *common, "--json"], now=now) == 0
    out_net = json.loads(capsys.readouterr().out)
    assert out_net["pool"] == "agy-gemini"
    assert out_net["skipped"]["codex-general"] == "no-network"

    # No independent cyber pool is available for an OpenAI author.
    assert (
        pace.run(
            ["--balance", "--task-class", "security-review", "--author-family", "openai", *common, "--json"], now=now
        )
        == 0
    )
    out_sec = json.loads(capsys.readouterr().out)
    assert out_sec["pool"] is None
    assert out_sec["reason"] == "no-independent-cyber-reviewer"

    # Plain-text balance output is one clean line.
    assert pace.run(["--balance", "--task-class", "text-local", "--local-available", *common], now=now) == 0
    line = capsys.readouterr().out
    assert line == "pool=llm-local family=local task_class=text-local mode=normal reason=local-preferred\n"

    # Security review with Google author uses codex-cyber populated from the fresh Codex reading.
    assert (
        pace.run(
            ["--balance", "--task-class", "security-review", "--author-family", "google", *common, "--json"], now=now
        )
        == 0
    )
    out_cyber = json.loads(capsys.readouterr().out)
    assert (out_cyber["pool"], out_cyber["family"], out_cyber["reason"]) == (
        "codex-cyber",
        "openai",
        "cyber-tier-pinned",
    )


def test_text_local_fails_closed_when_local_unavailable() -> None:
    readings = {
        "llm-local": multipool.PoolReading("llm-local", "local", "local", "unknown", "unavailable", available=False),
        "codex-general": make_reading("codex-general", weekly_used=5, five_used=5),
        "agy-gemini": make_reading("agy-gemini", weekly_used=5, five_used=5),
    }
    decision = multipool.select_pool("text-local", readings, data_class="public")
    assert (decision.pool, decision.mode, decision.reason) == (None, "unknown", "local-pool-unavailable")


def test_five_hour_without_resets_at_is_tier1_unknown_but_still_locks_down_at_100() -> None:
    now = at(50)
    no_reset_cool = multipool.evaluate_pool_reading(
        "codex-general",
        "codex",
        five_hour=multipool.WindowUsage(10.0, None, multipool.FIVE_HOUR_SECONDS, now - 10),
        weekly=multipool.WindowUsage(5.0, RESETS, pace.WEEK_SECONDS, now - 10),
        now=now,
        captured_at=now - 10,
    )
    assert no_reset_cool.available is True
    confirmed = make_reading("agy-gemini", weekly_used=30, five_used=20)
    decision = multipool.select_pool(
        "implementer-specified",
        {"codex-general": no_reset_cool, "agy-gemini": confirmed},
        data_class="public",
    )
    assert decision.pool == "agy-gemini"
    assert dict(decision.skipped)["codex-general"] == "five-hour-unknown"

    # 100% 5h with resets_at=None MUST still trigger lockdown.
    no_reset_full = multipool.evaluate_pool_reading(
        "codex-general",
        "codex",
        five_hour=multipool.WindowUsage(100.0, None, multipool.FIVE_HOUR_SECONDS, now - 10),
        weekly=multipool.WindowUsage(5.0, RESETS, pace.WEEK_SECONDS, now - 10),
        now=now,
        captured_at=now - 10,
    )
    assert (no_reset_full.mode, no_reset_full.available) == ("lockdown", False)


def test_claude_5h_row_freshness_validated_independently_of_weekly() -> None:
    now = at(50)
    # Fresh weekly, stale low 5h -> 5h dropped to None (cannot be treated as Tier 0 confirmed cool).
    stale_low_5h = {
        "windows": [
            {"label": "wk", "used_percent": 20, "resets_at": RESETS, "captured_at": now - 10},
            {"label": "5h", "used_percent": 5, "resets_at": now + 3600, "captured_at": now - 4000},
        ]
    }
    r_stale = multipool.parse_claude_usage(stale_low_5h, now)
    assert (r_stale.mode, r_stale.available) == ("normal", True)
    assert r_stale.five_hour is None

    # Fresh weekly, future 5h -> 5h dropped to None.
    future_5h = {
        "windows": [
            {"label": "wk", "used_percent": 20, "resets_at": RESETS, "captured_at": now - 10},
            {"label": "5h", "used_percent": 5, "resets_at": now + 3600, "captured_at": now + 600},
        ]
    }
    r_future = multipool.parse_claude_usage(future_5h, now)
    assert (r_future.mode, r_future.available) == ("normal", True)
    assert r_future.five_hour is None

    # Fresh weekly, stale unexpired 100% 5h -> still locks down via lower-bound rule.
    stale_full_5h = {
        "windows": [
            {"label": "wk", "used_percent": 20, "resets_at": RESETS, "captured_at": now - 10},
            {"label": "5h", "used_percent": 100, "resets_at": now + 3600, "captured_at": now - 4000},
        ]
    }
    r_locked = multipool.parse_claude_usage(stale_full_5h, now)
    assert (r_locked.mode, r_locked.available) == ("lockdown", False)


def test_antigravity_malformed_bucket_only_invalidates_its_own_pool() -> None:
    now = at(50)
    # Malformed 3p bucket does NOT discard valid agy-gemini reading.
    bad_3p = {
        "status": "SUCCESS",
        "captured_at": now - 10,
        "command": {
            "name": "usage",
            "data": {
                "groups": [
                    {
                        "buckets": [
                            {"id": "gemini-5h", "remaining_fraction": 0.9, "reset_time": iso(now + 3600)},
                            {"id": "gemini-weekly", "remaining_fraction": 0.8, "reset_time": iso(RESETS)},
                        ]
                    },
                    {
                        "buckets": [
                            {"id": "3p-5h", "remaining_fraction": 1.5, "reset_time": iso(now + 3600)},
                            {"id": "3p-weekly", "remaining_fraction": 0.5, "reset_time": iso(RESETS)},
                        ]
                    },
                ]
            },
        },
    }
    res1 = multipool.parse_antigravity_usage(json.dumps(bad_3p).encode(), now)
    assert (res1["agy-gemini"].mode, res1["agy-gemini"].available) == ("normal", True)
    assert (res1["agy-sonnet-3p"].mode, res1["agy-sonnet-3p"].reason, res1["agy-sonnet-3p"].available) == (
        "unknown",
        "bad-schema",
        False,
    )

    # Vice versa: malformed gemini bucket does NOT discard valid agy-sonnet-3p reading.
    bad_gem = {
        "status": "SUCCESS",
        "captured_at": now - 10,
        "command": {
            "name": "usage",
            "data": {
                "groups": [
                    {
                        "buckets": [
                            {"id": "gemini-weekly", "remaining_fraction": "oops", "reset_time": iso(RESETS)},
                        ]
                    },
                    {
                        "buckets": [
                            {"id": "3p-5h", "remaining_fraction": 0.7, "reset_time": iso(now + 3600)},
                            {"id": "3p-weekly", "remaining_fraction": 0.8, "reset_time": iso(RESETS)},
                        ]
                    },
                ]
            },
        },
    }
    res2 = multipool.parse_antigravity_usage(json.dumps(bad_gem).encode(), now)
    assert (res2["agy-gemini"].mode, res2["agy-gemini"].reason, res2["agy-gemini"].available) == (
        "unknown",
        "bad-schema",
        False,
    )
    assert (res2["agy-sonnet-3p"].mode, res2["agy-sonnet-3p"].available) == ("normal", True)


def test_mechanical_prefers_non_hard_cool_cloud_pool_before_spilling_to_local() -> None:
    # codex-general is hard (86% at 90% elapsed -> pace 0.956x), agy-gemini is lean (55% at 50% -> pace 1.1x).
    # Must pick non-hard cool agy-gemini instead of prematurely spilling to llm-local.
    readings = {
        "codex-general": make_reading("codex-general", weekly_used=86, five_used=20, elapsed_pct=90),
        "agy-gemini": make_reading("agy-gemini", weekly_used=55, five_used=20, elapsed_pct=50),
        "llm-local": multipool.PoolReading("llm-local", "local", "local", "normal", "ok", available=True),
    }
    assert readings["codex-general"].mode == "hard"
    assert readings["agy-gemini"].mode == "lean"
    d_cloud = multipool.select_pool("mechanical", readings, data_class="public")
    assert (d_cloud.pool, d_cloud.reason) == ("agy-gemini", "balanced")
    assert dict(d_cloud.skipped)["codex-general"] == "hard-mode"

    # When EVERY eligible cloud pool is hard or 5h-hot, spill over to llm-local.
    all_stressed = {
        "codex-general": make_reading("codex-general", weekly_used=86, five_used=20, elapsed_pct=90),
        "agy-gemini": make_reading("agy-gemini", weekly_used=20, five_used=90, elapsed_pct=50),
        "llm-local": multipool.PoolReading("llm-local", "local", "local", "normal", "ok", available=True),
    }
    d_local = multipool.select_pool("mechanical", all_stressed, data_class="public")
    assert (d_local.pool, d_local.reason) == ("llm-local", "local-spillover")


@pytest.mark.usefixtures("ready_workers")
def test_cli_balance_kimi_cache_end_to_end(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    now = at(50)
    claude_cache = write_claude_cache(tmp_path / "claude.json", weekly_used=60, five_used=30, now=now)
    kimi_cache = write_claude_cache(tmp_path / "kimi.json", weekly_used=5, five_used=5, now=now)
    agy_cache = tmp_path / "agy.json"
    agy_cache.write_bytes(agy_payload_bytes(gemini_wk_rem=0.5, third_wk_rem=0.3, now=now, captured_at=now))
    agy_cache.chmod(0o600)
    missing = tmp_path / "none"

    # With --allow-kimi + --data-class public + valid 0600 --kimi-cache -> selects kimi.
    assert (
        pace.run(
            [
                "--balance",
                "--task-class",
                "public-copy",
                "--data-class",
                "public",
                "--allow-kimi",
                "--kimi-cache",
                str(kimi_cache),
                "--cache",
                str(claude_cache),
                "--codex-home",
                str(missing),
                "--agy-cache",
                str(agy_cache),
                "--json",
            ],
            now=now,
        )
        == 0
    )
    out_ok = json.loads(capsys.readouterr().out)
    assert (out_ok["pool"], out_ok["family"], out_ok["reason"]) == ("kimi", "moonshot", "balanced")

    # Without --kimi-cache -> fails closed on kimi (skipped as no-cache), picks agy-gemini.
    assert (
        pace.run(
            [
                "--balance",
                "--task-class",
                "public-copy",
                "--data-class",
                "public",
                "--allow-kimi",
                "--cache",
                str(claude_cache),
                "--codex-home",
                str(missing),
                "--agy-cache",
                str(agy_cache),
                "--json",
            ],
            now=now,
        )
        == 0
    )
    out_no_cache = json.loads(capsys.readouterr().out)
    assert out_no_cache["pool"] == "agy-gemini"
    assert out_no_cache["skipped"]["kimi"] == "no-cache"

    # Private data with valid --kimi-cache -> still refuses kimi (public-data-only).
    assert (
        pace.run(
            [
                "--balance",
                "--task-class",
                "public-copy",
                "--data-class",
                "private",
                "--allow-kimi",
                "--kimi-cache",
                str(kimi_cache),
                "--cache",
                str(claude_cache),
                "--codex-home",
                str(missing),
                "--agy-cache",
                str(agy_cache),
                "--json",
            ],
            now=now,
        )
        == 0
    )
    out_priv = json.loads(capsys.readouterr().out)
    assert out_priv["pool"] is None and out_priv["reason"] == "local-pool-unavailable"


def test_balance_filters_worker_readiness_before_ranking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    readings = {
        "codex-general": make_reading("codex-general", weekly_used=65, five_used=85),
        "agy-sonnet-3p": make_reading("agy-sonnet-3p", weekly_used=5, five_used=10),
        "agy-gemini": make_reading("agy-gemini", weekly_used=35, five_used=30),
    }
    workers = {"codex-general": poolguard.READY, "agy-gemini": poolguard.READY}
    decision = multipool.select_pool("implementer-specified", readings, data_class="public", readiness=workers)
    assert decision.pool == "agy-gemini" and dict(decision.skipped)["agy-sonnet-3p"] == "unverified"
    workers["agy-sonnet-3p"] = poolguard.DISABLED
    monkeypatch.setattr(multipool, "collect_pool_readings", lambda **kw: readings)
    cfg = tmp_path / ".config/safo/pool-guard.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text(json.dumps({"disabled_pools": ["agy-sonnet-3p"]}))
    cfg.chmod(0o600)
    monkeypatch.setattr(poolguard, "account_home", lambda: str(tmp_path))
    monkeypatch.setattr(poolguard, "_runner_readiness", lambda home, pool: poolguard.READY)
    assert (
        pace.run(["--balance", "--task-class", "implementer-specified", "--data-class", "public", "--json"], now=at(50))
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert result["pool"] == "agy-gemini" and result["skipped"]["agy-sonnet-3p"] == "disabled"
    workers["agy-gemini"] = poolguard.UNKNOWN
    assert (
        multipool.select_pool("implementer-specified", readings, data_class="public", readiness=workers).pool
        == "codex-general"
    )
    assert (
        multipool.select_pool("mechanical", readings, data_class="public", readiness=workers, local_available=True).pool
        == "llm-local"
    )


def test_cross_family_cli_readiness(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    readings = {
        "agy-sonnet-3p": make_reading("agy-sonnet-3p", weekly_used=5, five_used=10),
        "agy-gemini": make_reading("agy-gemini", weekly_used=35, five_used=30),
    }
    workers = {"agy-sonnet-3p": poolguard.DISABLED, "agy-gemini": poolguard.READY}
    monkeypatch.setattr(multipool, "collect_pool_readings", lambda **kw: readings)
    monkeypatch.setattr(poolguard, "pool_readiness", lambda home, now: workers)
    assert (
        pace.run(
            [
                "--balance",
                "--task-class",
                "second-review",
                "--author-family",
                "openai",
                "--data-class",
                "public",
                "--json",
            ]
        )
        == 0
    )
    review = json.loads(capsys.readouterr().out)
    assert review["pool"] == "agy-gemini" and review["skipped"]["agy-sonnet-3p"] == "disabled"


@pytest.mark.parametrize("state", [poolguard.DISABLED, poolguard.UNKNOWN, poolguard.Readiness("unavailable", "failed")])
def test_cross_family_review_requires_ready_active_pool(state: poolguard.Readiness) -> None:
    readings = {
        "agy-sonnet-3p": make_reading("agy-sonnet-3p", weekly_used=5, five_used=10),
        "agy-gemini": make_reading("agy-gemini", weekly_used=35, five_used=30),
        "claude-code": make_reading("claude-code", weekly_used=1, five_used=1),
    }
    workers = {"agy-sonnet-3p": state, "agy-gemini": poolguard.READY, "claude-code": poolguard.READY}
    decision = multipool.select_pool(
        "second-review", readings, author_family="openai", data_class="public", readiness=workers
    )
    assert decision.pool == "agy-gemini" and decision.candidates == ("agy-gemini",)
    assert dict(decision.skipped)["agy-sonnet-3p"] == state.reason
    workers["agy-gemini"] = poolguard.DISABLED
    decision = multipool.select_pool(
        "second-review", readings, author_family="openai", data_class="public", readiness=workers
    )
    assert decision.pool is None and decision.reason == "no-independent-reviewer"


@pytest.mark.parametrize("capture", [False, "bad", -1])
def test_codex_invalid_capture_rejects_record_time(capture: object) -> None:
    window = {"window_minutes": 10080, "used_percent": 1, "resets_at": 5000}
    payload = {"captured_at": capture, "rate_limits": {"secondary": window}}
    raw = json.dumps({"timestamp": 1900, "payload": payload}).encode()
    assert multipool.parse_codex_rollout_tail(raw, 1900, partial_first=False) is None


@pytest.mark.parametrize("capture", [False, "bad", -1])
def test_agy_invalid_group_capture_rejects_document_time(capture: object) -> None:
    now = at(50)
    doc = json.loads(agy_payload_bytes(now=now, captured_at=now))
    doc["command"]["data"]["groups"][0]["captured_at"] = capture
    pools = multipool.parse_antigravity_usage(json.dumps(doc).encode(), now)
    assert pools["agy-gemini"].reason == "bad-schema"


@pytest.mark.parametrize("task_class", ["security-review", "adversarial-review"])
@pytest.mark.parametrize("data_class", ["private", "sensitive"])
@pytest.mark.parametrize("author", ["anthropic", "openai"])
def test_cyber_classes_respect_local_only_privacy_gate(task_class: str, data_class: str, author: str) -> None:
    """PR #1224 High 5007864875: private/sensitive cyber tasks must fail closed before cyber-tier selection."""
    readings = {
        "codex-cyber": make_reading("codex-cyber", weekly_used=5, five_used=5),
        "agy-gemini": make_reading("agy-gemini", weekly_used=5, five_used=5),
        "agy-sonnet-3p": make_reading("agy-sonnet-3p", weekly_used=5, five_used=5),
        "llm-local": multipool.PoolReading("llm-local", "local", "local", "normal", "ok", available=True),
    }
    decision = multipool.select_pool(task_class, readings, author_family=author, data_class=data_class)
    assert (decision.pool, decision.mode, decision.reason) == (None, "unknown", "local-only-unsupported")

    # Explicit public and internal classes still reach cyber-tier / cross-family routing.
    for allowed_class in ("public", "internal"):
        ok = multipool.select_pool(task_class, readings, author_family=author, data_class=allowed_class)
        expected_pool = None if author == "openai" else "codex-cyber"
        assert ok.pool == expected_pool


def test_tight_gemini_prefers_ready_codex_then_opted_in_kimi_before_3p() -> None:
    readings = {
        "agy-gemini": make_reading("agy-gemini", weekly_used=75),
        "agy-sonnet-3p": make_reading("agy-sonnet-3p", weekly_used=1),
        "codex-general": make_reading("codex-general", weekly_used=20),
        "kimi": make_reading("kimi", weekly_used=10),
    }
    workers = dict.fromkeys(poolguard.WORKER_POOLS, poolguard.READY)

    def choose(data_class: str) -> str | None:
        return multipool.select_pool(
            "implementer-specified", readings, data_class=data_class, allow_kimi=True, readiness=workers
        ).pool

    assert choose("public") == "codex-general"
    workers["codex-general"] = poolguard.DISABLED
    assert choose("public") == "kimi"
    assert choose("internal") == "agy-sonnet-3p"
    assert choose("private") is None


@pytest.mark.parametrize(
    ("used", "active", "reason"),
    [(10, 0, ""), (20, 0, "3p weekly limit"), (10, 1, "3p concurrency limit"), (10, -1, "3p concurrency limit")],
)
def test_standalone_3p_admission(tmp_path: Path, used: int, active: int, reason: str) -> None:
    from safo import guardlog, router, router_activity

    config = {"third_party_weekly_pct": 20, "max_concurrent_3p": 1}
    reading = make_reading("agy-sonnet-3p", weekly_used=used)
    recorded = []

    def record() -> None:
        with pytest.raises(TimeoutError), guardlog.file_lock(tmp_path / "router-slots.lock", timeout=0):
            pytest.fail("reservation lock released before ledger write")
        recorded.append(True)

    with (
        patch.object(router_activity, "_folder", return_value=tmp_path),
        patch.object(router_activity, "active_3p", return_value=active),
        patch.object(router, "settings", return_value=config),
        patch.object(multipool, "read_antigravity_usage", return_value={"agy-sonnet-3p": reading}),
    ):
        assert router_activity.launch_3p(str(tmp_path), record) == reason
    assert bool(recorded) == (not reason)
