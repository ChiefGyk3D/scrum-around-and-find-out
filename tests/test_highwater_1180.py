# SPDX-License-Identifier: Apache-2.0
"""Weekly corrections require independent provider evidence. Resets require an explicit scope."""

from __future__ import annotations

import json
import os
import time
from collections.abc import Iterator
from pathlib import Path
from unittest.mock import patch

import pytest

from localcli import cli
from safo import highwater, multipool, pace, poolguard

NOW = 1_800_000_000
RESET = NOW + 50_000
HISTORY = "usage-highwater.json"
BOOT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
MONO = 1000.0


@pytest.fixture(autouse=True)
def stable_boot(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(highwater, "_boot_id", lambda: BOOT)


def sample(
    directory: Path, offset: int, pct: float, *, jitter: int = 0, window: str = "weekly", persist: bool = True
) -> float:
    return highwater.clamp(
        directory,
        "claude-code",
        window,
        pct,
        RESET + jitter,
        NOW + offset,
        captured_at=NOW + offset,
        persist=persist,
        mono_now=MONO + offset,
    )


def row(directory: Path) -> dict[str, float]:
    result: dict[str, float] = json.loads((directory / HISTORY).read_text())["claude-code:weekly"]
    return result


def test_backdated_burst_waits_for_local_observation(tmp_path: Path) -> None:
    sample(tmp_path, -1, 23.2)
    for offset in (-900, -450, 0):
        assert (
            highwater.clamp(tmp_path, "claude-code", "weekly", 1, RESET, NOW, captured_at=NOW + offset, mono_now=MONO)
            == 23.2
        )
    assert row(tmp_path)["lower_count"] == 3
    assert row(tmp_path)["lower_observed_since"] == NOW
    assert sample(tmp_path, 899, 1) == 23.2
    assert sample(tmp_path, 900, 1) == 1


def test_provider_span_required(tmp_path: Path) -> None:
    sample(tmp_path, -1, 23.2)
    assert sample(tmp_path, 0, 1) == 23.2
    assert sample(tmp_path, 450, 2) == 23.2
    assert row(tmp_path)["lower_observed_since"] == NOW
    assert row(tmp_path)["updated_at"] == NOW + 450
    assert (
        highwater.clamp(
            tmp_path, "claude-code", "weekly", 3, RESET, NOW + 900, captured_at=NOW + 899, mono_now=MONO + 900
        )
        == 23.2
    )
    assert sample(tmp_path, 900, 3) == 3


def pending_entry() -> dict[str, object]:
    return {
        "used_pct": 23.2,
        "resets_at": RESET,
        "updated_at": NOW + 450,
        "lower_since": NOW,
        "lower_last_at": NOW + 450,
        "lower_observed_since": NOW,
        "lower_mono_since": MONO,
        "lower_mono_last": MONO + 450,
        "lower_boot_id": BOOT,
        "lower_count": 2,
        "lower_pct": 2,
    }


def test_forward_wall_step_waits_for_same_boot_elapsed_time(tmp_path: Path) -> None:
    key = "p:weekly"
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        highwater._save(fd, {key: {"used_pct": 23.2, "resets_at": RESET, "updated_at": NOW}}, None)
        for offset, elapsed in ((0, 0), (900, 1), (901, 2), (1798, 899), (1799, 900)):
            now, mono = NOW + offset, MONO + elapsed
            data, before, _ = highwater._load(fd, now=now, mono_now=mono)
            proposed = highwater._lower_reading(data[key], 1, now, now, mono_now=mono)
            assert proposed is not None
            if elapsed < 900:
                assert proposed["used_pct"] == 23.2
                assert proposed["lower_mono_since"] == MONO
                assert proposed["lower_boot_id"] == BOOT
            else:
                assert proposed == {"used_pct": 1, "resets_at": RESET, "updated_at": now}
            highwater._save(fd, {key: proposed}, before)
    finally:
        os.close(fd)


@pytest.mark.parametrize("boot, mono", [(BOOT.replace("a", "b"), MONO + 900), (None, MONO + 900), (BOOT, MONO - 1)])
def test_lost_witness(tmp_path: Path, boot: str | None, mono: float) -> None:
    path = tmp_path / HISTORY
    path.write_text(json.dumps({"p:weekly": pending_entry()}))
    path.chmod(0o600)
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        old = highwater._load(fd, mono_now=MONO + 450)[0]["p:weekly"]
        assert old["lower_count"] == 2
        with patch.object(highwater, "_boot_id", return_value=boot):
            loaded = highwater._load(fd, mono_now=mono)[0]["p:weekly"]
            assert loaded == {"used_pct": 23.2, "resets_at": RESET, "updated_at": NOW + 450}
            assert highwater._lower_reading(old, 3, None, NOW + 900, mono_now=mono) == loaded
            proposed = highwater._lower_reading(old, 3, NOW + 900, NOW + 900, mono_now=mono)
            assert proposed is not None and proposed["used_pct"] == 23.2
            assert proposed.get("lower_count") == (None if boot is None else 1)
    finally:
        os.close(fd)


@pytest.mark.parametrize("value", ["", "é", "a" * 128, BOOT + "\n"])
def test_invalid_boot_id(tmp_path: Path, value: str) -> None:
    check_discarded(tmp_path, {**pending_entry(), "lower_boot_id": value})


def test_persisted_burst_and_clock_rollback(tmp_path: Path) -> None:
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        key = "p:weekly"
        highwater._save(fd, {key: {"used_pct": 23.2, "resets_at": RESET, "updated_at": NOW - 1}}, None)
        for offset, elapsed in ((-900, 0), (-450, 0), (0, 0), (899, 899), (900, 900)):
            data, before, _ = highwater._load(fd, now=NOW + elapsed, mono_now=MONO + elapsed)
            proposed = highwater._lower_reading(data[key], 1, NOW + offset, NOW + elapsed, mono_now=MONO + elapsed)
            assert proposed is not None
            if elapsed < 900:
                assert proposed["used_pct"] == 23.2 and proposed["lower_observed_since"] == NOW
            else:
                assert proposed["used_pct"] == 1
            highwater._save(fd, {key: proposed}, before)
            if offset == -900:
                rolled_back, _, _ = highwater._load(fd, now=NOW - 1)
                assert highwater._lower_reading(rolled_back[key], 0, NOW - 500, NOW - 1) is None
    finally:
        os.close(fd)


@pytest.mark.parametrize(
    "field",
    ["lower_since", "lower_last_at", "lower_observed_since", "lower_mono_since", "lower_mono_last", "lower_boot_id"],
)
@pytest.mark.parametrize("value", [-1, True, None, "overflow"])
def test_invalid_pending_time(tmp_path: Path, field: str, value: object) -> None:
    entry: dict[str, object] = pending_entry()
    if value is None:
        del entry[field]
    else:
        entry[field] = value
    check_discarded(tmp_path, entry)


@pytest.mark.parametrize(
    "changes",
    [
        {"lower_since": NOW + 451},
        {"lower_mono_last": 999},
        {"lower_observed_since": NOW - 1},
        {"lower_observed_since": NOW + 451},
        {"lower_last_at": NOW + 451},
        {"lower_since": NOW - 1801},
        {"lower_last_at": NOW + 901, "updated_at": NOW + 901},
    ],
)
def test_noncausal_pending_time(tmp_path: Path, changes: dict[str, int]) -> None:
    check_discarded(tmp_path, {**pending_entry(), **changes})


def test_partial_pending_restarts_at_intermediate_reading(tmp_path: Path) -> None:
    base = {"used_pct": 23.2, "resets_at": RESET, "updated_at": NOW}
    partial = {**base, "lower_boot_id": BOOT, "lower_mono_since": MONO, "lower_pct": 2}
    path = tmp_path / HISTORY
    path.write_text(json.dumps({"claude-code:weekly": partial}))
    path.chmod(0o600)

    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        loaded, _, _ = highwater._load(fd, now=NOW + 900, mono_now=MONO + 900)
        assert loaded["claude-code:weekly"] == base
        with patch.object(highwater, "_directory", return_value=fd):
            assert sample(tmp_path, 900, 3) == 23.2
    finally:
        os.close(fd)
    assert row(tmp_path) == {
        **base,
        "updated_at": NOW + 900,
        "lower_boot_id": BOOT,
        "lower_mono_since": MONO + 900,
        "lower_mono_last": MONO + 900,
        "lower_pct": 3,
        "lower_since": NOW + 900,
        "lower_observed_since": NOW + 900,
        "lower_last_at": NOW + 900,
        "lower_count": 1,
    }


def check_discarded(directory: Path, entry: dict[str, object]) -> None:
    raw = json.dumps({"claude-code:weekly": entry}).replace('"overflow"', "1e400")
    path = directory / HISTORY
    path.write_text(raw)
    path.chmod(0o600)
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        data, _, _ = highwater._load(fd, now=NOW + 900, mono_now=MONO + 900)
        assert data["claude-code:weekly"] == {key: entry[key] for key in ("used_pct", "updated_at", "resets_at")}
    finally:
        os.close(fd)
    current = data["claude-code:weekly"]
    for offset, expected in ((901, 23.2), (1351, 23.2), (1801, 3)):
        proposed = highwater._lower_reading(current, 3, NOW + offset, NOW + offset, mono_now=MONO + offset)
        assert proposed is not None and proposed["used_pct"] == expected
        current = proposed


def test_oversized_pending_integer_keeps_maximum(history_dir: Path) -> None:
    history = history_dir / HISTORY
    entry = {**pending_entry(), "used_pct": 80, "lower_since": "oversized"}
    raw = json.dumps({"claude-code:weekly": entry})
    history.write_text(raw.replace('"oversized"', "9" * 4301))
    history.chmod(0o600)
    assert sample(history_dir, 900, 1) == 80
    assert row(history_dir)["lower_count"] == 1


@pytest.mark.parametrize("invalid", ["-1", "true", "1e400"])
def test_invalid_updated_at(tmp_path: Path, invalid: str) -> None:
    history = tmp_path / HISTORY
    raw = json.dumps({"claude-code:weekly": {**pending_entry(), "updated_at": "invalid"}})
    history.write_text(raw.replace('"invalid"', invalid))
    history.chmod(0o600)
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(ValueError, match="invalid usage entry"):
            highwater._load(fd, now=NOW + 900, mono_now=MONO + 900)
    finally:
        os.close(fd)


def test_replays_and_jitter(tmp_path: Path) -> None:
    assert sample(tmp_path, -1, 23.2) == 23.2
    for _ in range(100):
        assert sample(tmp_path, 0, 0.63, jitter=-60) == 23.2
    assert row(tmp_path)["lower_count"] == 1
    assert sample(tmp_path, 450, 1, jitter=60) == 23.2
    assert sample(tmp_path, 900, 1, jitter=-60) == 1
    assert row(tmp_path) == {"used_pct": 1, "resets_at": RESET, "updated_at": NOW + 900}
    assert sample(tmp_path, 901, 0, jitter=61) == 0


@pytest.mark.parametrize("recovery", [23.2, 31.0])
def test_recovery_and_new_drop(tmp_path: Path, recovery: float) -> None:
    sample(tmp_path, -1, 23.2)
    for offset in (0, 450, 899):
        assert sample(tmp_path, offset, 3) == 23.2
    assert sample(tmp_path, 900, 2) == 23.2
    assert row(tmp_path)["lower_count"] == 1
    assert sample(tmp_path, 1000, recovery) == recovery
    assert "lower_count" not in row(tmp_path)
    assert sample(tmp_path, 1800, 3) == recovery
    assert row(tmp_path)["lower_since"] == NOW + 1800


def test_ineligible_samples_and_readonly(tmp_path: Path) -> None:
    sample(tmp_path, -1, 23.2)
    sample(tmp_path, 0, 1)
    sample(tmp_path, 450, 2)
    history = tmp_path / HISTORY
    before = history.stat()
    for stamp in (None, NOW + 449, NOW + 450, NOW + 901):
        assert (
            highwater.clamp(
                tmp_path, "claude-code", "weekly", 3, RESET, NOW + 900, captured_at=stamp, mono_now=MONO + 900
            )
            == 23.2
        )
    assert (
        highwater.clamp(
            tmp_path, "claude-code", "weekly", 3, RESET, NOW + 3000, captured_at=NOW + 900, mono_now=MONO + 3000
        )
        == 23.2
    )
    assert sample(tmp_path, 900, 3, persist=False) == 23.2
    assert sample(tmp_path, 900, 40, persist=False) == 40
    assert history.stat().st_ino == before.st_ino
    assert row(tmp_path)["lower_count"] == 2


def test_five_hour(tmp_path: Path) -> None:
    sample(tmp_path, -1, 23.2, window="five_hour")
    before = (tmp_path / HISTORY).stat()
    for offset in (0, 450, 900):
        assert sample(tmp_path, offset, 1, window="five_hour") == 23.2
    assert (tmp_path / HISTORY).stat().st_ino == before.st_ino


def test_busy_or_failed_publication(tmp_path: Path) -> None:
    sample(tmp_path, -1, 23.2)
    sample(tmp_path, 0, 1)
    sample(tmp_path, 450, 2)
    with patch.object(highwater, "_lock", return_value=False):
        assert sample(tmp_path, 900, 3) == 23.2
        with pytest.raises(ValueError, match="busy"):
            highwater.reset_highwater(tmp_path, all_pools=True)
    with patch("os.replace", side_effect=OSError):
        assert sample(tmp_path, 900, 3) == 23.2
    with patch.object(highwater, "_save"), pytest.raises(ValueError, match="verify"):
        highwater.reset_highwater(tmp_path, all_pools=True)
    assert row(tmp_path)["lower_count"] == 2
    with patch("os.fsync", wraps=os.fsync) as sync:
        assert sample(tmp_path, 900, 3) == 3
        assert sync.call_count == 2


def test_shared_captures(_private_home: Path) -> None:
    cache = pace.default_cache_path()
    cache.parent.mkdir(parents=True, exist_ok=True)
    directory = pace.default_state_path().parent
    sample(directory, -1, 23.2)
    for offset, expected in ((0, 23.2), (450, 23.2), (900, 1)):
        now = NOW + offset
        weekly = {"label": "weekly", "used_percent": 1, "resets_at": RESET, "captured_at": now}
        cache.write_text(json.dumps({"windows": [weekly]}))
        cache.chmod(0o600)
        with patch.object(highwater, "time", wraps=time) as clock:
            clock.monotonic.return_value = MONO + offset
            usage = poolguard.read_pool_usage(poolguard.Config(), now, str(_private_home))
            assert usage["claude-code"]["weekly"] == expected
            assert pace.read_decision(now=now + 1).used == expected
            reading = multipool.read_claude_usage(now=now + 2)
            assert reading.weekly is not None and reading.weekly.used_percent == expected
        assert row(directory).get("lower_count") == {0: 1, 450: 2, 900: None}[offset]


def test_scoped_cli(_private_home: Path) -> None:
    directory = pace.default_state_path().parent

    def reset(*args: str) -> str:
        with (
            patch("safo.modes.usage.collect", side_effect=AssertionError),
            patch("safo.modes.usage.agents_path", side_effect=AssertionError),
        ):
            code, out, err = cli("usage", "reset-highwater", *args, home=_private_home)
        assert code == 0 and not err
        return out

    assert "0 removed" in reset("--all")
    cache = pace.default_cache_path()
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text("provider data")
    sample(directory, 0, 50)
    sample(directory, 0, 40, window="five_hour")
    highwater.clamp(directory, "other", "weekly", 5, RESET, NOW)
    lock = directory / (HISTORY + ".lock")
    inode = lock.stat().st_ino
    assert "1 removed" in reset("--pool", "claude-code", "--window", "weekly")
    assert "0 removed" in reset("--pool", "claude-code", "--window", "weekly")
    assert "1 removed" in reset("--pool", "claude-code")
    assert set(json.loads((directory / HISTORY).read_text())) == {"other:weekly"}
    assert "1 removed" in reset("--all")
    assert json.loads((directory / HISTORY).read_text()) == {}
    assert lock.stat().st_ino == inode
    assert cache.read_text() == "provider data"


@pytest.mark.parametrize("args", [(), ("--window", "weekly"), ("--all", "--pool", "p")])
def test_requires_scope(_private_home: Path, args: tuple[str, ...]) -> None:
    with pytest.raises(SystemExit) as exc:
        cli("usage", "reset-highwater", *args, home=_private_home)
    assert exc.value.code == 2


@pytest.mark.parametrize("kind", ["symlink", "mode", "corrupt", "oversized", "partial", "count", "span", "pct"])
def test_refuse_unsafe_reset(_private_home: Path, kind: str) -> None:
    directory = pace.default_state_path().parent
    sample(directory, -1, 23.2)
    sample(directory, 0, 1)
    path = directory / HISTORY
    if kind == "symlink":
        target = path.rename(directory / "target")
        path.symlink_to(target)
    elif kind == "mode":
        path.chmod(0o644)
    elif kind in ("corrupt", "oversized"):
        path.write_text("{" if kind == "corrupt" else " " * 65536 + "{}")
    else:
        entry = row(directory)
        if kind == "partial":
            del entry["lower_since"]
        elif kind == "count":
            entry["lower_count"] = True
        elif kind == "span":
            entry["lower_last_at"] -= 1
        else:
            entry["lower_pct"] = 23.2
        path.write_text(json.dumps({"claude-code:weekly": entry}))
    original = path.read_bytes()
    code, _, err = cli("usage", "reset-highwater", "--all", home=_private_home)
    assert code != 0 and err
    assert path.read_bytes() == original and path.is_symlink() == (kind == "symlink")


def test_legacy_history_to_atomic_correction(tmp_path: Path) -> None:
    """Exercise the actual serialization and publication primitives on a test directory descriptor."""
    key = "p:weekly"
    legacy: highwater._Row = {"used_pct": 23.2, "resets_at": float(RESET), "updated_at": float(NOW)}
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        highwater._save(fd, {key: legacy}, None)
        for offset, pct in ((0, 0.63), (450, 1.0), (899, 1.1), (900, 1.2)):
            data, before, _ = highwater._load(fd, mono_now=MONO + offset)
            current = data[key]
            assert current["used_pct"] == 23.2
            now = NOW + offset
            proposed = highwater._lower_reading(current, pct, now, now, mono_now=MONO + offset)
            assert proposed is not None
            if offset < 900:
                for invalid in (None, now, now - 1, now + 1):
                    assert highwater._lower_reading(proposed, 2, invalid, now, mono_now=MONO + offset) is None
                assert highwater._lower_reading(proposed, 2, now + 1, now + 2000, mono_now=MONO + offset) is None
                drop = highwater._lower_reading(proposed, 0, now + 1, now + 1, mono_now=MONO + offset + 1)
                assert drop is not None and drop["lower_count"] == 1 and drop["lower_since"] == now + 1
            highwater._save(fd, {key: proposed}, before)
        saved, _, _ = highwater._load(fd)
        assert saved[key] == {**legacy, "used_pct": 1.2, "updated_at": NOW + 900}
        with pytest.raises(ValueError, match="changed"):
            highwater._save(fd, {}, before)
        assert highwater._load(fd)[0] == saved
    finally:
        os.close(fd)


def test_agy_document_as_of_survives_fresh_mtime(_private_home: Path) -> None:
    cache = _private_home / ".cache/safo/agy-usage.json"
    cache.parent.mkdir(parents=True, exist_ok=True)
    bucket = {"id": "gemini-weekly", "remaining_fraction": 0.5}
    command = {"data": {"groups": [{"buckets": [bucket]}]}}
    cfg = poolguard.Config(stale_seconds=1800)
    for age in (30, 2900):
        cache.write_text(json.dumps({"as_of": NOW - age, "command": command}))
        cache.chmod(0o600)
        os.utime(cache, (NOW, NOW))
        usage = poolguard.read_pool_usage(cfg, NOW, str(_private_home))
        assert (poolguard.POOL_GEMINI in usage) == (age == 30)


def test_file_time_never_becomes_capture() -> None:
    assert poolguard._fresh_sample(6, {}, NOW, 1800, NOW) == (6, None)
    assert poolguard._fresh_sample(6, {"as_of": NOW - 1}, NOW, 1800, NOW) == (6, NOW - 1)


def test_window_wins_when_timestamps_have_equal_priority() -> None:
    for field in ("captured_at", "as_of"):
        window = {"used_pct": 6, field: NOW - 1}
        assert poolguard._fresh_sample(window, {field: NOW}, NOW, 1800, None) == (6, NOW - 1)


def test_all_rejects_window(_private_home: Path) -> None:
    code, _, err = cli("usage", "reset-highwater", "--all", "--window", "weekly", home=_private_home)
    assert code != 0 and "--all" in err


def test_rollback_at_maximum_clears_pending(tmp_path: Path) -> None:
    assert sample(tmp_path, -1, 80) == 80
    assert sample(tmp_path, 0, 1) == 80
    assert sample(tmp_path, 450, 2) == 80
    assert row(tmp_path)["lower_count"] == 2
    assert (
        highwater.clamp(tmp_path, "claude-code", "weekly", 80, RESET, NOW + 500, captured_at=NOW + 500, mono_now=999)
        == 80
    )
    cleaned = row(tmp_path)
    assert sample(tmp_path, 900, 3) == 80
    assert cleaned.keys() == highwater._BASE
    assert row(tmp_path)["lower_count"] == 1


def test_poll_time_does_not_advance_capture_count(tmp_path: Path) -> None:
    assert sample(tmp_path, -1, 80) == 80
    for offset in (0, 450, 900):
        now = NOW + offset
        window = {"used_pct": 1, "captured_at": NOW, "as_of": now}
        reading = poolguard._fresh_sample(window, {"as_of": now}, now, 1800, None)
        assert reading is not None
        pct, stamp = reading
        assert (
            highwater.clamp(
                tmp_path, "claude-code", "weekly", pct, RESET, now, captured_at=stamp, mono_now=MONO + offset
            )
            == 80
        )
        assert row(tmp_path)["lower_count"] == 1


def test_poolguard_and_reset_share_xdg_state(_private_home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = _private_home / "custom-state"
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    cache = pace.default_cache_path()
    cache.parent.mkdir(parents=True, exist_ok=True)

    def poll(pct: int) -> float:
        weekly = {"label": "weekly", "used_percent": pct, "resets_at": RESET, "captured_at": NOW}
        cache.write_text(json.dumps({"windows": [weekly]}))
        cache.chmod(0o600)
        return poolguard.read_pool_usage(poolguard.Config(), NOW, str(_private_home))["claude-code"]["weekly"]

    assert poll(80) == poll(1) == 80
    assert row(state / "safo")["used_pct"] == 80
    assert pace.default_state_path().parent == state / "safo"
    code, out, err = cli(
        "usage", "reset-highwater", "--all", home=_private_home, extra_env={"XDG_STATE_HOME": str(state)}
    )
    assert code == 0 and not err and "1 removed" in out
    assert poll(1) == 1
    assert not (_private_home / ".local" / "state" / "safo" / HISTORY).exists()


@pytest.fixture
def history_dir(tmp_path: Path) -> Iterator[Path]:
    """Exercise real locked reads and writes independently of ancestor ownership."""
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with patch.object(highwater, "_directory", return_value=fd):
            yield tmp_path
    finally:
        os.close(fd)


@pytest.mark.parametrize("source", ["window", "container", "scalar", "window_as_of"])
def test_fixed_capture_with_advancing_container_time(history_dir: Path, source: str) -> None:
    assert highwater.clamp(history_dir, "p", "weekly", 80, RESET, 999) == 80
    for now in (1000, 1450, 1900):
        container = {"as_of": now}
        window = {"used_pct": 1}
        if source == "window":
            window["captured_at"] = 1000
        else:
            container["captured_at"] = 1000
        if source == "window_as_of":
            window["as_of"] = now
        reading = poolguard._fresh_sample(1 if source == "scalar" else window, container, now, 1800, None)
        assert reading is not None
        pct, stamp = reading
        assert highwater.clamp(history_dir, "p", "weekly", pct, RESET, now, captured_at=stamp, mono_now=now) == 80
    entry = json.loads((history_dir / HISTORY).read_bytes())["p:weekly"]
    assert entry["lower_count"] == 1
    assert entry["lower_last_at"] == 1000


@pytest.mark.parametrize("rollback_pct", [1, 80])
def test_mid_streak_rollback(history_dir: Path, rollback_pct: int) -> None:
    assert sample(history_dir, -1, 80) == 80
    for offset, mono in enumerate((1000, 1700, 1200, 1900)):
        now = NOW + offset * 300
        pct = rollback_pct if mono == 1200 else 1
        result = highwater.clamp(history_dir, "claude-code", "weekly", pct, RESET, now, captured_at=now, mono_now=mono)
        assert result == 80
        if mono == 1200:
            restarted = row(history_dir)
    if rollback_pct == 80:
        assert restarted.keys() == highwater._BASE
        assert row(history_dir)["lower_count"] == 1
    else:
        assert restarted["lower_count"] == 1
        assert restarted["lower_mono_since"] == restarted["lower_mono_last"] == 1200
        assert row(history_dir)["lower_count"] == 2


def test_scoped_reset_preserves_other_boot(history_dir: Path) -> None:
    other = {**pending_entry(), "lower_boot_id": "00000000-bbbb-cccc-dddd-eeeeeeeeeeee"}
    target = {"used_pct": 80, "resets_at": RESET, "updated_at": NOW}
    path = history_dir / HISTORY
    original = json.dumps({"other:weekly": other, "target:weekly": target}, indent=2).encode()
    path.write_bytes(original)
    path.chmod(0o600)
    inode = path.stat().st_ino
    assert highwater.reset_highwater(history_dir, pool="nonexistent") == 0
    assert path.read_bytes() == original
    assert path.stat().st_ino == inode
    assert highwater.reset_highwater(history_dir, pool="target") == 1
    assert json.loads(path.read_bytes()) == {"other:weekly": other}


def test_single_capture_rejects_elapsed_monotonic_time(tmp_path: Path) -> None:
    entry = pending_entry()
    entry.update(lower_count=1, lower_since=NOW + 450, lower_observed_since=NOW + 450)
    check_discarded(tmp_path, entry)


def test_reset_rejects_repeated_pool(_private_home: Path) -> None:
    with patch.object(highwater, "reset_highwater") as reset:
        code, _, err = cli("usage", "reset-highwater", "--pool", "a", "--pool", "b", home=_private_home)
    reset.assert_not_called()
    assert code != 0 and "--pool" in err


@pytest.mark.parametrize(
    "flags",
    [
        ("--report",),
        ("--json",),
        ("--billing",),
        ("--no-local",),
        ("--days", "7"),
        ("--month", "2026-12"),
        ("--log", "outcomes.jsonl"),
        ("--agents", "agents.yaml"),
        ("--agents-local", "local.yaml"),
    ],
)
def test_reset_rejects_reporting_flags(_private_home: Path, flags: tuple[str, ...]) -> None:
    with patch.object(highwater, "reset_highwater") as reset:
        code, _, err = cli("usage", *flags, "reset-highwater", "--all", home=_private_home)
    reset.assert_not_called()
    assert code != 0 and "reset-highwater" in err


@pytest.mark.parametrize("invalid", [False, "bad", -1, float("nan"), float("inf")])
def test_multipool_malformed_window_keeps_maximum(history_dir: Path, invalid: object) -> None:
    assert sample(history_dir, -1, 80) == 80
    for offset in (0, 450, 900):
        window = {"label": "wk", "used_percent": 1, "resets_at": RESET, "captured_at": invalid}
        doc = {"captured_at": NOW + offset, "windows": [window]}
        with patch("safo.highwater.time.monotonic", return_value=MONO + offset):
            reading = multipool._parse_windows_doc(
                doc, NOW + offset, pool="claude-code", provider="claude", state_dir=history_dir
            )
        assert reading.weekly is not None and reading.weekly.used_percent == 80
        assert "lower_count" not in row(history_dir)


@pytest.mark.parametrize("invalid", [False, "bad", -1, float("nan"), float("inf")])
def test_poolguard_rejects_malformed_capture(invalid: object) -> None:
    window = {"used_pct": 1, "captured_at": invalid}
    assert poolguard._fresh_sample(window, {"captured_at": 1000}, 1000, 1800, 1000) is None
    assert poolguard._fresh_sample(1, {"captured_at": invalid, "as_of": 1000}, 1000, 1800, 1000) is None


def test_null_capture_inherits_provider_time() -> None:
    window = {"used_pct": 1, "captured_at": None}
    assert poolguard._fresh_sample(window, {"captured_at": 999}, 1000, 1800, 1000) == (1, 999)
