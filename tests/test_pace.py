# SPDX-License-Identifier: Apache-2.0
"""The weekly pace reader: thresholds, the early-week cap, step-down, staleness, rollover, and the security route.

Time is injected. RESETS is an arbitrary instant; `at(elapsed_pct)` is the `now` at which that much of the week has
passed, so a case reads as "used X percent when Y percent of the week is gone".
"""

from __future__ import annotations

import json
import os
import random
import time
from contextlib import ExitStack
from pathlib import Path
from typing import Any

import pytest

from safo import bounded, highwater, pace
from safo.cyber_tier import may_use_cyber_tier

RESETS = 1_800_000_000.0
STEP = pace.STEP_DOWN_GAP_SECONDS


def at(elapsed_pct: float) -> float:
    return RESETS - pace.WEEK_SECONDS + pace.WEEK_SECONDS * elapsed_pct / 100.0


def cache(
    used: float, now: float, *, captured_ago: float = 0.0, resets: float = RESETS, **extra: Any
) -> dict[str, Any]:
    row = {"label": "weekly", "used_percent": used, "resets_at": resets, "captured_at": now - captured_ago}
    return {"windows": [row, *extra.get("more", [])]}


def mode_of(used: float, elapsed: float, state: dict[str, Any] | None = None) -> str:
    return pace.decide(cache(used, at(elapsed)), at(elapsed), state)[0].mode


def test_real_claude_cache_contract_uses_wk_and_document_capture_time() -> None:
    now = at(50)
    data = {
        "captured_at": now - 90,
        "windows": [{"label": "wk", "used_percent": 32, "resets_at": RESETS}],
    }
    decision = pace.decide(data, now)[0]
    assert (decision.mode, decision.used, decision.age) == ("normal", 32, 90)


# every threshold edge at 50 percent elapsed: pace = used / 50 (0.90 -> 45, 1.00 -> 50, 1.30 -> 65)
@pytest.mark.parametrize(
    ("used", "elapsed", "expected"),
    [
        (0, 50, "normal"),
        (44.9, 50, "normal"),
        (45, 50, "shift"),
        (49.9, 50, "shift"),
        (50, 50, "lean"),
        (64.9, 50, "lean"),
        (65, 50, "hard"),
        (84.9, 80, "lean"),  # used under 85 and pace 1.06
        (85, 90, "hard"),  # the absolute line, pace 0.94
        (84.9, 90, "shift"),  # pace 0.94
        (99.9, 99, "hard"),
        (100.0, 99, "lockdown"),
        (31.9, 43.2, "normal"),
    ],
)
def test_threshold_edges(used: float, elapsed: float, expected: str) -> None:
    assert mode_of(used, elapsed) == expected


@pytest.mark.parametrize(
    ("used", "elapsed", "expected_mode", "expected_pace"),
    [
        (4, 4, "normal", 0.8),  # floor: 4 percent used at 4 percent elapsed reads 0.8x, not 1.0x
        (4, 5, "normal", 0.8),
        (4, 0, "normal", 0.8),
        (10, 4, "shift", 2.0),  # capped at shift in the first 5 percent
        (14.9, 2, "shift", 2.98),  # still under the absolute line
        (15, 4, "hard", 3.0),  # 15 percent used is an absolute burn: no cap
        (15, 5, "hard", 3.0),
        (10, 5, "hard", 2.0),  # at 5 percent elapsed the cap is over
    ],
)
def test_early_week_floor_and_cap(used: float, elapsed: float, expected_mode: str, expected_pace: float) -> None:
    d = pace.decide(cache(used, at(elapsed)), at(elapsed))[0]
    assert (d.mode, d.pace) == (expected_mode, expected_pace)


def test_any_window_at_100_is_lockdown() -> None:
    now = at(10)
    five = {"label": "5h", "used_percent": 100, "resets_at": now + 100, "captured_at": now}
    d = pace.decide(cache(5, now, more=[five]), now)[0]
    assert d.mode == "lockdown"
    assert d.used == 5  # the numbers are still the weekly ones


@pytest.mark.parametrize("used", [101, 150, -1, -0.01, float("nan"), "50", None, True])
def test_used_out_of_range_or_not_a_number_is_unknown(used: Any) -> None:
    d = pace.decide(cache(used, at(50)), at(50))[0]
    assert d.mode == "unknown"


def test_used_100_point_0_is_valid() -> None:
    assert mode_of(100.0, 50) == "lockdown"


def test_pace_numbers_for_the_documented_reading() -> None:
    d = pace.decide(cache(32, at(43.2), captured_ago=90), at(43.2))[0]
    assert (d.mode, round(d.pace or 0, 2), d.used, round(d.elapsed or 0, 1), d.age) == ("normal", 0.74, 32, 43.2, 90)
    assert pace.format_line(d) == "mode=normal pace=0.74x used=32 elapsed=43.2 age=90"


@pytest.mark.parametrize(
    ("ago", "mode"),
    [(0, "normal"), (1799, "normal"), (1800, "normal"), (1801, "unknown"), (86400, "unknown")],
)
def test_staleness_over_30_minutes_is_unknown(ago: float, mode: str) -> None:
    now = at(50)
    d = pace.decide(cache(10, now, captured_ago=ago), now)[0]
    assert d.mode == mode
    assert d.reason == ("ok" if mode == "normal" else "stale")


@pytest.mark.parametrize(("ahead", "mode"), [(0, "normal"), (-299, "normal"), (-301, "unknown"), (-3600, "unknown")])
def test_future_captured_at(ahead: float, mode: str) -> None:
    now = at(50)
    assert pace.decide(cache(10, now, captured_ago=ahead), now)[0].mode == mode


@pytest.mark.parametrize("delta", [0, 1, 3600])
def test_rollover_is_unknown_and_clears_state(delta: float) -> None:
    now = RESETS + delta
    d, state = pace.decide(cache(90, now), now, {"mode": "hard", "pending_since": 5.0})
    assert (d.mode, d.reason, state) == ("unknown", "rolled-over", {})


def test_resets_more_than_a_week_ahead_is_unknown() -> None:
    now = RESETS - pace.WEEK_SECONDS - 10
    assert pace.decide(cache(1, now), now)[0].reason == "resets-too-far"


@pytest.mark.parametrize(
    "data",
    [None, [], "x", 5, {}, {"windows": None}, {"windows": "w"}, {"windows": []}, {"windows": [5, None]},
     {"windows": [{"label": "5h", "used_percent": 1, "resets_at": RESETS, "captured_at": 1}]},
     {"windows": [{"label": "weekly", "used_percent": 1, "resets_at": RESETS}]},
     {"windows": [{"label": "weekly", "used_percent": 1, "captured_at": at(5)}]}],
)  # fmt: skip
def test_malformed_or_missing_weekly_row_is_unknown(data: object) -> None:
    assert pace.decide(data, at(5))[0].mode == "unknown"


def test_newest_weekly_row_wins() -> None:
    now = at(50)
    old = {"label": "weekly", "used_percent": 90, "resets_at": RESETS, "captured_at": now - 100}
    new = {"label": "weekly", "used_percent": 10, "resets_at": RESETS, "captured_at": now}
    assert pace.decide({"windows": [old, new]}, now)[0].used == 10
    assert pace.decide({"windows": [new, old]}, now)[0].used == 10


# step-down: one level, after two readings 10 minutes apart below the leave line
def test_step_up_is_immediate() -> None:
    _, state = pace.decide(cache(10, at(50)), at(50))
    d, _ = pace.decide(cache(70, at(50) + 60), at(50) + 60, state)
    assert d.mode == "hard"


def test_step_down_needs_two_readings_ten_minutes_apart() -> None:
    state: dict[str, Any] = {"mode": "shift", "pending_since": None}
    t = at(50)
    d, state = pace.decide(cache(30, t), t, state)  # pace 0.6, first reading below 0.80
    assert d.mode == "shift"
    d, state = pace.decide(cache(30, t + STEP - 1), t + STEP - 1, state)  # too soon
    assert d.mode == "shift"
    d, state = pace.decide(cache(30, t + STEP), t + STEP, state)
    assert d.mode == "normal"
    assert state["pending_since"] is None


def test_step_down_is_one_level_at_a_time() -> None:
    t = at(50)
    state: dict[str, Any] = {"mode": "hard", "pending_since": None}
    seen = []
    for i in range(6):
        d, state = pace.decide(cache(5, t + i * STEP), t + i * STEP, state)  # pace 0.1: raw is normal
        seen.append(d.mode)
    assert seen == ["hard", "lean", "lean", "shift", "shift", "normal"]


def test_reading_between_leave_and_enter_holds_the_mode_and_clears_the_wait() -> None:
    t = at(50)
    state: dict[str, Any] = {"mode": "shift", "pending_since": t - 5 * 60}
    d, state = pace.decide(cache(42, t), t, state)  # pace 0.84: under enter 0.90, above leave 0.80
    assert d.mode == "shift"
    assert state["pending_since"] is None
    d, state = pace.decide(cache(30, t + STEP), t + STEP, state)  # the wait restarts
    assert d.mode == "shift"


@pytest.mark.parametrize(
    ("mode", "used", "held"),
    [
        ("shift", 40, True),  # 0.80 is not below 0.80
        ("shift", 39.5, False),
        ("lean", 46, True),  # 0.92
        ("lean", 45.5, False),
        ("hard", 57.5, True),  # 1.15
        ("hard", 57, False),
    ],
)
def test_leave_lines(mode: str, used: float, held: bool) -> None:
    t = at(50)
    state: dict[str, Any] = {"mode": mode, "pending_since": t - STEP}
    d, _ = pace.decide(cache(used, t), t, state)
    stepped_down = d.mode != mode
    assert stepped_down is (not held)


def test_hard_also_needs_used_under_80_to_leave() -> None:
    t = at(90)
    state: dict[str, Any] = {"mode": "hard", "pending_since": t - STEP}
    d, _ = pace.decide(cache(80, t), t, state)  # pace 0.89 but used 80
    assert d.mode == "hard"
    d, _ = pace.decide(cache(79, t), t, state)
    assert d.mode == "lean"


def test_lockdown_leaves_when_no_window_is_full() -> None:
    t = at(50)
    state: dict[str, Any] = {"mode": "lockdown", "pending_since": t - STEP}
    five = {"label": "5h", "used_percent": 100, "resets_at": t + 100, "captured_at": t}
    assert pace.decide(cache(60, t, more=[five]), t, state)[0].mode == "lockdown"
    assert pace.decide(cache(60, t), t, state)[0].mode == "hard"


def test_garbage_state_is_ignored() -> None:
    for state in ({"mode": "banana"}, {"mode": 5}, {"pending_since": "x"}, {}):
        assert pace.decide(cache(10, at(50)), at(50), state)[0].mode == "normal"


def test_unknown_keeps_state_for_the_next_good_reading() -> None:
    state = {"mode": "hard", "pending_since": None}
    _, kept = pace.decide(cache(10, at(50), captured_ago=7200), at(50), state)
    assert kept == state


# the security route: never reads the mode
class Tripwire:
    """A mode that raises if anything looks at it."""

    def __getattribute__(self, name: str) -> Any:
        raise AssertionError(f"mode read: {name}")

    def __eq__(self, other: object) -> bool:
        raise AssertionError("mode compared")

    def __hash__(self) -> int:
        raise AssertionError("mode hashed")

    def __index__(self) -> int:
        raise AssertionError("mode indexed")

    def __str__(self) -> str:
        raise AssertionError("mode stringified")


def test_security_review_is_daybreak_in_every_mode() -> None:
    assert [pace.route("security-review", m) for m in pace.MODES] == ["D"] * 6


def test_security_review_never_reads_the_mode_1000_random_inputs() -> None:
    rng = random.Random(429)  # noqa: S311 - a seeded test generator, not a secret
    pool: list[object] = [*pace.MODES, "", "banana", None, 7, -1, 1e9, b"x", [], {}, Tripwire()]
    for _ in range(1000):
        mode = rng.choice(pool) if rng.random() < 0.5 else "".join(rng.choice("abcxyz") for _ in range(8))
        assert pace.route("security-review", mode) == "D"
    assert pace.route("security-review", Tripwire()) == "D"


def test_other_classes_follow_the_table_and_unknown_routes_as_lean() -> None:
    assert pace.route("implementer-specified", "normal") == "C"
    assert pace.route("implementer-specified", "shift") == "X"
    assert pace.route("implementer-specified", "unknown") == "X"
    assert pace.route("design-judgment", "lockdown") == "C"
    assert pace.route("mechanical", "hard") == "L"
    with pytest.raises(ValueError, match="unknown task class"):
        pace.route("nonsense", "normal")


# CLI
def write_cache(path: Path, used: float, now: float, **kw: Any) -> None:
    path.write_text(json.dumps(cache(used, now, **kw)), encoding="utf-8")


def test_cli_rejects_symlinked_cache_and_writable_state(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    now = at(50)
    real_cache = tmp_path / "real.json"
    linked_cache = tmp_path / "linked.json"
    write_cache(real_cache, 10, now)
    linked_cache.symlink_to(real_cache)

    pace.run(["--cache", str(linked_cache), "--no-state"], now=now)
    assert "mode=unknown" in capsys.readouterr().out

    state = tmp_path / "state.json"
    state.write_text(json.dumps({"mode": "hard", "pending_since": None}), encoding="utf-8")
    state.chmod(0o666)
    pace.run(["--cache", str(real_cache), "--state", str(state), "--json"], now=now)
    assert json.loads(capsys.readouterr().out)["mode"] == "normal"


def test_save_state_does_not_use_predictable_pid_temp_file(tmp_path: Path) -> None:
    state = tmp_path / "state.json"
    predictable = tmp_path / f"{state.name}.{os.getpid()}.tmp"
    victim = tmp_path / "victim.json"
    victim.write_text("leave me alone", encoding="utf-8")
    predictable.symlink_to(victim)

    pace.save_state(state, {"mode": "normal"})

    assert victim.read_text(encoding="utf-8") == "leave me alone"
    assert not state.is_symlink()
    assert json.loads(state.read_text(encoding="utf-8")) == {"mode": "normal"}
    assert state.stat().st_mode & 0o777 == 0o600


def test_save_state_uses_private_atomic_temp_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = tmp_path / "state.json"
    victim = tmp_path / "victim.json"
    victim.write_text("leave me alone", encoding="utf-8")
    # Predictable names an implementation could pick for its temp file; each is a symlink to the victim.
    predictable = [
        state.with_suffix(".tmp"),
        tmp_path / f".{state.name}.{os.getpid()}.tmp",
        tmp_path / f"{state.name}.{os.getpid()}.tmp",
    ]
    for name in predictable:
        name.symlink_to(victim)
    replacements: list[tuple[Path, Path]] = []
    real_replace = os.replace

    def record_replace(source: os.PathLike[str], destination: os.PathLike[str]) -> None:
        replacements.append((Path(source), Path(destination)))
        real_replace(source, destination)

    monkeypatch.setattr(os, "replace", record_replace)

    pace.save_state(state, {"mode": "normal"})

    assert victim.read_text(encoding="utf-8") == "leave me alone"
    assert json.loads(state.read_text(encoding="utf-8")) == {"mode": "normal"}
    assert state.stat().st_mode & 0o777 == 0o600
    assert len(replacements) == 1
    temporary, destination = replacements[0]
    assert temporary.parent == state.parent
    assert temporary not in predictable
    assert temporary != state
    assert destination == state
    assert not temporary.exists()


def test_save_state_preserves_original_error_and_removes_temp_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = tmp_path / "state.json"
    temporary: Path | None = None
    real_unlink = Path.unlink

    def fail_replace(source: os.PathLike[str], _: os.PathLike[str]) -> None:
        nonlocal temporary
        temporary = Path(source)
        raise OSError("original write failure")

    def unlink_then_fail(path: Path, *, missing_ok: bool = False) -> None:
        real_unlink(path, missing_ok=missing_ok)
        raise OSError("cleanup failure")

    monkeypatch.setattr(os, "replace", fail_replace)
    monkeypatch.setattr(Path, "unlink", unlink_then_fail)

    with pytest.raises(OSError, match="original write failure"):
        pace.save_state(state, {"mode": "normal"})

    assert temporary is not None
    assert temporary.parent == state.parent
    assert not temporary.exists()


def test_relative_xdg_cache_home_uses_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_CACHE_HOME", "relative-cache")
    assert pace.default_cache_path() == (Path.home() / ".cache" / "safo" / "claude-usage.json")


def test_relative_xdg_state_home_uses_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", "relative-state")
    assert pace.default_state_path() == (Path.home() / ".local" / "state" / "safo" / "pace-mode.json")


def test_cli_prints_one_line_and_exits_0(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = tmp_path / "c.json"
    write_cache(f, 32, at(43.2), captured_ago=60)
    assert pace.run(["--cache", str(f), "--no-state"], now=at(43.2)) == 0
    assert capsys.readouterr().out == "mode=normal pace=0.74x used=32 elapsed=43.2 age=60\n"


@pytest.mark.parametrize("content", [None, "", "{not json", "[]", '{"windows": 3}'])
def test_cli_missing_or_garbage_cache_is_unknown_exit_0(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], content: str | None
) -> None:
    f = tmp_path / "c.json"
    if content is not None:
        f.write_text(content, encoding="utf-8")
    assert pace.run(["--cache", str(f), "--no-state"], now=at(10)) == 0
    out = capsys.readouterr().out
    assert out.startswith("mode=unknown pace=- used=- elapsed=- age=-")
    assert out.count("\n") == 1


def test_cli_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = tmp_path / "c.json"
    write_cache(f, 50, at(50))
    pace.run(["--cache", str(f), "--json", "--no-state"], now=at(50))
    out = json.loads(capsys.readouterr().out)
    assert (out["mode"], out["pace"], out["reason"]) == ("lean", 1.0, "ok")


def test_cli_state_makes_step_down_survive_processes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f, s = tmp_path / "c.json", tmp_path / "state" / "s.json"
    t = at(50)
    s.parent.mkdir()
    s.write_text(json.dumps({"mode": "shift", "pending_since": None}), encoding="utf-8")
    modes = []
    for now in (t, t + STEP):
        write_cache(f, 30, now)
        pace.run(["--cache", str(f), "--state", str(s), "--json"], now=now)
        modes.append(json.loads(capsys.readouterr().out)["mode"])
    assert modes == ["shift", "normal"]
    assert oct(s.stat().st_mode & 0o777) == "0o600"
    assert not list(s.parent.glob("*.tmp"))


def test_cli_internal_error_is_json_when_requested(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_: object) -> None:
        raise RuntimeError("x")

    monkeypatch.setattr(pace, "decide", boom)
    assert pace.run(["--cache", str(tmp_path / "none"), "--json", "--no-state"], now=1.0) == 0
    assert json.loads(capsys.readouterr().out) == {"error": "x"}


def test_cli_internal_error_with_double_colon_and_newline_is_still_one_json_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_: object) -> None:
        raise RuntimeError("bad path C::tools::x\nnested ::error:: and more ::::")

    monkeypatch.setattr(pace, "read_json_reason", boom)
    assert pace.run(["--cache", str(tmp_path / "none"), "--json", "--no-state"], now=1.0) == 0
    out = capsys.readouterr().out
    assert out.count("\n") == 1 and out.endswith("\n")
    payload = json.loads(out)
    assert "error" in payload
    assert "::" not in payload["error"]


def test_runtime_is_under_100_ms(tmp_path: Path) -> None:
    f = tmp_path / "c.json"
    write_cache(f, 32, at(43.2))
    start = time.perf_counter()
    for _ in range(20):
        pace.run(["--cache", str(f), "--no-state"], now=at(43.2))
    assert (time.perf_counter() - start) / 20 < 0.1


# #749: a directory writable only by the owner's private group, an honest refusal reason, the stale lower bound
class _Account:
    def __init__(self, name: str, uid: int, gid: int) -> None:
        self.pw_name, self.pw_uid, self.pw_gid = name, uid, gid


class _Group:
    gr_name = "me"

    def __init__(self, members: list[str]) -> None:
        self.gr_mem = members


def _shim_accounts(monkeypatch: pytest.MonkeyPatch, members: list[str], others_with_gid: int = 0) -> None:
    import grp
    import pwd

    me = _Account("me", os.geteuid(), os.getegid())
    people = [me, *[_Account(f"x{n}", os.geteuid() + 1 + n, os.getegid()) for n in range(others_with_gid)]]
    monkeypatch.setattr(pwd, "getpwuid", lambda uid: me)
    monkeypatch.setattr(pwd, "getpwall", lambda: people)
    monkeypatch.setattr(grp, "getgrgid", lambda gid: _Group(members))


def _cli_json(args: list[str], now: float, capsys: pytest.CaptureFixture[str]) -> dict[str, Any]:
    assert pace.run([*args, "--json"], now=now) == 0
    return json.loads(capsys.readouterr().out)  # type: ignore[no-any-return]


def _group_dir_cache(tmp_path: Path, mode: int, now: float) -> Path:
    folder = tmp_path / "cache"
    folder.mkdir()
    path = folder / "claude-usage.json"
    write_cache(path, 10, now)
    folder.chmod(mode)
    return path


def test_private_group_writable_cache_directory_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    now = at(50)
    _shim_accounts(monkeypatch, members=["me"])
    path = _group_dir_cache(tmp_path, 0o775, now)
    out = _cli_json(["--cache", str(path), "--no-state"], now, capsys)
    assert (out["mode"], out["reason"]) == ("normal", "ok")


@pytest.mark.parametrize(
    ("members", "others", "dir_mode"),
    [(["me", "other"], 0, 0o775), ([], 1, 0o775), (["me"], 0, 0o757), (["me"], 0, 0o777)],
    ids=["shared-group-member", "other-primary-group", "other-writable", "world-writable"],
)
def test_other_writers_stay_refused_with_untrusted_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    members: list[str],
    others: int,
    dir_mode: int,
) -> None:
    now = at(50)
    _shim_accounts(monkeypatch, members=members, others_with_gid=others)
    path = _group_dir_cache(tmp_path, dir_mode, now)
    out = _cli_json(["--cache", str(path), "--no-state"], now, capsys)
    assert (out["mode"], out["reason"]) == ("unknown", "untrusted-path")


def test_group_lookup_error_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import grp

    now = at(50)
    _shim_accounts(monkeypatch, members=["me"])

    def fail(gid: int) -> _Group:
        raise KeyError(gid)

    monkeypatch.setattr(grp, "getgrgid", fail)
    path = _group_dir_cache(tmp_path, 0o775, now)
    assert _cli_json(["--cache", str(path), "--no-state"], now, capsys)["reason"] == "untrusted-path"


def test_group_writable_file_stays_refused_even_in_a_private_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    now = at(50)
    _shim_accounts(monkeypatch, members=["me"])
    path = _group_dir_cache(tmp_path, 0o700, now)
    path.chmod(0o664)
    assert _cli_json(["--cache", str(path), "--no-state"], now, capsys)["reason"] == "untrusted-path"


def test_symlinked_cache_reports_untrusted_path_and_a_missing_cache_reports_no_cache(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    now = at(50)
    real = tmp_path / "real.json"
    link = tmp_path / "link.json"
    write_cache(real, 10, now)
    link.symlink_to(real)
    assert _cli_json(["--cache", str(link), "--no-state"], now, capsys)["reason"] == "untrusted-path"
    assert _cli_json(["--cache", str(tmp_path / "none.json"), "--no-state"], now, capsys)["reason"] == "no-cache"


@pytest.mark.parametrize(("used", "mode"), [(60, "lean"), (80, "hard"), (46, "shift")])
def test_stale_high_reading_is_a_lower_bound_and_keeps_its_mode(used: float, mode: str) -> None:
    now = at(50)
    d, state = pace.decide(cache(used, now, captured_ago=3 * 3600), now, {"mode": "normal", "pending_since": None})
    assert (d.mode, d.reason) == (mode, "stale-lower-bound")
    assert state == {"mode": "normal", "pending_since": None}  # a stale reading never writes the hysteresis state
    assert "reason=stale-lower-bound" in pace.format_line(d)


@pytest.mark.parametrize("used", [0, 20, 44])
def test_stale_low_reading_never_relaxes_the_mode(used: float) -> None:
    now = at(50)
    saved = {"mode": "hard", "pending_since": None}
    d, state = pace.decide(cache(used, now, captured_ago=3 * 3600), now, saved)
    assert (d.mode, d.reason) == ("unknown", "stale")
    assert state == saved


def test_stale_reading_uses_elapsed_now_so_it_is_only_a_lower_bound() -> None:
    now = at(50)
    d, _ = pace.decide(cache(60, now, captured_ago=3 * 3600), now)
    assert d.pace == pytest.approx(60 / 50)


# #750 review: a stale reading never relaxes the saved mode; a refusal reason names its real cause
@pytest.mark.parametrize(
    ("saved", "used", "shown"),
    [("hard", 60, "hard"), ("lockdown", 80, "lockdown"), ("lean", 46, "lean"), ("normal", 60, "lean")],
)
def test_stale_lower_bound_never_drops_below_the_saved_mode(saved: str, used: float, shown: str) -> None:
    now = at(50)
    state = {"mode": saved, "pending_since": None}
    d, new_state = pace.decide(cache(used, now, captured_ago=3 * 3600), now, state)
    assert (d.mode, d.reason) == (shown, "stale-lower-bound")
    assert new_state == state


def test_oversized_cache_reports_too_large(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "big.json"
    path.write_text(" " * (bounded.MAX_BYTES + 10), encoding="utf-8")
    assert _cli_json(["--cache", str(path), "--no-state"], at(50), capsys)["reason"] == "too-large"


def test_read_failure_reports_unreadable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "c.json"
    write_cache(path, 10, at(50))

    def fail(*_a: object, **_k: object) -> int:
        raise OSError("boom")

    monkeypatch.setattr(os, "read", fail)
    assert _cli_json(["--cache", str(path), "--no-state"], at(50), capsys)["reason"] == "unreadable"


def test_lock_timeout_does_not_write(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import fcntl
    import os

    state = tmp_path / "state.json"
    lock = tmp_path / "state.json.lock"
    fd = os.open(lock, os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    monkeypatch.setattr(pace, "LOCK_WAIT_SECONDS", 0.01)
    try:
        assert pace.read_decision(tmp_path / "missing", state).mode == "unknown"
        assert not state.exists()
    finally:
        os.close(fd)


def test_older_decision_cannot_overwrite_newer_state(tmp_path: Path) -> None:
    import json

    state = tmp_path / "state.json"
    state.write_text(json.dumps({"mode": "hard", "pending_since": 2000, "updated": 2000}))
    state.chmod(0o600)
    cache = tmp_path / "cache.json"
    cache.write_text(
        json.dumps(
            {
                "windows": [
                    {
                        "label": "weekly",
                        "used_percent": 10,
                        "resets_at": 1000 + pace.WEEK_SECONDS / 2,
                        "captured_at": 1000,
                    }
                ]
            }
        )
    )
    cache.chmod(0o600)
    pace.read_decision(cache, state, now=1000)
    assert json.loads(state.read_text())["updated"] == 2000
    assert json.loads(state.read_text())["pending_since"] == 2000


def test_concurrent_decisions_serialize_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import threading

    state = tmp_path / "state.json"
    entered = threading.Event()
    release = threading.Event()
    calls: list[int] = []
    original = pace.save_state

    def delayed_save(path: Path, value: object) -> None:
        calls.append(1)
        if len(calls) == 1:
            entered.set()
            assert release.wait(2)
        original(path, value)  # type: ignore[arg-type]

    monkeypatch.setattr(pace, "save_state", delayed_save)
    monkeypatch.setattr(pace, "LOCK_WAIT_SECONDS", 2.0)
    monkeypatch.setattr(pace, "decide", lambda data, now, saved: (pace.Decision("normal", "ok"), {"updated": now}))
    first = threading.Thread(target=pace.read_decision, kwargs={"state": state, "now": 1})
    second = threading.Thread(target=pace.read_decision, kwargs={"state": state, "now": 2})
    first.start()
    assert entered.wait(2)
    second.start()
    release.set()
    first.join(3)
    second.join(3)
    assert not first.is_alive() and not second.is_alive()
    assert pace.read_json(state) == {"updated": 2}


@pytest.mark.parametrize("mode", [*pace.MODES, "invalid"])
def test_live_host_stays_on_claude(mode: str) -> None:
    assert not may_use_cyber_tier("live-host")
    assert pace.route("live-host", mode) == "C"


def test_existing_pace_routes() -> None:
    expected = {
        "public-copy": "XXXXX",
        "text-local": "LLLLL",
        "implementer-specified": "CXXXX",
        "second-review": "CXXXX",
        "mechanical": "CCCLX",
        "design-judgment": "CCCCC",
        "web-read": "CCCCC",
        "merge-ci-wait": "SSSSS",
    }
    for cls, letters in expected.items():
        assert "".join(pace.route(cls, mode) for mode in pace.LADDER) == letters


@pytest.mark.parametrize("capture", [False, "invalid", -1, float("nan"), float("inf")])
def test_malformed_row_capture_cannot_confirm_lower_usage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capture: object
) -> None:
    now = at(50)
    monkeypatch.setattr(highwater, "_boot_id", lambda: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
    monkeypatch.setattr(time, "monotonic", lambda: now)
    with ExitStack() as stack:
        fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
        stack.callback(os.close, fd)
        monkeypatch.setattr(highwater, "_directory", lambda *_: fd)
        pace._apply_history(cache(80, now), tmp_path, now, persist=True)
        for offset in (1, 451, 901):
            now = at(50) + offset
            data = cache(10, now)
            data["captured_at"] = now
            row = data["windows"][0]
            row["captured_at"] = capture
            pace._apply_history(data, tmp_path, now, persist=True)
            assert row["used_percent"] == 80


def test_usage_history_across_resets_and_read_only(tmp_path: Path) -> None:
    source, state = tmp_path / "usage.json", tmp_path / "pace-mode.json"
    history = tmp_path / "usage-highwater.json"
    now = at(50)

    def read(pct: float, reset: float, *, persist: bool = True) -> float | None:
        source.write_text(json.dumps(cache(pct, now, resets=reset)))
        return pace.read_decision(source, state, now=now, persist=persist).used

    assert read(38, RESETS, persist=False) == 38
    assert not history.exists()
    assert read(38, RESETS) == 38
    assert history.stat().st_mode & 0o777 == 0o600
    before = history.stat()
    now += 1
    assert read(6, RESETS, persist=False) == 38
    assert read(89, RESETS, persist=False) == 89
    assert history.stat().st_ino == before.st_ino
    assert read(6, RESETS) == 38
    before = history.stat()  # First observation saved. Replays with jitter must not republish it.
    for jitter in (0, -60, 60):
        assert read(6, RESETS + jitter) == 38
    assert history.stat().st_ino == before.st_ino
    assert read(40, RESETS) == 40
    assert read(2, RESETS + 61) == 2
    assert read(1, RESETS) == 2
    assert json.loads(history.read_text())["claude-code:weekly"] == {
        "used_pct": 2,
        "resets_at": RESETS + 61,
        "updated_at": now,
    }
    assert read(1, RESETS + 61) == 2


@pytest.mark.parametrize("kind", ["symlink", "corrupt", "mode", "duplicate", "oversized", "invalid"])
def test_untrusted_usage_history_is_untouched(tmp_path: Path, kind: str) -> None:
    history = tmp_path / "usage-highwater.json"
    target = tmp_path / "target" if kind == "symlink" else history
    original = {
        "corrupt": "{",
        "duplicate": '{"a":1,"a":2}',
        "invalid": '{"claude-code:weekly":{}}',
        "oversized": " " * 65536 + "{}",
    }.get(kind, "{}")
    target.write_text(original)
    target.chmod(0o644 if kind == "mode" else 0o600)
    if kind == "symlink":
        history.symlink_to(target)
    source = tmp_path / "usage.json"
    source.write_text(json.dumps(cache(6, at(50))))
    assert pace.read_decision(source, tmp_path / "state.json", now=at(50)).used == 6
    assert history.is_symlink() == (kind == "symlink")
    assert target.read_text() == original


def test_sync_then_balance_one_decision(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    now = at(50)
    source, target = tmp_path / "snapshot.json", tmp_path / "cache" / "agy.json"
    snapshot = {
        "captured_at": now,
        "antigravity": {
            "gemini_weekly": {"used_pct": 20, "resets_at": RESETS},
            "gemini_5h": {"used_pct": 5, "resets_in_s": 1000},
            "3p_weekly": {"used_pct": 0},
            "3p_5h": {"used_pct": 0},
        },
    }
    source.write_text(json.dumps(snapshot))
    source.chmod(0o600)
    args = [
        "--sync-agy",
        "--balance",
        "--task-class",
        "implementer",
        "--data-class",
        "public",
        "--agy-snapshot",
        str(source),
        "--agy-cache",
        str(target),
        "--json",
        "--no-state",
        "--effort",
        "S",
    ]
    assert pace.run(args, now=now) == 0
    out = json.loads(capsys.readouterr().out)
    assert (out["pool"], out["tier"], out["model"]) == ("agy-gemini", "T1_SMALL", "gemini-helium-high")
    assert target.stat().st_mode & 0o777 == 0o600
    source.write_text("{}")
    assert pace.run(args, now=now) == 1
    assert json.loads(capsys.readouterr().out)["synced"] is False


def test_router_telemetry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    from safo import router_telemetry

    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    path = tmp_path / "safo" / "router-telemetry.jsonl"
    for rounds, delta, escalated in ((None, None, False), (2, 0.75, True), (0, 1, False)):
        router_telemetry.record(
            deterministic_tier="T0_MECHANICAL",
            model="gemini-helium-low",
            effort="XS",
            escalated=escalated,
            rounds_to_clear=rounds,
            quota_pct_delta=delta,
        )
    assert path.stat().st_mode & 0o777 == 0o600
    assert pace.run(["--report", "--json"]) == 0
    (group,) = json.loads(capsys.readouterr().out)["groups"]
    assert (group["count"], group["outcomes"], group["pass_rate"]) == (3, 2, 0.5)
    assert (group["escalation_rate"], group["quota_pct_delta"]) == (1 / 3, 1.75)
    path.chmod(0o644)
    assert pace.run(["--report", "--json"]) == 1
    assert json.loads(capsys.readouterr().out) == {"error": "telemetry-unavailable"}
    with pytest.raises(ValueError):
        router_telemetry.record(
            deterministic_tier="T0_MECHANICAL", model="gemini-helium-low", effort="XS", escalated=False
        )


@pytest.mark.parametrize("row", [None, [{}], "string", 42])
def test_telemetry_non_object(row: object, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    from safo import agy_quota, router_telemetry

    raw = (json.dumps(row) + "\n").encode()
    monkeypatch.setattr(agy_quota, "_read_trusted_file", lambda *a, **kw: (raw, 0.0))
    assert pace.run(["--report", "--json"]) == 1
    assert json.loads(capsys.readouterr().out) == {"error": "telemetry-unavailable"}
    with pytest.raises(ValueError, match="invalid telemetry"):
        router_telemetry._validate(row)


def test_lead_no_advice_silent(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    from safo import lead_advice

    monkeypatch.setattr(lead_advice, "advise_lead", lambda session, task: "" if not session else task)
    assert pace.run(["--advise-lead", "--json"]) == 0
    assert capsys.readouterr().out == ""
    assert pace.run(["--advise-lead", "--session-id", "s", "--task-class", "mechanical", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {"advice": "mechanical"}


def test_balance_escalation_requires_launcher_proof(monkeypatch: pytest.MonkeyPatch) -> None:
    import argparse

    from safo import multipool

    args = argparse.Namespace(task_class="implementer", effort="S", label=["high-findings"])
    monkeypatch.setenv("SAFO_ATTEMPT", "2")
    monkeypatch.delenv("SAFO_ESCALATION_PROOF", raising=False)
    assert not multipool.score_cli(args, {}).escalated
    monkeypatch.setenv("SAFO_ESCALATION_PROOF", "high-findings")
    route = multipool.score_cli(args, {})
    assert route.escalated and route.tier == "T2_STANDARD"
    monkeypatch.setenv("SAFO_ATTEMPT", "invalid")
    assert not multipool.score_cli(args, {}).escalated


def test_cli_record_outcome(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    args = ["--record-outcome", "--tier", "T1_SMALL", "--model", "gemini-low", "--effort", "S", "--json"]
    assert pace.run([*args, "--rounds", "2", "--escalated", "--quota-delta", "0.5"]) == 0
    assert json.loads(capsys.readouterr().out) == {"recorded": True}
    assert pace.run([*args, "--rounds", "0"]) == 0
    capsys.readouterr()
    assert pace.run([*args, "--rounds", "1", "--quota-delta", "nan"]) == 1
    assert json.loads(capsys.readouterr().out) == {"error": "outcome-rejected"}
    assert pace.run(["--report", "--json"]) == 0
    (group,) = json.loads(capsys.readouterr().out)["groups"]
    assert group["count"] == group["outcomes"] == 2
    assert group["pass_rate"] == group["escalation_rate"] == group["quota_pct_delta"] == 0.5
    assert group["rounds_to_clear"] == 2
    with pytest.raises(SystemExit):
        pace.run([*args, "--rounds", "4"])
