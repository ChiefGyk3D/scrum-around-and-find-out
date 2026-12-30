# SPDX-License-Identifier: Apache-2.0
"""Unit and adversarial tests for `safo budgets` circuit breakers (Gap 27, #1305)."""

from __future__ import annotations

import datetime as dt
import io
import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest

from safo import budgets, cli
from safo.errors import ConfigError
from safo.modes import hooks as hooks_mode
from safo.modes import load_all


def _state_dir(tmp_path: Path) -> Path:
    d = tmp_path / "budgets_state"
    d.mkdir(mode=0o700)
    os.chmod(d, 0o700)
    return d


def test_budgets_mode_is_registered_and_in_top_level_commands() -> None:
    assert "budgets" in load_all()
    assert "budgets" in hooks_mode.TOP_LEVEL_COMMANDS


def test_init_record_warn_trip_and_sticky_trip(tmp_path: Path) -> None:
    sdir = _state_dir(tmp_path)
    limits = budgets.BudgetLimits(
        max_tokens=1000,
        max_wall_seconds=120,
        max_tool_calls=10,
        max_subagents=4,
        max_retries=3,
        soft_warn_pct=75,
    )
    v0 = budgets.init_budget(sdir, scope="task", budget_id="t-1", limits=limits, now=1000.0)
    assert v0.verdict == "ok" and v0.exit_code == 0 and not v0.tripped

    # File permissions must be exact 0600 on state and lock files.
    json_files = list(sdir.glob("task-*.json"))
    assert len(json_files) == 1
    assert stat.S_IMODE(json_files[0].stat().st_mode) == 0o600
    assert stat.S_IMODE((sdir / ".budgets.lock").stat().st_mode) == 0o600

    # Below 75%: ok
    v1 = budgets.record_usage(
        sdir,
        scope="task",
        budget_id="t-1",
        delta=budgets.BudgetDelta(tokens=749, tool_calls=5, subagents=1, retries=1),
        now=1010.0,
    )
    assert v1.verdict == "ok" and v1.exit_code == 0 and not v1.warn_reasons

    # At 75% (750/1000): warn, still exit 0
    v2 = budgets.record_usage(
        sdir,
        scope="task",
        budget_id="t-1",
        delta=budgets.BudgetDelta(tokens=1),
        now=1015.0,
    )
    assert v2.verdict == "warn" and v2.exit_code == 0
    assert any("tokens at 750/1000" in r for r in v2.warn_reasons)

    # At 100% (1000/1000): trip, exit 1
    v3 = budgets.record_usage(
        sdir,
        scope="task",
        budget_id="t-1",
        delta=budgets.BudgetDelta(tokens=250),
        now=1020.0,
    )
    assert v3.verdict == "trip" and v3.exit_code == 1 and v3.tripped
    assert any("tokens reached 1000/1000" in r for r in v3.trip_reasons)

    # Sticky trip: subsequent zero-delta check remains tripped
    v4 = budgets.check_budget(sdir, scope="task", budget_id="t-1", now=1021.0)
    assert v4.verdict == "trip" and v4.exit_code == 1 and v4.tripped

    # Auditable reset clears counters and trip while preserving limits and incrementing reset_count
    v5 = budgets.reset_budget(sdir, scope="task", budget_id="t-1", reason="owner approved continuation", now=1030.0)
    assert v5.verdict == "ok" and v5.exit_code == 0 and not v5.tripped
    assert v5.reset_count == 1 and v5.used["tokens"] == 0 and v5.limits["max_tokens"] == 1000


def test_wall_clock_elapsed_trips_even_without_explicit_delta(tmp_path: Path) -> None:
    sdir = _state_dir(tmp_path)
    limits = budgets.BudgetLimits(max_wall_seconds=60, soft_warn_pct=75)
    budgets.init_budget(sdir, scope="task", budget_id="wall-1", limits=limits, now=2000.0)

    warn_v = budgets.check_budget(sdir, scope="task", budget_id="wall-1", now=2045.0)
    assert warn_v.verdict == "warn" and warn_v.effective_wall_seconds == 45

    trip_v = budgets.check_budget(sdir, scope="task", budget_id="wall-1", now=2060.0)
    assert trip_v.verdict == "trip" and trip_v.exit_code == 1 and trip_v.tripped

    # Even if clock skews earlier later, persisted trip remains tripped.
    after_v = budgets.check_budget(sdir, scope="task", budget_id="wall-1", now=2010.0)
    assert after_v.verdict == "trip" and after_v.tripped


def test_parent_swarm_cascade_and_atomic_validation(tmp_path: Path) -> None:
    sdir = _state_dir(tmp_path)
    budgets.init_budget(
        sdir,
        scope="swarm",
        budget_id="sw-1",
        limits=budgets.BudgetLimits(max_tool_calls=5, max_subagents=2),
        now=3000.0,
    )
    budgets.init_budget(
        sdir,
        scope="task",
        budget_id="tk-1",
        limits=budgets.BudgetLimits(max_tool_calls=20),
        now=3000.0,
    )
    # Task is under its own ceiling (5/20), but parent swarm hits 5/5 -> combined trip.
    v = budgets.record_usage(
        sdir,
        scope="task",
        budget_id="tk-1",
        delta=budgets.BudgetDelta(tool_calls=5),
        swarm_id="sw-1",
        now=3005.0,
    )
    assert v.verdict == "trip" and v.exit_code == 1
    assert v.swarm_verdict is not None and v.swarm_verdict.verdict == "trip"
    assert any("parent swarm sw-1 tripped" in r for r in v.trip_reasons)

    # Atomicity: if swarm state is missing, task state must NOT be mutated.
    before = budgets.check_budget(sdir, scope="task", budget_id="tk-1", now=3006.0)
    with pytest.raises(budgets.BudgetError, match="not initialized"):
        budgets.record_usage(
            sdir,
            scope="task",
            budget_id="tk-1",
            delta=budgets.BudgetDelta(tool_calls=3),
            swarm_id="missing-swarm",
            now=3007.0,
        )
    after = budgets.check_budget(sdir, scope="task", budget_id="tk-1", now=3008.0)
    assert after.used["tool_calls"] == before.used["tool_calls"]


def test_adversarial_tampered_sha256_fails_closed(tmp_path: Path) -> None:
    sdir = _state_dir(tmp_path)
    budgets.init_budget(
        sdir,
        scope="task",
        budget_id="tamper-1",
        limits=budgets.BudgetLimits(max_retries=2),
        now=4000.0,
    )
    state_file = next(sdir.glob("task-*.json"))
    data = json.loads(state_file.read_text(encoding="utf-8"))
    # Attacker tries to raise limit without knowing/matching canonical state_sha256
    data["limits"]["max_retries"] = 9999
    state_file.write_text(json.dumps(data), encoding="utf-8")
    os.chmod(state_file, 0o600)

    with pytest.raises(budgets.BudgetTamperError, match="SHA-256"):
        budgets.check_budget(sdir, scope="task", budget_id="tamper-1", now=4005.0)


def test_adversarial_symlink_fifo_hardlink_and_bad_mode_refused(tmp_path: Path) -> None:
    sdir = _state_dir(tmp_path)
    budgets.init_budget(
        sdir,
        scope="task",
        budget_id="sec-1",
        limits=budgets.BudgetLimits(max_tokens=500),
        now=5000.0,
    )
    state_file = next(sdir.glob("task-*.json"))
    raw_bytes = state_file.read_bytes()

    # 1. Wrong file mode (0640 instead of 0600)
    state_file.chmod(0o640)
    with pytest.raises(budgets.BudgetTamperError, match="0600"):
        budgets.check_budget(sdir, scope="task", budget_id="sec-1", now=5001.0)
    state_file.chmod(0o600)

    # 2. Multi-link hardlink
    alias = sdir / "hardlink.json"
    os.link(state_file, alias)
    with pytest.raises(budgets.BudgetTamperError, match="hardlinks"):
        budgets.check_budget(sdir, scope="task", budget_id="sec-1", now=5001.0)
    alias.unlink()

    # 3. Symlink state file
    decoy = tmp_path / "decoy.json"
    decoy.write_bytes(raw_bytes)
    os.chmod(decoy, 0o600)
    state_file.unlink()
    state_file.symlink_to(decoy)
    with pytest.raises(budgets.BudgetTamperError, match="symbolic link"):
        budgets.check_budget(sdir, scope="task", budget_id="sec-1", now=5001.0)
    state_file.unlink()

    # 4. FIFO state file (must not hang!)
    os.mkfifo(state_file, 0o600)
    with pytest.raises(budgets.BudgetTamperError, match="regular file"):
        budgets.check_budget(sdir, scope="task", budget_id="sec-1", now=5001.0)
    state_file.unlink()

    # 5. Symlinked state directory
    link_dir = tmp_path / "link_state_dir"
    link_dir.symlink_to(sdir)
    with pytest.raises(budgets.BudgetTamperError, match="symbolic link"):
        budgets.check_budget(link_dir, scope="task", budget_id="sec-1", now=5001.0)

    # 6. Overly permissive state directory (0740 instead of 0700)
    sdir.chmod(0o740)
    with pytest.raises(budgets.BudgetTamperError, match="0700"):
        budgets.check_budget(sdir, scope="task", budget_id="sec-1", now=5001.0)
    sdir.chmod(0o700)


def test_adversarial_duplicate_keys_bool_as_int_and_swap_refused(tmp_path: Path) -> None:
    sdir = _state_dir(tmp_path)
    budgets.init_budget(
        sdir,
        scope="task",
        budget_id="swap-a",
        limits=budgets.BudgetLimits(max_tokens=100),
        now=6000.0,
    )
    budgets.init_budget(
        sdir,
        scope="task",
        budget_id="swap-b",
        limits=budgets.BudgetLimits(max_tokens=100),
        now=6000.0,
    )
    file_a = sdir / budgets._state_filename("task", "swap-a")
    file_b = sdir / budgets._state_filename("task", "swap-b")

    # Swapping signed state file B into A's filename must fail scope/id check!
    saved_a = file_a.read_bytes()
    file_a.write_bytes(file_b.read_bytes())
    os.chmod(file_a, 0o600)
    with pytest.raises(budgets.BudgetTamperError, match="mismatch"):
        budgets.check_budget(sdir, scope="task", budget_id="swap-a", now=6001.0)

    # Duplicate JSON key must fail closed
    dup = saved_a.decode("utf-8").replace('"v":1', '"v":1,"v":1')
    file_a.write_text(dup, encoding="utf-8")
    os.chmod(file_a, 0o600)
    with pytest.raises(budgets.BudgetTamperError, match="JSON"):
        budgets.check_budget(sdir, scope="task", budget_id="swap-a", now=6001.0)

    # Bool masquerading as int in limits/delta rejected at validation boundary
    bad_bool: Any = True
    with pytest.raises(ConfigError):
        budgets.BudgetLimits(max_tokens=bad_bool)
    with pytest.raises(ConfigError):
        budgets.BudgetLimits()
    with pytest.raises(ConfigError):
        budgets.BudgetDelta(tokens=-1)


def test_cli_budgets_end_to_end_and_double_colon_safe_json(tmp_path: Path) -> None:
    sdir = _state_dir(tmp_path)
    out = io.StringIO()
    err = io.StringIO()
    t0 = dt.datetime(2026, 12, 29, 12, 0, 0, tzinfo=dt.UTC)

    rc = cli.main(
        [
            "budgets",
            "init",
            "--scope",
            "task",
            "--id",
            "cli-1",
            "--max-tokens",
            "100",
            "--max-retries",
            "2",
            "--state-dir",
            str(sdir),
            "--json",
        ],
        env={},
        out=out,
        err=err,
        now=t0,
    )
    assert rc == 0
    payload = json.loads(out.getvalue())
    assert payload["verdict"] == "ok" and payload["limits"]["max_tokens"] == 100

    # Record to trip -> exit 1
    out2 = io.StringIO()
    rc2 = cli.main(
        [
            "budgets",
            "record",
            "--scope",
            "task",
            "--id",
            "cli-1",
            "--retries",
            "2",
            "--state-dir",
            str(sdir),
            "--json",
        ],
        env={},
        out=out2,
        err=err,
        now=t0 + dt.timedelta(seconds=5),
    )
    assert rc2 == 1
    assert json.loads(out2.getvalue())["verdict"] == "trip"

    # Reset with a reason containing `::` must remain valid JSON (not broken by output.line)
    out3 = io.StringIO()
    rc3 = cli.main(
        [
            "budgets",
            "reset",
            "--scope",
            "task",
            "--id",
            "cli-1",
            "--reason",
            "owner::approved::retry",
            "--state-dir",
            str(sdir),
            "--json",
        ],
        env={},
        out=out3,
        err=err,
        now=t0 + dt.timedelta(seconds=10),
    )
    assert rc3 == 0
    raw_line = out3.getvalue().strip()
    assert "::" not in raw_line
    assert json.loads(raw_line)["reset_count"] == 1

    # Tampered state through CLI returns exit 2 cleanly (no traceback)
    state_file = next(sdir.glob("task-*.json"))
    state_file.write_text('{"corrupt": true}', encoding="utf-8")
    os.chmod(state_file, 0o600)
    out4 = io.StringIO()
    err4 = io.StringIO()
    rc4 = cli.main(
        ["budgets", "check", "--scope", "task", "--id", "cli-1", "--state-dir", str(sdir)],
        env={},
        out=out4,
        err=err4,
        now=t0 + dt.timedelta(seconds=12),
    )
    assert rc4 == 2
    assert "error:" in err4.getvalue()


def test_overwrite_verifies_integrity_refuses_tripped_and_audits_reset_count(tmp_path: Path) -> None:
    sdir = _state_dir(tmp_path)
    limits = budgets.BudgetLimits(max_tokens=100)
    budgets.init_budget(sdir, scope="task", budget_id="ow-1", limits=limits, now=7000.0)

    # 1. Overwrite without audit reason fails closed
    with pytest.raises(ConfigError, match="reason"):
        budgets.init_budget(sdir, scope="task", budget_id="ow-1", limits=limits, overwrite=True, now=7001.0)

    # 2. Overwrite on untripped verified state with reason succeeds and increments reset_count
    v_ok = budgets.init_budget(
        sdir,
        scope="task",
        budget_id="ow-1",
        limits=budgets.BudgetLimits(max_tokens=200),
        overwrite=True,
        reason="raising limit after scope review",
        now=7002.0,
    )
    assert v_ok.reset_count == 1 and v_ok.limits["max_tokens"] == 200

    # 3. Overwrite on tripped state is refused (must use reset --reason)
    budgets.record_usage(
        sdir,
        scope="task",
        budget_id="ow-1",
        delta=budgets.BudgetDelta(tokens=200),
        now=7003.0,
    )
    with pytest.raises(budgets.BudgetError, match="tripped"):
        budgets.init_budget(
            sdir,
            scope="task",
            budget_id="ow-1",
            limits=limits,
            overwrite=True,
            reason="trying to bypass trip",
            now=7004.0,
        )

    # 4. Overwrite on tampered state fails closed with BudgetTamperError (never wipes tamper)
    state_file = sdir / budgets._state_filename("task", "ow-1")
    state_file.write_text('{"corrupt": true}', encoding="utf-8")
    os.chmod(state_file, 0o600)
    with pytest.raises(budgets.BudgetTamperError):
        budgets.init_budget(
            sdir,
            scope="task",
            budget_id="ow-1",
            limits=limits,
            overwrite=True,
            reason="attempt wipe",
            now=7005.0,
        )


def test_dual_cascade_replaces_swarm_first_and_rolls_back_on_second_replace_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sdir = _state_dir(tmp_path)
    budgets.init_budget(sdir, scope="swarm", budget_id="sw-r", limits=budgets.BudgetLimits(max_tokens=100), now=8000.0)
    budgets.init_budget(sdir, scope="task", budget_id="tk-r", limits=budgets.BudgetLimits(max_tokens=100), now=8000.0)

    real_replace = os.replace
    seen_targets: list[str] = []

    def fail_second_replace(src: Any, dst: Any, **kwargs: Any) -> None:
        seen_targets.append(str(dst))
        if len(seen_targets) == 2:
            raise OSError("simulated disk error on second replace")
        real_replace(src, dst, **kwargs)

    monkeypatch.setattr(os, "replace", fail_second_replace)
    with pytest.raises(OSError, match="simulated disk error"):
        budgets.record_usage(
            sdir,
            scope="task",
            budget_id="tk-r",
            delta=budgets.BudgetDelta(tokens=40),
            swarm_id="sw-r",
            now=8005.0,
        )
    monkeypatch.setattr(os, "replace", real_replace)

    # First replace target must be the swarm state file (never task first), and rollback restores swarm to 0.
    assert seen_targets[0].startswith("swarm-")
    assert seen_targets[1].startswith("task-")
    sw_after = budgets.check_budget(sdir, scope="swarm", budget_id="sw-r", now=8006.0)
    tk_after = budgets.check_budget(sdir, scope="task", budget_id="tk-r", now=8006.0)
    assert sw_after.used["tokens"] == 0 and tk_after.used["tokens"] == 0


def test_dotdot_in_state_dir_rejected_before_abspath(tmp_path: Path) -> None:
    sdir = _state_dir(tmp_path)
    traversal = Path(f"{sdir}/sub/../{sdir.name}")
    with pytest.raises(budgets.BudgetTamperError, match=r"\.\."):
        budgets.init_budget(
            traversal,
            scope="task",
            budget_id="dotdot-1",
            limits=budgets.BudgetLimits(max_tokens=10),
            now=9000.0,
        )


def test_overwrite_refuses_elapsed_wall_time_trip_even_before_persisted(tmp_path: Path) -> None:
    sdir = _state_dir(tmp_path)
    limits = budgets.BudgetLimits(max_wall_seconds=10)
    budgets.init_budget(sdir, scope="task", budget_id="wall-ow", limits=limits, now=10_000.0)

    # At now=10_015.0 the wall ceiling (10s) has already elapsed, even though tripped was never persisted.
    with pytest.raises(budgets.BudgetError, match="tripped"):
        budgets.init_budget(
            sdir,
            scope="task",
            budget_id="wall-ow",
            limits=budgets.BudgetLimits(max_wall_seconds=600),
            overwrite=True,
            reason="trying to extend elapsed budget",
            now=10_015.0,
        )


def test_dual_cascade_fsync_failure_rolls_back_task_and_swarm_symmetrically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sdir = _state_dir(tmp_path)
    budgets.init_budget(
        sdir, scope="swarm", budget_id="sw-fs", limits=budgets.BudgetLimits(max_tokens=100), now=11_000.0
    )
    budgets.init_budget(
        sdir, scope="task", budget_id="tk-fs", limits=budgets.BudgetLimits(max_tokens=100), now=11_000.0
    )

    real_fsync = os.fsync
    dir_fsync_failed = False

    def fail_dir_fsync_once(fd: int) -> None:
        nonlocal dir_fsync_failed
        if not dir_fsync_failed and stat.S_ISDIR(os.fstat(fd).st_mode):
            dir_fsync_failed = True
            raise OSError("simulated dir fsync failure")
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", fail_dir_fsync_once)
    with pytest.raises(OSError, match="simulated dir fsync failure"):
        budgets.record_usage(
            sdir,
            scope="task",
            budget_id="tk-fs",
            delta=budgets.BudgetDelta(tokens=40),
            swarm_id="sw-fs",
            now=11_005.0,
        )
    monkeypatch.setattr(os, "fsync", real_fsync)

    # Both task and swarm must be symmetrically rolled back to 0 (never task=40, swarm=0).
    sw_after = budgets.check_budget(sdir, scope="swarm", budget_id="sw-fs", now=11_006.0)
    tk_after = budgets.check_budget(sdir, scope="task", budget_id="tk-fs", now=11_006.0)
    assert sw_after.used["tokens"] == 0 and tk_after.used["tokens"] == 0


def test_dual_cascade_rollback_failure_surfaces_explicit_budget_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sdir = _state_dir(tmp_path)
    budgets.init_budget(
        sdir, scope="swarm", budget_id="sw-rb", limits=budgets.BudgetLimits(max_tokens=100), now=12_000.0
    )
    budgets.init_budget(
        sdir, scope="task", budget_id="tk-rb", limits=budgets.BudgetLimits(max_tokens=100), now=12_000.0
    )

    real_replace = os.replace
    calls = 0

    def fail_second_and_rollback(src: Any, dst: Any, **kwargs: Any) -> None:
        nonlocal calls
        calls += 1
        if calls >= 2:
            raise OSError("persistent disk error")
        real_replace(src, dst, **kwargs)

    monkeypatch.setattr(os, "replace", fail_second_and_rollback)
    with pytest.raises(budgets.BudgetError, match="rollback failed"):
        budgets.record_usage(
            sdir,
            scope="task",
            budget_id="tk-rb",
            delta=budgets.BudgetDelta(tokens=25),
            swarm_id="sw-rb",
            now=12_005.0,
        )
    monkeypatch.setattr(os, "replace", real_replace)


def test_reset_count_cap_refuses_overwrite_and_reset_without_corrupting_state(tmp_path: Path) -> None:
    sdir = _state_dir(tmp_path)
    limits = budgets.BudgetLimits(max_tokens=100)
    budgets.init_budget(sdir, scope="task", budget_id="cap-1", limits=limits, now=13_000.0)

    # Seed a valid signed state right at MAX_RESET_COUNT (10_000).
    state_file = sdir / budgets._state_filename("task", "cap-1")
    raw_state = json.loads(state_file.read_text(encoding="utf-8"))
    raw_state["reset_count"] = budgets.MAX_RESET_COUNT
    raw_state["state_sha256"] = budgets._compute_state_sha256(raw_state)
    state_file.write_text(budgets._canonical_json(raw_state) + "\n", encoding="utf-8")
    state_file.chmod(0o600)

    checked = budgets.check_budget(sdir, scope="task", budget_id="cap-1", now=13_001.0)
    assert checked.reset_count == budgets.MAX_RESET_COUNT

    # Overwrite at cap must fail cleanly with BudgetError and leave state intact.
    with pytest.raises(budgets.BudgetError, match="reset_count cap"):
        budgets.init_budget(
            sdir,
            scope="task",
            budget_id="cap-1",
            limits=limits,
            overwrite=True,
            reason="exceeding cap via overwrite",
            now=13_002.0,
        )

    # Reset at cap must also fail cleanly with BudgetError and leave state intact.
    with pytest.raises(budgets.BudgetError, match="reset_count cap"):
        budgets.reset_budget(
            sdir,
            scope="task",
            budget_id="cap-1",
            reason="exceeding cap via reset",
            now=13_003.0,
        )

    # Subsequent check still passes (no corrupt 10_001 state was written).
    still_ok = budgets.check_budget(sdir, scope="task", budget_id="cap-1", now=13_004.0)
    assert still_ok.reset_count == budgets.MAX_RESET_COUNT
