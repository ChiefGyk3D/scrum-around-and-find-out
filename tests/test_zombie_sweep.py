# SPDX-License-Identifier: Apache-2.0
"""Tests for safo-zombie-sweep: read-only /proc sweep (#1260)."""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path

import pytest

from safo import zombie_sweep


def _make_stat(
    *,
    pid: int,
    comm: str,
    state: str = "S",
    ppid: int = 1,
    tty_nr: int = 0,
    start_ticks: int = 0,
) -> str:
    # proc(5) fields 1..22:
    # 1:pid 2:(comm) 3:state 4:ppid 5:pgrp 6:session 7:tty_nr 8:tpgid 9:flags
    # 10..17:faults/times 18:priority 19:nice 20:num_threads 21:itrealvalue 22:starttime
    rest = [
        state,
        str(ppid),
        str(pid),
        str(pid),
        str(tty_nr),
        "-1",
        "4194304",
        "0",
        "0",
        "0",
        "0",
        "0",
        "0",
        "0",
        "0",
        "20",
        "0",
        "1",
        "0",
        str(start_ticks),
    ]
    return f"{pid} ({comm}) " + " ".join(rest) + "\n"


def _add_proc(
    proc_root: Path,
    *,
    pid: int,
    comm: str,
    argv: list[str] | None = None,
    state: str = "S",
    ppid: int = 1,
    tty_nr: int = 0,
    age_seconds: int = 600,
    uptime: float = 10_000.0,
    clk_tck: float = 100.0,
) -> Path:
    pid_dir = proc_root / str(pid)
    pid_dir.mkdir(parents=True, exist_ok=True)
    start_ticks = max(0, int((uptime - age_seconds) * clk_tck))
    (pid_dir / "stat").write_text(
        _make_stat(pid=pid, comm=comm, state=state, ppid=ppid, tty_nr=tty_nr, start_ticks=start_ticks),
        encoding="utf-8",
    )
    cmdline_bytes = b"\x00".join(a.encode("utf-8") for a in (argv or [])) + (b"\x00" if argv else b"")
    (pid_dir / "cmdline").write_bytes(cmdline_bytes)
    return pid_dir


def _init_proc(tmp_path: Path, uptime: float = 10_000.0) -> Path:
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    (proc_root / "uptime").write_text(f"{uptime:.2f} {uptime * 2:.2f}\n", encoding="utf-8")
    return proc_root


def test_clean_sweep_reports_zero_counts_and_exact_summary(tmp_path: Path) -> None:
    proc_root = _init_proc(tmp_path)
    # Normal active processes that should NOT be flagged
    _add_proc(proc_root, pid=200, comm="sleep", argv=["sleep", "5"], ppid=150, age_seconds=10)
    _add_proc(proc_root, pid=201, comm="bash", argv=["-bash"], ppid=150, tty_nr=34816, age_seconds=4000)
    _add_proc(proc_root, pid=202, comm="bash", argv=["bash"], ppid=1, tty_nr=34816, age_seconds=4000)
    _add_proc(proc_root, pid=203, comm="codex", argv=["codex", "exec"], ppid=150, age_seconds=120)
    _add_proc(proc_root, pid=204, comm="safo-wait-ci", argv=["safo-wait-ci"], ppid=150, age_seconds=60)
    _add_proc(proc_root, pid=205, comm="gh", argv=["gh", "pr", "list"], ppid=150, age_seconds=900)

    result = zombie_sweep.sweep(proc_root=proc_root, self_pids=frozenset(), clk_tck=100.0)

    assert result.scanned_count == 6
    assert result.candidates == ()
    assert result.counts == {
        "stale_shell": 0,
        "hung_agent": 0,
        "hung_watcher": 0,
        "orphaned_sleep": 0,
        "total": 0,
    }
    assert zombie_sweep.format_summary(result.counts) == (
        "0 stale shells, 0 hung agents, 0 hung watchers, 0 orphaned sleeps"
    )
    assert zombie_sweep.format_human(result) == ["0 stale shells, 0 hung agents, 0 hung watchers, 0 orphaned sleeps"]


def test_detects_all_four_categories(tmp_path: Path) -> None:
    proc_root = _init_proc(tmp_path)
    # 1. orphaned_sleep: ppid == 1 (even if young) and long-running sleep
    _add_proc(proc_root, pid=101, comm="sleep", argv=["/bin/sleep", "3600"], ppid=1, age_seconds=15)
    _add_proc(proc_root, pid=102, comm="sleep", argv=["sleep", "9999"], ppid=50, age_seconds=600)

    # 2. hung_watcher: python-wrapped safo-wait-ci, safo-codex-run, safo-agy-run, gh run watch
    _add_proc(
        proc_root,
        pid=201,
        comm="python3",
        argv=["/usr/bin/python3", "/usr/local/bin/safo-wait-ci", "--pr", "123"],
        ppid=50,
        age_seconds=400,
    )
    _add_proc(
        proc_root,
        pid=202,
        comm="safo-codex-run",
        argv=["safo-codex-run", "--class", "implementer"],
        ppid=50,
        age_seconds=500,
    )
    _add_proc(
        proc_root,
        pid=203,
        comm="safo-agy-run",
        argv=["env", "FOO=1", "safo-agy-run"],
        ppid=50,
        age_seconds=500,
    )
    _add_proc(
        proc_root,
        pid=204,
        comm="gh",
        argv=["/usr/bin/gh", "run", "watch", "987654321", "--repo", "ChiefGyk3D/private"],
        ppid=50,
        age_seconds=450,
    )

    # 3. hung_agent: detached agy (ppid=1), zombie claude (state=Z), old node-wrapped codex
    _add_proc(proc_root, pid=301, comm="agy", argv=["agy"], ppid=1, age_seconds=60)
    _add_proc(proc_root, pid=302, comm="claude", argv=[], state="Z", ppid=50, age_seconds=10)
    _add_proc(
        proc_root,
        pid=303,
        comm="node",
        argv=["/usr/bin/node", "/opt/bin/codex", "exec"],
        ppid=50,
        age_seconds=2400,
    )

    # 4. stale_shell: ppid==1, tty_nr==0, age >= min_age_seconds
    _add_proc(proc_root, pid=401, comm="bash", argv=["-bash"], ppid=1, tty_nr=0, age_seconds=500)
    _add_proc(proc_root, pid=402, comm="zsh", argv=["/bin/zsh"], ppid=1, tty_nr=0, age_seconds=500)

    result = zombie_sweep.sweep(proc_root=proc_root, self_pids=frozenset(), clk_tck=100.0)

    assert result.counts == {
        "stale_shell": 2,
        "hung_agent": 3,
        "hung_watcher": 4,
        "orphaned_sleep": 2,
        "total": 11,
    }
    by_pid = {c.pid: c for c in result.candidates}
    assert by_pid[101].category == "orphaned_sleep" and by_pid[101].exe_basename == "sleep"
    assert by_pid[102].category == "orphaned_sleep" and by_pid[102].exe_basename == "sleep"
    assert by_pid[201].category == "hung_watcher" and by_pid[201].exe_basename == "safo-wait-ci"
    assert by_pid[202].category == "hung_watcher" and by_pid[202].exe_basename == "safo-codex-run"
    assert by_pid[203].category == "hung_watcher" and by_pid[203].exe_basename == "safo-agy-run"
    assert by_pid[204].category == "hung_watcher" and by_pid[204].exe_basename == "gh run watch"
    assert by_pid[301].category == "hung_agent" and by_pid[301].exe_basename == "agy"
    assert by_pid[302].category == "hung_agent" and by_pid[302].exe_basename == "claude"
    assert by_pid[303].category == "hung_agent" and by_pid[303].exe_basename == "codex"
    assert by_pid[401].category == "stale_shell" and by_pid[401].exe_basename == "bash"
    assert by_pid[402].category == "stale_shell" and by_pid[402].exe_basename == "zsh"


def test_uid_isolation_skips_other_users(tmp_path: Path) -> None:
    proc_root = _init_proc(tmp_path)
    _add_proc(proc_root, pid=500, comm="sleep", argv=["sleep", "999"], ppid=1, age_seconds=900)

    # Request a different euid than the files' owner
    result = zombie_sweep.sweep(
        proc_root=proc_root,
        euid=os.geteuid() + 1,
        self_pids=frozenset(),
        clk_tck=100.0,
    )
    assert result.scanned_count == 0
    assert result.candidates == ()


def test_skips_self_pid_and_ancestor_chain(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proc_root = _init_proc(tmp_path)
    # Ancestor chain: 100 (agy, ppid=1) -> 200 (bash, ppid=100) -> 300 (self, ppid=200)
    _add_proc(proc_root, pid=100, comm="agy", argv=["agy"], ppid=1, age_seconds=4000)
    _add_proc(proc_root, pid=200, comm="bash", argv=["bash"], ppid=100, tty_nr=0, age_seconds=4000)
    _add_proc(proc_root, pid=300, comm="python3", argv=["python3", "safo-zombie-sweep"], ppid=200, age_seconds=1)
    # Unrelated orphaned sleep that SHOULD still be detected
    _add_proc(proc_root, pid=400, comm="sleep", argv=["sleep", "999"], ppid=1, age_seconds=900)

    monkeypatch.setattr(os, "getpid", lambda: 300)
    result = zombie_sweep.sweep(proc_root=proc_root, clk_tck=100.0)

    assert [c.pid for c in result.candidates] == [400]
    assert result.scanned_count == 1


def test_never_leaks_argv_secrets_or_prompt_text(tmp_path: Path) -> None:
    proc_root = _init_proc(tmp_path)
    secrets = [
        "ghp_SUPERSECRETTOKEN999999",
        "sk-ant-api03-TOPSECRET",
        "Bearer_eyJhbGciOiJIUzI1NiJ9",
        "PRIVATE_PROMPT_PAYLOAD",
        "https://user:pass@internal.example/repo",
    ]
    _add_proc(
        proc_root,
        pid=601,
        comm="safo-wait-ci",
        argv=["python3", "/bin/safo-wait-ci", "--token", secrets[0], secrets[4]],
        ppid=50,
        age_seconds=900,
    )
    _add_proc(
        proc_root,
        pid=602,
        comm="agy",
        argv=["agy", "--api-key", secrets[1], "--prompt", secrets[3]],
        ppid=1,
        age_seconds=900,
    )
    _add_proc(
        proc_root,
        pid=603,
        comm="gh",
        argv=["gh", "run", "watch", "55555", "--header", secrets[2]],
        ppid=50,
        age_seconds=900,
    )

    result = zombie_sweep.sweep(proc_root=proc_root, self_pids=frozenset(), clk_tck=100.0)
    assert len(result.candidates) == 3

    expected_keys = {"pid", "ppid", "state", "elapsed_seconds", "category", "exe_basename"}
    for candidate in result.candidates:
        assert set(candidate.to_dict().keys()) == expected_keys

    json_text = json.dumps(result.to_dict(), sort_keys=True)
    human_text = "\n".join(zombie_sweep.format_human(result))
    for secret in secrets:
        assert secret not in json_text
        assert secret not in human_text
    assert "55555" not in json_text
    assert "55555" not in human_text


def test_handles_races_symlinks_and_parens_in_comm(tmp_path: Path) -> None:
    proc_root = _init_proc(tmp_path)
    # Non-numeric entries
    (proc_root / "cpuinfo").write_text("processor: 0\n", encoding="utf-8")
    (proc_root / "self").symlink_to(proc_root / "uptime")
    # PID directory missing stat (disappeared mid-scan)
    (proc_root / "701").mkdir()
    # PID directory with malformed stat
    (proc_root / "702").mkdir()
    (proc_root / "702" / "stat").write_text("702 (broken\n", encoding="utf-8")
    # Symlinked PID directory (must be ignored)
    real_dir = _add_proc(proc_root, pid=703, comm="sleep", argv=["sleep", "99"], ppid=1, age_seconds=500)
    (proc_root / "704").symlink_to(real_dir)
    # Symlinked stat file inside PID dir (must be ignored)
    (proc_root / "705").mkdir()
    (proc_root / "705" / "stat").symlink_to(real_dir / "stat")
    # Process whose comm has spaces and parentheses (must parse cleanly)
    _add_proc(proc_root, pid=706, comm="my (weird) proc", argv=["/bin/sleep", "10"], ppid=1, age_seconds=500)

    result = zombie_sweep.sweep(proc_root=proc_root, self_pids=frozenset(), clk_tck=100.0)
    assert [c.pid for c in result.candidates] == [703, 706]


def test_cli_json_thresholds_and_fail_on_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    proc_root = _init_proc(tmp_path)
    _add_proc(proc_root, pid=801, comm="sleep", argv=["sleep", "500"], ppid=50, age_seconds=400)
    _add_proc(proc_root, pid=802, comm="codex", argv=["codex"], ppid=50, age_seconds=1000)

    orig_sweep = zombie_sweep.sweep

    def _patched_sweep(
        *,
        min_age_seconds: int = zombie_sweep.DEFAULT_MIN_AGE_SECONDS,
        agent_min_age_seconds: int = zombie_sweep.DEFAULT_AGENT_MIN_AGE_SECONDS,
    ) -> zombie_sweep.SweepResult:
        return orig_sweep(
            proc_root=proc_root,
            self_pids=frozenset(),
            clk_tck=100.0,
            min_age_seconds=min_age_seconds,
            agent_min_age_seconds=agent_min_age_seconds,
        )

    monkeypatch.setattr(zombie_sweep, "sweep", _patched_sweep)

    # Default thresholds (300 / 1800): sleep (400s) found, codex (1000s) not found; exit 0 without --fail-on-found
    rc = zombie_sweep.run_cli(["--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert set(payload.keys()) == {"counts", "candidates", "scanned_count", "threshold_seconds"}
    assert payload["counts"]["orphaned_sleep"] == 1
    assert payload["counts"]["hung_agent"] == 0
    assert payload["threshold_seconds"] == {"min_age_seconds": 300, "agent_min_age_seconds": 1800}

    # Lower --agent-min-age-seconds and enable --fail-on-found -> exit 1
    rc2 = zombie_sweep.run_cli(["--min-age-seconds", "500", "--agent-min-age-seconds", "900", "--fail-on-found"])
    assert rc2 == 1
    out2 = capsys.readouterr().out
    assert "1 hung agent" in out2
    assert "0 orphaned sleeps" in out2
    assert "Read-only sweep: no processes were signaled." in out2

    # High thresholds with --fail-on-found -> clean, exit 0
    rc3 = zombie_sweep.run_cli(["--min-age-seconds", "5000", "--agent-min-age-seconds", "5000", "--fail-on-found"])
    assert rc3 == 0
    assert capsys.readouterr().out.strip() == "0 stale shells, 0 hung agents, 0 hung watchers, 0 orphaned sleeps"

    # Negative threshold -> exit 2
    rc4 = zombie_sweep.run_cli(["--min-age-seconds", "-1"])
    assert rc4 == 2

    # Invalid threshold token must not echo raw argv value to stderr
    bad_arg = "not-an-integer-sentinel"
    rc5 = zombie_sweep.run_cli(["--min-age-seconds", bad_arg])
    assert rc5 == 2
    err5 = capsys.readouterr().err
    assert bad_arg not in err5
    assert "invalid arguments" in err5

    # Unrecognized option must not echo raw argv token to stdout or stderr
    unknown_arg = "--unknown-sentinel-arg"
    rc6 = zombie_sweep.run_cli([unknown_arg])
    assert rc6 == 2
    cap6 = capsys.readouterr()
    assert "unknown-sentinel-arg" not in cap6.err
    assert "unknown-sentinel-arg" not in cap6.out
    assert "invalid arguments" in cap6.err


def test_cli_exits_2_when_proc_unreadable(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def _boom(**_kwargs: object) -> zombie_sweep.SweepResult:
        raise zombie_sweep.SweepError("cannot read system uptime from /proc")

    monkeypatch.setattr(zombie_sweep, "sweep", _boom)
    rc = zombie_sweep.run_cli([])
    assert rc == 2
    assert "cannot read system uptime" in capsys.readouterr().err


def test_zero_kill_and_zero_subprocess_invariants(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Static AST audit of src/safo/zombie_sweep.py
    source_path = Path(zombie_sweep.__file__)
    tree = ast.parse(source_path.read_text(encoding="utf-8"))
    forbidden_imports = {"signal", "subprocess"}
    forbidden_attrs = {"kill", "killpg", "pidfd_send_signal", "Popen", "system"}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in forbidden_imports
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] not in forbidden_imports
        elif isinstance(node, ast.Attribute):
            assert node.attr not in forbidden_attrs

    # 2. Runtime guard: os.kill must never be called even when candidates are found
    def _forbid_kill(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("safo-zombie-sweep must never call os.kill")

    monkeypatch.setattr(os, "kill", _forbid_kill)
    proc_root = _init_proc(tmp_path)
    _add_proc(proc_root, pid=901, comm="sleep", argv=["sleep", "9999"], ppid=1, age_seconds=999)
    result = zombie_sweep.sweep(proc_root=proc_root, self_pids=frozenset(), clk_tck=100.0)
    assert len(result.candidates) == 1


@pytest.mark.parametrize("swap_target", ["stat", "cmdline", "dir_recheck"])
def test_dir_fd_pinned_read_rejects_pid_reuse_uid_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, swap_target: str
) -> None:
    """Simulate a PID reuse race where fstat UID changes on stat, cmdline, or dir_fd re-check."""
    proc_root = _init_proc(tmp_path)
    pid_dir = _add_proc(proc_root, pid=950, comm="sleep", argv=["sleep", "9999"], ppid=1, age_seconds=999)
    stat_ino = (pid_dir / "stat").stat().st_ino
    cmdline_ino = (pid_dir / "cmdline").stat().st_ino
    dir_ino = pid_dir.stat().st_ino
    real_uid = os.geteuid()
    other_uid = real_uid + 1

    orig_fstat = os.fstat
    dir_fstat_calls = 0

    def _fake_fstat(fd: int) -> os.stat_result:
        nonlocal dir_fstat_calls
        st = orig_fstat(fd)
        if swap_target == "stat" and st.st_ino == stat_ino:
            vals = list(st)
            vals[4] = other_uid  # st_uid index in stat_result tuple
            return os.stat_result(vals)
        if swap_target == "cmdline" and st.st_ino == cmdline_ino:
            vals = list(st)
            vals[4] = other_uid
            return os.stat_result(vals)
        if swap_target == "dir_recheck" and st.st_ino == dir_ino:
            dir_fstat_calls += 1
            if dir_fstat_calls >= 2:
                vals = list(st)
                vals[4] = other_uid
                return os.stat_result(vals)
        return st

    monkeypatch.setattr(os, "fstat", _fake_fstat)
    result = zombie_sweep.sweep(proc_root=proc_root, euid=real_uid, self_pids=frozenset(), clk_tck=100.0)
    assert result.scanned_count == 0
    assert result.candidates == ()
