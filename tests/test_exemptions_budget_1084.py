# SPDX-License-Identifier: Apache-2.0
"""#1084 round 8: the touch window (15 s inside a 20 s hook), a bounded key scan, a signer that is killed whole, and
the honest limits of the prompt lock."""

from __future__ import annotations

import json
import os
import signal
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from hooksdata import agents_file, dispatch, set_mode, set_probe
from safo import exempt_touch, exemptions, gemini, geminisign
from safo.errors import ConfigError
from safo.modes import approve
from safo.modes import hooks as mode_hooks
from test_exemptions_1084 import (
    PAID_BRIEF,
    Toucher,
    armor_for,
    entry_for_today,
    paid_entry,
    run_apply,
    run_real,
    stand_in_verify,
    verdict,
    write,
)


@pytest.fixture(autouse=True)
def _verifier(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(geminisign, "verify", stand_in_verify)


# -- the numbers ------------------------------------------------------------------------


def test_the_budget_numbers_are_the_owner_decision() -> None:
    from safo import hooks as dispatch_hooks

    assert dispatch_hooks.GUARD_TIMEOUT_SECONDS == 20 and mode_hooks.GUARD_TIMEOUT_SECONDS == 20
    assert exemptions.TOUCH_SECONDS == 15.0 and exemptions.TOUCH_MIN_SECONDS == 5.0
    assert mode_hooks.budget_points(100.0) == (117.0, 118.0, 119.0)
    # a full touch fits: it may start as late as the touch deadline less the window, and still ends before the decision
    # point plus the tail the guard keeps for writing the decision
    until = mode_hooks.touch_point(100.0)
    assert until == 117.0 and until - exemptions.TOUCH_SECONDS - exemptions.TOUCH_MARGIN_SECONDS >= 100.0 + 1.5
    assert until + mode_hooks.TOUCH_TAIL_SECONDS == mode_hooks.budget_points(100.0)[1] == 118.0


def test_a_touch_window_follows_the_touch_deadline(tmp_path: Path) -> None:
    path = write(tmp_path / "e.yaml", [paid_entry()])
    far = Toucher()
    run_apply(path, verdict("gemini-paid"), PAID_BRIEF, touch=far, touch_deadline=time.monotonic() + 60)
    assert far.calls[0][2] == exemptions.TOUCH_SECONDS == 15.0
    short = Toucher()
    run_apply(path, verdict("gemini-paid"), PAID_BRIEF, touch=short, touch_deadline=time.monotonic() + 8.0)
    assert 7.0 <= short.calls[0][2] <= 7.5  # what is left less the margin
    none = Toucher()
    late = time.monotonic() + exemptions.TOUCH_MIN_SECONDS - 0.5
    assert run_apply(path, verdict("gemini-paid"), PAID_BRIEF, touch=none, touch_deadline=late).exempted == ()
    assert none.calls == []  # too little time to ask: denied at once, not hung


def test_a_touch_that_ends_after_the_signature_deadline_is_still_verified(tmp_path: Path) -> None:
    """The signature check after a long touch runs to the touch deadline, not the earlier lookup deadline."""
    path = write(tmp_path / "e.yaml", [paid_entry()])
    soon = time.monotonic() + 1.0
    far = time.monotonic() + 30.0
    out = run_apply(path, verdict("gemini-paid"), PAID_BRIEF, touch=Toucher(), deadline=soon, touch_deadline=far)
    assert out.exempted == ("gemini-paid",)


# -- a bounded key scan ----------------------------------------------------------------------------------------------


def _ssh_dir(home: Path) -> Path:
    folder = home / ".ssh"
    folder.mkdir(mode=0o700, exist_ok=True)
    return folder


def _trusted(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(approve, "trust_path_problem", lambda *a, **k: None)
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **k: SimpleNamespace(keys=[], is_revoked=lambda k: False))


def _ctx(home: Path) -> Any:
    return SimpleNamespace(home=home, env={"HOME": str(home)})


def test_a_flood_of_planted_handles_is_refused_not_scanned(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _trusted(monkeypatch)
    folder = _ssh_dir(tmp_path)
    for number in range(approve.GUARD_SCAN_MAX_HANDLES + 5):
        (folder / f"safo-model-approval-{number}.pub").write_text("ssh-ed25519 AAAA\n")
    began = time.monotonic()
    with pytest.raises(ConfigError, match="too many"):
        approve._scan_candidates(
            _ctx(tmp_path), None, deadline=time.monotonic() + 5.0, max_handles=approve.GUARD_SCAN_MAX_HANDLES
        )
    assert time.monotonic() - began < 2.0


def test_a_flood_of_other_entries_is_refused_too(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _trusted(monkeypatch)
    folder = _ssh_dir(tmp_path)
    for number in range(approve.GUARD_SCAN_MAX_ENTRIES + 5):
        (folder / f"x{number}").write_text("")
    with pytest.raises(ConfigError, match="too many"):
        approve._scan_candidates(_ctx(tmp_path), None, deadline=time.monotonic() + 5.0, max_handles=16)


def test_the_scan_stops_at_its_deadline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _trusted(monkeypatch)
    folder = _ssh_dir(tmp_path)
    for number in range(8):
        (folder / f"safo-model-approval-{number}.pub").write_text("ssh-ed25519 AAAA\n")
    with pytest.raises(ConfigError, match="time"):
        approve._scan_candidates(_ctx(tmp_path), None, deadline=time.monotonic() - 1.0, max_handles=16)


def test_the_scan_reads_only_small_regular_files_and_never_follows_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _trusted(monkeypatch)
    folder = _ssh_dir(tmp_path)
    (folder / "safo-model-approval-a.pub").symlink_to("/etc/passwd")
    os.mkfifo(folder / "safo-model-approval-b.pub")
    (folder / "safo-model-approval-c.pub").write_text("x" * 100_000)
    began = time.monotonic()
    with pytest.raises(ConfigError):  # nothing usable: refused, quickly, without blocking on the fifo
        approve._scan_candidates(_ctx(tmp_path), None, deadline=time.monotonic() + 5.0, max_handles=16)
    assert time.monotonic() - began < 2.0


def test_the_real_prompt_gives_up_on_a_refused_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = tmp_path / "run"
    run.mkdir(mode=0o700)
    ctx = SimpleNamespace(home=tmp_path, env={"HOME": str(tmp_path), "XDG_RUNTIME_DIR": str(run)})
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    seen: list[dict[str, Any]] = []

    def scan(ctx: Any, args: Any, **kw: Any) -> Any:
        seen.append(kw)
        raise ConfigError("too many handles")

    monkeypatch.setattr(approve, "_scan_candidates", scan)
    assert exempt_touch.sign(ctx, "{}", "label", 4.0) is None
    assert seen and 0 < seen[0]["deadline"] - time.monotonic() <= 4.0 and seen[0]["max_handles"] <= 16


def test_a_forced_scan_overrun_through_the_real_hook_is_a_deny_inside_the_budget(
    _private_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The scan ignores every deadline and sleeps; the guard still writes its denial inside the (scaled) hook budget."""
    monkeypatch.setattr(mode_hooks, "GUARD_TIMEOUT_SECONDS", 12)
    monkeypatch.setattr(exemptions, "TOUCH_MIN_SECONDS", 1.0)
    monkeypatch.setattr(exemptions, "TOUCH_SECONDS", 3.0)
    run = tmp_path / "run"
    run.mkdir(mode=0o700)
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)

    def overrunning_scan(ctx: Any, args: Any, **kw: Any) -> Any:
        if kw.get("max_handles") is None:  # the guard's own approval gate scans too: leave that one alone
            raise ConfigError("no keys")
        time.sleep(60)  # the use-time scan ignores every deadline

    records = []
    log_record = mode_hooks.log_record

    def capture_record(*args: Any, **kwargs: Any) -> dict[str, Any]:
        record = log_record(*args, **kwargs)
        records.append(record)
        return record

    monkeypatch.setattr(mode_hooks, "log_record", capture_record)
    monkeypatch.setattr(approve, "_scan_candidates", overrunning_scan)
    prompt = PAID_BRIEF
    value = exemptions.brief_digest(prompt, "sonnet", "general-purpose")
    entries = [
        entry_for_today(rule=rule, match="digest", value=value, nonce=f"{n:032x}")
        for n, rule in enumerate(exemptions.DIGEST_ONLY)
    ]
    path = write(tmp_path / "exemptions.yaml", entries)
    agents = agents_file(tmp_path / "agents.yaml")
    set_mode(_private_home, "warn")
    set_probe(_private_home, reachable=False, agents=agents)
    env = {"SAFO_EXEMPTIONS": str(path), "XDG_RUNTIME_DIR": str(run), "SAFO_GUARD_TIMEOUT": "60"}
    began = time.monotonic()
    out, log = run_real(_private_home, tmp_path, dispatch(prompt=prompt, tracked=False), env)
    elapsed = time.monotonic() - began
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert elapsed < mode_hooks.limit_point(0.0), elapsed  # written before the host would have killed the hook
    assert records[-1]["decision"] == "deny" and "gemini-paid" in records[-1]["rules"]
    assert log == []  # the guard must exit immediately after emitting the denial


# -- the signer is killed whole ----------------------------------------------------------------------------------------


def _fake_keygen(tmp_path: Path) -> tuple[Path, Path]:
    pidfile = tmp_path / "child.pid"
    script = tmp_path / "keygen"
    script.write_text(f"#!/bin/sh\nsleep 120 &\necho $! > {pidfile}\nwait\n")
    script.chmod(0o700)
    return script, pidfile


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    try:  # a zombie is not alive
        with open(f"/proc/{pid}/stat") as handle:
            return handle.read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False
    return True


@pytest.mark.parametrize("mode", ["force", "never"])
def test_a_timed_out_signer_takes_its_dialog_and_every_child_with_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    script, pidfile = _fake_keygen(tmp_path)
    monkeypatch.setattr(geminisign, "ssh_keygen", lambda: str(script))
    env = {"HOME": str(tmp_path), "SSH_ASKPASS_REQUIRE": mode}
    began = time.monotonic()
    with pytest.raises(gemini.RefusedError):
        geminisign.sign("/k", b"x", geminisign.EXEMPT_USE_NAMESPACE, env, timeout=1.0)
    assert time.monotonic() - began < 6.0
    child = int(pidfile.read_text())
    deadline = time.monotonic() + 3.0
    while _alive(child) and time.monotonic() < deadline:
        time.sleep(0.05)
    try:
        assert not _alive(child), "the dialog or helper child outlived the signer"
    finally:
        if _alive(child):
            os.kill(child, signal.SIGKILL)  # the process this test started, and only it


def test_a_signer_that_finishes_is_left_alone(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    script = tmp_path / "keygen"
    script.write_text(
        "#!/bin/sh\ncat > /dev/null\nprintf '%s\\n' '-----BEGIN SSH SIGNATURE-----' x '-----END SSH SIGNATURE-----'\n"
    )
    script.chmod(0o700)
    monkeypatch.setattr(geminisign, "ssh_keygen", lambda: str(script))
    armor = geminisign.sign("/k", b"x", geminisign.EXEMPT_USE_NAMESPACE, {"HOME": str(tmp_path)}, timeout=5.0)
    assert armor.startswith("-----BEGIN SSH SIGNATURE-----")


# -- the lock is a nuisance guard, not a barrier ---------------------------------------------------------------


def test_a_lock_file_replaced_after_it_was_taken_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = tmp_path / "run"
    run.mkdir(mode=0o700)
    real_stat = os.stat

    def other_inode(path: Any, *a: Any, **k: Any) -> Any:
        result = real_stat(path, *a, **k)
        if str(path).endswith(exempt_touch.LOCK_NAME):
            values = list(result)
            values[1] += 1  # st_ino
            return os.stat_result(values)
        return result

    monkeypatch.setattr(exempt_touch.os, "stat", other_inode)
    guarded = exempt_touch._one_prompt({"XDG_RUNTIME_DIR": str(run)})
    with pytest.raises(exemptions.TouchRefused, match="replaced"), guarded:
        pytest.fail("the prompt ran on a lock that is no longer the file in place")


def test_the_docs_do_not_claim_the_lock_is_a_barrier() -> None:
    text = (Path(__file__).resolve().parent.parent / "docs" / "exemptions.md").read_text()
    assert "Only one such prompt can be open at a time" not in text
    assert "nuisance" in text and "cannot be made unremovable" in text


def test_touches_that_outlast_the_watchdog_point_still_exempt_through_the_real_hook(
    _private_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The watchdog (70% of the budget) must not deny while the owner is still touching the key. The budget is scaled
    to 16 s (the watchdog would fire at 11.2 s); the brief trips both paid rules, so there are two touches of 6 s."""
    monkeypatch.setattr(mode_hooks, "GUARD_TIMEOUT_SECONDS", 16)
    value = exemptions.brief_digest(PAID_BRIEF, "sonnet", "general-purpose")
    entries = [
        entry_for_today(rule=rule, match="digest", value=value, nonce=f"{n:032x}")
        for n, rule in enumerate(exemptions.DIGEST_ONLY)
    ]
    path = write(tmp_path / "exemptions.yaml", entries)
    agents = agents_file(tmp_path / "agents.yaml")
    set_mode(_private_home, "warn")
    set_probe(_private_home, reachable=False, agents=agents)

    def slow_touch(ctx: Any, payload: str, label: str, timeout: float) -> str:
        time.sleep(6.0)
        return armor_for(payload)

    monkeypatch.setattr(exempt_touch, "sign", slow_touch)
    began = time.monotonic()
    out, _ = run_real(
        _private_home,
        tmp_path,
        dispatch(prompt=PAID_BRIEF, tracked=False),
        {"SAFO_EXEMPTIONS": str(path), "SAFO_GUARD_TIMEOUT": "60"},
    )
    assert time.monotonic() - began > 12.0 and "permissionDecision" not in out, out[:300]


@pytest.mark.parametrize("missing", [None, "pidfd_open", "pidfd_send_signal"])
def test_terminal_signer_only_signals_its_tree_through_pidfds(
    monkeypatch: pytest.MonkeyPatch, missing: str | None
) -> None:
    from io import BytesIO
    from unittest.mock import Mock

    proc = Mock(pid=101)
    parents = {101: 1, 102: 101, 103: 102, 104: 1, 105: 101, 106: 101}
    sent: list[tuple[int, int]] = []
    opened: list[int] = []
    closed: list[int] = []

    def read_stat(path: str, mode: str) -> BytesIO:
        pid = int(Path(path).parent.name)
        assert str(path) == f"/proc/{pid}/stat" and mode == "rb"
        started = pid + 500 + int(pid == 106 and 1106 in opened)
        stat = f"{pid} (helper ) name) S {parents[pid]}" + " 0" * 17 + f" {started}" + " 0" * 30
        return BytesIO(stat.encode())

    def pin(pid: int, flags: int = 0) -> int:
        if pid == 105:
            raise ProcessLookupError
        opened.append(pid + 1000)
        return opened[-1]

    def send(fd: int, sig: int, *args: Any) -> None:
        assert fd not in closed
        sent.append((fd, sig))
        if fd == 1103:
            raise ProcessLookupError

    monkeypatch.setattr(geminisign, "open", read_stat, raising=False)
    monkeypatch.setattr(os, "listdir", lambda path: list(map(str, parents)))
    monkeypatch.setattr(os, "kill", lambda *a: pytest.fail("numeric PID kill"))
    monkeypatch.setattr(os, "killpg", lambda *a: pytest.fail("terminal group kill"))
    monkeypatch.setattr(os, "pidfd_open", pin, raising=False)
    monkeypatch.setattr(signal, "pidfd_send_signal", send, raising=False)
    if missing:
        monkeypatch.delattr(os if missing == "pidfd_open" else signal, missing)
    monkeypatch.setattr(os, "close", closed.append)
    geminisign._kill_signer(proc, group=False)
    expected = [] if missing else [1101, 1102, 1103]
    assert sorted(sent) == [(fd, signal.SIGKILL) for fd in expected]
    assert sorted(closed) == sorted(opened)
    # The unreaped signer keeps its PID, so Popen.kill cannot hit a reused one; it is the no-pidfd fallback.
    proc.kill.assert_called_once_with()
    proc.communicate.assert_called_once()


@pytest.mark.parametrize("api", ["pidfd_open", "pidfd_send_signal"])
def test_dialog_signer_only_kills_its_group_without_pidfds(monkeypatch: pytest.MonkeyPatch, api: str) -> None:
    from unittest.mock import Mock

    proc = Mock(pid=101)
    killpg = Mock()
    monkeypatch.setattr(os, "killpg", killpg)
    monkeypatch.setattr(os, "kill", lambda *a: pytest.fail("numeric PID kill"))
    monkeypatch.setattr(os, "pidfd_open", Mock(side_effect=ProcessLookupError), raising=False)
    monkeypatch.setattr(signal, "pidfd_send_signal", Mock(side_effect=AssertionError), raising=False)
    monkeypatch.delattr(os if api == "pidfd_open" else signal, api, raising=False)
    monkeypatch.setattr(os, "listdir", lambda path: [])
    geminisign._kill_signer(proc, group=True)
    killpg.assert_called_once_with(proc.pid, signal.SIGKILL)
    # The unreaped signer keeps its PID, so Popen.kill cannot hit a reused one; it is the no-pidfd fallback.
    proc.kill.assert_called_once_with()
    proc.communicate.assert_called_once()
