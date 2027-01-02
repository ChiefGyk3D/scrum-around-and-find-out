# SPDX-License-Identifier: Apache-2.0
"""The rootless rehearsal of the phase 7 root setup (#263): scripts/rehearse_broker_setup.py.

It walks docs/gemini-enrollment.md and the runbook (src/safo/broker/runbook.py) against a throwaway prefix directory
with a test-only software key, runs the preflight and a dry run through the real broker code against a fake vendor, and
prints one PASS, FAIL or SKIPPED line per step. These tests run the whole rehearsal and require it to find nothing wrong
with the shipped docs and runbook; the negative tests show it does find a doctored runbook and a doctored page."""

from __future__ import annotations

import importlib.util
import io
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from safo.broker import runbook

ROOT = Path(__file__).resolve().parent.parent


def load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "rehearse_broker_setup", ROOT / "scripts" / "rehearse_broker_setup.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["rehearse_broker_setup"] = module  # dataclasses look the module up by name
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def prefix() -> Iterator[Path]:
    # short on purpose: a Unix socket path is limited to about 100 bytes
    folder = Path(tempfile.mkdtemp(prefix="rh"))
    try:
        yield folder / "p"
    finally:
        shutil.rmtree(folder, ignore_errors=True)


@pytest.fixture(scope="module")
def shipped() -> Iterator[list[Any]]:
    folder = Path(tempfile.mkdtemp(prefix="rh"))
    try:
        yield load().rehearse(folder / "p")
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def by_step(rows: list[Any]) -> dict[str, Any]:
    return {r.step: r for r in rows}


STEP_COUNT = len(runbook.steps("maintainer"))
# these need root, systemd, nftables or a hardware-signed tag for their real effect
ROOT_ONLY = ("R1", "R3", "R4", "R6", "R8", "R10", "R11")


@pytest.mark.needs_ssh_keygen
def test_every_runbook_step_has_a_row_named_by_its_number(shipped: list[Any]) -> None:
    rows = by_step(shipped)
    assert STEP_COUNT == 13, "the runbook changed: update the rehearsal and this count together"
    for n in range(1, STEP_COUNT + 1):
        assert f"R{n}" in rows, f"no row for runbook step {n}"


@pytest.mark.needs_ssh_keygen
def test_the_shipped_docs_and_runbook_pass_the_rehearsal(shipped: list[Any]) -> None:
    assert len(shipped) > STEP_COUNT, "collected too little: the rehearsal must also walk the enrollment steps"
    failed = [(r.step, r.detail) for r in shipped if r.status == "FAIL"]
    assert failed == []


@pytest.mark.needs_ssh_keygen
def test_steps_that_need_root_or_systemd_say_skipped_with_a_reason(shipped: list[Any]) -> None:
    rows = by_step(shipped)
    for step in ROOT_ONLY:
        assert rows[step].status == "SKIPPED", step
        assert re.search(r"root|systemd|nft|hardware", rows[step].detail), (step, rows[step].detail)


@pytest.mark.needs_ssh_keygen
def test_the_steps_that_can_run_rootless_really_ran(shipped: list[Any]) -> None:
    rows = by_step(shipped)
    for step in ("R2", "R5", "R7", "R9", "R12", "R13", "E0", "Ea4", "Ec", "Ed", "Ee2", "DRYRUN"):
        assert rows[step].status == "PASS", (step, rows[step].detail)


@pytest.mark.needs_ssh_keygen
def test_the_dry_run_made_no_vendor_call_and_recorded_no_approval(shipped: list[Any]) -> None:
    detail = by_step(shipped)["DRYRUN"].detail
    assert "0 vendor requests" in detail and "no approval recorded" in detail


@pytest.mark.needs_ssh_keygen
def test_the_table_names_each_step_and_ends_with_a_total(shipped: list[Any]) -> None:
    text = load().render(shipped)
    assert re.search(r"^R2\s+PASS", text, re.MULTILINE)
    assert re.search(r"^R1\s+SKIPPED", text, re.MULTILINE)
    assert re.search(r"^total: \d+ pass, 0 fail, \d+ skipped$", text, re.MULTILINE)


@pytest.mark.needs_ssh_keygen
def test_r3_is_skipped_not_passed_because_the_root_review_is_not_done(shipped: list[Any]) -> None:
    row = by_step(shipped)["R3"]
    assert row.status == "SKIPPED" and "mandatory root review" in row.detail


@pytest.mark.needs_ssh_keygen
def test_the_uncontained_run_exits_zero_and_every_line_says_so(prefix: Path) -> None:
    out = io.StringIO()
    assert load().main(["--prefix", str(prefix), "--no-containment"], out=out) == 0
    lines = out.getvalue().splitlines()
    assert len(lines) > STEP_COUNT and all(x.endswith("[NO CONTAINMENT]") for x in lines)
    assert not re.search(r"^\S+\s+FAIL\s", out.getvalue(), re.MULTILINE)


NO_BWRAP = load().containment_problem()
needs_bwrap = pytest.mark.skipif(NO_BWRAP is not None, reason=f"cannot contain here: {NO_BWRAP}")


@needs_bwrap
def test_the_contained_run_exits_zero_and_carries_no_warning_marker(prefix: Path) -> None:
    out = io.StringIO()
    assert load().main(["--prefix", str(prefix)], out=out) == 0
    assert "NO CONTAINMENT" not in out.getvalue() and "SKIPPED" in out.getvalue()
    assert not re.search(r"^\S+\s+FAIL\s", out.getvalue(), re.MULTILINE)


def test_it_refuses_to_run_when_it_cannot_be_contained_unless_told_to(
    prefix: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    mod = load()
    monkeypatch.setattr(mod, "containment_problem", lambda: "bubblewrap (bwrap) is not installed")
    with pytest.raises(SystemExit) as stop:
        mod.main(["--prefix", str(prefix)], out=io.StringIO())
    assert stop.value.code == 2
    assert "--no-containment" in capsys.readouterr().err
    assert not prefix.exists()  # nothing was made


def run_contained(
    prefix: Path, code: str, *, limits: Any = None, timeout: int = 120
) -> subprocess.CompletedProcess[str]:
    mod = load()
    prefix.mkdir(parents=True, exist_ok=True)
    etc = Path(tempfile.mkdtemp(prefix="rhe"))
    try:
        mod.make_synthetic_etc(etc, prefix)
        argv = mod.contained_argv(
            prefix, [sys.executable, "-I", "-c", code], etc_dir=etc, **({"limits": limits} if limits else {})
        )
        return subprocess.run(  # noqa: S603 - argv built by the code under test, no shell, bounded time
            argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, check=False
        )
    finally:
        shutil.rmtree(etc, ignore_errors=True)


@needs_bwrap
def test_the_sandbox_blocks_writes_outside_the_prefix_and_the_checkout(prefix: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    code = (
        "import pathlib,sys\n"
        f"ok = []\n"
        f"for t in ({str(ROOT / '.probe')!r}, {str(outside)!r}, '/usr/probe', '/etc/probe'):\n"
        "    try:\n        pathlib.Path(t).write_text('x'); ok.append(t)\n    except OSError: pass\n"
        f"pathlib.Path({str(prefix / 'inside')!r}).write_text('x')\n"
        "sys.exit(len(ok))"
    )
    done = run_contained(prefix, code)
    assert done.returncode == 0, done.stderr
    assert not (prefix / "inside").exists()  # the prefix is a size-capped memory folder: nothing is left on disk
    assert not outside.exists() and not (ROOT / ".probe").exists()


@needs_bwrap
def test_the_sandbox_has_no_network_and_cannot_see_the_home_folder_or_the_callers_files(
    prefix: Path, tmp_path: Path
) -> None:
    secret = tmp_path / "secret"
    secret.write_text("not for the rehearsal")
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    home = str(Path.home())
    code = (
        "import os,socket,sys\n"
        "bad = []\n"
        f"try:\n    socket.create_connection(('127.0.0.1', {port}), timeout=3); bad.append('network')\n"
        "except OSError: pass\n"
        f"if os.path.exists({str(secret)!r}): bad.append('secret')\n"
        f"if os.path.exists({home!r}): bad.append('home')\n"
        f"if os.environ.get('SSH_AUTH_SOCK') or os.environ.get('HOME', '').startswith({home!r}): bad.append('env')\n"
        "print(bad); sys.exit(len(bad))"
    )
    try:
        done = run_contained(prefix, code)
    finally:
        server.close()
    assert done.returncode == 0, done.stdout + done.stderr


@pytest.mark.needs_ssh_keygen
def test_a_service_user_that_never_exists_makes_r13_fail_like_the_real_command(
    prefix: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R13 used to pass because the tool ignored the service-user check (#263 review); the real enabling preflight
    exits nonzero without that user, so the row must fail."""
    mod = load()
    monkeypatch.setattr(mod.Rehearsal, "fake_lookup", lambda _self, _name: None)
    assert by_step(mod.rehearse(prefix))["R13"].status == "FAIL"


@pytest.mark.needs_ssh_keygen
def test_the_preflight_host_checks_never_touch_the_real_machine(prefix: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from safo import gemini_preflight

    def forbidden(*_a: object, **_k: object) -> object:
        raise AssertionError("the rehearsal asked the real machine")

    monkeypatch.setattr(gemini_preflight, "default_runner", forbidden)
    monkeypatch.setattr(gemini_preflight, "default_lookup", forbidden)
    mod = load()
    rows = by_step(mod.rehearse(prefix))
    assert rows["E0"].status == "PASS" and rows["R13"].status == "PASS"
    where = mod.Rehearsal(prefix, "").locations()
    assert all(str(prefix) in str(d) for d in (*where.udev_dirs, *where.sk_helper_dirs))


# -- the guard bites ---------------------------------------------------------------------------------------------


@pytest.mark.needs_ssh_keygen
def test_a_broker_config_the_loader_refuses_is_reported_as_a_failed_step_9(
    prefix: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(runbook, "BROKER_CONFIG", runbook.BROKER_CONFIG.replace("[ACCOUNT_UID_HERE]", "[]"))
    assert by_step(load().rehearse(prefix))["R9"].status == "FAIL"


@pytest.mark.needs_ssh_keygen
def test_a_runbook_line_with_a_shell_syntax_error_is_reported(prefix: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = runbook.steps

    def broken(login: str) -> tuple[runbook.Step, ...]:
        out = list(real(login))
        step = out[1]  # the root-owned directories
        bad = "ssh -t host 'sudo install -d \"/etc/safo'"
        out[1] = runbook.Step(step.title, step.why, (bad, *step.commands[1:]), step.blast, step.rollback, step.note)
        return tuple(out)

    monkeypatch.setattr(runbook, "steps", broken)
    assert by_step(load().rehearse(prefix))["R2"].status == "FAIL"


@pytest.mark.needs_ssh_keygen
def test_a_doctored_page_whose_failure_count_is_wrong_is_reported(prefix: Path) -> None:
    doc = (ROOT / "docs" / "gemini-enrollment.md").read_text()
    sample = "summary: 3 pass, 4 warn, 4 fail; exit 1"
    assert sample in doc
    wrong = doc.replace(sample, "summary: 3 pass, 4 warn, 2 fail; exit 1")
    assert by_step(load().rehearse(prefix, doc=wrong))["E0"].status == "FAIL"


@pytest.mark.needs_ssh_keygen
def test_a_hard_coded_release_key_type_is_reported_as_a_failed_step_5(
    prefix: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The mistake the rehearsal found (#263): the old step baked in the ed25519-sk type word."""
    monkeypatch.setattr(runbook, "PASTE_KEY_TYPE", "sk-ssh-ed25519@openssh.com")
    row = by_step(load().rehearse(prefix))["R5"]
    assert row.status == "FAIL" and "ecdsa-sk" in row.detail


@pytest.mark.needs_ssh_keygen
def test_a_page_that_calls_the_merged_commands_unmerged_is_reported(prefix: Path) -> None:
    doc = (ROOT / "docs" / "gemini-enrollment.md").read_text() + "\nThis needs the unmerged broker code.\n"
    assert by_step(load().rehearse(prefix, doc=doc))["Ed"].status == "FAIL"


def test_it_refuses_a_prefix_that_is_not_a_new_empty_folder() -> None:
    with pytest.raises(SystemExit) as stop:
        load().main(["--prefix", "/etc"], out=io.StringIO())
    assert stop.value.code == 2


def test_it_refuses_to_run_as_root(prefix: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = load()
    monkeypatch.setattr(mod.os, "geteuid", lambda: 0)
    with pytest.raises(SystemExit) as stop:
        mod.main(["--prefix", str(prefix)], out=io.StringIO())
    assert stop.value.code == 2


# -- the second review: /etc, the tool path, resource limits --------------------------------------------------------


@needs_bwrap
def test_the_sandbox_has_a_synthetic_etc_not_the_hosts(prefix: Path) -> None:
    code = (
        "import pathlib,sys\n"
        "bad = []\n"
        "for name in ('machine-id', 'shadow', 'hostname', 'ssh', 'safo', 'hosts'):\n"
        "    if pathlib.Path('/etc', name).exists(): bad.append(name)\n"
        "users = [x.split(':')[0] for x in pathlib.Path('/etc/passwd').read_text().splitlines()]\n"
        "print(bad, users)\n"
        "sys.exit(len(bad) + (len(users) > 2))"
    )
    done = run_contained(prefix, code)
    assert done.returncode == 0, done.stdout + done.stderr


def test_bwrap_comes_from_fixed_trusted_places_never_from_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = load()
    marker = tmp_path / "ran-outside-the-sandbox"
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "bwrap").write_text(f"#!/bin/sh\ntouch {marker}\nexit 1\n")
    (fake / "bwrap").chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake}:{os.environ['PATH']}")
    mod.containment_problem()
    assert not marker.exists(), "a bwrap found on PATH was run on the host"
    # a user-owned file is not trusted even in a fixed list, and neither is a group-writable one
    assert mod.trusted_tool("bwrap", (str(fake),)) is None
    assert mod.trusted_tool("no-such-tool", ("/usr/bin",)) is None
    found = mod.trusted_tool("true", ("/usr/bin", "/bin"))
    assert found is not None and Path(found).stat().st_uid == 0


@needs_bwrap
def test_a_memory_hog_is_stopped_by_the_address_space_limit(prefix: Path) -> None:
    mod = load()
    code = "x = bytearray(2 * 1024**3)\nprint('allocated')"
    assert run_contained(prefix, code).returncode == 0, "the default limit must allow ordinary work"
    done = run_contained(prefix, code, limits=mod.Limits(address_space=512 * 1024**2))
    assert done.returncode != 0 and "allocated" not in done.stdout


@needs_bwrap
def test_a_big_file_is_stopped_by_the_file_size_limit(prefix: Path) -> None:
    mod = load()
    code = f"import pathlib\npathlib.Path({str(prefix / 'big')!r}).write_bytes(b'x' * (8 * 1024**2))\nprint('written')"
    assert "written" in run_contained(prefix, code).stdout
    done = run_contained(prefix, code, limits=mod.Limits(file_size=1024**2))
    assert "written" not in done.stdout and done.returncode != 0


@needs_bwrap
def test_the_prefix_is_a_size_capped_folder(prefix: Path) -> None:
    mod = load()
    code = (
        "import pathlib\n"
        f"for n in range(8):\n    pathlib.Path({str(prefix)!r}, f'f{{n}}').write_bytes(b'x' * (1024**2))\n"
        "print('all written')"
    )
    done = run_contained(prefix, code, limits=mod.Limits(prefix_size=3 * 1024**2))
    assert "all written" not in done.stdout and done.returncode != 0


@needs_bwrap
def test_a_process_flood_is_stopped_by_the_process_limit(prefix: Path) -> None:
    mod = load()
    code = (
        "import subprocess,sys\n"
        "kids = []\n"
        "try:\n"
        "    for _ in range(300): kids.append(subprocess.Popen(['/usr/bin/sleep', '20']))\n"
        "except OSError:\n    print('stopped', len(kids)); sys.exit(0)\n"
        "[k.kill() for k in kids]\n"
        "print('flooded'); sys.exit(1)"
    )
    done = run_contained(prefix, code, limits=mod.Limits(task_headroom=40))
    assert "stopped" in done.stdout, done.stdout + done.stderr
    assert done.returncode == 0


def test_keep_is_refused_while_contained_because_the_folder_is_not_on_disk(
    prefix: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    mod = load()
    monkeypatch.setattr(mod, "containment_problem", lambda: None)
    with pytest.raises(SystemExit) as stop:
        mod.main(["--prefix", str(prefix), "--keep"], out=io.StringIO())
    assert stop.value.code == 2 and "--no-containment" in capsys.readouterr().err


def test_the_sandbox_environment_points_python_at_this_checkout_and_nothing_else_new(prefix: Path) -> None:
    mod = load()
    etc = prefix / "etc"
    argv = mod.contained_argv(
        prefix, ["/usr/bin/true"], etc_dir=etc, bwrap="/usr/bin/bwrap", prlimit="/usr/bin/prlimit"
    )
    setenv = {argv[i + 1]: argv[i + 2] for i, word in enumerate(argv) if word == "--setenv"}
    assert setenv["PYTHONPATH"] == str(ROOT / "src")
    assert set(setenv) == {
        "PATH", "HOME", "TMPDIR", "LC_ALL", "TERM", "PYTHONDONTWRITEBYTECODE", "PYTHONPATH", mod.CONTAINED_MARK
    }  # fmt: skip
    assert "--clearenv" in argv


@needs_bwrap
def test_the_contained_python_imports_safo_from_this_checkout_without_the_callers_pythonpath(
    prefix: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PYTHONPATH", raising=False)
    mod = load()
    prefix.mkdir(parents=True, exist_ok=True)
    etc = Path(tempfile.mkdtemp(prefix="rhe"))
    try:
        mod.make_synthetic_etc(etc, prefix)
        code = "import safo, sys; sys.stdout.write(safo.__file__)"
        argv = mod.contained_argv(prefix, [sys.executable, "-c", code], etc_dir=etc)
        done = subprocess.run(  # noqa: S603 - argv built by the code under test, no shell, bounded time
            argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120, check=False
        )
    finally:
        shutil.rmtree(etc, ignore_errors=True)
    assert done.returncode == 0, done.stderr
    assert done.stdout.startswith(str(ROOT / "src"))


def test_it_refuses_with_exit_2_when_the_checkout_has_no_safo_package(
    prefix: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    mod = load()
    monkeypatch.setattr(mod, "ROOT", tmp_path)  # a folder with no src/safo
    monkeypatch.setattr(mod, "containment_problem", lambda: None)
    with pytest.raises(SystemExit) as stop:
        mod.main(["--prefix", str(prefix)], out=io.StringIO())
    assert stop.value.code == 2
    err = capsys.readouterr().err
    assert "refused" in err and str(tmp_path / "src") in err
    assert not prefix.exists()  # nothing was made, nothing was run


def test_the_checkout_check_passes_for_this_checkout() -> None:
    assert load().checkout_problem() is None


def test_contained_argv_default_limits_matches_explicit_default_and_custom_limits(
    prefix: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = load()
    monkeypatch.setattr(mod, "user_tasks", lambda: 100)
    etc = prefix / "etc"
    common = {"etc_dir": etc, "bwrap": "/usr/bin/bwrap", "prlimit": "/usr/bin/prlimit"}

    omitted = mod.contained_argv(prefix, ["/usr/bin/true"], **common)
    none_arg = mod.contained_argv(prefix, ["/usr/bin/true"], limits=None, **common)
    explicit_default = mod.contained_argv(prefix, ["/usr/bin/true"], limits=mod.Limits(), **common)
    assert omitted == none_arg == explicit_default

    custom = mod.Limits(
        address_space=1024**3,
        task_headroom=64,
        file_size=16 * 1024**2,
        cpu_seconds=300,
        open_files=256,
        prefix_size=64 * 1024**2,
        tmp_size=16 * 1024**2,
    )
    custom_argv = mod.contained_argv(prefix, ["/usr/bin/true"], limits=custom, **common)
    assert custom_argv != explicit_default
    assert f"--as={custom.address_space}" in custom_argv
    assert f"--nproc={100 + custom.task_headroom}" in custom_argv
    assert f"--fsize={custom.file_size}" in custom_argv
    assert f"--cpu={custom.cpu_seconds}" in custom_argv
    assert f"--nofile={custom.open_files}" in custom_argv
    assert str(custom.tmp_size) in custom_argv
    assert str(custom.prefix_size) in custom_argv
