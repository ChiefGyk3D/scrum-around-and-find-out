# SPDX-License-Identifier: Apache-2.0
"""Verify that session-scoped and lazy conftest fixtures preserve full per-test isolation (#1239)."""

from __future__ import annotations

import os
import socket
import stat
from pathlib import Path
from typing import Any

import pytest

from conftest import (
    XDG_NAMES,
    NetworkAccessDenied,
    _ensure_attr,
    _GuardTarget,
    _PrivateHomeManager,
    _restore_guards,
    _safe_temp_parent,
)

pytest_plugins = ["pytester"]
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def test_private_home_is_empty_0700_under_0700_parent(_private_home: Path) -> None:
    assert not any(_private_home.iterdir())
    assert stat.S_IMODE(_private_home.stat().st_mode) == 0o700
    assert stat.S_IMODE(_private_home.parent.stat().st_mode) == 0o700
    assert os.environ["HOME"] == str(_private_home)
    assert Path.home() == _private_home
    assert not any(name in os.environ for name in XDG_NAMES)


def test_private_home_manager_never_reuses_empty_home_and_heals_env(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    saved_home = os.environ.get("HOME")
    saved_path_home = Path.__dict__.get("home")
    try:
        manager = _PrivateHomeManager(tmp_path_factory)
        assert stat.S_IMODE(manager.root.stat().st_mode) == 0o700

        first = manager.next_home()
        assert stat.S_IMODE(first.stat().st_mode) == 0o700
        assert not any(first.iterdir())

        # Leave first completely untouched; the next test must still get a distinct path so a lingering child
        # process holding first as its inherited HOME can never write into the next test's HOME.
        second = manager.next_home()
        assert second != first
        assert second.parent == first.parent == manager.root
        assert stat.S_IMODE(second.stat().st_mode) == 0o700
        assert os.environ["HOME"] == str(second)
        assert Path.home() == second

        (first / "late-child.txt").write_text("from-prior-test\n")
        assert not any(second.iterdir())

        # Direct unpatched mutations to HOME, XDG_*, and Path.home must be healed by restore_env().
        os.environ["HOME"] = "/nonexistent-leak-probe"
        os.environ["XDG_CONFIG_HOME"] = "/nonexistent-xdg-probe"
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: Path("/nonexistent-path-home")))
        manager.restore_env()
        assert os.environ["HOME"] == str(second)
        assert Path.home() == second
        assert not any(name in os.environ for name in XDG_NAMES)
    finally:
        if saved_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = saved_home
        if saved_path_home is not None:
            _ensure_attr(Path, "home", saved_path_home)


def test_loopback_guard_rearms_after_direct_mutation_of_every_target(
    _loopback_only: tuple[_GuardTarget, ...],
) -> None:
    def noop(*args: Any, **kwargs: Any) -> Any:
        return []

    try:
        for owner, name, _wrapper in _loopback_only:
            setattr(owner, name, noop)
        assert socket.getaddrinfo("example.org", 443) == []
        _restore_guards(_loopback_only)
        for owner, name, wrapper in _loopback_only:
            assert owner.__dict__.get(name) is wrapper
        with pytest.raises(NetworkAccessDenied):
            socket.getaddrinfo("example.org", 443)
        with pytest.raises(NetworkAccessDenied):
            socket.create_connection(("203.0.113.5", 443), timeout=1)
    finally:
        _restore_guards(_loopback_only)


def test_loopback_guard_rearms_after_attribute_deletion(
    _loopback_only: tuple[_GuardTarget, ...],
) -> None:
    try:
        delattr(socket, "getaddrinfo")
        _restore_guards(_loopback_only)
        with pytest.raises(NetworkAccessDenied):
            socket.getaddrinfo("example.org", 443)
    finally:
        _restore_guards(_loopback_only)


CROSS_TEST_SUITE = """
from __future__ import annotations

import os
import pwd
import socket
import stat
from pathlib import Path
from typing import Any

import pytest

from safo import gemini, hooks, pace
from safo.modes import hooks as hooks_mode

XDG_NAMES = ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME")
_SEEN: dict[str, Path] = {}


def _assert_denied(fn: Any) -> None:
    with pytest.raises(RuntimeError, match="only loopback is allowed") as exc_info:
        fn()
    assert type(exc_info.value).__name__ == "NetworkAccessDenied"


def test_01_direct_socket_mutation_does_not_leak_step1() -> None:
    socket.getaddrinfo = lambda *a, **k: []
    socket.create_connection = lambda *a, **k: None
    socket.socket.connect = lambda self, addr: None
    assert socket.getaddrinfo("example.org", 443) == []


def test_02_direct_socket_mutation_does_not_leak_step2() -> None:
    _assert_denied(lambda: socket.getaddrinfo("example.org", 443))
    _assert_denied(lambda: socket.create_connection(("203.0.113.5", 443), timeout=1))
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        _assert_denied(lambda: sock.connect(("203.0.113.5", 443)))
    finally:
        sock.close()


def test_03_monkeypatch_socket_step1(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[tuple[object, object]] = []

    def fake_getaddrinfo(host: object, port: object, *args: object, **kwargs: object) -> list[object]:
        seen.append((host, port))
        return []

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    assert socket.getaddrinfo("example.org", 443) == []
    assert seen == [("example.org", 443)]


def test_04_monkeypatch_socket_step2() -> None:
    _assert_denied(lambda: socket.getaddrinfo("example.org", 443))


def test_05_empty_home_never_reused_step1(_private_home: Path) -> None:
    assert not any(_private_home.iterdir())
    assert stat.S_IMODE(_private_home.stat().st_mode) == 0o700
    assert stat.S_IMODE(_private_home.parent.stat().st_mode) == 0o700
    _SEEN["empty_home"] = _private_home


def test_06_empty_home_never_reused_step2(_private_home: Path) -> None:
    assert "empty_home" in _SEEN
    prior = _SEEN["empty_home"]
    assert _private_home != prior
    assert _private_home.parent == prior.parent
    assert stat.S_IMODE(_private_home.stat().st_mode) == 0o700
    assert not any(_private_home.iterdir())
    # Simulate a lingering child process writing into the prior test's inherited HOME.
    (prior / "lingering-child.txt").write_text("late-write\\n")
    assert not any(_private_home.iterdir())


def test_07_unpatched_home_env_and_path_home_step1(_private_home: Path) -> None:
    os.environ["HOME"] = "/nonexistent-leak-probe"
    os.environ["XDG_CONFIG_HOME"] = "/nonexistent-xdg-probe"
    Path.home = classmethod(lambda cls: Path("/nonexistent-path-home"))
    _SEEN["env_home"] = _private_home


def test_08_unpatched_home_env_and_path_home_step2(_private_home: Path) -> None:
    assert "env_home" in _SEEN
    assert _private_home != _SEEN["env_home"]
    real_home = pwd.getpwuid(os.getuid()).pw_dir
    assert os.environ["HOME"] == str(_private_home)
    assert os.environ["HOME"] != real_home
    assert Path.home() == _private_home
    assert not any(name in os.environ for name in XDG_NAMES)


def test_09_gemini_direct_mutation_and_fresh_tree_step1() -> None:
    real_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    loc = gemini.fixed_locations()
    assert loc.home != real_home
    assert loc.signers != Path("/etc/safo/gemini-allowed-signers")
    assert (loc.home / "key").exists() and stat.S_IMODE((loc.home / "key").stat().st_mode) == 0o600
    assert loc.signers.exists() and stat.S_IMODE(loc.signers.stat().st_mode) == 0o644
    (loc.home / "touch.txt").write_text("only-this-test\\n")
    _SEEN["gemini_home"] = loc.home
    gemini.fixed_locations = lambda: None


def test_10_gemini_direct_mutation_and_fresh_tree_step2() -> None:
    assert "gemini_home" in _SEEN
    real_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    loc = gemini.fixed_locations()
    assert loc is not None
    assert loc.home != real_home
    assert loc.home != _SEEN["gemini_home"]
    assert not (loc.home / "touch.txt").exists()


@pytest.mark.real_pace
def test_11_pace_opt_out_and_direct_mutation_step1() -> None:
    hooks._pace_mode = lambda: "hard"
    pace.current_decision = lambda *a, **k: pace.Decision("hard", "ok")
    assert hooks._pace_mode() == "hard"


def test_12_pace_opt_out_and_direct_mutation_step2() -> None:
    assert hooks._pace_mode() == "normal"
    assert pace.current_decision() == pace.Decision("normal", "ok")


def test_13_hard_exits_direct_mutation_step1(hard_exits: list[int]) -> None:
    hooks_mode.hard_exit(2)
    assert hard_exits == [2]
    hooks_mode.hard_exit = lambda code: None


def test_14_hard_exits_direct_mutation_step2(hard_exits: list[int]) -> None:
    assert hard_exits == []
    hooks_mode.hard_exit(7)
    assert hard_exits == [7]


def test_15_umask_mutation_step1() -> None:
    os.umask(0o000)


def test_16_umask_mutation_step2() -> None:
    current = os.umask(0o022)
    os.umask(current)
    assert current == 0o022


def test_17_approval_guard_direct_mutation_step1() -> None:
    import subprocess

    os.stat = lambda *a, **k: None
    subprocess.run = lambda *a, **k: None


def test_18_approval_guard_direct_mutation_step2() -> None:
    import subprocess

    with pytest.raises(AssertionError, match="real approval path accessed: /etc/safo/model-allowed-signers"):
        os.stat("/etc/safo/model-allowed-signers")
    with pytest.raises(AssertionError, match="real approval path accessed: /etc/safo"):
        subprocess.run(["ls"], cwd="/etc/safo")
"""


def test_real_conftest_cross_test_isolation_unconditional(pytester: pytest.Pytester) -> None:
    """Run all cross-test isolation pairs sequentially in one worker against the real conftest.py so assertions
    execute unconditionally even when the outer suite runs under pytest-xdist worksteal."""
    pytester.makeconftest((HERE / "conftest.py").read_text())
    pytester.makeini(
        f"[pytest]\n"
        f"markers =\n"
        f"    needs_ssh_keygen: x\n"
        f"    real_pace: x\n"
        f'pythonpath = "{ROOT / "src"}" "{HERE}" "{ROOT / "packaging"}"\n'
    )
    pytester.makepyfile(test_pairs=CROSS_TEST_SUITE)
    result = pytester.runpytest_subprocess("-p", "no:cacheprovider", "-p", "no:xdist", "-p", "no:cov", "-q")
    result.assert_outcomes(passed=18, failed=0, errors=0, skipped=0)


IMPORT_TIME_PROBE_SUITE = """
from __future__ import annotations

import os
import pwd
import socket
import stat
from pathlib import Path

import pytest

from safo import gemini
from safo.gemini import fixed_locations as real_fixed_locations

XDG_NAMES = ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME")

_REAL_HOME = pwd.getpwuid(os.getuid()).pw_dir
_IMPORT_HOME = Path.home()
_IMPORT_ENV_HOME = os.environ.get("HOME")
_IMPORT_XDG = {name: os.environ[name] for name in XDG_NAMES if name in os.environ}

assert _IMPORT_ENV_HOME == str(_IMPORT_HOME)
assert _IMPORT_ENV_HOME != _REAL_HOME
assert _IMPORT_HOME != Path(_REAL_HOME)
assert stat.S_IMODE(_IMPORT_HOME.stat().st_mode) == 0o700
assert stat.S_IMODE(_IMPORT_HOME.parent.stat().st_mode) == 0o700
assert _IMPORT_XDG == {}

try:
    socket.getaddrinfo("example.com", 443)
except RuntimeError as exc:
    assert type(exc).__name__ == "NetworkAccessDenied"
    assert "only loopback is allowed" in str(exc)
else:
    raise AssertionError("import-time socket.getaddrinfo was not blocked")

try:
    socket.create_connection(("203.0.113.5", 443), timeout=1)
except RuntimeError as exc:
    assert type(exc).__name__ == "NetworkAccessDenied"
    assert "only loopback is allowed" in str(exc)
else:
    raise AssertionError("import-time socket.create_connection was not blocked")

Path("recorded-home-root.txt").write_text(str(_IMPORT_HOME.parent))


def test_import_time_guards_and_real_fixed_locations(_private_home: Path) -> None:
    # Collection HOME is never reused by tests, and gemini.fixed_locations stays unpatched until after collection.
    assert _private_home != _IMPORT_HOME
    assert _private_home.parent == _IMPORT_HOME.parent
    assert real_fixed_locations is not gemini.fixed_locations
    assert real_fixed_locations.__module__ == "safo.gemini"
"""


def test_import_time_home_and_socket_isolation(pytester: pytest.Pytester, monkeypatch: pytest.MonkeyPatch) -> None:
    """Prove pytest_configure isolates HOME, XDG_*, and non-loopback sockets before any test module is imported,
    without breaking test_gemini.py's import-time binding of real_fixed_locations, and cleans up in unconfigure."""
    for name in XDG_NAMES:
        monkeypatch.setenv(name, "/tmp/leaked-xdg-probe")
    pytester.makeconftest((HERE / "conftest.py").read_text())
    pytester.makeini(
        f"[pytest]\n"
        f"markers =\n"
        f"    needs_ssh_keygen: x\n"
        f"    real_pace: x\n"
        f'pythonpath = "{ROOT / "src"}" "{HERE}" "{ROOT / "packaging"}"\n'
    )
    pytester.makepyfile(test_import_probe=IMPORT_TIME_PROBE_SUITE)
    result = pytester.runpytest_subprocess("-p", "no:cacheprovider", "-p", "no:xdist", "-p", "no:cov", "-q")
    result.assert_outcomes(passed=1, failed=0, errors=0, skipped=0)
    recorded_root = Path((pytester.path / "recorded-home-root.txt").read_text().strip())
    assert not recorded_root.exists(), f"pytest_unconfigure left early home root behind: {recorded_root}"


APPROVAL_SYMLINK_SUITE = """
from __future__ import annotations

import io
import os
import subprocess
from pathlib import Path

import pytest


def test_approval_paths_guard_blocks_symlink_into_etc_safo(tmp_path: Path) -> None:
    target = "/etc/safo/allowed-signers"
    link = tmp_path / "signers-link"
    link.symlink_to(target)

    with pytest.raises(AssertionError, match="real approval path accessed: /etc/safo/allowed-signers"):
        open(link)  # noqa: SIM115

    with pytest.raises(AssertionError, match="real approval path accessed: /etc/safo/allowed-signers"):
        io.open(link)  # noqa: SIM115, UP020

    with pytest.raises(AssertionError, match="real approval path accessed: /etc/safo/allowed-signers"):
        link.read_text()

    with pytest.raises(AssertionError, match="real approval path accessed: /etc/safo/allowed-signers"):
        os.open(link, os.O_RDONLY)

    with pytest.raises(AssertionError, match="real approval path accessed: /etc/safo/allowed-signers"):
        os.stat(link)

    dir_link = tmp_path / "etc-safo-dir"
    dir_link.symlink_to("/etc/safo", target_is_directory=True)
    with pytest.raises(AssertionError, match="real approval path accessed: /etc/safo/allowed-signers"):
        open(dir_link / "allowed-signers")  # noqa: SIM115
    with pytest.raises(AssertionError, match="real approval path accessed: /etc/safo/allowed-signers"):
        os.lstat(dir_link / "allowed-signers")
    with pytest.raises(AssertionError, match="real approval path accessed: /etc/safo"):
        os.lstat(f"{dir_link}/")
    # Inspecting and removing the symlink entry inside tmp_path (as pytest/shutil cleanup does) stays allowed.
    assert dir_link.is_symlink()
    dir_link.unlink()
    assert not dir_link.is_symlink()

    fd = os.open(tmp_path, os.O_RDONLY)
    try:
        with pytest.raises(AssertionError, match="real approval path accessed: /etc/safo/allowed-signers"):
            os.open("signers-link", os.O_RDONLY, dir_fd=fd)
    finally:
        os.close(fd)

    with pytest.raises(AssertionError, match="real approval path accessed: /etc/safo/allowed-signers"):
        subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(link)], check=False)

    # Benign symlinks inside tmp_path remain usable without recursion errors.
    safe_target = tmp_path / "safe.txt"
    safe_target.write_text("ok")
    safe_link = tmp_path / "safe-link"
    safe_link.symlink_to(safe_target)
    assert safe_link.read_text() == "ok"
"""


def test_approval_paths_guard_blocks_symlink_escape(pytester: pytest.Pytester) -> None:
    """Prove global approval-path guard blocks symlinks inside tmp_path pointing into /etc/safo for any test file."""
    pytester.makeconftest((HERE / "conftest.py").read_text())
    pytester.makeini(
        f"[pytest]\n"
        f"markers =\n"
        f"    needs_ssh_keygen: x\n"
        f"    real_pace: x\n"
        f'pythonpath = "{ROOT / "src"}" "{HERE}" "{ROOT / "packaging"}"\n'
    )
    pytester.makepyfile(test_unrelated_symlink=APPROVAL_SYMLINK_SUITE)
    result = pytester.runpytest_subprocess("-p", "no:cacheprovider", "-p", "no:xdist", "-p", "no:cov", "-q")
    result.assert_outcomes(passed=1, failed=0, errors=0, skipped=0)


def test_safe_temp_parent_rejects_tmpdir_inside_real_home_and_xdg(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Prove _safe_temp_parent skips TMPDIR inside real pwd HOME, env HOME, XDG_* dirs, or symlinks into them."""
    import conftest as conftest_mod

    fake_real_home = tmp_path / "real-home"
    fake_real_home_tmp = fake_real_home / "tmp"
    fake_real_home_tmp.mkdir(parents=True)
    fake_xdg = tmp_path / "xdg-cache"
    fake_xdg_tmp = fake_xdg / "tmp"
    fake_xdg_tmp.mkdir(parents=True)
    symlink_into_home = tmp_path / "tmpdir-link"
    symlink_into_home.symlink_to(fake_real_home_tmp)

    monkeypatch.setattr(conftest_mod, "_real_user_home", lambda: str(fake_real_home))
    monkeypatch.setenv("HOME", str(fake_real_home))
    monkeypatch.setenv("XDG_CACHE_HOME", str(fake_xdg))

    for bad_tmpdir in (fake_real_home_tmp, symlink_into_home, fake_xdg_tmp):
        monkeypatch.setenv("TMPDIR", str(bad_tmpdir))
        chosen = Path(_safe_temp_parent())
        resolved_chosen = os.path.realpath(chosen)
        assert not resolved_chosen.startswith(os.path.realpath(fake_real_home))
        assert not resolved_chosen.startswith(os.path.realpath(fake_xdg))


def test_early_home_ignores_tmpdir_inside_home_and_xdg_subprocess(
    pytester: pytest.Pytester, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Prove pytest_configure creates the early HOME root outside HOME and XDG_* even when TMPDIR points inside them."""
    fake_home = tmp_path / "fake-real-home"
    fake_home_tmp = fake_home / "tmp"
    fake_home_tmp.mkdir(parents=True)
    fake_xdg = tmp_path / "fake-xdg"
    fake_xdg_tmp = fake_xdg / "tmp"
    fake_xdg_tmp.mkdir(parents=True)
    symlink_tmpdir = tmp_path / "tmpdir-symlink"
    symlink_tmpdir.symlink_to(fake_home_tmp)

    pytester.makeconftest((HERE / "conftest.py").read_text())
    pytester.makeini(
        f"[pytest]\n"
        f"markers =\n"
        f"    needs_ssh_keygen: x\n"
        f"    real_pace: x\n"
        f'pythonpath = "{ROOT / "src"}" "{HERE}" "{ROOT / "packaging"}"\n'
    )
    pytester.makepyfile(
        test_tmpdir_probe="""
from __future__ import annotations

import os
import stat
from pathlib import Path

_IMPORT_HOME = Path.home()
Path("early-home-root.txt").write_text(os.path.realpath(_IMPORT_HOME.parent))


def test_early_home_permissions(_private_home: Path) -> None:
    assert stat.S_IMODE(_private_home.parent.stat().st_mode) == 0o700
"""
    )

    for env_updates, forbidden_root in (
        ({"HOME": str(fake_home), "TMPDIR": str(fake_home_tmp)}, fake_home),
        ({"HOME": str(fake_home), "TMPDIR": str(symlink_tmpdir)}, fake_home),
        ({"HOME": str(fake_home), "XDG_CACHE_HOME": str(fake_xdg), "TMPDIR": str(fake_xdg_tmp)}, fake_xdg),
    ):
        for key, value in env_updates.items():
            monkeypatch.setenv(key, value)
        result = pytester.runpytest_subprocess("-p", "no:cacheprovider", "-p", "no:xdist", "-p", "no:cov", "-q")
        result.assert_outcomes(passed=1, failed=0, errors=0, skipped=0)
        recorded_root = (pytester.path / "early-home-root.txt").read_text().strip()
        forbidden_real = os.path.realpath(forbidden_root)
        assert recorded_root != forbidden_real
        assert not recorded_root.startswith(forbidden_real + os.sep)
        assert not Path(recorded_root).exists()


def test_import_time_approval_reads_fail_closed_during_collection(pytester: pytest.Pytester) -> None:
    """Prove module-import reads of /etc/safo or real ~/.ssh/safo-model-approval fail closed during collection."""
    pytester.makeconftest((HERE / "conftest.py").read_text())
    pytester.makeini(
        f"[pytest]\n"
        f"markers =\n"
        f"    needs_ssh_keygen: x\n"
        f"    real_pace: x\n"
        f'pythonpath = "{ROOT / "src"}" "{HERE}" "{ROOT / "packaging"}"\n'
    )
    pytester.makepyfile(
        test_import_etc_safo="""
from pathlib import Path

Path("/etc/safo/model-allowed-signers").stat()


def test_never_reached() -> None:
    assert True
""",
        test_import_real_key="""
import os
import pwd
from pathlib import Path

Path(pwd.getpwuid(os.getuid()).pw_dir, ".ssh", "safo-model-approval").read_bytes()


def test_never_reached() -> None:
    assert True
""",
    )
    result = pytester.runpytest_subprocess("-p", "no:cacheprovider", "-p", "no:xdist", "-p", "no:cov", "-q")
    result.assert_outcomes(passed=0, failed=0, errors=2, skipped=0)
    output = result.stdout.str() + result.stderr.str()
    assert "real approval path accessed: /etc/safo/model-allowed-signers" in output
    assert "safo-model-approval" in output


SUBPROCESS_CWD_SUITE = """
from __future__ import annotations

import os
import pwd
import subprocess
from pathlib import Path

import pytest


def test_subprocess_blocks_relative_args_against_cwd_and_forbidden_cwd(tmp_path: Path) -> None:
    real_ssh_dir = Path(pwd.getpwuid(os.getuid()).pw_dir) / ".ssh"

    with pytest.raises(AssertionError, match="real approval path accessed:.*safo-model-approval"):
        subprocess.run(["ssh-keygen", "-Y", "sign", "-f", "safo-model-approval", "payload"], cwd=real_ssh_dir)

    with pytest.raises(AssertionError, match="real approval path accessed:.*safo-model-approval"):
        subprocess.run(["ssh-keygen", "-Y", "sign", "-fsafo-model-approval", "payload"], cwd=real_ssh_dir)

    with pytest.raises(AssertionError, match="real approval path accessed:.*safo-model-approval"):
        subprocess.run(["cat", "safo-model-approval.pub"], cwd=real_ssh_dir)

    with pytest.raises(AssertionError, match="real approval path accessed:.*safo-model-approval"):
        subprocess.Popen(["ssh-keygen", "-Y", "sign", "-f", "safo-model-approval"], cwd=real_ssh_dir)

    with pytest.raises(AssertionError, match="real approval path accessed: /etc/safo"):
        subprocess.run(["ls"], cwd="/etc/safo")

    with pytest.raises(AssertionError, match="real approval path accessed: /etc/safo/model-allowed-signers"):
        subprocess.run(["cat", "safo/model-allowed-signers"], cwd="/etc")

    ssh_link = tmp_path / "ssh-link"
    ssh_link.symlink_to(real_ssh_dir, target_is_directory=True)
    with pytest.raises(AssertionError, match="real approval path accessed:.*safo-model-approval"):
        subprocess.run(["ssh-keygen", "-Y", "sign", "-f", "safo-model-approval"], cwd=ssh_link)

    # Benign relative path inside tmp_path remains allowed.
    safe_file = tmp_path / "safo-model-approval"
    safe_file.write_text("benign")
    proc = subprocess.run(["cat", "safo-model-approval"], cwd=tmp_path, capture_output=True, text=True, check=True)
    assert proc.stdout == "benign"
"""


def test_subprocess_approval_guard_resolves_cwd(pytester: pytest.Pytester) -> None:
    """Prove subprocess.run and Popen resolve relative args against cwd and block forbidden cwd directories."""
    pytester.makeconftest((HERE / "conftest.py").read_text())
    pytester.makeini(
        f"[pytest]\n"
        f"markers =\n"
        f"    needs_ssh_keygen: x\n"
        f"    real_pace: x\n"
        f'pythonpath = "{ROOT / "src"}" "{HERE}" "{ROOT / "packaging"}"\n'
    )
    pytester.makepyfile(test_subprocess_cwd=SUBPROCESS_CWD_SUITE)
    result = pytester.runpytest_subprocess("-p", "no:cacheprovider", "-p", "no:xdist", "-p", "no:cov", "-q")
    result.assert_outcomes(passed=1, failed=0, errors=0, skipped=0)


def test_approval_guard_symlink_check_immune_to_os_lstat_mock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Prove _check_path symlink resolution does not recurse into or get bypassed by a monkeypatched os.lstat."""
    link = tmp_path / "escape-link"
    link.symlink_to("/etc/safo/model-allowed-signers")
    calls: list[object] = []

    def fail_lstat(path: object, *args: object, **kwargs: object) -> object:
        calls.append(path)
        raise AssertionError("mocked os.lstat must not be called by approval guard")

    monkeypatch.setattr(os, "lstat", fail_lstat)
    with (
        pytest.raises(AssertionError, match="real approval path accessed: /etc/safo/model-allowed-signers"),
        open(link),
    ):
        pass
    assert calls == []


def test_safe_temp_parent_fails_closed_when_xdg_is_root(monkeypatch: pytest.MonkeyPatch) -> None:
    """R4-4: XDG_CACHE_HOME=/ (and //) must retain root in exclusions and fail closed with RuntimeError."""
    for root_value in ("/", "//"):
        monkeypatch.setenv("XDG_CACHE_HOME", root_value)
        with pytest.raises(RuntimeError, match="no safe temporary parent outside real HOME/XDG"):
            _safe_temp_parent()


def test_approval_guard_blocks_full_key_prefix_including_backup_suffix() -> None:
    """R4-2: _is_forbidden matches the full safo-model-approval* prefix including _backup and numeric suffixes."""
    import pwd

    real_ssh = Path(pwd.getpwuid(os.getuid()).pw_dir) / ".ssh"
    for suffix in ("_backup", "2", ".bak"):
        target = real_ssh / f"safo-model-approval{suffix}"
        with pytest.raises(AssertionError, match=f"real approval path accessed:.*safo-model-approval{suffix}"):
            open(target)  # noqa: SIM115
        with pytest.raises(AssertionError, match=f"real approval path accessed:.*safo-model-approval{suffix}"):
            os.stat(target)


CHILD_TEMP_ISOLATION_SUITE = """
from __future__ import annotations

import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

_IMPORT_TMPDIR = os.environ.get("TMPDIR", "")
_IMPORT_TEMP = os.environ.get("TEMP", "")
_IMPORT_TMP = os.environ.get("TMP", "")
_IMPORT_GETTEMPDIR = tempfile.gettempdir()
assert _IMPORT_TMPDIR == _IMPORT_TEMP == _IMPORT_TMP == _IMPORT_GETTEMPDIR
assert stat.S_IMODE(Path(_IMPORT_TMPDIR).stat().st_mode) == 0o700
Path("recorded-tmpdir.txt").write_text(os.path.realpath(_IMPORT_TMPDIR))


def test_child_tempfile_mkdtemp_uses_isolated_temp_dir() -> None:
    proc = subprocess.run(
        [sys.executable, "-c", "import os, tempfile; d = tempfile.mkdtemp(); print(os.path.realpath(d)); os.rmdir(d)"],
        capture_output=True,
        text=True,
        check=True,
    )
    child_dir = proc.stdout.strip()
    isolated_tmp = os.path.realpath(os.environ["TMPDIR"])
    assert child_dir.startswith(isolated_tmp + os.sep), (child_dir, isolated_tmp)
    Path("recorded-child-tmp.txt").write_text(child_dir)
"""


def test_child_process_inherits_isolated_tmpdir_not_real_home_tmp(
    pytester: pytest.Pytester, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R4-3: with TMPDIR inside real HOME, pytest_configure sets TMPDIR/TEMP/TMP to a 0700 isolated dir so
    child processes using tempfile.mkdtemp() never write under real HOME, and unconfigure restores them."""
    fake_home = tmp_path / "fake-real-home"
    fake_home_tmp = fake_home / "tmp"
    fake_home_tmp.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("TMPDIR", str(fake_home_tmp))
    monkeypatch.setenv("TEMP", str(fake_home_tmp))
    monkeypatch.setenv("TMP", str(fake_home_tmp))

    pytester.makeconftest((HERE / "conftest.py").read_text())
    pytester.makeini(
        f"[pytest]\n"
        f"markers =\n"
        f"    needs_ssh_keygen: x\n"
        f"    real_pace: x\n"
        f'pythonpath = "{ROOT / "src"}" "{HERE}" "{ROOT / "packaging"}"\n'
    )
    pytester.makepyfile(test_child_tmp=CHILD_TEMP_ISOLATION_SUITE)
    result = pytester.runpytest_subprocess("-p", "no:cacheprovider", "-p", "no:xdist", "-p", "no:cov", "-q")
    result.assert_outcomes(passed=1, failed=0, errors=0, skipped=0)

    recorded_tmpdir = (pytester.path / "recorded-tmpdir.txt").read_text().strip()
    recorded_child_tmp = (pytester.path / "recorded-child-tmp.txt").read_text().strip()
    forbidden_real = os.path.realpath(fake_home)
    assert not recorded_tmpdir.startswith(forbidden_real + os.sep)
    assert not recorded_child_tmp.startswith(forbidden_real + os.sep)
    assert not Path(recorded_tmpdir).exists()


CHILD_PYTHON_APPROVAL_SUITE = """
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest


def test_inline_python_and_isolated_flags_block_real_approval_paths() -> None:
    with pytest.raises(AssertionError, match="real approval path accessed: /etc/safo/model-allowed-signers"):
        subprocess.run(["python3", "-c", "open('/etc/safo/model-allowed-signers').read()"], check=False)

    for flag in ("-I", "-E", "-S"):
        with pytest.raises(AssertionError, match="real approval path accessed: /etc/safo/model-allowed-signers"):
            subprocess.run(["python3", flag, "-c", "open('/etc/safo/model-allowed-signers').read()"], check=False)

    with pytest.raises(AssertionError, match="real approval path accessed: /etc/safo/model-allowed-signers"):
        subprocess.run(["python3", "-Ic", "open('/etc/safo/model-allowed-signers').read()"], check=False)

    with pytest.raises(AssertionError, match="real approval path accessed:.*safo-model-approval_backup"):
        subprocess.run(["python3", "-c", "open('~/.ssh/safo-model-approval_backup').read()"], check=False)


def test_child_python_sitecustomize_blocks_dynamically_built_approval_paths() -> None:
    # Dynamically constructed paths bypass literal argv inspection; sitecustomize.py enforces the boundary in child.
    dynamic_etc = "import os; open(os.path.join('/etc', 'safo', 'model-allowed-signers')).read()"
    proc_etc = subprocess.run([sys.executable, "-c", dynamic_etc], capture_output=True, text=True, check=False)
    assert proc_etc.returncode != 0
    assert "real approval path accessed: /etc/safo/model-allowed-signers" in proc_etc.stderr

    dynamic_key = (
        "import os, pwd; "
        "open(os.path.join(pwd.getpwuid(os.getuid()).pw_dir, '.ssh', 'safo-model-approval_backup')).read()"
    )
    proc_key = subprocess.run([sys.executable, "-c", dynamic_key], capture_output=True, text=True, check=False)
    assert proc_key.returncode != 0
    assert "real approval path accessed:" in proc_key.stderr
    assert "safo-model-approval_backup" in proc_key.stderr


def test_child_python_chains_preexisting_sitecustomize() -> None:
    marker_path = os.environ["SAFO_CHAIN_MARKER"]
    proc = subprocess.run([sys.executable, "-c", "print('ok')"], capture_output=True, text=True, check=True)
    assert proc.stdout.strip() == "ok"
    assert Path(marker_path).read_text().strip() == "chained"
"""


def test_child_python_approval_guard_and_sitecustomize_chaining(
    pytester: pytest.Pytester, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R4-1: child Python processes fail closed on /etc/safo and real ~/.ssh/safo-model-approval* via both
    parent argv inspection (-c, -I/-E/-S, -Ic) and child sitecustomize.py, while chaining pre-existing
    sitecustomize.py and restoring PYTHONPATH on pytest_unconfigure."""
    prior_site = tmp_path / "prior-site"
    prior_site.mkdir()
    marker = tmp_path / "chained.txt"
    (prior_site / "sitecustomize.py").write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('chained')\n"
    )
    monkeypatch.setenv("PYTHONPATH", str(prior_site))
    monkeypatch.setenv("SAFO_CHAIN_MARKER", str(marker))

    pytester.makeconftest((HERE / "conftest.py").read_text())
    pytester.makeini(
        f"[pytest]\n"
        f"markers =\n"
        f"    needs_ssh_keygen: x\n"
        f"    real_pace: x\n"
        f'pythonpath = "{ROOT / "src"}" "{HERE}" "{ROOT / "packaging"}"\n'
    )
    pytester.makepyfile(test_child_approval=CHILD_PYTHON_APPROVAL_SUITE)
    result = pytester.runpytest_subprocess("-p", "no:cacheprovider", "-p", "no:xdist", "-p", "no:cov", "-q")
    result.assert_outcomes(passed=3, failed=0, errors=0, skipped=0)
    assert marker.read_text().strip() == "chained"
