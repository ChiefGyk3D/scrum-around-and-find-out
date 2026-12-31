# SPDX-License-Identifier: Apache-2.0
"""Shared fixtures and one guard that applies to every test: nothing leaves this machine.

Sockets to anywhere but loopback raise, naming the host. There is no opt-out fixture on
purpose: the fake GraphQL server in tests/fakegh answers on 127.0.0.1.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import threading
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

import sshkeygen_gate
from fakegh import FakeGitHub
from hooksdata import agents_file, set_mode, set_probe
from safo.graphql import Client


@pytest.fixture
def no_fd_leak() -> Iterator[None]:
    """Check that a test releases every descriptor it opens."""
    fd_dir = Path("/proc/self/fd")
    if not fd_dir.is_dir():
        pytest.skip("descriptor leak check requires /proc/self/fd")
    before = len(os.listdir(fd_dir))
    yield
    assert len(os.listdir(fd_dir)) == before, "test leaked a file descriptor"


_real_connect = socket.socket.connect
_real_connect_ex = socket.socket.connect_ex
_real_create_connection = socket.create_connection
_real_getaddrinfo = socket.getaddrinfo
_real_gethostbyname = socket.gethostbyname
_real_gethostbyname_ex = socket.gethostbyname_ex
_real_getnameinfo = socket.getnameinfo
_real_sendto = socket.socket.sendto
_real_sendmsg = socket.socket.sendmsg


class NetworkAccessDenied(RuntimeError):
    """A test tried to reach a host outside this machine."""


def is_local(host: object) -> bool:
    if host in (None, "", "localhost"):
        return True
    if not isinstance(host, str):
        return False
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False  # resolving a name to decide would be the call we are preventing
    return address.is_loopback or address.is_unspecified


def refuse(where: str, host: object) -> NetworkAccessDenied:
    return NetworkAccessDenied(f"{where}: a test tried to reach {host!r}; only loopback is allowed (tests/conftest.py)")


@pytest.fixture(autouse=True)
def _loopback_only(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    def getaddrinfo(host: Any, *args: Any, **kwargs: Any) -> Any:
        if not is_local(host):
            raise refuse("getaddrinfo", host)
        return _real_getaddrinfo(host, *args, **kwargs)

    def gethostbyname(host: Any) -> Any:
        if not is_local(host):
            raise refuse("gethostbyname", host)
        return _real_gethostbyname(host)

    def gethostbyname_ex(host: Any) -> Any:
        if not is_local(host):
            raise refuse("gethostbyname_ex", host)
        return _real_gethostbyname_ex(host)

    def getnameinfo(address: Any, *args: Any, **kwargs: Any) -> Any:
        host = address[0] if isinstance(address, tuple) else address
        if not is_local(host):
            raise refuse("getnameinfo", host)
        return _real_getnameinfo(address, *args, **kwargs)

    def create_connection(address: Any, *args: Any, **kwargs: Any) -> Any:
        host = address[0] if isinstance(address, tuple) else address
        if not is_local(host):
            raise refuse("create_connection", host)
        return _real_create_connection(address, *args, **kwargs)

    def connect(self: socket.socket, address: Any) -> Any:
        host = address[0] if isinstance(address, tuple) else address
        if self.family != socket.AF_UNIX and not is_local(host):
            raise refuse("socket.connect", host)
        return _real_connect(self, address)

    def connect_ex(self: socket.socket, address: Any) -> Any:
        host = address[0] if isinstance(address, tuple) else address
        if self.family != socket.AF_UNIX and not is_local(host):
            raise refuse("socket.connect_ex", host)
        return _real_connect_ex(self, address)

    def sendto(self: socket.socket, data: Any, *args: Any, **kwargs: Any) -> Any:
        # sendto has two forms:
        # 2-arg: sendto(data, address) -> args = (address,)
        # 3-arg: sendto(data, flags, address) -> args = (flags, address)
        # In both cases, the address is args[-1]
        if args and isinstance(args[-1], tuple):
            host = args[-1][0]
            if self.family != socket.AF_UNIX and not is_local(host):
                raise refuse("socket.sendto", host)
        return _real_sendto(self, data, *args, **kwargs)

    def sendmsg(self: socket.socket, buffers: Any, ancdata: Any = None, flags: Any = 0, address: Any = None) -> Any:
        if address is not None and isinstance(address, tuple):
            host = address[0]
            if self.family != socket.AF_UNIX and not is_local(host):
                raise refuse("socket.sendmsg", host)
        return _real_sendmsg(self, buffers, ancdata, flags, address)

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(socket, "gethostbyname", gethostbyname)
    monkeypatch.setattr(socket, "gethostbyname_ex", gethostbyname_ex)
    monkeypatch.setattr(socket, "getnameinfo", getnameinfo)
    monkeypatch.setattr(socket, "create_connection", create_connection)
    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)
    monkeypatch.setattr(socket.socket, "sendto", sendto)
    monkeypatch.setattr(socket.socket, "sendmsg", sendmsg)
    yield


@pytest.fixture(autouse=True)
def _sane_umask() -> Iterator[None]:
    """Directories a test makes by hand are 0755, whatever the developer's shell umask: the hooks refuse to trust a
    group-writable state or config directory, and a test that makes one by accident must not depend on the umask."""
    previous = os.umask(0o022)
    try:
        yield
    finally:
        os.umask(previous)


XDG_NAMES = ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME")


@pytest.fixture(autouse=True)
def _private_home(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    """HOME is an empty temporary directory in every test: no test ever reads the real home or its agent files."""
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(home))
    # A CI runner (or a desktop session) may export XDG base directories; they take precedence over HOME in
    # safo.guardlog, so state and config would land outside the private HOME. Child processes inherit os.environ.
    for name in XDG_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("SAFO_HEAVY_MODE", raising=False)  # a desktop session may export the per-machine override
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    return home


@pytest.fixture(autouse=True)
def _isolated_pace(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep in-process routing at normal pace unless a test opts out."""
    if request.node.get_closest_marker("real_pace"):
        return
    from safo import hooks, pace

    monkeypatch.setattr(hooks, "_pace_mode", lambda: "normal")
    monkeypatch.setattr(pace, "current_decision", lambda **kwargs: pace.Decision("normal", "ok"))


@pytest.fixture(autouse=True)
def hard_exits(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """The guard ends its own process with os._exit; in a test that would end pytest. Every in-process test gets a
    recorder instead (the codes it was asked to exit with). The real-process tests run tests/guard_child.py, which
    keeps the real os._exit."""
    codes: list[int] = []
    monkeypatch.setattr("safo.modes.hooks.hard_exit", codes.append)
    return codes


@pytest.fixture
def fake() -> Iterator[FakeGitHub]:
    """A fake GitHub on a loopback port, torn down with the test."""
    with FakeGitHub().serve() as server:
        yield server


@pytest.fixture
def sleeps() -> list[float]:
    """Every backoff the client asked for. Nothing actually sleeps."""
    return []


@pytest.fixture
def client(fake: FakeGitHub, sleeps: list[float]) -> Client:
    return Client(fake.token, fake.url, sleep=sleeps.append)


class _GeminiKeyCache:
    """Session-scoped lazy cache for precomputed software ed25519 key material."""

    def __init__(self, factory: pytest.TempPathFactory) -> None:
        self._factory = factory
        self._lock = threading.Lock()
        self._material: tuple[bytes, bytes, str] | None = None

    def get(self) -> tuple[bytes, bytes, str]:
        if self._material is not None:
            return self._material
        with self._lock:
            if self._material is None:
                from geminidata import make_key, signers_line

                folder = self._factory.mktemp("gemini-keys")
                make_key(folder / "a")
                self._material = (
                    (folder / "a").read_bytes(),
                    (folder / "a.pub").read_bytes(),
                    signers_line("test-key-a", folder / "a.pub") + "\n",
                )
            return self._material


@pytest.fixture(scope="session")
def _gemini_session_keys(tmp_path_factory: pytest.TempPathFactory) -> _GeminiKeyCache:
    """Software ed25519 key material made lazily once per session in process, so no test needs the OpenSSH client just
    to start (public halves only matter to the code under test).
    A real approval key is a hardware sk key; see docs/gemini.md for what a software key cannot prove."""
    return _GeminiKeyCache(tmp_path_factory)


@pytest.fixture(autouse=True)
def _gemini_locations_guard(
    tmp_path_factory: pytest.TempPathFactory,
    monkeypatch: pytest.MonkeyPatch,
    _gemini_session_keys: _GeminiKeyCache,
) -> Callable[[], Any]:
    """Patch `safo.gemini.fixed_locations` for every test, materializing the per-test temporary tree lazily on first
    call (or when a test explicitly requests `gemini_locations`)."""
    from safo import gemini

    lock = threading.Lock()
    cached: list[Any] = []

    def get_locations() -> Any:
        if cached:
            return cached[0]
        with lock:
            if cached:
                return cached[0]
            key_bytes, pub_bytes, signers_text = _gemini_session_keys.get()
            root = tmp_path_factory.mktemp("gemini-fixed")
            key_path = root / "key"
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                os.fchmod(fd, 0o600)
                handle = os.fdopen(fd, "wb")
            except BaseException:
                os.close(fd)
                raise
            with handle:
                handle.write(key_bytes)
            (root / "key.pub").write_bytes(pub_bytes)
            signers = root / "signers"
            signers.write_text(signers_text)
            signers.chmod(0o644)
            locations = gemini.Locations(
                root,
                root / "gemini.yaml",
                root / "state" / "approvals",
                root / "privacy-terms.txt",
                signers,
                root / "revoked",
                os.geteuid(),
                False,
                False,
            )
            cached.append(locations)
            return locations

    monkeypatch.setattr(gemini, "fixed_locations", get_locations)
    return get_locations


@pytest.fixture
def gemini_locations(_gemini_locations_guard: Callable[[], Any]) -> Any:
    """The fixed Gemini locations (config, approvals, terms, allowed-signers) point into a temporary directory in every
    test. This is the only seam: production reads them from the account database, never from a flag or the environment.
    The seam also turns `require_hardware` off and names the test user as the trust-file owner, so a software key made
    for the test can sign; the default and the root-owner rule are proven in tests/test_gemini_sign.py."""
    return _gemini_locations_guard()


@pytest.fixture
def block_home(_private_home: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Default configuration discovery finds an agents file under HOME and the mode file says block."""
    (_private_home / ".config" / "safo").mkdir(parents=True, exist_ok=True)
    (_private_home / ".config" / "safo").chmod(0o700)
    agents_file(_private_home / ".config" / "safo" / "agents.yaml")
    set_mode(_private_home, "block")
    set_probe(_private_home, reachable=True, agents=_private_home / ".config" / "safo" / "agents.yaml")
    monkeypatch.setenv("HOME", str(_private_home))
    for name in ("SAFO_AGENTS", "SAFO_AGENTS_LOCAL"):
        monkeypatch.delenv(name, raising=False)
    return _private_home


@pytest.fixture
def strict_only(_private_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """No default configuration anywhere under HOME (so a lost explicit path means the degraded allow); the strict
    agents file is elsewhere. The mode file says block."""
    assert not (_private_home / ".config" / "safo" / "agents.yaml").exists()
    strict = agents_file(tmp_path / "strict-agents.yaml")
    set_mode(_private_home, "block")
    set_probe(_private_home, reachable=True, agents=strict)
    for name in ("SAFO_AGENTS", "SAFO_AGENTS_LOCAL"):
        monkeypatch.delenv(name, raising=False)
    return strict


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "real_pace: use a test-specific pace cache setup")
    if sshkeygen_gate.simulating_absence():
        sshkeygen_gate.install_absence_simulation()


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    sshkeygen_gate.skip_marked_absent(items, present=sshkeygen_gate.binary_present())


def pytest_terminal_summary(terminalreporter: Any) -> None:
    """Count the skips in the controller from the reports, so it also works under pytest-xdist."""
    skipped = sum(
        1
        for report in terminalreporter.stats.get("skipped", [])
        if isinstance(report.longrepr, tuple) and report.longrepr[2].endswith(sshkeygen_gate.REASON)
    )
    if skipped:
        terminalreporter.write_sep(
            "=", f"{skipped} test(s) skipped: {sshkeygen_gate.REASON} (marker {sshkeygen_gate.MARKER})"
        )


@pytest.fixture(autouse=True)
def _approval_paths_guard(request: pytest.FixtureRequest) -> None:
    """Keep approval tests away from machine trust and key files."""
    if not (
        request.node.name
        and (
            request.path.name.startswith("test_keyapproval")
            or request.path.name.startswith("test_askpass")
            or request.path.name == "test_approve_command.py"
        )
    ):
        return
    import builtins
    import functools
    import pwd
    import subprocess

    from safo import hooks

    monkeypatch: pytest.MonkeyPatch = request.getfixturevalue("monkeypatch")
    tmp_path: Path = request.getfixturevalue("tmp_path")

    real_home = pwd.getpwuid(os.getuid()).pw_dir
    forbidden = ("/etc/safo", os.path.join(real_home, ".ssh", "safo-model-approval"))
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", tmp_path / "signers")
    monkeypatch.setattr(hooks, "MODEL_REVOKED", tmp_path / "revoked")
    monkeypatch.setattr(hooks, "APPROVAL_POLICY_PATH", tmp_path / "policy")

    def guard(func: Any) -> Any:
        @functools.wraps(func)
        def checked(path: Any, *args: Any, **kwargs: Any) -> Any:
            if isinstance(path, (str, bytes, os.PathLike)):
                value = os.path.abspath(os.fsdecode(path))
                if any(value == prefix or value.startswith(prefix + os.sep) for prefix in forbidden):
                    raise AssertionError(f"real approval path accessed: {value}")
            return func(path, *args, **kwargs)

        return checked

    for owner, names in (
        (builtins, ("open",)),
        (os, ("stat", "lstat", "scandir", "listdir", "open")),
        (Path, ("open", "stat", "lstat", "iterdir", "read_text", "read_bytes", "write_text", "write_bytes")),
    ):
        for name in names:
            monkeypatch.setattr(owner, name, guard(getattr(owner, name)))

    original_run = subprocess.run

    def guard_argv(argv: Any) -> None:
        if isinstance(argv, (list, tuple)):
            for index, arg in enumerate(argv[:-1]):
                if arg == "-f":
                    guard(lambda path: None)(argv[index + 1])

    def guarded_run(argv: Any, *args: Any, **kwargs: Any) -> Any:
        guard_argv(argv)
        return original_run(argv, *args, **kwargs)

    class GuardedPopen(subprocess.Popen[bytes]):
        def __init__(self, args: Any, *pos: Any, **kwargs: Any) -> None:
            guard_argv(args)
            super().__init__(args, *pos, **kwargs)

    monkeypatch.setattr(subprocess, "run", guarded_run)
    monkeypatch.setattr(subprocess, "Popen", GuardedPopen)
