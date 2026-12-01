# SPDX-License-Identifier: Apache-2.0
"""Shared fixtures and one guard that applies to every test: nothing leaves this machine.

Sockets to anywhere but loopback raise, naming the host. There is no opt-out fixture on
purpose: the fake GraphQL server in tests/fakegh answers on 127.0.0.1.
"""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

import sshkeygen_gate
from fakegh import FakeGitHub
from hooksdata import agents_file, set_mode, set_probe
from safo.graphql import Client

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
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    return home


@pytest.fixture(autouse=True)
def _isolated_pace(_private_home: Path, request: pytest.FixtureRequest) -> None:
    """Give subprocesses a fresh, private normal-pace cache unless a test opts out."""
    if request.node.get_closest_marker("real_pace"):
        return
    # The cache lives at the default place under the private HOME (HOME/.cache/safo). The XDG variables stay unset:
    # they also decide where the guard keeps its own probe state and log (see _private_home), and moving them would
    # hide the state the real-process guard tests write.
    cache = _private_home / ".cache"
    cache.mkdir(mode=0o700)
    (cache / "safo").mkdir(mode=0o700)
    now = time.time()
    path = cache / "safo" / "claude-usage.json"
    path.write_text(
        json.dumps(
            {"windows": [{"label": "weekly", "used_percent": 10, "resets_at": now + 6 * 86400, "captured_at": now}]}
        )
    )
    path.chmod(0o600)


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


@pytest.fixture(scope="session")
def _gemini_session_keys(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Two software ed25519 keys made once per session in process, so no test needs the OpenSSH client just to start
    (public halves only matter to the code under test).
    A real approval key is a hardware sk key; see docs/gemini.md for what a software key cannot prove."""
    from geminidata import make_key

    folder = tmp_path_factory.mktemp("gemini-keys")
    make_key(folder / "a")
    make_key(folder / "b")
    return folder


@pytest.fixture(autouse=True)
def gemini_locations(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch, _gemini_session_keys: Path
) -> Any:
    """The fixed Gemini locations (config, approvals, terms, allowed-signers) point into a temporary directory in every
    test. This is the only seam: production reads them from the account database, never from a flag or the environment.
    The seam also turns `require_hardware` off and names the test user as the trust-file owner, so a software key made
    for the test can sign; the default and the root-owner rule are proven in tests/test_gemini_sign.py."""
    import shutil

    from geminidata import signers_line
    from safo import gemini

    root = tmp_path_factory.mktemp("gemini-fixed")
    shutil.copy(_gemini_session_keys / "a", root / "key")
    shutil.copy(_gemini_session_keys / "a.pub", root / "key.pub")
    (root / "key").chmod(0o600)
    signers = root / "signers"
    signers.write_text(signers_line("test-key-a", root / "key.pub") + "\n")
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
    monkeypatch.setattr(gemini, "fixed_locations", lambda: locations)
    return locations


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
