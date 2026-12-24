# SPDX-License-Identifier: Apache-2.0
"""Shared fixtures and one guard that applies to every test: nothing leaves this machine.

Sockets to anywhere but loopback raise, naming the host. There is no opt-out fixture on
purpose: the fake GraphQL server in tests/fakegh answers on 127.0.0.1.
"""

from __future__ import annotations

import builtins
import functools
import io
import ipaddress
import os
import pwd
import re
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
from collections.abc import Iterator
from dataclasses import dataclass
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
_REAL_APPROVAL_FUNCS: tuple[tuple[Any, str, Any, bool], ...] = (
    (builtins, "open", builtins.open, True),
    (io, "open", io.open, True),
    (os, "stat", os.stat, True),
    (os, "lstat", os.lstat, False),
    (os, "scandir", os.scandir, True),
    (os, "listdir", os.listdir, True),
    (os, "open", os.open, True),
    (os, "access", os.access, True),
    (os, "readlink", os.readlink, False),
    (os, "unlink", os.unlink, False),
    (os, "remove", os.remove, False),
    (os, "chmod", os.chmod, True),
    (os, "chdir", os.chdir, True),
    (Path, "open", Path.open, True),
    (Path, "stat", Path.stat, True),
    (Path, "lstat", Path.lstat, False),
    (Path, "iterdir", Path.iterdir, True),
    (Path, "read_text", Path.read_text, True),
    (Path, "read_bytes", Path.read_bytes, True),
    (Path, "write_text", Path.write_text, True),
    (Path, "write_bytes", Path.write_bytes, True),
    (Path, "unlink", Path.unlink, False),
    (Path, "chmod", Path.chmod, True),
)
_real_subprocess_run = subprocess.run
_real_subprocess_popen = subprocess.Popen
_real_os_lstat = getattr(sys, "_safo_real_os_lstat", os.lstat)
_real_os_readlink = getattr(sys, "_safo_real_os_readlink", os.readlink)


def _resolve_realpath(filename: str) -> str:
    """Resolve symlinks with unpatched os.lstat/os.readlink so test mocks never recurse or bypass."""
    sep = os.sep
    path = filename if os.path.isabs(filename) else os.path.join(os.getcwd(), filename)
    seen: dict[str, str | None] = {}

    def _join(base: str, rest: str) -> tuple[str, bool]:
        if rest.startswith(sep):
            rest = rest.lstrip(sep)
            base = sep
        while rest:
            name, _, rest = rest.partition(sep)
            if not name or name == ".":
                continue
            if name == "..":
                if base != sep:
                    parent, _, _ = base.rpartition(sep)
                    base = parent or sep
                continue
            newpath = (sep + name) if base == sep else (base + sep + name if base else name)
            try:
                st = _real_os_lstat(newpath)
            except OSError:
                return (newpath + sep + rest if rest else newpath), True
            if not stat.S_ISLNK(st.st_mode):
                base = newpath
                continue
            if newpath in seen:
                target = seen[newpath]
                if target is not None:
                    base = target
                    continue
                return (newpath + sep + rest if rest else newpath), False
            seen[newpath] = None
            try:
                target = _real_os_readlink(newpath)
            except OSError:
                return (newpath + sep + rest if rest else newpath), True
            resolved_base, ok = _join(base, target)
            if not ok:
                return (resolved_base + sep + rest if rest else resolved_base), False
            seen[newpath] = base = resolved_base
        return base or sep, True

    resolved, _ = _join(sep, path)
    return os.path.normpath(resolved)


def _resolve_parent_realpath(filename: str) -> str:
    """Resolve symlinks in parent components without following the final entry (unless trailing slash)."""
    if filename.endswith(os.sep):
        return _resolve_realpath(filename)
    abs_path = os.path.abspath(filename)
    parent, name = os.path.split(abs_path)
    if not name:
        return _resolve_realpath(abs_path)
    return os.path.normpath(os.path.join(_resolve_realpath(parent), name))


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


_GuardTarget = tuple[Any, str, Any]


def _ensure_attr(owner: Any, name: str, expected: Any) -> None:
    """Restore an attribute on a module or class if a test mutated or deleted it without monkeypatch."""
    if owner.__dict__.get(name) is not expected:
        setattr(owner, name, expected)


def _restore_guards(targets: tuple[_GuardTarget, ...]) -> None:
    """Re-arm every guarded attribute in a session seam."""
    for owner, name, expected in targets:
        _ensure_attr(owner, name, expected)


def _build_loopback_targets() -> tuple[_GuardTarget, ...]:
    """Build the loopback-only socket guard wrappers (reusable in pytest_configure and session fixtures)."""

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

    return (
        (socket, "getaddrinfo", getaddrinfo),
        (socket, "gethostbyname", gethostbyname),
        (socket, "gethostbyname_ex", gethostbyname_ex),
        (socket, "getnameinfo", getnameinfo),
        (socket, "create_connection", create_connection),
        (socket.socket, "connect", connect),
        (socket.socket, "connect_ex", connect_ex),
        (socket.socket, "sendto", sendto),
        (socket.socket, "sendmsg", sendmsg),
    )


@pytest.fixture(scope="session", autouse=True)
def _loopback_only(request: pytest.FixtureRequest) -> Iterator[tuple[_GuardTarget, ...]]:
    isolation = request.config.stash.get(_EARLY_ISOLATION_KEY, None)
    if isolation is not None:
        _restore_guards(isolation.socket_targets)
        try:
            yield isolation.socket_targets
        finally:
            _restore_guards(isolation.socket_targets)
        return
    targets = _build_loopback_targets()
    mp = pytest.MonkeyPatch()
    for owner, name, wrapper in targets:
        mp.setattr(owner, name, wrapper)
    try:
        yield targets
    finally:
        mp.undo()


@pytest.fixture(autouse=True)
def _rearm_early_guards(request: pytest.FixtureRequest, _loopback_only: tuple[_GuardTarget, ...]) -> Iterator[None]:
    """Re-arm loopback and approval-path guards around each test so direct unpatched mutations never leak."""
    isolation = request.config.stash.get(_EARLY_ISOLATION_KEY, None)
    if isolation is not None:
        isolation.rearm()
    else:
        _restore_guards(_loopback_only)
    try:
        yield
    finally:
        if isolation is not None:
            isolation.rearm()
        else:
            _restore_guards(_loopback_only)


@pytest.fixture(scope="session", autouse=True)
def _session_umask() -> Iterator[None]:
    """Restore the caller's umask when the test session ends."""
    previous = os.umask(0o022)
    try:
        yield
    finally:
        os.umask(previous)


@pytest.fixture(autouse=True)
def _sane_umask() -> Iterator[None]:
    """Directories a test makes by hand are 0755, whatever the developer's shell umask or a prior test did: the hooks
    refuse to trust a group-writable state or config directory, and a test that makes one by accident must not depend
    on the umask."""
    os.umask(0o022)
    try:
        yield
    finally:
        os.umask(0o022)


XDG_NAMES = ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME")
_XDG_TEMP_EXCLUDED_NAMES = (*XDG_NAMES, "XDG_RUNTIME_DIR")
_TEMP_ENV_NAMES = ("TMPDIR", "TEMP", "TMP")
_INLINE_TOKEN_RE = re.compile(r"""[^\s'"()\[\]{},;:=<>|&]+""")


def _is_python_argv(argv: list[str] | tuple[str, ...], executable: Any) -> bool:
    """Return True when argv/executable launches a Python interpreter."""
    candidates: list[str] = []
    if executable is not None and isinstance(executable, (str, bytes, os.PathLike)):
        candidates.append(os.path.basename(os.fsdecode(executable)).lower())
    if argv:
        first = os.path.basename(argv[0]).lower()
        candidates.append(first)
        if first == "env":
            for arg in argv[1:]:
                if arg.startswith("-") or "=" in arg:
                    continue
                candidates.append(os.path.basename(arg).lower())
                break
    return any(name == "python" or name.startswith("python3") or name.startswith("python2") for name in candidates)


def _python_inline_payloads(argv: list[str] | tuple[str, ...]) -> list[str]:
    """Extract Python -c / --command inline code strings from a Python interpreter argv."""
    payloads: list[str] = []
    idx = 1
    if argv and os.path.basename(argv[0]).lower() == "env":
        while idx < len(argv) and (argv[idx].startswith("-") or "=" in argv[idx]):
            idx += 1
        idx += 1  # skip python binary name after env
    while idx < len(argv):
        arg = argv[idx]
        if arg == "--":
            break
        if arg in ("-W", "-X", "--check-hash-based-pycs"):
            idx += 2
            continue
        if arg in ("-c", "--command"):
            if idx + 1 < len(argv):
                payloads.append(argv[idx + 1])
            break
        if arg.startswith("--command="):
            payloads.append(arg.split("=", 1)[1])
            break
        if arg.startswith("-") and not arg.startswith("--") and len(arg) > 1:
            flags = arg[1:]
            if "c" in flags:
                after_c = flags.split("c", 1)[1]
                if after_c:
                    payloads.append(after_c)
                elif idx + 1 < len(argv):
                    payloads.append(argv[idx + 1])
                break
        elif not arg.startswith("-"):
            break
        idx += 1
    return payloads


_CHILD_SITECUSTOMIZE_SOURCE = r'''# SPDX-License-Identifier: Apache-2.0
# safo-test-approval-guard: installed into child Python processes via PYTHONPATH during pytest.
from __future__ import annotations

import builtins
import functools
import importlib.machinery
import importlib.util
import io
import os
import pwd
import re
import shlex
import stat
import subprocess
import sys
import threading
from pathlib import Path

_INLINE_TOKEN_RE = re.compile(r"""[^\s'"()\[\]{},;:=<>|&]+""")


def _is_python_argv(argv: list[str] | tuple[str, ...], executable: Any) -> bool:
    """Return True when argv/executable launches a Python interpreter."""
    candidates: list[str] = []
    if executable is not None and isinstance(executable, (str, bytes, os.PathLike)):
        candidates.append(os.path.basename(os.fsdecode(executable)).lower())
    if argv:
        first = os.path.basename(argv[0]).lower()
        candidates.append(first)
        if first == "env":
            for arg in argv[1:]:
                if arg.startswith("-") or "=" in arg:
                    continue
                candidates.append(os.path.basename(arg).lower())
                break
    return any(name == "python" or name.startswith("python3") or name.startswith("python2") for name in candidates)


def _python_inline_payloads(argv: list[str] | tuple[str, ...]) -> list[str]:
    """Extract Python -c / --command inline code strings from a Python interpreter argv."""
    payloads: list[str] = []
    idx = 1
    if argv and os.path.basename(argv[0]).lower() == "env":
        while idx < len(argv) and (argv[idx].startswith("-") or "=" in argv[idx]):
            idx += 1
        idx += 1  # skip python binary name after env
    while idx < len(argv):
        arg = argv[idx]
        if arg == "--":
            break
        if arg in ("-W", "-X", "--check-hash-based-pycs"):
            idx += 2
            continue
        if arg in ("-c", "--command"):
            if idx + 1 < len(argv):
                payloads.append(argv[idx + 1])
            break
        if arg.startswith("--command="):
            payloads.append(arg.split("=", 1)[1])
            break
        if arg.startswith("-") and not arg.startswith("--") and len(arg) > 1:
            flags = arg[1:]
            if "c" in flags:
                after_c = flags.split("c", 1)[1]
                if after_c:
                    payloads.append(after_c)
                elif idx + 1 < len(argv):
                    payloads.append(argv[idx + 1])
                break
        elif not arg.startswith("-"):
            break
        idx += 1
    return payloads


def _install_guard() -> None:
    if getattr(sys, "_safo_approval_guard_installed", False):
        return
    sys._safo_approval_guard_installed = True

    real_os_lstat = getattr(sys, "_safo_real_os_lstat", os.lstat)
    real_os_readlink = getattr(sys, "_safo_real_os_readlink", os.readlink)
    sys._safo_real_os_lstat = real_os_lstat
    sys._safo_real_os_readlink = real_os_readlink
    real_subprocess_run = subprocess.run
    real_subprocess_popen = subprocess.Popen
    guard_state = threading.local()

    real_home = pwd.getpwuid(os.getuid()).pw_dir
    forbidden_dirs = tuple(
        dict.fromkeys(
            os.path.normpath(form)
            for base in ("/etc/safo",)
            for form in (os.path.abspath(base), os.path.realpath(base))
        )
    )
    forbidden_key_prefixes = tuple(
        dict.fromkeys(
            os.path.normpath(form)
            for base in (os.path.join(real_home, ".ssh", "safo-model-approval"),)
            for form in (os.path.abspath(base), os.path.realpath(base))
        )
    )

    def _resolve_realpath(filename: str) -> str:
        sep = os.sep
        if os.path.isabs(filename):
            path = filename
        else:
            try:
                path = os.path.join(os.getcwd(), filename)
            except OSError:
                path = filename
        seen: dict[str, str | None] = {}

        def _join(base: str, rest: str) -> tuple[str, bool]:
            if rest.startswith(sep):
                rest = rest.lstrip(sep)
                base = sep
            while rest:
                name, _, rest = rest.partition(sep)
                if not name or name == ".":
                    continue
                if name == "..":
                    if base != sep:
                        parent, _, _ = base.rpartition(sep)
                        base = parent or sep
                    continue
                newpath = (sep + name) if base == sep else (base + sep + name if base else name)
                try:
                    st = real_os_lstat(newpath)
                except OSError:
                    return (newpath + sep + rest if rest else newpath), True
                if not stat.S_ISLNK(st.st_mode):
                    base = newpath
                    continue
                if newpath in seen:
                    target = seen[newpath]
                    if target is not None:
                        base = target
                        continue
                    return (newpath + sep + rest if rest else newpath), False
                seen[newpath] = None
                try:
                    target = real_os_readlink(newpath)
                except OSError:
                    return (newpath + sep + rest if rest else newpath), True
                resolved_base, ok = _join(base, target)
                if not ok:
                    return (resolved_base + sep + rest if rest else resolved_base), False
                seen[newpath] = base = resolved_base
            return base or sep, True

        resolved, _ = _join(sep, path)
        return os.path.normpath(resolved)

    def _resolve_parent_realpath(filename: str) -> str:
        if filename.endswith(os.sep):
            return _resolve_realpath(filename)
        try:
            abs_path = os.path.abspath(filename)
        except OSError:
            abs_path = filename
        parent, name = os.path.split(abs_path)
        if not name:
            return _resolve_realpath(abs_path)
        return os.path.normpath(os.path.join(_resolve_realpath(parent), name))

    def _is_forbidden(value: str) -> bool:
        norm = os.path.normpath(value)
        if any(norm == prefix or norm.startswith(prefix + os.sep) for prefix in forbidden_dirs):
            return True
        return any(norm.startswith(prefix) for prefix in forbidden_key_prefixes)

    def _check_path(path: object, *, dir_fd: object = None, cwd: object = None, follow_final: bool = True) -> None:
        if not isinstance(path, (str, bytes, os.PathLike)):
            return
        raw = os.fsdecode(path)
        if not raw or "\x00" in raw:
            return
        prev = getattr(guard_state, "checking", False)
        guard_state.checking = True
        try:
            candidates = [raw]
            if isinstance(dir_fd, int) and dir_fd >= 0 and not os.path.isabs(raw):
                fd_dir = _resolve_realpath(f"/proc/self/fd/{dir_fd}")
                if os.path.isabs(fd_dir) and fd_dir != f"/proc/self/fd/{dir_fd}":
                    candidates.append(os.path.join(fd_dir, raw))
            if cwd is not None and isinstance(cwd, (str, bytes, os.PathLike)) and not os.path.isabs(raw):
                cwd_str = os.fsdecode(cwd)
                if cwd_str and "\x00" not in cwd_str:
                    candidates.append(os.path.join(cwd_str, raw))
            for item in candidates:
                try:
                    abs_value = os.path.abspath(item)
                except OSError:
                    abs_value = item
                if _is_forbidden(abs_value):
                    raise AssertionError(f"real approval path accessed: {abs_value}")
                real_value = _resolve_realpath(item) if follow_final else _resolve_parent_realpath(item)
                if _is_forbidden(real_value):
                    raise AssertionError(f"real approval path accessed: {real_value}")
        finally:
            guard_state.checking = prev

    def _check_token(token: str, *, cwd: object) -> None:
        if not token:
            return
        _check_path(token, cwd=cwd)
        if token.startswith("--") and "=" in token:
            _check_path(token.split("=", 1)[1], cwd=cwd)
        elif token.startswith("-") and len(token) > 2 and not token.startswith("--"):
            if "=" in token:
                _check_path(token.split("=", 1)[1], cwd=cwd)
            _check_path(token[2:], cwd=cwd)

    def _check_inline_text(text: str, *, cwd: object) -> None:
        for fragment in _INLINE_TOKEN_RE.findall(text):
            cleaned = fragment.lstrip("<>")
            if not cleaned:
                continue
            if cleaned.startswith("~/"):
                _check_path(os.path.join(real_home, cleaned[2:]), cwd=cwd)
            if "/" in cleaned or "safo-model-approval" in cleaned:
                _check_token(cleaned, cwd=cwd)

    def _is_python_argv(argv: list[str], executable: object) -> bool:
        candidates: list[str] = []
        if executable is not None and isinstance(executable, (str, bytes, os.PathLike)):
            candidates.append(os.path.basename(os.fsdecode(executable)).lower())
        if argv:
            first = os.path.basename(argv[0]).lower()
            candidates.append(first)
            if first == "env":
                for arg in argv[1:]:
                    if arg.startswith("-") or "=" in arg:
                        continue
                    candidates.append(os.path.basename(arg).lower())
                    break
        return any(name == "python" or name.startswith("python3") or name.startswith("python2") for name in candidates)

    def _python_inline_payloads(argv: list[str]) -> list[str]:
        payloads: list[str] = []
        idx = 1
        if argv and os.path.basename(argv[0]).lower() == "env":
            while idx < len(argv) and (argv[idx].startswith("-") or "=" in argv[idx]):
                idx += 1
            idx += 1
        while idx < len(argv):
            arg = argv[idx]
            if arg == "--":
                break
            if arg in ("-c", "--command"):
                if idx + 1 < len(argv):
                    payloads.append(argv[idx + 1])
                break
            if arg.startswith("--command="):
                payloads.append(arg.split("=", 1)[1])
                break
            if arg.startswith("-") and not arg.startswith("--") and len(arg) > 1:
                flags = arg[1:]
                if "c" in flags:
                    after_c = flags.split("c", 1)[1]
                    if after_c:
                        payloads.append(after_c)
                    elif idx + 1 < len(argv):
                        payloads.append(argv[idx + 1])
                    break
            elif not arg.startswith("-"):
                break
            idx += 1
        return payloads

    def _guard_argv(argv: object, *, cwd: object = None, executable: object = None) -> None:
        if cwd is not None:
            _check_path(cwd)
        if executable is not None:
            _check_path(executable, cwd=cwd)
        if isinstance(argv, (list, tuple)):
            decoded = [os.fsdecode(arg) for arg in argv if isinstance(arg, (str, bytes, os.PathLike))]
            for text in decoded:
                _check_token(text, cwd=cwd)
            if _is_python_argv(decoded, executable):
                for payload in _python_inline_payloads(decoded):
                    _check_inline_text(payload, cwd=cwd)
        elif isinstance(argv, (str, bytes, os.PathLike)):
            raw_cmd = os.fsdecode(argv)
            _check_path(raw_cmd, cwd=cwd)
            try:
                lexer = shlex.shlex(raw_cmd, posix=True, punctuation_chars=True)
                tokens = list(lexer)
            except ValueError:
                tokens = raw_cmd.split()
            for token in tokens:
                _check_token(token.lstrip("<>"), cwd=cwd)

    def _wrap(func: object, follow_final: bool) -> object:
        @functools.wraps(func)
        def checked(*args: object, **kwargs: object) -> object:
            if not getattr(guard_state, "checking", False):
                candidate = args[0] if args else kwargs.get("path", kwargs.get("file"))
                effective_follow = False if kwargs.get("follow_symlinks") is False else follow_final
                _check_path(candidate, dir_fd=kwargs.get("dir_fd"), follow_final=effective_follow)
            return func(*args, **kwargs)

        return checked

    for owner, name, follow in (
        (builtins, "open", True),
        (io, "open", True),
        (os, "stat", True),
        (os, "lstat", False),
        (os, "scandir", True),
        (os, "listdir", True),
        (os, "open", True),
        (os, "access", True),
        (os, "readlink", False),
        (os, "unlink", False),
        (os, "remove", False),
        (os, "chmod", True),
        (os, "chdir", True),
        (Path, "open", True),
        (Path, "stat", True),
        (Path, "lstat", False),
        (Path, "iterdir", True),
        (Path, "read_text", True),
        (Path, "read_bytes", True),
        (Path, "write_text", True),
        (Path, "write_bytes", True),
        (Path, "unlink", False),
        (Path, "chmod", True),
    ):
        setattr(owner, name, _wrap(getattr(owner, name), follow))

    def _guarded_run(argv: object, *args: object, **kwargs: object) -> object:
        if not getattr(guard_state, "checking", False):
            _guard_argv(argv, cwd=kwargs.get("cwd"), executable=kwargs.get("executable"))
        return real_subprocess_run(argv, *args, **kwargs)

    class _GuardedPopen(real_subprocess_popen):
        def __init__(self, args: object, *pos: object, **kwargs: object) -> None:
            if not getattr(guard_state, "checking", False):
                cwd = kwargs.get("cwd", pos[8] if len(pos) > 8 else None)
                executable = kwargs.get("executable", pos[1] if len(pos) > 1 else None)
                _guard_argv(args, cwd=cwd, executable=executable)
            super().__init__(args, *pos, **kwargs)

    subprocess.run = _guarded_run
    subprocess.Popen = _GuardedPopen

    def _audit_hook(event: str, args: tuple[object, ...]) -> None:
        if getattr(guard_state, "checking", False):
            return
        if event == "open" and args:
            _check_path(args[0])
        elif event in ("os.listdir", "os.scandir", "os.chdir", "os.truncate") and args:
            _check_path(args[0])
        elif event in ("os.chmod", "os.mkdir") and len(args) >= 3:
            _check_path(args[0], dir_fd=args[2])
        elif event in ("os.remove", "os.rmdir") and len(args) >= 2:
            _check_path(args[0], dir_fd=args[1], follow_final=False)
        elif event == "os.utime" and len(args) >= 4:
            _check_path(args[0], dir_fd=args[3])
        elif event == "os.symlink" and len(args) >= 3:
            _check_path(args[1], dir_fd=args[2], follow_final=False)
        elif event in ("os.rename", "os.link") and len(args) >= 4:
            _check_path(args[0], dir_fd=args[2], follow_final=False)
            _check_path(args[1], dir_fd=args[3], follow_final=False)
        elif event == "os.system" and args:
            _guard_argv(args[0])
        elif event in ("os.exec", "os.posix_spawn") and len(args) >= 2:
            _guard_argv(args[1], executable=args[0])
        elif event == "subprocess.Popen" and len(args) >= 3:
            _guard_argv(args[1], cwd=args[2], executable=args[0])

    sys.addaudithook(_audit_hook)

    trust_dir = Path(os.path.dirname(os.path.abspath(__file__))).parent / "child-trust"

    class _TrustRedirectFinder:
        def __init__(self) -> None:
            self._in_find = threading.local()

        def find_spec(self, fullname: str, path: object = None, target: object = None) -> object:
            if fullname not in ("safo.hooks", "safo.broker.client"):
                return None
            if getattr(self._in_find, "active", False):
                return None
            self._in_find.active = True
            try:
                spec = importlib.util.find_spec(fullname)
            finally:
                self._in_find.active = False
            if spec is None or spec.loader is None:
                return None
            orig_loader = spec.loader

            class _WrappedLoader:
                def __getattr__(self, name: str) -> object:
                    return getattr(orig_loader, name)

                def create_module(self, mod_spec: object) -> object:
                    create = getattr(orig_loader, "create_module", None)
                    return create(mod_spec) if create is not None else None

                def exec_module(self, module: object) -> None:
                    orig_loader.exec_module(module)
                    if fullname == "safo.hooks":
                        module.MODEL_SIGNERS = trust_dir / "signers"
                        module.MODEL_REVOKED = trust_dir / "revoked"
                        module.APPROVAL_POLICY_PATH = trust_dir / "policy"
                    elif fullname == "safo.broker.client":
                        module.ROOT_CONFIG = str(trust_dir / "broker-client.yaml")
                        real_load = getattr(module, "load_client_config", None)
                        if callable(real_load):
                            @functools.wraps(real_load)
                            def _isolated_load(*args: object, **kwargs: object) -> object:
                                if "root_path" not in kwargs:
                                    kwargs["root_path"] = Path(module.ROOT_CONFIG)
                                return real_load(*args, **kwargs)

                            module.load_client_config = _isolated_load

            spec.loader = _WrappedLoader()
            return spec

    sys.meta_path.insert(0, _TrustRedirectFinder())


def _chain_existing_sitecustomize() -> None:
    self_dir = os.path.realpath(os.path.dirname(os.path.abspath(__file__)))
    seen: set[str] = getattr(sys, "_safo_sitecustomize_seen", set())
    sys._safo_sitecustomize_seen = seen
    seen.add(self_dir)
    other_paths: list[str] = []
    for entry in sys.path:
        if not entry:
            try:
                resolved = os.path.realpath(os.getcwd())
            except OSError:
                continue
        else:
            resolved = os.path.realpath(os.path.abspath(entry))
        if resolved not in seen:
            other_paths.append(entry)
    spec = importlib.machinery.PathFinder.find_spec("sitecustomize", other_paths)
    if spec is None or spec.loader is None:
        return
    mod = importlib.util.module_from_spec(spec)
    sys.modules["sitecustomize"] = mod
    spec.loader.exec_module(mod)


_install_guard()
_chain_existing_sitecustomize()
'''


def _real_user_home() -> str:
    return pwd.getpwuid(os.getuid()).pw_dir


def _is_within_any(candidate: str, roots: tuple[str, ...]) -> bool:
    for form in (os.path.abspath(candidate), _resolve_realpath(candidate)):
        norm = os.path.normpath(form)
        for root in roots:
            if root.rstrip(os.sep) == "":
                return True
            if norm == root or norm.startswith(root + os.sep):
                return True
    return False


def _safe_temp_parent() -> str:
    """Return a writable temporary parent strictly outside the real user HOME and any XDG_* directory."""
    raw_roots: list[str] = [_real_user_home()]
    env_home = os.environ.get("HOME", "")
    if env_home:
        raw_roots.append(env_home)
    for name in _XDG_TEMP_EXCLUDED_NAMES:
        val = os.environ.get(name, "")
        if val:
            raw_roots.append(val)
    excluded = tuple(
        dict.fromkeys(
            os.path.normpath(form) for base in raw_roots for form in (os.path.abspath(base), _resolve_realpath(base))
        )
    )
    orig_tempdir = tempfile.tempdir
    try:
        candidates: list[str] = []
        for raw in (
            os.environ.get("TMPDIR"),
            os.environ.get("TEMP"),
            os.environ.get("TMP"),
            tempfile.gettempdir(),
            "/tmp",
            "/var/tmp",
        ):
            if raw and raw not in candidates:
                candidates.append(raw)
    finally:
        tempfile.tempdir = orig_tempdir
    for candidate in candidates:
        if _is_within_any(candidate, excluded):
            continue
        if os.path.isdir(candidate) and os.access(candidate, os.W_OK | os.X_OK):
            resolved = _resolve_realpath(candidate)
            if not _is_within_any(resolved, excluded):
                return resolved
    raise RuntimeError(
        f"no safe temporary parent outside real HOME/XDG directories (tried {candidates!r}, excluded {excluded!r})"
    )


def _build_approval_path_targets() -> tuple[_GuardTarget, ...]:
    """Build global file/path and subprocess guards keeping all tests away from /etc/safo and real approval keys."""
    real_home = _real_user_home()
    forbidden_dirs = tuple(
        dict.fromkeys(
            os.path.normpath(form)
            for base in ("/etc/safo",)
            for form in (os.path.abspath(base), _resolve_realpath(base))
        )
    )
    forbidden_key_prefixes = tuple(
        dict.fromkeys(
            os.path.normpath(form)
            for base in (os.path.join(real_home, ".ssh", "safo-model-approval"),)
            for form in (os.path.abspath(base), _resolve_realpath(base))
        )
    )
    guard_state = threading.local()

    def _is_forbidden(value: str) -> bool:
        norm = os.path.normpath(value)
        if any(norm == prefix or norm.startswith(prefix + os.sep) for prefix in forbidden_dirs):
            return True
        return any(norm.startswith(prefix) for prefix in forbidden_key_prefixes)

    def _check_path(path: Any, *, dir_fd: Any = None, cwd: Any = None, follow_final: bool = True) -> None:
        if not isinstance(path, (str, bytes, os.PathLike)):
            return
        raw = os.fsdecode(path)
        if not raw or "\x00" in raw:
            return
        prev = getattr(guard_state, "checking", False)
        guard_state.checking = True
        try:
            candidates = [raw]
            if isinstance(dir_fd, int) and dir_fd >= 0 and not os.path.isabs(raw):
                fd_dir = _resolve_realpath(f"/proc/self/fd/{dir_fd}")
                if os.path.isabs(fd_dir) and fd_dir != f"/proc/self/fd/{dir_fd}":
                    candidates.append(os.path.join(fd_dir, raw))
            if cwd is not None and isinstance(cwd, (str, bytes, os.PathLike)) and not os.path.isabs(raw):
                cwd_str = os.fsdecode(cwd)
                if cwd_str and "\x00" not in cwd_str:
                    candidates.append(os.path.join(cwd_str, raw))
            for item in candidates:
                abs_value = os.path.abspath(item)
                if _is_forbidden(abs_value):
                    raise AssertionError(f"real approval path accessed: {abs_value}")
                real_value = _resolve_realpath(item) if follow_final else _resolve_parent_realpath(item)
                if _is_forbidden(real_value):
                    raise AssertionError(f"real approval path accessed: {real_value}")
        finally:
            guard_state.checking = prev

    def _wrap_path_func(func: Any, follow_final: bool) -> Any:
        @functools.wraps(func)
        def checked(*args: Any, **kwargs: Any) -> Any:
            if not getattr(guard_state, "checking", False):
                candidate = args[0] if args else kwargs.get("path", kwargs.get("file"))
                effective_follow = False if kwargs.get("follow_symlinks") is False else follow_final
                _check_path(candidate, dir_fd=kwargs.get("dir_fd"), follow_final=effective_follow)
            return func(*args, **kwargs)

        return checked

    def _check_token(token: str, *, cwd: Any) -> None:
        if not token:
            return
        _check_path(token, cwd=cwd)
        if token.startswith("--") and "=" in token:
            _check_path(token.split("=", 1)[1], cwd=cwd)
        elif token.startswith("-") and len(token) > 2 and not token.startswith("--"):
            if "=" in token:
                _check_path(token.split("=", 1)[1], cwd=cwd)
            _check_path(token[2:], cwd=cwd)

    def _check_inline_text(text: str, *, cwd: Any) -> None:
        for fragment in _INLINE_TOKEN_RE.findall(text):
            cleaned = fragment.lstrip("<>")
            if not cleaned:
                continue
            if cleaned.startswith("~/"):
                _check_path(os.path.join(real_home, cleaned[2:]), cwd=cwd)
            if "/" in cleaned or "safo-model-approval" in cleaned:
                _check_token(cleaned, cwd=cwd)

    def _guard_argv(argv: Any, *, cwd: Any = None, executable: Any = None) -> None:
        if cwd is not None:
            _check_path(cwd)
        if executable is not None:
            _check_path(executable, cwd=cwd)
        if isinstance(argv, (list, tuple)):
            decoded = [os.fsdecode(arg) for arg in argv if isinstance(arg, (str, bytes, os.PathLike))]
            for text in decoded:
                _check_token(text, cwd=cwd)
            if _is_python_argv(decoded, executable):
                for payload in _python_inline_payloads(decoded):
                    _check_inline_text(payload, cwd=cwd)
        elif isinstance(argv, (str, bytes, os.PathLike)):
            raw_cmd = os.fsdecode(argv)
            _check_path(raw_cmd, cwd=cwd)
            try:
                lexer = shlex.shlex(raw_cmd, posix=True, punctuation_chars=True)
                tokens = list(lexer)
            except ValueError:
                tokens = raw_cmd.split()
            for token in tokens:
                _check_token(token.lstrip("<>"), cwd=cwd)

    def guarded_run(argv: Any, *args: Any, **kwargs: Any) -> Any:
        if not getattr(guard_state, "checking", False):
            _guard_argv(argv, cwd=kwargs.get("cwd"), executable=kwargs.get("executable"))
        return _real_subprocess_run(argv, *args, **kwargs)

    class GuardedPopen(subprocess.Popen[bytes]):
        def __init__(self, args: Any, *pos: Any, **kwargs: Any) -> None:
            if not getattr(guard_state, "checking", False):
                cwd = kwargs.get("cwd", pos[8] if len(pos) > 8 else None)
                executable = kwargs.get("executable", pos[1] if len(pos) > 1 else None)
                _guard_argv(args, cwd=cwd, executable=executable)
            super().__init__(args, *pos, **kwargs)

    targets: list[_GuardTarget] = [
        (owner, name, _wrap_path_func(orig, follow)) for owner, name, orig, follow in _REAL_APPROVAL_FUNCS
    ]
    targets.append((subprocess, "run", guarded_run))
    targets.append((subprocess, "Popen", GuardedPopen))
    return tuple(targets)


class _PrivateHomeManager:
    """Allocate a fresh 0700 private HOME and trust directory per test under one session-scoped 0700 parent.

    Never reuses a HOME directory path across two tests (preventing lingering child processes from writing into a
    later test's HOME), while avoiding per-test TempPathFactory.mktemp overhead. Real HOME, XDG variables, and
    real /etc/safo approval paths are never visible.
    """

    def __init__(self, root: Path | pytest.TempPathFactory) -> None:
        self._root: Path = root if isinstance(root, Path) else root.mktemp("homes")
        os.chmod(self._root, 0o700)
        self._counter: int = 0
        self._current, self._trust = self._allocate()
        self._signers: Path = self._trust / "signers"
        self._revoked: Path = self._trust / "revoked"
        self._policy: Path = self._trust / "policy"
        self._broker_root_config: str = str(self._trust / "broker-client.yaml")
        self._path_home_method: Any = classmethod(lambda cls: self._current)

    def _allocate(self) -> tuple[Path, Path]:
        self._counter += 1
        home = self._root / f"h{self._counter}"
        os.mkdir(home, 0o700)
        os.chmod(home, 0o700)
        trust = self._root / f"t{self._counter}"
        os.mkdir(trust, 0o700)
        os.chmod(trust, 0o700)
        return home, trust

    @property
    def root(self) -> Path:
        return self._root

    @property
    def current(self) -> Path:
        return self._current

    @property
    def signers(self) -> Path:
        return self._signers

    @property
    def revoked(self) -> Path:
        return self._revoked

    @property
    def policy(self) -> Path:
        return self._policy

    @property
    def broker_root_config(self) -> str:
        return self._broker_root_config

    @property
    def path_home_method(self) -> Any:
        return self._path_home_method

    def restore_env(self) -> None:
        from safo import hooks
        from safo.broker import client as broker_client

        home_str = str(self._current)
        if os.environ.get("HOME") != home_str:
            os.environ["HOME"] = home_str
        for name in XDG_NAMES:
            if name in os.environ:
                del os.environ[name]
        _ensure_attr(Path, "home", self._path_home_method)
        _ensure_attr(hooks, "MODEL_SIGNERS", self._signers)
        _ensure_attr(hooks, "MODEL_REVOKED", self._revoked)
        _ensure_attr(hooks, "APPROVAL_POLICY_PATH", self._policy)
        _ensure_attr(broker_client, "ROOT_CONFIG", self._broker_root_config)

    def next_home(self) -> Path:
        self._current, self._trust = self._allocate()
        self._signers = self._trust / "signers"
        self._revoked = self._trust / "revoked"
        self._policy = self._trust / "policy"
        self._broker_root_config = str(self._trust / "broker-client.yaml")
        self.restore_env()
        return self._current


@dataclass
class _EarlyIsolation:
    """Import-time socket, HOME, temp, and approval-path isolation installed in pytest_configure before collection."""

    socket_targets: tuple[_GuardTarget, ...]
    approval_targets: tuple[_GuardTarget, ...]
    home_manager: _PrivateHomeManager
    home_root: Path
    temp_dir: Path
    site_dir: Path
    monkeypatch: pytest.MonkeyPatch

    def rearm(self) -> None:
        _restore_guards(self.socket_targets)
        _restore_guards(self.approval_targets)
        self.home_manager.restore_env()
        temp_str = str(self.temp_dir)
        for name in _TEMP_ENV_NAMES:
            if os.environ.get(name) != temp_str:
                os.environ[name] = temp_str
        if tempfile.tempdir != temp_str:
            tempfile.tempdir = temp_str
        site_str = str(self.site_dir)
        cur_pypath = os.environ.get("PYTHONPATH", "")
        parts = [p for p in cur_pypath.split(os.pathsep) if p]
        if not parts or parts[0] != site_str:
            filtered = [p for p in parts if p != site_str]
            os.environ["PYTHONPATH"] = os.pathsep.join([site_str, *filtered])


_EARLY_ISOLATION_KEY: pytest.StashKey[_EarlyIsolation] = pytest.StashKey[_EarlyIsolation]()
_EARLY_ISOLATION_STACK: list[_EarlyIsolation] = []


def _install_early_isolation() -> _EarlyIsolation:
    """Install loopback-only sockets, approval-path guards, isolated temp/sitecustomize, and a private 0700 HOME."""
    mp = pytest.MonkeyPatch()
    parent = _safe_temp_parent()
    home_root = Path(tempfile.mkdtemp(prefix="sf-", dir=parent))
    try:
        os.chmod(home_root, 0o700)
        temp_dir = home_root / "tmp"
        os.mkdir(temp_dir, 0o700)
        os.chmod(temp_dir, 0o700)
        site_dir = home_root / "site"
        os.mkdir(site_dir, 0o700)
        os.chmod(site_dir, 0o700)
        child_trust = home_root / "child-trust"
        os.mkdir(child_trust, 0o700)
        os.chmod(child_trust, 0o700)
        site_file = site_dir / "sitecustomize.py"
        fd = os.open(site_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(_CHILD_SITECUSTOMIZE_SOURCE)
        home_manager = _PrivateHomeManager(home_root)
        socket_targets = _build_loopback_targets()
        approval_targets = _build_approval_path_targets()
        for owner, name, wrapper in (*socket_targets, *approval_targets):
            mp.setattr(owner, name, wrapper)
        mp.setenv("HOME", str(home_manager.current))
        for name in _TEMP_ENV_NAMES:
            mp.setenv(name, str(temp_dir))
        mp.setattr(tempfile, "tempdir", str(temp_dir))
        # Prepend the 0700 sitecustomize helper dir so child Python interpreters inheriting os.environ install the
        # approval-path guard at startup; explicit env= overrides in tests (such as startup-variable refusal tests)
        # are intentionally not mutated.
        orig_pypath = os.environ.get("PYTHONPATH", "")
        pypath_parts = [p for p in orig_pypath.split(os.pathsep) if p and p != str(site_dir)]
        mp.setenv("PYTHONPATH", os.pathsep.join([str(site_dir), *pypath_parts]))
        # A CI runner (or a desktop session) may export XDG base directories; they take precedence over HOME in
        # safo.guardlog, so state and config would land outside the private HOME. Child processes inherit os.environ.
        for name in XDG_NAMES:
            mp.delenv(name, raising=False)
        mp.setattr(Path, "home", home_manager.path_home_method)
        from safo import hooks
        from safo.broker import client as broker_client

        real_load_client_config = broker_client.load_client_config

        @functools.wraps(real_load_client_config)
        def _isolated_load_client_config(*args: Any, **kwargs: Any) -> Any:
            if "root_path" not in kwargs:
                kwargs["root_path"] = Path(broker_client.ROOT_CONFIG)
            return real_load_client_config(*args, **kwargs)

        approval_targets = (*approval_targets, (broker_client, "load_client_config", _isolated_load_client_config))
        mp.setattr(broker_client, "load_client_config", _isolated_load_client_config)
        mp.setattr(hooks, "MODEL_SIGNERS", home_manager.signers)
        mp.setattr(hooks, "MODEL_REVOKED", home_manager.revoked)
        mp.setattr(hooks, "APPROVAL_POLICY_PATH", home_manager.policy)
        mp.setattr(broker_client, "ROOT_CONFIG", home_manager.broker_root_config)
    except BaseException:
        mp.undo()
        shutil.rmtree(home_root, ignore_errors=True)
        raise
    return _EarlyIsolation(
        socket_targets=socket_targets,
        approval_targets=approval_targets,
        home_manager=home_manager,
        home_root=home_root,
        temp_dir=temp_dir,
        site_dir=site_dir,
        monkeypatch=mp,
    )


@pytest.fixture(scope="session", autouse=True)
def _private_home_session(
    request: pytest.FixtureRequest, _session_umask: None, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[_PrivateHomeManager]:
    """Install the session-level HOME and Path.home() isolation once per worker; restore on session teardown."""
    isolation = request.config.stash.get(_EARLY_ISOLATION_KEY, None)
    if isolation is not None:
        isolation.home_manager.restore_env()
        try:
            yield isolation.home_manager
        finally:
            isolation.home_manager.restore_env()
        return
    from safo import hooks

    manager = _PrivateHomeManager(tmp_path_factory)
    mp = pytest.MonkeyPatch()
    mp.setenv("HOME", str(manager.current))
    for name in XDG_NAMES:
        mp.delenv(name, raising=False)
    mp.setattr(Path, "home", manager.path_home_method)
    mp.setattr(hooks, "MODEL_SIGNERS", manager.signers)
    mp.setattr(hooks, "MODEL_REVOKED", manager.revoked)
    mp.setattr(hooks, "APPROVAL_POLICY_PATH", manager.policy)
    try:
        yield manager
    finally:
        mp.undo()


@pytest.fixture(autouse=True)
def _private_home(_sane_umask: None, _private_home_session: _PrivateHomeManager) -> Iterator[Path]:
    """HOME is a unique empty 0700 temporary directory in every test: no test ever reads the real home or shares
    a HOME path with another test."""
    home = _private_home_session.next_home()
    try:
        yield home
    finally:
        _private_home_session.restore_env()


class _PaceIsolation:
    """Keep in-process routing at normal pace unless a test opts out with @pytest.mark.real_pace."""

    def __init__(self, targets: tuple[_GuardTarget, ...]) -> None:
        self.isolated = True
        self.targets = targets


@pytest.fixture(scope="session", autouse=True)
def _pace_isolation_seam() -> Iterator[_PaceIsolation]:
    from safo import hooks, pace

    real_pace_mode = hooks._pace_mode
    real_current_decision = pace.current_decision
    normal_decision = pace.Decision("normal", "ok")

    def pace_mode() -> str:
        if state.isolated:
            return "normal"
        return real_pace_mode()

    def current_decision(*args: Any, **kwargs: Any) -> Any:
        if state.isolated:
            return normal_decision
        return real_current_decision(*args, **kwargs)

    targets: tuple[_GuardTarget, ...] = (
        (hooks, "_pace_mode", pace_mode),
        (pace, "current_decision", current_decision),
    )
    state = _PaceIsolation(targets)
    mp = pytest.MonkeyPatch()
    for owner, name, wrapper in targets:
        mp.setattr(owner, name, wrapper)
    try:
        yield state
    finally:
        mp.undo()


@pytest.fixture(autouse=True)
def _isolated_pace(request: pytest.FixtureRequest, _pace_isolation_seam: _PaceIsolation) -> Iterator[None]:
    """Keep in-process routing at normal pace unless a test opts out."""
    _restore_guards(_pace_isolation_seam.targets)
    _pace_isolation_seam.isolated = request.node.get_closest_marker("real_pace") is None
    try:
        yield
    finally:
        _pace_isolation_seam.isolated = True
        _restore_guards(_pace_isolation_seam.targets)


class _HardExitRecorder:
    """Session-scoped seam that routes safo.modes.hooks.hard_exit into each test's fresh code list."""

    def __init__(self) -> None:
        self.codes: list[int] = []
        self.record_fn: Any = self.record

    def record(self, code: int) -> None:
        self.codes.append(code)

    def reset(self) -> list[int]:
        self.codes = []
        return self.codes


@pytest.fixture(scope="session", autouse=True)
def _hard_exit_seam() -> Iterator[tuple[_HardExitRecorder, tuple[_GuardTarget, ...]]]:
    from safo.modes import hooks as hooks_mode

    recorder = _HardExitRecorder()
    targets: tuple[_GuardTarget, ...] = ((hooks_mode, "hard_exit", recorder.record_fn),)
    mp = pytest.MonkeyPatch()
    mp.setattr(hooks_mode, "hard_exit", recorder.record_fn)
    try:
        yield recorder, targets
    finally:
        mp.undo()


@pytest.fixture(autouse=True)
def hard_exits(_hard_exit_seam: tuple[_HardExitRecorder, tuple[_GuardTarget, ...]]) -> Iterator[list[int]]:
    """The guard ends its own process with os._exit; in a test that would end pytest. Every in-process test gets a
    recorder instead (the codes it was asked to exit with). The real-process tests run tests/guard_child.py, which
    keeps the real os._exit."""
    recorder, targets = _hard_exit_seam
    _restore_guards(targets)
    codes = recorder.reset()
    try:
        yield codes
    finally:
        _restore_guards(targets)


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


class _GeminiLocationsManager:
    """Lazily materialize a fresh per-test Gemini Locations tree on demand, while keeping `safo.gemini.fixed_locations`
    redirected away from the real account database for the entire test session."""

    def __init__(self, factory: pytest.TempPathFactory) -> None:
        self._factory = factory
        self._key_bytes: bytes | None = None
        self._pub_bytes: bytes | None = None
        self._signers_text: str | None = None
        self._current: Any = None
        self.get_fn: Any = self.get

    def _ensure_key_material(self) -> tuple[bytes, bytes, str]:
        if self._key_bytes is None or self._pub_bytes is None or self._signers_text is None:
            # Software ed25519 key made once per session in process, so no test needs the OpenSSH client just to start
            # (public halves only matter to the code under test). A real approval key is a hardware sk key; see
            # docs/gemini.md for what a software key cannot prove.
            from geminidata import make_key, signers_line

            folder = self._factory.mktemp("gemini-keys")
            make_key(folder / "a")
            self._key_bytes = (folder / "a").read_bytes()
            self._pub_bytes = (folder / "a.pub").read_bytes()
            self._signers_text = signers_line("test-key-a", folder / "a.pub") + "\n"
        return self._key_bytes, self._pub_bytes, self._signers_text

    def get(self) -> Any:
        if self._current is None:
            from safo import gemini

            key_bytes, pub_bytes, signers_text = self._ensure_key_material()
            root = self._factory.mktemp("gemini-fixed")
            key_path = root / "key"
            key_path.write_bytes(key_bytes)
            key_path.chmod(0o600)
            (root / "key.pub").write_bytes(pub_bytes)
            signers = root / "signers"
            signers.write_text(signers_text)
            signers.chmod(0o644)
            self._current = gemini.Locations(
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
        return self._current

    def reset(self) -> None:
        self._current = None


@pytest.fixture(scope="session", autouse=True)
def _gemini_locations_seam(
    tmp_path_factory: pytest.TempPathFactory,
) -> Iterator[tuple[_GeminiLocationsManager, tuple[_GuardTarget, ...]]]:
    """Redirect `safo.gemini.fixed_locations` for the entire session (installed after test collection so tests that
    bind `real_fixed_locations` at import time still observe the production function)."""
    from safo import gemini

    manager = _GeminiLocationsManager(tmp_path_factory)
    targets: tuple[_GuardTarget, ...] = ((gemini, "fixed_locations", manager.get_fn),)
    mp = pytest.MonkeyPatch()
    mp.setattr(gemini, "fixed_locations", manager.get_fn)
    try:
        yield manager, targets
    finally:
        mp.undo()


@pytest.fixture(autouse=True)
def _reset_gemini_locations(
    _gemini_locations_seam: tuple[_GeminiLocationsManager, tuple[_GuardTarget, ...]],
) -> Iterator[None]:
    """Ensure every test gets its own fresh Gemini Locations tree and re-arm the seam against direct mutations."""
    manager, targets = _gemini_locations_seam
    _restore_guards(targets)
    manager.reset()
    try:
        yield
    finally:
        manager.reset()
        _restore_guards(targets)


@pytest.fixture
def gemini_locations(_gemini_locations_seam: tuple[_GeminiLocationsManager, tuple[_GuardTarget, ...]]) -> Any:
    """The fixed Gemini locations (config, approvals, terms, allowed-signers) point into a temporary directory in every
    test. This is the only seam: production reads them from the account database, never from a flag or the environment.
    The seam also turns `require_hardware` off and names the test user as the trust-file owner, so a software key made
    for the test can sign; the default and the root-owner rule are proven in tests/test_gemini_sign.py."""
    manager, _ = _gemini_locations_seam
    return manager.get()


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
    if _EARLY_ISOLATION_KEY not in config.stash:
        isolation = _install_early_isolation()
        config.stash[_EARLY_ISOLATION_KEY] = isolation
        _EARLY_ISOLATION_STACK.append(isolation)
    if sshkeygen_gate.simulating_absence():
        sshkeygen_gate.install_absence_simulation()


def pytest_collectreport(report: pytest.CollectReport) -> None:
    """Re-arm import-time socket, approval-path, and HOME guards after each collected module."""
    if _EARLY_ISOLATION_STACK:
        _EARLY_ISOLATION_STACK[-1].rearm()


def pytest_unconfigure(config: pytest.Config) -> None:
    isolation = config.stash.get(_EARLY_ISOLATION_KEY, None)
    if isolation is None:
        return
    del config.stash[_EARLY_ISOLATION_KEY]
    if _EARLY_ISOLATION_STACK and _EARLY_ISOLATION_STACK[-1] is isolation:
        _EARLY_ISOLATION_STACK.pop()
    elif isolation in _EARLY_ISOLATION_STACK:
        _EARLY_ISOLATION_STACK.remove(isolation)
    try:
        isolation.rearm()
        isolation.monkeypatch.undo()
    finally:
        shutil.rmtree(isolation.home_root, ignore_errors=True)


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
