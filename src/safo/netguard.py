# SPDX-License-Identifier: Apache-2.0
"""Destination address validation and DNS-pinned connections.

Unconditionally blocks cloud metadata, link-local, multicast, unspecified/this-network, limited broadcast, scoped
IPv6, and IPv6 transition prefixes for every caller. Local-LLM endpoints additionally enforce an explicit
local-network allowlist (loopback, RFC 1918 private IPv4, RFC 4193 ULA IPv6, and RFC 6598 CGNAT overlay excluding
cloud metadata) at both config load and post-DNS resolution.

A hostname is resolved once under a bounded deadline, every returned address is validated against the active policy,
and the caller connects only to a validated address so DNS changes between check and connect have no effect.
"""

from __future__ import annotations

import contextlib
import http.client
import ipaddress
import math
import os
import re
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextvars import ContextVar
from typing import Any

from safo import bounded

# Test-only override: no test performs a live DNS lookup; production leaves this None.
resolver: Callable[..., Any] | None = None
_SYSTEM_GETADDRINFO = socket.getaddrinfo

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_METADATA = frozenset(ipaddress.ip_address(a) for a in ("169.254.169.254", "fd00:ec2::254", "100.100.100.200"))
_THIS_NETWORK = ipaddress.IPv4Network("0.0.0.0/8")
_LIMITED_BROADCAST = ipaddress.IPv4Address("255.255.255.255")
_NAT64 = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")
_IPV6_LOOPBACK = ipaddress.IPv6Address("::1")
_LOCAL_ALLOWED_V4 = (
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("100.64.0.0/10"),
)
_LOCAL_ALLOWED_V6 = (
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("fc00::/7"),
)
_NUMERIC = re.compile(r"[0-9a-fA-FxX.]+")
_RESOLVE_MAX_SLOTS = 16
_RESOLVE_SLOTS = threading.BoundedSemaphore(_RESOLVE_MAX_SLOTS)
_EXPIRED_POLL_SECONDS = 0.05
_MAX_RESOLVE_HOST_BYTES = 1024
_MAX_RESOLVE_REQUEST_BYTES = 2048
_MAX_RESOLVE_OUTPUT_BYTES = 256 * 1024
_REAP_TIMEOUT_SECONDS = 5.0
_RESOLVER_HELPER = """\
import json, socket, sys
raw = sys.stdin.buffer.read().decode("utf-8")
port_text, sep, host = raw.partition("\\n")
if not sep:
    raise SystemExit(2)
port = int(port_text)
try:
    entries = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
except socket.gaierror as exc:
    out = {"gaierror": [exc.errno, exc.strerror]}
except ValueError as exc:
    out = {"valueerror": str(exc)}
except OSError as exc:
    out = {"oserror": [exc.errno, exc.strerror]}
else:
    out = {"entries": [[int(f), int(t), int(p), c, list(s)] for f, t, p, c, s in entries]}
sys.stdout.write(json.dumps(out))
"""


class BlockedDestinationError(OSError):
    """The destination is an address this transport policy does not allow."""


def literal(host: str) -> IPAddress | None:
    """The address a host spelled as an IP stands for (including decimal, octal and hex), else None for a name."""
    host = host.strip("[]")
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    if _NUMERIC.fullmatch(host):
        try:
            return ipaddress.IPv4Address(socket.inet_aton(host))
        except OSError:
            return None
    return None


def _is_unconditionally_blocked(ip: IPAddress) -> bool:
    """True when `ip` is denied for every caller regardless of allowlist mode."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.scope_id is not None:
            return True
        if (
            ip.ipv4_mapped is not None
            or ip.sixtofour is not None
            or ip.teredo is not None
            or ip in _NAT64
            or ip in _NAT64_LOCAL
            or (int(ip) < 2**32 and ip != _IPV6_LOOPBACK)
        ):
            return True
        return ip in _METADATA or ip.is_link_local or ip.is_unspecified or ip.is_multicast
    return (
        ip in _METADATA
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_multicast
        or ip in _THIS_NETWORK
        or ip == _LIMITED_BROADCAST
    )


def is_local_allowed(ip: IPAddress) -> bool:
    """True only when `ip` passes the unconditional denylist and belongs to the local-network allowlist."""
    if _is_unconditionally_blocked(ip):
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        return any(ip in net for net in _LOCAL_ALLOWED_V4)
    return any(ip in net for net in _LOCAL_ALLOWED_V6)


def blocked(ip: IPAddress, *, local_only: bool = False) -> bool:
    """True when `ip` is refused under the requested destination policy.

    Always refuses unconditional-denylist ranges (cloud metadata, link-local, multicast, unspecified/this-network,
    limited broadcast, scoped IPv6, and IPv6 transition prefixes). When `local_only` is True, also refuses every
    address outside the explicit local-network allowlist.
    """
    if _is_unconditionally_blocked(ip):
        return True
    if local_only:
        return not is_local_allowed(ip)
    return False


def literal_blocked(host: str, *, local_only: bool = False) -> bool:
    """For config load: true when the host is an IP, in any spelling, that is not allowed under the policy.

    A hostname passes here and is checked again after DNS resolution.
    """
    ip = literal(host)
    return ip is not None and blocked(ip, local_only=local_only)


def _is_system_getaddrinfo(lookup: Callable[..., Any]) -> bool:
    """True only for the unmodified stdlib `socket.getaddrinfo`, never test doubles or monkeypatches."""
    return (
        lookup is _SYSTEM_GETADDRINFO
        and getattr(lookup, "__module__", None) == "socket"
        and getattr(lookup, "__name__", None) == "getaddrinfo"
    )


def _remaining_resolve_budget(
    *,
    wall_start: float,
    wall_budget: float,
    deadline: float | None,
    clock: Callable[[], float],
    expired: Callable[[], bool] | None,
) -> float:
    """Return remaining seconds for an in-flight lookup, or raise TimeoutError once the deadline passes."""
    wall_left = wall_budget - (time.monotonic() - wall_start)
    if wall_left <= 0:
        raise TimeoutError("the resolve deadline passed")
    if deadline is not None:
        left = deadline - clock()
        if left <= 0 or (expired is not None and expired()):
            raise TimeoutError("the resolve deadline passed")
        return min(left, wall_left)
    if expired is not None and expired():
        raise TimeoutError("the resolve deadline passed")
    return wall_left


def _decode_resolver_output(raw: bytes) -> list[Any]:
    """Validate and decode JSON output from the isolated resolver helper subprocess."""
    try:
        data = bounded.loads(raw, limit=_MAX_RESOLVE_OUTPUT_BYTES)
    except (UnicodeDecodeError, ValueError):
        raise OSError("invalid name resolution response") from None
    if not isinstance(data, dict):
        raise OSError("invalid name resolution response")
    if "gaierror" in data:
        err = data["gaierror"]
        if (
            isinstance(err, list)
            and len(err) == 2
            and (err[0] is None or (isinstance(err[0], int) and not isinstance(err[0], bool)))
            and (err[1] is None or isinstance(err[1], str))
        ):
            raise socket.gaierror(err[0], err[1])
        raise socket.gaierror(socket.EAI_FAIL, "name resolution failed")
    if "valueerror" in data:
        raise ValueError(str(data["valueerror"]))
    if "oserror" in data:
        err = data["oserror"]
        if (
            isinstance(err, list)
            and len(err) == 2
            and (err[0] is None or (isinstance(err[0], int) and not isinstance(err[0], bool)))
            and (err[1] is None or isinstance(err[1], str))
        ):
            raise OSError(err[0], err[1])
        raise OSError("name resolution failed")
    entries = data.get("entries")
    if not isinstance(entries, list):
        raise OSError("invalid name resolution response")
    parsed: list[Any] = []
    for item in entries:
        if not isinstance(item, list) or len(item) != 5:
            raise OSError("invalid name resolution response")
        family, socktype, proto, canon, sockaddr = item
        if (
            not isinstance(family, int)
            or isinstance(family, bool)
            or not isinstance(socktype, int)
            or isinstance(socktype, bool)
            or not isinstance(proto, int)
            or isinstance(proto, bool)
            or not isinstance(canon, str)
            or not isinstance(sockaddr, list)
            or len(sockaddr) < 2
            or not isinstance(sockaddr[0], str)
        ):
            raise OSError("invalid name resolution response")
        parsed.append((family, socktype, proto, canon, tuple(sockaddr)))
    return parsed


def _resolve_subprocess(
    host: str,
    port: int,
    *,
    wall_budget: float,
    deadline: float | None,
    clock: Callable[[], float],
    expired: Callable[[], bool] | None,
) -> list[Any]:
    """Run system `socket.getaddrinfo` in an isolated helper subprocess that is killed and reaped on timeout."""
    if not isinstance(host, str):
        raise TypeError("host must be a string")
    if "\x00" in host:
        raise ValueError("embedded null character")
    if len(host.encode("utf-8")) > _MAX_RESOLVE_HOST_BYTES:
        raise socket.gaierror(socket.EAI_NONAME, "name too long")
    if not isinstance(port, int) or isinstance(port, bool) or not (0 <= port <= 65535):
        raise socket.gaierror(socket.EAI_SERVICE, "invalid port")
    payload = f"{port}\n{host}".encode()
    if len(payload) > _MAX_RESOLVE_REQUEST_BYTES:
        raise socket.gaierror(socket.EAI_NONAME, "name too long")

    if not _RESOLVE_SLOTS.acquire(blocking=False):
        raise TimeoutError("too many pending name resolutions")
    slot_lock = threading.Lock()
    slot_refs = 1

    def release_slot_ref() -> None:
        nonlocal slot_refs
        with slot_lock:
            slot_refs -= 1
            last = slot_refs == 0
        if last:
            _RESOLVE_SLOTS.release()

    proc: subprocess.Popen[bytes] | None = None
    writer: threading.Thread | None = None
    reader: threading.Thread | None = None
    reaped = False
    try:
        wall_start = time.monotonic()
        _remaining_resolve_budget(
            wall_start=wall_start,
            wall_budget=wall_budget,
            deadline=deadline,
            clock=clock,
            expired=expired,
        )
        proc = subprocess.Popen(  # noqa: S603 - isolated Python stdlib resolver helper, no shell, stdin port/host
            [sys.executable, "-I", "-S", "-c", _RESOLVER_HELPER],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            start_new_session=(os.name == "posix"),
        )
        stdin = proc.stdin
        stdout = proc.stdout
        if stdin is None or stdout is None:
            raise OSError("resolver helper pipes unavailable")

        def write_stdin() -> None:
            try:
                stdin.write(payload)
                stdin.flush()
            except OSError:
                pass
            finally:
                with contextlib.suppress(OSError):
                    stdin.close()
                release_slot_ref()

        with slot_lock:
            slot_refs += 1
        writer_thread = threading.Thread(target=write_stdin, daemon=True)
        try:
            writer_thread.start()
        except BaseException:
            release_slot_ref()
            raise
        writer = writer_thread

        reader_done = threading.Event()
        chunks: list[bytes] = []
        reader_error: list[BaseException] = []
        oversized = False

        def read_stdout() -> None:
            nonlocal oversized
            total = 0
            try:
                while True:
                    chunk = stdout.read(min(8192, _MAX_RESOLVE_OUTPUT_BYTES + 1 - total))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                    if total > _MAX_RESOLVE_OUTPUT_BYTES:
                        oversized = True
                        break
            except BaseException as exc:  # relay unexpected pipe read error
                reader_error.append(exc)
            finally:
                with contextlib.suppress(OSError):
                    stdout.close()
                reader_done.set()
                release_slot_ref()

        with slot_lock:
            slot_refs += 1
        reader_thread = threading.Thread(target=read_stdout, daemon=True)
        try:
            reader_thread.start()
        except BaseException:
            release_slot_ref()
            raise
        reader = reader_thread

        while True:
            budget = _remaining_resolve_budget(
                wall_start=wall_start,
                wall_budget=wall_budget,
                deadline=deadline,
                clock=clock,
                expired=expired,
            )
            step = min(budget, _EXPIRED_POLL_SECONDS) if expired is not None else budget
            if reader_done.wait(step):
                break
        if oversized:
            raise OSError("name resolution response exceeded limit")
        if reader_error:
            raise reader_error[0]

        while True:
            wait_budget = _remaining_resolve_budget(
                wall_start=wall_start,
                wall_budget=wall_budget,
                deadline=deadline,
                clock=clock,
                expired=expired,
            )
            step = min(wait_budget, _EXPIRED_POLL_SECONDS) if expired is not None else wait_budget
            try:
                returncode = proc.wait(timeout=step)
                break
            except subprocess.TimeoutExpired:
                continue
        reaped = True
        _remaining_resolve_budget(
            wall_start=wall_start,
            wall_budget=wall_budget,
            deadline=deadline,
            clock=clock,
            expired=expired,
        )
        if returncode != 0:
            raise OSError("name resolution helper failed")
        return _decode_resolver_output(b"".join(chunks))
    finally:
        if proc is not None:
            if not reaped:
                reaped = proc.poll() is not None
            if not reaped:
                with contextlib.suppress(OSError):
                    proc.kill()
                try:
                    proc.wait(timeout=_REAP_TIMEOUT_SECONDS)
                    reaped = True
                except subprocess.TimeoutExpired:
                    reaped = proc.poll() is not None
            if writer is not None:
                writer.join(timeout=_REAP_TIMEOUT_SECONDS)
            elif proc.stdin is not None:
                with contextlib.suppress(OSError):
                    proc.stdin.close()
            if reader is not None:
                reader.join(timeout=_REAP_TIMEOUT_SECONDS)
            elif proc.stdout is not None:
                with contextlib.suppress(OSError):
                    proc.stdout.close()
            if reaped:
                release_slot_ref()
        else:
            release_slot_ref()


def _resolve_in_thread(
    lookup: Callable[..., Any],
    host: str,
    port: int,
    *,
    wall_budget: float,
    deadline: float | None,
    clock: Callable[[], float],
    expired: Callable[[], bool] | None,
) -> list[Any]:
    """Run an injected/non-system resolver callable in a concurrency-capped daemon thread."""
    if not _RESOLVE_SLOTS.acquire(blocking=False):
        raise TimeoutError("too many pending name resolutions")
    done = threading.Event()
    result: list[Any] = []
    error: list[BaseException] = []

    def worker() -> None:
        try:
            result.extend(lookup(host, port, type=socket.SOCK_STREAM))
        except BaseException as exc:  # relay resolver failure to the caller
            error.append(exc)
        finally:
            done.set()
            _RESOLVE_SLOTS.release()

    try:
        threading.Thread(target=worker, daemon=True).start()
    except BaseException:
        _RESOLVE_SLOTS.release()
        raise

    wall_start = time.monotonic()
    while True:
        budget = _remaining_resolve_budget(
            wall_start=wall_start,
            wall_budget=wall_budget,
            deadline=deadline,
            clock=clock,
            expired=expired,
        )
        step = min(budget, _EXPIRED_POLL_SECONDS) if expired is not None else budget
        if done.wait(step):
            break
    if error:
        raise error[0]
    return result


def _resolve_bounded(
    lookup: Callable[..., Any],
    host: str,
    port: int,
    *,
    timeout: float | None,
    deadline: float | None,
    clock: Callable[[], float],
    expired: Callable[[], bool] | None,
) -> list[Any]:
    """Run a name lookup bounded by `deadline` or `timeout` and capped in concurrency.

    When `timeout` or `deadline` is given, system `socket.getaddrinfo` runs in a killable, reapable isolated
    subprocess (with deadline-bound stdin delivery and a cross-platform bounded stdout reader thread) so timed-out
    lookups release their slot without leaking workers, while test-only `netguard.resolver` and monkeypatched
    resolvers run in a bounded daemon thread. When both `timeout` and `deadline` are None, resolution runs
    synchronously without a deadline or slot cap (the explicit unbounded mode matching `socket.getaddrinfo`).
    """
    if deadline is not None:
        if not math.isfinite(deadline):
            raise TimeoutError("the resolve deadline passed")
        left = deadline - clock()
        if left <= 0 or (expired is not None and expired()):
            raise TimeoutError("the resolve deadline passed")
        wall_budget: float = left
    elif timeout is not None:
        if not math.isfinite(timeout) or timeout <= 0:
            raise TimeoutError("the resolve deadline passed")
        wall_budget = timeout
    else:
        return list(lookup(host, port, type=socket.SOCK_STREAM))

    if _is_system_getaddrinfo(lookup):
        return _resolve_subprocess(
            host,
            port,
            wall_budget=wall_budget,
            deadline=deadline,
            clock=clock,
            expired=expired,
        )
    return _resolve_in_thread(
        lookup,
        host,
        port,
        wall_budget=wall_budget,
        deadline=deadline,
        clock=clock,
        expired=expired,
    )


def validated_addresses(
    host: str,
    port: int,
    *,
    local_only: bool = False,
    timeout: float | None = None,
    deadline: float | None = None,
    clock: Callable[[], float] = time.monotonic,
    expired: Callable[[], bool] | None = None,
) -> list[str]:
    """Resolve once and return the addresses to connect to; one blocked answer refuses the whole name.

    Pass `timeout` or `deadline` for bounded, concurrency-capped resolution; omitting both runs an unbounded lookup.
    """
    ip = literal(host)
    if ip is not None:
        if blocked(ip, local_only=local_only):
            raise BlockedDestinationError("destination address is not allowed")
        return [str(ip)]
    lookup = resolver or socket.getaddrinfo
    entries = _resolve_bounded(
        lookup,
        host,
        port,
        timeout=timeout,
        deadline=deadline,
        clock=clock,
        expired=expired,
    )
    found: list[str] = []
    for _family, _type, _proto, _canon, sockaddr in entries:
        try:
            address = ipaddress.ip_address(str(sockaddr[0]))
        except ValueError:
            raise BlockedDestinationError("destination address is not allowed") from None
        if blocked(address, local_only=local_only):
            raise BlockedDestinationError("destination address is not allowed")
        found.append(str(address))
    if not found:
        raise BlockedDestinationError("destination did not resolve")
    return found


_LOCAL_PIN: ContextVar[tuple[str, int, tuple[str, ...]] | None] = ContextVar("local_pin", default=None)


@contextlib.contextmanager
def pin_local(host: str, port: int, *, deadline: float) -> Iterator[tuple[str, ...]]:
    """Bind the local connection to exactly the addresses inspected by the caller, preserving TLS and Host."""
    addresses = tuple(validated_addresses(host, port, local_only=True, deadline=deadline))
    token = _LOCAL_PIN.set((host, port, addresses))
    try:
        yield addresses
    finally:
        _LOCAL_PIN.reset(token)


def connect_pinned(
    address: tuple[str, int],
    timeout: float | None = None,
    source_address: Any = None,
    *,
    deadline: float | None = None,
    clock: Callable[[], float] = time.monotonic,
    expired: Callable[[], bool] | None = None,
    local_only: bool = False,
) -> socket.socket:
    """`socket.create_connection` that resolves once, checks every answer and connects to a checked address.

    With a `deadline` (an absolute time on `clock`) the lookup and every attempt share it: each attempt gets the lesser
    of `timeout` and what is left, no attempt starts once nothing is left or `expired()` says so, and a connection made
    after the deadline is closed and refused. Failover to the next address never outlasts the caller's deadline."""
    if timeout is not None and (not math.isfinite(timeout) or timeout <= 0):
        raise TimeoutError("the connect deadline passed")
    if deadline is not None and not math.isfinite(deadline):
        raise TimeoutError("the connect deadline passed")
    host, port = address
    last: OSError | None = None
    pin = _LOCAL_PIN.get() if local_only else None
    if pin is not None:
        if (host, port) != pin[:2]:
            raise BlockedDestinationError("destination differs from the pinned local endpoint")
        addresses = list(pin[2])
    else:
        addresses = validated_addresses(
            host,
            port,
            local_only=local_only,
            timeout=timeout,
            deadline=deadline,
            clock=clock,
            expired=expired,
        )
    for ip in addresses:
        attempt = timeout
        if deadline is not None:
            left = deadline - clock()
            if left <= 0 or (expired is not None and expired()):
                raise TimeoutError("the connect deadline passed")
            attempt = left if timeout is None else min(timeout, left)
        try:
            sock = socket.create_connection((ip, port), attempt, source_address)
        except OSError as err:
            last = err
            continue
        if deadline is not None:
            left = deadline - clock()
            if left <= 0 or (expired is not None and expired()):
                sock.close()
                raise TimeoutError("the connect deadline passed")
            settimeout = getattr(sock, "settimeout", None)
            if settimeout is not None:
                settimeout(left if timeout is None else min(timeout, left))
        return sock
    raise last or BlockedDestinationError("destination did not resolve")


class _Deadline:
    """The part of a pinned connection that carries one call deadline and policy into the connect."""

    _deadline: float | None = None
    _clock: Callable[[], float] = time.monotonic
    _expired: Callable[[], bool] | None = None
    _local_only: bool = False

    def bind_deadline(
        self, deadline: float, clock: Callable[[], float] = time.monotonic, expired: Callable[[], bool] | None = None
    ) -> None:
        """Every address attempt shares `deadline`; the connection is closed rather than used after it."""
        self._deadline, self._clock, self._expired = deadline, clock, expired

    def _connect_pinned(
        self, address: tuple[str, int], timeout: float | None = None, source: Any = None
    ) -> socket.socket:
        return connect_pinned(
            address,
            timeout,
            source,
            deadline=self._deadline,
            clock=self._clock,
            expired=self._expired,
            local_only=self._local_only,
        )

    def _remaining_or_expired(self) -> float | None:
        """Return remaining seconds when a deadline is bound, 0.0 when expired, or None when unbound."""
        if self._deadline is None:
            return None
        left = self._deadline - self._clock()
        if left <= 0 or (self._expired is not None and self._expired()):
            return 0.0
        return left


class PinnedHTTPConnection(_Deadline, http.client.HTTPConnection):
    """Connects to the checked address; the Host header stays the configured host."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._create_connection = self._connect_pinned

    def connect(self) -> None:
        super().connect()
        left = self._remaining_or_expired()
        if left is None:
            return
        if left <= 0:  # a slow set-up after the TCP connect: nothing has been sent yet
            self.close()
            raise TimeoutError("the connect deadline passed")
        if self.sock is not None:
            settimeout = getattr(self.sock, "settimeout", None)
            if settimeout is not None:
                settimeout(left)


class PinnedHTTPSConnection(_Deadline, http.client.HTTPSConnection):
    """Connects to the checked address; the Host header and the TLS name stay the configured host."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._create_connection = self._connect_pinned

    def connect(self) -> None:
        super().connect()
        left = self._remaining_or_expired()
        if left is None:
            return
        if left <= 0:  # the TLS handshake ran past the deadline: nothing has been sent yet
            self.close()
            raise TimeoutError("the connect deadline passed")
        if self.sock is not None:
            settimeout = getattr(self.sock, "settimeout", None)
            if settimeout is not None:
                settimeout(left)


class LocalPinnedHTTPConnection(PinnedHTTPConnection):
    """Pinned HTTP connection restricted to the local-network allowlist."""

    _local_only = True


class LocalPinnedHTTPSConnection(PinnedHTTPSConnection):
    """Pinned HTTPS connection restricted to the local-network allowlist."""

    _local_only = True
