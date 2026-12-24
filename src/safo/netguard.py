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

import http.client
import ipaddress
import math
import re
import socket
import threading
import time
from collections.abc import Callable
from typing import Any

# Replaced by a test: no test performs a DNS lookup.
resolver: Callable[..., Any] | None = None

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
_RESOLVE_SLOTS = threading.BoundedSemaphore(16)
_EXPIRED_POLL_SECONDS = 0.05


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


def blocked(ip: IPAddress, *, local_only: bool = True) -> bool:
    """True when `ip` is refused under the requested destination policy.

    Always refuses unconditional-denylist ranges (cloud metadata, link-local, multicast, unspecified/this-network,
    limited broadcast, scoped IPv6, and IPv6 transition prefixes). When `local_only` is True (the default), also
    refuses every address outside the explicit local-network allowlist.
    """
    if _is_unconditionally_blocked(ip):
        return True
    if local_only:
        return not is_local_allowed(ip)
    return False


def literal_blocked(host: str, *, local_only: bool = True) -> bool:
    """For config load: true when the host is an IP, in any spelling, that is not allowed. A name passes here."""
    ip = literal(host)
    return ip is not None and blocked(ip, local_only=local_only)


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
    """Run a name lookup bounded by `deadline` or `timeout` and capped in concurrency."""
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
        wall_left = wall_budget - (time.monotonic() - wall_start)
        if wall_left <= 0:
            raise TimeoutError("the resolve deadline passed")
        if deadline is not None:
            left = deadline - clock()
            if left <= 0 or (expired is not None and expired()):
                raise TimeoutError("the resolve deadline passed")
            budget = min(left, wall_left)
        else:
            if expired is not None and expired():
                raise TimeoutError("the resolve deadline passed")
            budget = wall_left
        step = min(budget, _EXPIRED_POLL_SECONDS) if expired is not None else budget
        if done.wait(step):
            break
    if error:
        raise error[0]
    return result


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
    """Resolve once and return the addresses to connect to; one blocked answer refuses the whole name."""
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
