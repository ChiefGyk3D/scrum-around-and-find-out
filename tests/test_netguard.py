# SPDX-License-Identifier: Apache-2.0
"""Destination allowlist and unconditional denylist invariants for config load and DNS-pinned connections.

The resolver is a fake: no test performs a DNS lookup. Rebinding is defended by resolving once under a bounded
deadline and connecting only to a validated address.
"""

from __future__ import annotations

import ipaddress
import socket
import threading
import time
from typing import Any
from unittest.mock import Mock, call

import pytest

from agentsdata import A_MODELS, agents_dict
from fakeollama import FakeOllama
from safo import activity, netguard
from safo.agentsfile import Endpoint, parse_agents
from safo.errors import ConfigError
from safo.ollama import EndpointUnreachableError, generate, probe

UNCONDITIONALLY_BLOCKED_LITERALS = [
    "169.254.169.254",
    "169.254.0.1",
    "0.0.0.0",  # noqa: S104 - a refused address in a test, not a bind
    "0.1.2.3",
    "255.255.255.255",
    "[::]",
    "[fe80::1]",
    "[fe80::1%25eth0]",
    "[fd00:ec2::254]",
    "[fd00:ec2::254%25eth0]",
    "[fd12::1%25eth0]",
    "100.100.100.200",
    "0x646464c8",  # hex spelling of 100.100.100.200
    "224.0.0.1",
    "[ff02::1]",
    "[::ffff:169.254.169.254]",
    "[::ffff:a9fe:a9fe]",
    "[::ffff:0.0.0.0]",
    "[::ffff:127.0.0.1]",
    "[::ffff:10.0.0.1]",
    "[::ffff:8.8.8.8]",
    "[::169.254.169.254]",
    "[::127.0.0.1]",
    "[2002:0a00:0001::1]",
    "[2002:a9fe:a9fe::1]",
    "[2001:0000:4136:e378:8000:63bf:3fff:fdd2]",
    "[64:ff9b::10.0.0.1]",
    "[64:ff9b::169.254.169.254]",
    "[64:ff9b::8.8.8.8]",
    "[64:ff9b:1::10.0.0.1]",
    "[64:ff9b:1::169.254.169.254]",
    "2852039166",  # decimal spelling of 169.254.169.254
    "0xa9fea9fe",  # hex
    "0251.0376.0251.0376",  # octal
    "0xa9.0xfe.0xa9.0xfe",
    "169.254.43518",  # partial dotted form
]
NON_LOCAL_PUBLIC_LITERALS = [
    "8.8.8.8",
    "1.1.1.1",
    "93.184.216.34",
    "172.15.255.255",
    "172.32.0.1",
    "100.63.255.255",
    "100.128.0.1",
    "192.0.2.1",
    "203.0.113.1",
    "198.18.0.1",
    "134744072",  # decimal spelling of 8.8.8.8
    "0x08080808",  # hex spelling of 8.8.8.8
    "010.010.010.010",  # octal spelling of 8.8.8.8
    "8.526344",  # partial dotted spelling of 8.8.8.8
    "[2606:4700:4700::1111]",
    "[2001:4860:4860::8888]",
    "[fe00::1]",
]
BLOCKED_LITERALS = [*UNCONDITIONALLY_BLOCKED_LITERALS, *NON_LOCAL_PUBLIC_LITERALS]
ALLOWED_LITERALS = [
    "127.0.0.1",
    "127.255.255.254",
    "[::1]",
    "10.1.2.3",
    "192.168.1.5",
    "172.16.0.9",
    "172.31.255.254",
    "[fc00::1]",
    "[fd12:3456::1]",
    "100.64.0.1",
    "100.127.255.254",
    "ollama.lan",
]


def doc_with(url: str) -> dict[str, Any]:
    d = agents_dict()
    d["agents"]["ollama"]["endpoints"][0]["url"] = url
    return d


@pytest.mark.parametrize("host", BLOCKED_LITERALS)
def test_a_blocked_literal_is_refused_at_config_load(host: str) -> None:
    with pytest.raises(ConfigError, match=r"endpoints\[0\]\.url"):
        parse_agents(doc_with(f"http://{host}:11434"))


@pytest.mark.parametrize("host", ALLOWED_LITERALS)
def test_loopback_and_lan_literals_are_accepted_at_config_load(host: str) -> None:
    assert parse_agents(doc_with(f"http://{host}:11434")).agent("ollama").endpoints[0].url.endswith(":11434")


@pytest.mark.parametrize("url", ["http://127.0.0.1:0", "http://127.0.0.1:99999"])
def test_invalid_endpoint_port_is_refused_at_config_load(url: str) -> None:
    with pytest.raises(ConfigError, match=r"endpoints\[0\]\.url"):
        parse_agents(doc_with(url))


@pytest.mark.parametrize("url", ["http://[::1:11434", "http://[::1]]:11434"])
def test_malformed_bracketed_url_is_refused_at_config_load(url: str) -> None:
    with pytest.raises(ConfigError, match=r"endpoints\[0\]\.url"):
        parse_agents(doc_with(url))


@pytest.mark.parametrize("host", UNCONDITIONALLY_BLOCKED_LITERALS)
def test_unconditional_denylist_applies_to_both_local_and_general_policies(host: str) -> None:
    assert netguard.literal_blocked(host, local_only=True)
    assert netguard.literal_blocked(host, local_only=False)
    assert netguard.literal_blocked(host)


@pytest.mark.parametrize("host", NON_LOCAL_PUBLIC_LITERALS)
def test_public_addresses_are_blocked_for_local_policy_and_allowed_for_general_policy(host: str) -> None:
    assert netguard.literal_blocked(host, local_only=True)
    assert not netguard.literal_blocked(host, local_only=False)
    assert not netguard.literal_blocked(host)
    ip = netguard.literal(host)
    assert ip is not None
    assert netguard.blocked(ip, local_only=True)
    assert not netguard.blocked(ip, local_only=False)
    assert not netguard.blocked(ip)


def ep(url: str) -> Endpoint:
    return parse_agents(doc_with(url)).agent("ollama").endpoints[0]


def fake_resolver(table: dict[str, list[str]], calls: list[str] | None = None) -> Any:
    def resolve(host: str, port: Any, *args: Any, **kwargs: Any) -> list[Any]:
        if calls is not None:
            calls.append(host)
        out = []
        for address in table[host]:
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            out.append((family, socket.SOCK_STREAM, 6, "", (address, port or 0)))
        return out

    return resolve


def test_a_name_that_resolves_to_metadata_is_refused_at_connect(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(netguard, "resolver", fake_resolver({"denied.example": ["169.254.169.254"]}))
    result = probe(ep("http://denied.example:11434"))
    assert not result.reachable and result.error == "BlockedDestinationError"
    with pytest.raises(EndpointUnreachableError, match="destination"):
        generate(ep("http://denied.example:11434"), A_MODELS[0], "x", think=False, num_ctx=8192, timeout=2)


@pytest.mark.parametrize(
    "answers",
    [
        ["8.8.8.8"],
        ["2606:4700:4700::1111"],
        ["10.0.0.5", "8.8.8.8"],
        ["100.64.1.5", "100.100.100.200"],
        ["10.0.0.5", "fe80::1"],
        ["10.0.0.5", "2002:0a00:0001::1"],
        ["10.0.0.5", "64:ff9b::10.0.0.1"],
        ["10.0.0.5", "64:ff9b:1::10.0.0.1"],
        ["10.0.0.5", "2001:0000:4136:e378:8000:63bf:3fff:fdd2"],
        ["::ffff:169.254.169.254"],
        ["::ffff:127.0.0.1"],
        ["255.255.255.255"],
    ],
)
def test_local_dns_resolution_refuses_public_mixed_and_transition_answers(
    monkeypatch: pytest.MonkeyPatch, answers: list[str]
) -> None:
    monkeypatch.setattr(netguard, "resolver", fake_resolver({"mixed.example": answers}))
    assert probe(ep("http://mixed.example:11434")).error == "BlockedDestinationError"
    with pytest.raises(EndpointUnreachableError, match="destination"):
        generate(ep("http://mixed.example:11434"), A_MODELS[0], "x", think=False, num_ctx=8192, timeout=2)


def test_local_dns_resolution_accepts_private_cgnat_and_ula_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        netguard, "resolver", fake_resolver({"overlay.lan": ["10.0.0.5", "100.64.1.5", "fd12:3456::1"]})
    )
    found = netguard.validated_addresses("overlay.lan", 11434, local_only=True, timeout=2.0)
    assert found == ["10.0.0.5", "100.64.1.5", "fd12:3456::1"]


def test_general_dns_resolution_allows_public_answers_and_refuses_denylist(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(netguard, "resolver", fake_resolver({"api.example": ["203.0.113.1"]}))
    assert netguard.validated_addresses("api.example", 443, local_only=False, timeout=2.0) == ["203.0.113.1"]
    monkeypatch.setattr(netguard, "resolver", fake_resolver({"api.example": ["203.0.113.1", "64:ff9b:1::10.0.0.1"]}))
    with pytest.raises(netguard.BlockedDestinationError):
        netguard.validated_addresses("api.example", 443, local_only=False, timeout=2.0)


def test_local_pin_reuses_validated_addresses_in_order(monkeypatch: pytest.MonkeyPatch) -> None:
    host, port = ALLOWED_LITERALS[-1], 11434
    addresses = ALLOWED_LITERALS[:2]
    deadline = time.monotonic() + 5
    validate = Mock(return_value=addresses)
    connected = Mock(spec=socket.socket)
    connect = Mock(side_effect=[ConnectionRefusedError(), connected])
    monkeypatch.setattr(netguard, "validated_addresses", validate)
    monkeypatch.setattr(socket, "create_connection", connect)

    with netguard.pin_local(host, port, deadline=deadline) as pinned:
        assert pinned == tuple(addresses)
        assert netguard.connect_pinned((host, port), local_only=True) is connected
    validate.assert_called_once_with(host, port, local_only=True, deadline=deadline)
    assert connect.call_args_list == [call((ip, port), None, None) for ip in addresses]
    assert netguard._LOCAL_PIN.get() is None


@pytest.mark.parametrize("destination", [(ALLOWED_LITERALS[0], 11434), (ALLOWED_LITERALS[1], 11435)])
def test_local_pin_rejects_changed_destination_and_resets_on_error(
    monkeypatch: pytest.MonkeyPatch, destination: tuple[str, int]
) -> None:
    host = ALLOWED_LITERALS[1]
    connect = Mock()
    monkeypatch.setattr(socket, "create_connection", connect)

    with (
        pytest.raises(netguard.BlockedDestinationError, match="differs from the pinned local endpoint"),
        netguard.pin_local(host, 11434, deadline=time.monotonic() + 5),
    ):
        netguard.connect_pinned(destination, local_only=True)
    connect.assert_not_called()
    assert netguard._LOCAL_PIN.get() is None


def test_the_connection_goes_to_the_validated_address_with_the_original_host_header(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []
    with FakeOllama(installed=A_MODELS, loaded=A_MODELS).serve() as server:
        port = server.url.rsplit(":", 1)[1]
        monkeypatch.setattr(netguard, "resolver", fake_resolver({"ollama.lan": ["127.0.0.1"]}, calls))
        result = probe(ep(f"http://ollama.lan:{port}"))
        assert result.reachable and {h for h in server.hosts} == {f"ollama.lan:{port}"}
        assert calls == ["ollama.lan", "ollama.lan"], "one resolution per request, no more"


def test_dns_rebinding_between_check_and_connect_cannot_happen(monkeypatch: pytest.MonkeyPatch) -> None:
    """The first answer is safe, every later one is disallowed: the connection still goes to the first answer."""
    answers = iter([["127.0.0.1"], ["169.254.169.254"], ["8.8.8.8"]])

    def rebinding(host: str, port: Any, *args: Any, **kwargs: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port or 0)) for a in next(answers)]

    with FakeOllama(installed=A_MODELS, loaded=A_MODELS).serve() as server:
        port = server.url.rsplit(":", 1)[1]
        monkeypatch.setattr(netguard, "resolver", rebinding)
        generate(ep(f"http://flip.example:{port}"), A_MODELS[0], "x", think=False, num_ctx=8192, timeout=5)
        assert len(server.generates) == 1


def test_every_disallowed_literal_is_refused_at_connect_even_if_config_was_bypassed() -> None:
    for host in (
        "169.254.169.254",
        "2852039166",
        "0xa9fea9fe",
        "[::ffff:169.254.169.254]",
        "8.8.8.8",
        "134744072",
        "0x08080808",
        "100.100.100.200",
        "[2606:4700:4700::1111]",
        "[64:ff9b:1::10.0.0.1]",
    ):
        bypass = Endpoint("x", f"http://{host}:11434", ("general",), ("m",), 4096, False)
        assert probe(bypass).error == "BlockedDestinationError", host


def test_activity_endpoint_filter_refuses_public_llm_local_url() -> None:
    assert activity._endpoint_urls({"LLM_LOCAL_URL": "http://8.8.8.8:11434"}, "") == []
    assert activity._endpoint_urls({"LLM_LOCAL_URL": "http://100.100.100.200:11434"}, "") == []
    assert activity._endpoint_urls({"LLM_LOCAL_URL": "http://100.64.1.5:11434"}, "") == ["http://100.64.1.5:11434"]


def test_is_local_allowed_enforces_exact_allowlist_and_denylist_precedence() -> None:
    assert netguard.is_local_allowed(ipaddress.ip_address("100.64.0.1"))
    assert not netguard.is_local_allowed(ipaddress.ip_address("100.100.100.200"))
    assert netguard.is_local_allowed(ipaddress.ip_address("fd12:3456::1"))
    assert not netguard.is_local_allowed(ipaddress.ip_address("fd00:ec2::254"))
    assert not netguard.is_local_allowed(ipaddress.ip_address("8.8.8.8"))


def test_stalling_dns_resolution_is_bounded_by_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    release = threading.Event()
    finished = threading.Event()

    def slow_resolve(host: str, port: Any, *args: Any, **kwargs: Any) -> list[Any]:
        try:
            release.wait(5.0)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port or 0))]
        finally:
            finished.set()

    monkeypatch.setattr(netguard, "resolver", slow_resolve)
    started = time.monotonic()
    try:
        with pytest.raises(TimeoutError, match="resolve deadline"):
            netguard.validated_addresses("slow.lan", 11434, local_only=True, timeout=0.15)
        elapsed = time.monotonic() - started
        assert elapsed < 1.0, f"DNS resolution stalled for {elapsed:.2f}s past 0.15s timeout"
    finally:
        release.set()
        finished.wait(2.0)


def test_resolver_errors_and_invalid_deadlines_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    def failing(host: str, port: Any, *args: Any, **kwargs: Any) -> list[Any]:
        raise socket.gaierror(socket.EAI_NONAME, "name not known")

    monkeypatch.setattr(netguard, "resolver", failing)
    with pytest.raises(socket.gaierror):
        netguard.validated_addresses("missing.lan", 11434, local_only=True, timeout=1.0)
    for bad in (0.0, -1.0, float("nan"), float("inf")):
        with pytest.raises(TimeoutError):
            netguard.validated_addresses("missing.lan", 11434, local_only=True, timeout=bad)
        with pytest.raises(TimeoutError):
            netguard.connect_pinned(("127.0.0.1", 11434), timeout=bad, local_only=True)


_OFFLINE_STUB_HELPER = """\
import json, socket, sys, time
raw = sys.stdin.buffer.read().decode("utf-8")
port_text, sep, host = raw.partition("\\n")
if not sep:
    raise SystemExit(2)
port = int(port_text)
if host == "slow.lan":
    time.sleep(60)
elif host == "fast.lan":
    out = {"entries": [[int(socket.AF_INET), int(socket.SOCK_STREAM), 6, "", ["127.0.0.1", port]]]}
elif host == "missing.lan":
    out = {"gaierror": [int(socket.EAI_NONAME), "name not known"]}
elif host == "huge.lan":
    sys.stdout.write("x" * (300 * 1024))
    sys.exit(0)
elif host == "crash.lan":
    sys.exit(2)
else:
    out = {"entries": []}
sys.stdout.write(json.dumps(out))
"""


def test_repeated_stalled_subprocess_lookups_reap_workers_and_never_exhaust_slots(
    monkeypatch: pytest.MonkeyPatch, no_fd_leak: None
) -> None:
    """More than 16 timed-out lookups must reap every worker so later lookups still succeed."""
    monkeypatch.setattr(netguard, "resolver", None)
    monkeypatch.setattr(socket, "getaddrinfo", netguard._SYSTEM_GETADDRINFO)
    monkeypatch.setattr(netguard, "_RESOLVER_HELPER", _OFFLINE_STUB_HELPER)

    for _ in range(netguard._RESOLVE_MAX_SLOTS + 4):
        with pytest.raises(TimeoutError, match="resolve deadline"):
            netguard.validated_addresses("slow.lan", 11434, local_only=True, timeout=0.05)

    assert netguard.validated_addresses("fast.lan", 11434, local_only=True, timeout=5.0) == ["127.0.0.1"]


def test_subprocess_resolver_enforces_concurrency_cap_and_recovers_after_timeout(
    monkeypatch: pytest.MonkeyPatch, no_fd_leak: None
) -> None:
    class TrackingSemaphore:
        def __init__(self, limit: int) -> None:
            self._sem = threading.BoundedSemaphore(limit)
            self._lock = threading.Lock()
            self._held = 0
            self.limit = limit
            self.full = threading.Event()

        def acquire(self, blocking: bool = True) -> bool:
            ok = self._sem.acquire(blocking=blocking)
            if ok:
                with self._lock:
                    self._held += 1
                    if self._held == self.limit:
                        self.full.set()
            return ok

        def release(self) -> None:
            with self._lock:
                self._held -= 1
            self._sem.release()

    slots = TrackingSemaphore(2)
    monkeypatch.setattr(netguard, "resolver", None)
    monkeypatch.setattr(socket, "getaddrinfo", netguard._SYSTEM_GETADDRINFO)
    monkeypatch.setattr(netguard, "_RESOLVER_HELPER", _OFFLINE_STUB_HELPER)
    monkeypatch.setattr(netguard, "_RESOLVE_SLOTS", slots)

    outcomes: list[BaseException] = []

    def run_slow() -> None:
        try:
            netguard.validated_addresses("slow.lan", 11434, local_only=True, timeout=0.35)
        except BaseException as exc:
            outcomes.append(exc)

    threads = [threading.Thread(target=run_slow) for _ in range(2)]
    for t in threads:
        t.start()

    assert slots.full.wait(timeout=2.0), "expected both resolver slots to be acquired"
    with pytest.raises(TimeoutError, match="too many pending name resolutions"):
        netguard.validated_addresses("fast.lan", 11434, local_only=True, timeout=0.1)

    for t in threads:
        t.join(timeout=5.0)
        assert not t.is_alive()

    assert len(outcomes) == 2 and all(isinstance(exc, TimeoutError) for exc in outcomes)
    assert netguard.validated_addresses("fast.lan", 11434, local_only=True, timeout=5.0) == ["127.0.0.1"]


def test_subprocess_resolver_cancels_on_expired_and_relays_errors_fail_closed(
    monkeypatch: pytest.MonkeyPatch, no_fd_leak: None
) -> None:
    monkeypatch.setattr(netguard, "resolver", None)
    monkeypatch.setattr(socket, "getaddrinfo", netguard._SYSTEM_GETADDRINFO)
    monkeypatch.setattr(netguard, "_RESOLVER_HELPER", _OFFLINE_STUB_HELPER)

    flag = {"stop": False}

    def trip() -> None:
        time.sleep(0.08)
        flag["stop"] = True

    timer = threading.Thread(target=trip)
    timer.start()
    started = time.monotonic()
    with pytest.raises(TimeoutError, match="resolve deadline"):
        netguard.validated_addresses("slow.lan", 11434, local_only=True, timeout=5.0, expired=lambda: flag["stop"])
    timer.join(timeout=2.0)
    assert time.monotonic() - started < 2.0

    with pytest.raises(socket.gaierror, match="name not known"):
        netguard.validated_addresses("missing.lan", 11434, local_only=True, timeout=5.0)
    with pytest.raises(OSError, match="exceeded limit"):
        netguard.validated_addresses("huge.lan", 11434, local_only=True, timeout=5.0)
    with pytest.raises(OSError, match="helper failed"):
        netguard.validated_addresses("crash.lan", 11434, local_only=True, timeout=5.0)


def test_real_subprocess_helper_resolves_loopback_and_rejects_invalid_hosts(no_fd_leak: None) -> None:
    entries = netguard._resolve_subprocess(
        "127.0.0.1",
        11434,
        wall_budget=5.0,
        deadline=None,
        clock=time.monotonic,
        expired=None,
    )
    assert entries and entries[0][4][0] == "127.0.0.1"
    with pytest.raises(ValueError, match="null"):
        netguard._resolve_subprocess(
            "bad\x00host",
            11434,
            wall_budget=5.0,
            deadline=None,
            clock=time.monotonic,
            expired=None,
        )
    with pytest.raises(socket.gaierror, match="too long"):
        netguard._resolve_subprocess(
            "a" * (netguard._MAX_RESOLVE_HOST_BYTES + 1),
            11434,
            wall_budget=5.0,
            deadline=None,
            clock=time.monotonic,
            expired=None,
        )


def test_subprocess_resolver_rejects_invalid_and_oversized_inputs_before_spawning(
    monkeypatch: pytest.MonkeyPatch, no_fd_leak: None
) -> None:
    import subprocess

    spawned = False

    def fail_popen(*args: Any, **kwargs: Any) -> Any:
        nonlocal spawned
        spawned = True
        raise AssertionError("subprocess must not spawn for invalid inputs")

    monkeypatch.setattr(subprocess, "Popen", fail_popen)
    bad_ports: list[Any] = [-1, 65536, True, "8" * 100_000]
    for bad_port in bad_ports:
        with pytest.raises(socket.gaierror, match="invalid port"):
            netguard._resolve_subprocess(
                "fast.lan",
                bad_port,
                wall_budget=1.0,
                deadline=None,
                clock=time.monotonic,
                expired=None,
            )
    bad_host: Any = 12345
    with pytest.raises(TypeError, match="host must be a string"):
        netguard._resolve_subprocess(
            bad_host,
            11434,
            wall_budget=1.0,
            deadline=None,
            clock=time.monotonic,
            expired=None,
        )
    # Encoded request payload exceeding _MAX_RESOLVE_REQUEST_BYTES fails closed before spawning.
    monkeypatch.setattr(netguard, "_MAX_RESOLVE_REQUEST_BYTES", 12)
    with pytest.raises(socket.gaierror, match="too long"):
        netguard._resolve_subprocess(
            "longer-than-limit.lan",
            11434,
            wall_budget=1.0,
            deadline=None,
            clock=time.monotonic,
            expired=None,
        )
    assert not spawned


def test_decode_resolver_output_rejects_duplicate_keys_and_nonfinite_numbers() -> None:
    with pytest.raises(OSError, match="invalid name resolution response"):
        netguard._decode_resolver_output(b'{"entries": [], "entries": []}')
    with pytest.raises(OSError, match="invalid name resolution response"):
        netguard._decode_resolver_output(b'{"entries": [[2, 1, 6, "", ["127.0.0.1", NaN]]]}')


def test_subprocess_resolver_enforces_deadline_when_helper_stalls_before_reading_stdin(
    monkeypatch: pytest.MonkeyPatch, no_fd_leak: None
) -> None:
    monkeypatch.setattr(netguard, "resolver", None)
    monkeypatch.setattr(socket, "getaddrinfo", netguard._SYSTEM_GETADDRINFO)
    monkeypatch.setattr(netguard, "_RESOLVER_HELPER", "import time; time.sleep(60)")
    started = time.monotonic()
    with pytest.raises(TimeoutError, match="resolve deadline"):
        netguard.validated_addresses("slow-stdin.lan", 11434, local_only=True, timeout=0.08)
    assert time.monotonic() - started < 1.5


def test_subprocess_resolver_does_not_depend_on_pipe_selectors(
    monkeypatch: pytest.MonkeyPatch, no_fd_leak: None
) -> None:
    """Subprocess stdout reading must stay cross-platform (never register pipes on selectors)."""
    import selectors

    def fail_selector(*args: Any, **kwargs: Any) -> Any:
        raise OSError("pipe selectors unsupported")

    monkeypatch.setattr(selectors, "DefaultSelector", fail_selector)
    monkeypatch.setattr(netguard, "resolver", None)
    monkeypatch.setattr(socket, "getaddrinfo", netguard._SYSTEM_GETADDRINFO)
    monkeypatch.setattr(netguard, "_RESOLVER_HELPER", _OFFLINE_STUB_HELPER)
    assert netguard.validated_addresses("fast.lan", 11434, local_only=True, timeout=5.0) == ["127.0.0.1"]
