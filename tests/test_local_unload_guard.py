# SPDX-License-Identifier: Apache-2.0
"""CLI unload protection compares the same addresses the connection will use."""

from __future__ import annotations

import socket
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

from agentsdata import A_MODELS, agents_dict
from localcli import cli
from safo import netguard, ollama
from safo.agentsfile import parse_agents
from safo.modes import local


def configure(monkeypatch: pytest.MonkeyPatch, target: str, protected: str) -> Mock:
    data = agents_dict(protected, protected)
    data["agents"]["ollama"]["endpoints"].append(
        dict(id="swap", url=target, backend="llama-swap", roles=["general"], models=A_MODELS, num_ctx_max=8192)
    )
    doc = parse_agents(data)
    monkeypatch.setattr(local, "load_agents_for", lambda *_: doc)
    unload = Mock()
    monkeypatch.setattr(ollama, "unload", unload)
    return unload


@pytest.mark.parametrize(
    ("target", "protected"),
    [
        ("http://127.0.0.1:9/path", "http://127.0.0.1:9"),
        ("http://localhost", "http://127.0.0.1:80"),
        ("https://[::1]", "http://127.0.0.1:443"),
        ("http://127.1:9", "http://[::1]:9/base"),
        ("http://first.invalid", "http://second.invalid"),
    ],
)
def test_refuse_aliases(monkeypatch: pytest.MonkeyPatch, _private_home: Path, target: str, protected: str) -> None:
    unload = configure(monkeypatch, target, protected)

    def resolve(host: str, port: int, **kwargs: Any) -> list[Any]:
        ips = {
            "localhost": ["127.0.0.1"],
            "first.invalid": ["192.0.2.1", "192.0.2.3"],
            "second.invalid": ["192.0.2.2", "192.0.2.3"],
        }
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (ip, port)) for ip in ips[host]]

    monkeypatch.setattr(netguard, "is_local_allowed", lambda ip: ip.is_loopback or str(ip).startswith("192.0.2."))
    monkeypatch.setattr(netguard, "resolver", resolve)
    code, _, err = cli("local", "unload", "--endpoint", "swap", home=_private_home)
    assert code == 2 and "shared or protected" in err
    unload.assert_not_called()


def test_unresolved_protected_name_stops_unload(monkeypatch: pytest.MonkeyPatch, _private_home: Path) -> None:
    unload = configure(monkeypatch, "http://127.0.0.1", "http://other.invalid")
    monkeypatch.setattr(netguard, "resolver", Mock(side_effect=TimeoutError))
    code, _, err = cli("local", "unload", "--endpoint", "swap", home=_private_home)
    assert code == 2 and "cannot verify" in err
    unload.assert_not_called()


def test_connection_uses_checked_addresses_only_during_unload(
    monkeypatch: pytest.MonkeyPatch, _private_home: Path
) -> None:
    unload = configure(monkeypatch, "http://target.invalid", "http://127.0.0.1")
    lookup = Mock(
        side_effect=[[(socket.AF_INET, socket.SOCK_STREAM, 0, "", (ip, 80))] for ip in ("192.0.2.1", "127.0.0.1")]
    )
    monkeypatch.setattr(netguard, "is_local_allowed", lambda ip: ip.is_loopback or str(ip).startswith("192.0.2."))
    monkeypatch.setattr(netguard, "resolver", lookup)
    connect = Mock()
    monkeypatch.setattr(socket, "create_connection", connect)

    def attempt(*args: Any, **kwargs: Any) -> None:
        netguard.connect_pinned(("target.invalid", 80), timeout=1, local_only=True)

    unload.side_effect = attempt
    assert cli("local", "unload", "--endpoint", "swap", home=_private_home)[0] == 0
    connect.assert_called_once_with(("192.0.2.1", 80), 1, None)
    attempt()
    connect.assert_called_with(("127.0.0.1", 80), 1, None)


@pytest.mark.parametrize("timeout", ["0", "-1", "nan", "inf", "3600.001"])
@pytest.mark.parametrize("action", ["run", "unload"])
def test_refuse_invalid_timeout(action: str, timeout: str, _private_home: Path) -> None:
    extra = ["--shape", "x", "--prompt-file", "x"] if action == "run" else ["--endpoint", "swap"]
    code, _, err = cli("local", action, *extra, "--timeout", timeout, home=_private_home)
    assert code == 2 and "--timeout must be positive" in err


def test_preflight_spends_request_budget(monkeypatch: pytest.MonkeyPatch, _private_home: Path) -> None:
    unload = configure(monkeypatch, "http://127.0.0.1:9", "http://127.0.0.1:10")
    monkeypatch.setattr(local, "time", Mock(monotonic=Mock(side_effect=[100.0, 103.0])))
    assert cli("local", "unload", "--endpoint", "swap", "--timeout", "10", home=_private_home)[0] == 0
    assert unload.call_args.kwargs["timeout"] == 7
