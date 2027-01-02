# SPDX-License-Identifier: Apache-2.0
"""Offline OpenRouter transport checks using synthetic credentials and DNS answers."""

import os
import socket
import ssl
import subprocess
from unittest.mock import MagicMock, patch

import pytest

from safo import netguard, trust
from safo import openrouter_transport as transport
from test_egress_broker import mapped_system_owners as mapped_system_owners

NAMES = ("testing", "dev", "OPENROUTER_API_KEY")
KEY = "test-only-openrouter-credential"


@pytest.mark.parametrize("path", ["/credits?x", "https://example.invalid/key", "/key/../credits", "/chat/completions"])
def test_fixed_routes(path: str) -> None:
    with patch.object(transport, "_PublicPinnedHTTPSConnection") as factory, pytest.raises(ValueError):
        transport.get(path, KEY)
    factory.assert_not_called()


@pytest.mark.parametrize("path", ["/credits", "/key"])
def test_balance_route(path: str) -> None:
    with patch.object(transport, "_PublicPinnedHTTPSConnection") as factory:
        conn = factory.return_value
        reply = conn.getresponse.return_value.__enter__.return_value
        reply.status, reply.length, reply.read.return_value = 307, None, b"{}"
        assert transport.get(path, KEY) == (307, b"{}")
        assert factory.call_args.args == ("openrouter.ai", 443)
        conn.request.assert_called_once_with("GET", "/api/v1" + path, None, {"Authorization": "Bearer " + KEY})
        reply.read.assert_called_once_with(65_537)
        reply.length = 65_537
        with pytest.raises(OSError):
            transport.get(path, KEY)
        reply.read.assert_called_once()


@pytest.mark.parametrize("names", [("--flag", "dev", "KEY"), ("proj", "bad config", "KEY"), ("proj", "dev", "--flag")])
def test_reject_bad_doppler_names(names: tuple[str, str, str]) -> None:
    with patch.object(subprocess, "Popen") as spawn, pytest.raises(ValueError):
        transport.get_key(*names)
    spawn.assert_not_called()


def test_pin_all_answers_before_connect() -> None:
    def answer(ip: str) -> tuple[int, int, int, str, tuple[str, int]]:
        return socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)

    with patch.object(netguard, "resolver") as resolve, patch.object(socket, "create_connection") as dial:
        resolve.return_value = [answer("8.8.8.8"), answer("10.0.0.1")]
        with pytest.raises(OSError, match=r"^OpenRouter request failed$"):
            transport.post(b"{}", KEY)
        dial.assert_not_called()
        resolve.return_value = [answer("8.8.8.8")]
        dial.side_effect = OSError(KEY)
        with pytest.raises(OSError, match=r"^OpenRouter request failed$"):
            transport.post(b"{}", KEY)
        assert resolve.call_count == 2
        assert dial.call_args.args[0] == ("8.8.8.8", 443)


@pytest.mark.parametrize("status", [200, 302, 429, 503])
def test_one_direct_post(status: int, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "https://proxy.invalid")
    with patch.object(transport, "_PublicPinnedHTTPSConnection") as factory:
        conn = factory.return_value
        reply = conn.getresponse.return_value.__enter__.return_value
        reply.status = status
        body = b"{}"
        reply.length = len(body)
        reply.read.return_value = body
        assert transport.post(b"payload", KEY) == (status, body)
        assert factory.call_args.args == ("openrouter.ai", 443)
        context = factory.call_args.kwargs["context"]
        assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
        assert context.minimum_version == ssl.TLSVersion.TLSv1_2
        conn.bind_deadline.assert_called_once()
        conn.request.assert_called_once_with(
            "POST",
            "/api/v1/chat/completions",
            b"payload",
            {"Authorization": "Bearer " + KEY, "Content-Type": "application/json"},
        )
        reply.read.assert_called_once_with(4 * 1024 * 1024 + 1)
        conn.close.assert_called_once()


def test_oversized_declaration_rejected_before_read() -> None:
    with patch.object(transport, "_PublicPinnedHTTPSConnection") as factory:
        reply = factory.return_value.getresponse.return_value.__enter__.return_value
        reply.length = transport.MAX_RESPONSE + 1
        with pytest.raises(OSError, match=r"^OpenRouter request failed$"):
            transport.post(b"{}", KEY)
        reply.read.assert_not_called()


@pytest.mark.parametrize("length", [None, 2])
def test_oversize_or_truncated(length: int | None) -> None:
    with patch.object(transport, "_PublicPinnedHTTPSConnection") as factory:
        conn = factory.return_value
        reply = conn.getresponse.return_value.__enter__.return_value
        reply.read.return_value = b"x" * (transport.MAX_RESPONSE + 1 if length is None else 1)
        reply.length = length
        with pytest.raises(OSError, match=r"^OpenRouter request failed$"):
            transport.post(b"{}", KEY)
        conn.close.assert_called_once()


@pytest.mark.parametrize(
    "raw,code",
    [
        (KEY.encode() + b"\n", 0),
        (KEY.encode(), 1),
        (b"x" * 514, 0),
        (b"\xff", 0),
        (KEY.encode() + b"\r\nInjected: line", 0),
    ],
)
def test_doppler_configured_secret(raw: bytes, code: int, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", "ambient")
    monkeypatch.setenv("DOPPLER_API_HOST", "https://example.invalid")
    read_fd, write_fd = os.pipe()
    with os.fdopen(write_fd, "wb") as out:
        out.write(raw)
    with (
        os.fdopen(read_fd, "rb") as pipe,
        patch.object(trust, "trusted_executable", return_value="/usr/bin/doppler"),
        patch.object(subprocess, "Popen") as spawn,
    ):
        proc = MagicMock(stdout=pipe)
        proc.wait.return_value = code
        spawn.return_value = proc
        if raw == KEY.encode() + b"\n":
            assert transport.get_key(*NAMES) == KEY
        else:
            with pytest.raises(OSError, match=r"^OpenRouter key unavailable$"):
                transport.get_key(*NAMES)
        assert spawn.call_args.args[0] == [
            "/usr/bin/doppler",
            "secrets",
            "get",
            "OPENROUTER_API_KEY",
            "--plain",
            "--project",
            "testing",
            "--config",
            "dev",
        ]
        assert spawn.call_args.kwargs["env"].keys() <= {"HOME", "XDG_CONFIG_HOME", "DOPPLER_TOKEN", "PATH"}
        assert spawn.call_args.kwargs["stderr"] == subprocess.DEVNULL


def test_secret_timeout_reaps_process() -> None:
    with (
        patch.object(trust, "trusted_executable", return_value="/usr/bin/doppler"),
        patch.object(subprocess, "Popen") as spawn,
        patch.object(transport, "_read_key", side_effect=TimeoutError(KEY)),
    ):
        proc = spawn.return_value
        proc.poll.return_value = None
        with pytest.raises(OSError, match=r"^OpenRouter key unavailable$"):
            transport.get_key(*NAMES)
        proc.kill.assert_called_once()
        proc.wait.assert_called_once_with(timeout=2)


def test_elapsed_deadline_rejects_body() -> None:
    with (
        patch.object(transport, "_PublicPinnedHTTPSConnection") as factory,
        patch.object(transport, "_remaining", side_effect=[60, 59, TimeoutError(KEY)]),
    ):
        reply = factory.return_value.getresponse.return_value.__enter__.return_value
        reply.length = None
        reply.read.return_value = b"{}"
        with pytest.raises(OSError, match=r"^OpenRouter request failed$"):
            transport.post(b"{}", KEY)
        reply.read.assert_called_once()
        factory.return_value.close.assert_called_once()


def test_tls_ignores_ambient_ssl_cert_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SSL_CERT_FILE", "/nonexistent/rogue-ca.pem")
    monkeypatch.setenv("SSL_CERT_DIR", "/nonexistent/rogue-ca-dir")
    with (
        patch.object(
            ssl.SSLContext, "load_default_certs", side_effect=AssertionError("must not call load_default_certs")
        ),
        patch.object(transport, "_PublicPinnedHTTPSConnection") as factory,
    ):
        conn = factory.return_value
        reply = conn.getresponse.return_value.__enter__.return_value
        reply.status = 200
        body = b"{}"
        reply.length = len(body)
        reply.read.return_value = body
        assert transport.post(b"payload", KEY) == (200, body)
        context = factory.call_args.kwargs["context"]
        assert context.check_hostname is True
        assert context.verify_mode == ssl.CERT_REQUIRED
        assert context.minimum_version == ssl.TLSVersion.TLSv1_2
        assert context.cert_store_stats()["x509_ca"] > 0
