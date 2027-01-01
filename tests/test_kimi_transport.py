# SPDX-License-Identifier: Apache-2.0
"""Offline transport checks using synthetic credentials and DNS answers."""

import os
import socket
import ssl
import subprocess
from unittest.mock import MagicMock, patch

import pytest

from safo import kimi_transport as transport
from safo import netguard, trust

BASE = transport.DEFAULT_BASE
KEY = "test-only-credential"


@pytest.mark.parametrize(
    "base",
    [
        "http://api.moonshot.ai/v1",
        "https://user@api.moonshot.ai/v1",
        "https://127.0.0.1/v1",
        BASE + "?key=x",
        BASE + "#",
        BASE + "\n",
        "https://example.org:444/v1",
        "https://example.org/../v1",
    ],
)
def test_invalid_even_if_listed(base: str) -> None:
    with pytest.raises(ValueError):
        transport.validate_base(base, (base,))


def test_exact_allowlist() -> None:
    transport.validate_base(BASE, (BASE,))
    with pytest.raises(ValueError):
        transport.validate_base("https://api.moonshot.ai.example/v1", (BASE,))


def test_pin_all_answers_before_connect() -> None:
    def answer(ip: str) -> tuple[int, int, int, str, tuple[str, int]]:
        return socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)

    with patch.object(netguard, "resolver") as resolve, patch.object(socket, "create_connection") as dial:
        resolve.return_value = [answer("8.8.8.8"), answer("10.0.0.1")]
        with pytest.raises(OSError):
            transport.post(BASE, b"{}", KEY)
        dial.assert_not_called()
        resolve.return_value = [answer("8.8.8.8")]
        dial.side_effect = OSError(KEY)
        with pytest.raises(OSError, match=r"^Kimi request failed$"):
            transport.post(BASE, b"{}", KEY)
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
        assert transport.post(BASE, b"payload", KEY) == (status, body)
        assert factory.call_args.args == ("api.moonshot.ai", 443)
        context = factory.call_args.kwargs["context"]
        assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
        conn.bind_deadline.assert_called_once()
        conn.request.assert_called_once_with(
            "POST",
            "/v1/chat/completions",
            b"payload",
            {"Authorization": "Bearer " + KEY, "Content-Type": "application/json"},
        )
        reply.read.assert_called_once_with(4 * 1024 * 1024 + 1)
        conn.close.assert_called_once()


def test_oversized_declaration_rejected_before_read() -> None:
    with patch.object(transport, "_PublicPinnedHTTPSConnection") as factory:
        reply = factory.return_value.getresponse.return_value.__enter__.return_value
        reply.length = transport.MAX_RESPONSE + 1
        with pytest.raises(OSError):
            transport.post(BASE, b"{}", KEY)
        reply.read.assert_not_called()


@pytest.mark.parametrize("length", [None, 2])
def test_oversize_or_truncated(length: int | None) -> None:
    with patch.object(transport, "_PublicPinnedHTTPSConnection") as factory:
        conn = factory.return_value
        reply = conn.getresponse.return_value.__enter__.return_value
        reply.read.return_value = b"x" * (transport.MAX_RESPONSE + 1 if length is None else 1)
        reply.length = length
        with pytest.raises(OSError):
            transport.post(BASE, b"{}", KEY)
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
def test_doppler_only_dev(raw: bytes, code: int, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KIMI_API_KEY", "ambient")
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
            assert transport.get_key("ai-keys") == KEY
        else:
            with pytest.raises(OSError, match=r"^Kimi key unavailable$"):
                transport.get_key("ai-keys")
        assert spawn.call_args.args[0] == [
            "/usr/bin/doppler",
            "secrets",
            "get",
            "KIMI_API_KEY",
            "--plain",
            "--project",
            "ai-keys",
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
        with pytest.raises(OSError, match=r"^Kimi key unavailable$"):
            transport.get_key("ai-keys")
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
        with pytest.raises(OSError, match=r"^Kimi request failed$"):
            transport.post(BASE, b"{}", KEY)
        reply.read.assert_called_once()
        factory.return_value.close.assert_called_once()


@pytest.mark.parametrize("status", [200, 302, 401, 500])
def test_get_balance_direct_pinned_https(status: int, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "https://proxy.invalid")
    with patch.object(transport, "_PublicPinnedHTTPSConnection") as factory:
        conn = factory.return_value
        reply = conn.getresponse.return_value.__enter__.return_value
        reply.status = status
        body = b'{"code":0,"status":true,"data":{}}'
        reply.length = len(body)
        reply.read.return_value = body
        assert transport.get_balance(BASE, KEY) == (status, body)
        assert factory.call_args.args == ("api.moonshot.ai", 443)
        context = factory.call_args.kwargs["context"]
        assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
        conn.bind_deadline.assert_called_once()
        conn.request.assert_called_once_with(
            "GET",
            "/v1/users/me/balance",
            None,
            {"Authorization": "Bearer " + KEY},
        )
        reply.read.assert_called_once_with(transport.MAX_BALANCE_RESPONSE + 1)
        conn.close.assert_called_once()


def test_get_balance_rejects_oversized_response() -> None:
    with patch.object(transport, "_PublicPinnedHTTPSConnection") as factory:
        reply = factory.return_value.getresponse.return_value.__enter__.return_value
        reply.length = transport.MAX_BALANCE_RESPONSE + 1
        with pytest.raises(OSError, match=r"^Kimi request failed$"):
            transport.get_balance(BASE, KEY)
        reply.read.assert_not_called()

    with patch.object(transport, "_PublicPinnedHTTPSConnection") as factory:
        reply = factory.return_value.getresponse.return_value.__enter__.return_value
        reply.length = None
        reply.read.return_value = b"x" * (transport.MAX_BALANCE_RESPONSE + 1)
        with pytest.raises(OSError, match=r"^Kimi request failed$"):
            transport.get_balance(BASE, KEY)
        factory.return_value.close.assert_called_once()


def test_get_balance_pins_dns_and_hides_key() -> None:
    def answer(ip: str) -> tuple[int, int, int, str, tuple[str, int]]:
        return socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)

    with patch.object(netguard, "resolver") as resolve, patch.object(socket, "create_connection") as dial:
        resolve.return_value = [answer("8.8.8.8"), answer("10.0.0.1")]
        with pytest.raises(OSError, match=r"^Kimi request failed$"):
            transport.get_balance(BASE, KEY)
        dial.assert_not_called()
        resolve.return_value = [answer("8.8.8.8")]
        dial.side_effect = OSError(KEY)
        with pytest.raises(OSError, match=r"^Kimi request failed$"):
            transport.get_balance(BASE, KEY)
