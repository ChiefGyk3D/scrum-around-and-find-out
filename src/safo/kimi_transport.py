# SPDX-License-Identifier: Apache-2.0
"""Single-attempt Kimi transport. The caller validates its allowlist before reading the key."""

from __future__ import annotations

import contextlib
import os
import re
import selectors
import socket
import ssl
import subprocess
import time
from threading import Timer

from safo import trust
from safo.tools_registry import _PublicPinnedHTTPSConnection

DEFAULT_BASE = "https://api.moonshot.ai/v1"
MAX_RESPONSE = 4 * 1024 * 1024
MAX_BALANCE_RESPONSE = 65536
_TIMEOUT = 60.0
_MAX_KEY = 512
_KEY = re.compile(r"[!-~]{16,512}")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_BASE = re.compile(rf"https://((?:{_LABEL}\.)+[a-z]{{2,63}})/v1")


def _host(base: str) -> str:
    # Canonical DNS name, implicit port 443 and fixed API path only.
    match = _BASE.fullmatch(base) if isinstance(base, str) and len(base) <= 264 else None
    if not match:
        raise ValueError("Invalid Kimi base URL")
    return match[1]


def validate_base(base: str, allowed: tuple[str, ...]) -> None:
    _host(base)
    if not isinstance(allowed, tuple) or base not in allowed:
        raise ValueError("Kimi base URL not approved")


def _remaining(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError
    return left


def _read_key(proc: subprocess.Popen[bytes], deadline: float) -> str:
    raw = bytearray()
    if proc.stdout is None:
        raise OSError
    with proc.stdout as pipe, selectors.DefaultSelector() as selector:
        selector.register(pipe, selectors.EVENT_READ)
        while selector.select(_remaining(deadline)):
            chunk = os.read(pipe.fileno(), _MAX_KEY + 2 - len(raw))
            if not chunk:
                break
            raw.extend(chunk)
            if len(raw) > _MAX_KEY + 1:
                raise OSError
        else:
            raise TimeoutError
    key = raw.decode("ascii").removesuffix("\n")
    if proc.wait(timeout=_remaining(deadline)) != 0 or not _KEY.fullmatch(key):
        raise OSError
    return key


def get_key(project: str) -> str:
    """Read only the dev key. Ignore ambient API keys, endpoint overrides and proxy settings."""
    exe = trust.trusted_executable("doppler")
    if not exe or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", project):
        raise OSError("Kimi key unavailable")
    env = {k: os.environ[k] for k in ("HOME", "XDG_CONFIG_HOME", "DOPPLER_TOKEN") if k in os.environ}
    env["PATH"] = os.pathsep.join(trust.SYSTEM_EXECUTABLE_DIRS)
    deadline = time.monotonic() + 20.0
    try:
        proc = subprocess.Popen(  # noqa: S603 - trusted system executable and fixed dev secret
            [exe, "secrets", "get", "KIMI_API_KEY", "--plain", "--project", project, "--config", "dev"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
        )
        try:
            return _read_key(proc, deadline)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise OSError("Kimi key unavailable") from None


def _request(
    base: str,
    method: str,
    path: str,
    key: str,
    *,
    body: bytes | None = None,
    content_type: str | None = None,
    max_response: int = MAX_RESPONSE,
) -> tuple[int, bytes]:
    """Send one direct pinned HTTPS request to a previously approved base. Never follow redirects."""
    try:
        host = _host(base)
        if not _KEY.fullmatch(key):
            raise ValueError
        deadline = time.monotonic() + _TIMEOUT
        # SSLContext avoids importing SSLKEYLOGFILE from the calling environment.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_default_certs()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        conn = _PublicPinnedHTTPSConnection(host, 443, timeout=_remaining(deadline), context=context)
        with contextlib.closing(conn):
            conn.bind_deadline(deadline)
            conn.connect()
            sock = conn.sock
            if sock is None:
                raise OSError

            def interrupt() -> None:
                # A socket timeout alone permits trickled headers and chunk framing.
                with contextlib.suppress(OSError):
                    sock.shutdown(socket.SHUT_RDWR)

            timer = Timer(_remaining(deadline), interrupt)
            timer.start()
            try:
                headers = {"Authorization": "Bearer " + key}
                if content_type is not None:
                    headers["Content-Type"] = content_type
                conn.request(method, path, body, headers)
                with conn.getresponse() as response:
                    # HTTPResponse decrements length as it reads the body.
                    declared = response.length
                    if declared is not None and declared > max_response:
                        raise OSError
                    data = response.read(max_response + 1)
                    _remaining(deadline)
                    if len(data) > max_response or (declared is not None and len(data) < declared):
                        raise OSError
                    return response.status, data
            finally:
                timer.cancel()
    except Exception:
        # HTTP parser failures may contain untrusted server text.
        raise OSError("Kimi request failed") from None


def post(base: str, body: bytes, key: str) -> tuple[int, bytes]:
    """Send one direct POST to a previously approved base. Never follow redirects."""
    return _request(
        base,
        "POST",
        "/v1/chat/completions",
        key,
        body=body,
        content_type="application/json",
        max_response=MAX_RESPONSE,
    )


def get_balance(base: str, key: str) -> tuple[int, bytes]:
    """Fetch the Moonshot account balance with a strict 64 KiB response cap."""
    return _request(
        base,
        "GET",
        "/v1/users/me/balance",
        key,
        body=None,
        content_type=None,
        max_response=MAX_BALANCE_RESPONSE,
    )
