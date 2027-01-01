# SPDX-License-Identifier: Apache-2.0
"""Fail-closed Unix-domain socket client for the #996 approval broker."""

from __future__ import annotations

import datetime as dt
import hashlib
import os
import pwd
import re
import secrets
import socket
import stat
import struct
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from safo import bounded
from safo.approvalbroker import canonical, transport
from safo.approvalbroker.leases import (
    LeaseError,
    Record,
    is_allowed_lease_scope,
    validate_record,
)

DEFAULT_SOCKET = "/run/safo-approval-broker.sock"
DEFAULT_PEER_USER = "safo-approval-broker"
DEFAULT_TIMEOUT_SECONDS = 5.0
MAX_TIMEOUT_SECONDS = 15.0
MAX_REPLY_BYTES = 4096
DEFAULT_TTL_SECONDS = 300
DEFAULT_OUTPUT_MAX_TOKENS = 4096
REPO_ADD_ROUTE = "repo-add"
REPO_ADD_MODEL = "repo-add"
REPO_ADD_CLIENT = "safo-repo-add"
PARTIAL_GATE_NOTICE = (
    "PARTIAL GATE: approval broker mediates only configured brokered routes; "
    "host subscription sessions remain out of scope."
)

_REPLY_CODE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}", re.ASCII)
_VALID_STATUSES = frozenset({"approved", "refused", "error"})


@dataclass(frozen=True)
class BrokerDecision:
    """Fixed-code decision from the approval broker; never holds prompt text or secrets."""

    approved: bool
    status: str
    code: str
    diagnostic: str = ""


def _utc_stamp(when: dt.datetime) -> str:
    return when.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_request(
    *,
    model: str,
    route: str,
    prompt: str,
    client: str,
    issue: str = "",
    task: str = "dispatch-approval",
    system: str = "",
    output_max_tokens: int = DEFAULT_OUTPUT_MAX_TOKENS,
    temperature_milli: int = 0,
    top_p_milli: int = 1000,
    now: dt.datetime | None = None,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    lease_id: str | None = None,
    cost_usd: str | None = None,
) -> bytes:
    """Build, canonicalize (RFC 8785 JCS integer profile), and locally validate a v1 BrokerRequest."""
    created_dt = (now or dt.datetime.now(dt.UTC)).astimezone(dt.UTC).replace(microsecond=0)
    if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= canonical.MAX_EXPIRY_SECONDS:
        raise canonical.Refusal("schema")
    expires_dt = created_dt + dt.timedelta(seconds=ttl_seconds)
    payload: dict[str, Any] = {
        "attachments": [],
        "caller": {
            "client": client,
            "issue": issue,
            "task": task,
        },
        "created": _utc_stamp(created_dt),
        "expires": _utc_stamp(expires_dt),
        "messages": [{"content": prompt, "role": "user"}],
        "model": model,
        "output_max_tokens": output_max_tokens,
        "route": route,
        "sampling": {
            "temperature_milli": temperature_milli,
            "top_p_milli": top_p_milli,
        },
        "system": system,
        "tools": [],
        "version": canonical.SCHEMA_VERSION,
    }
    if lease_id is not None or cost_usd is not None:
        payload["lease"] = {"lease_id": lease_id, "cost_usd": cost_usd, "nonce": secrets.token_hex(16)}
    encoded = canonical._encode(payload).encode("utf-8")
    # Self-validate through the exact server parser so malformed/non-NFC/oversize requests never leave the client.
    canonical.parse_request(encoded)
    return encoded


def _verify_socket_path(socket_path: str | Path, *, expected_uid: int | None = 0) -> str:
    raw = os.fspath(socket_path)
    if not raw or "\x00" in raw or not raw.startswith("/"):
        raise ValueError("socket-invalid")
    path = Path(raw)
    if any(part == ".." for part in path.parts):
        raise ValueError("socket-invalid")
    if expected_uid == 0:
        for ancestor in path.parents:
            try:
                anc_info = os.lstat(ancestor)
            except OSError as exc:
                raise PermissionError("socket-untrusted") from exc
            if not stat.S_ISDIR(anc_info.st_mode) or anc_info.st_uid != 0 or (anc_info.st_mode & 0o022):
                raise PermissionError("socket-untrusted")
    parent = path.parent
    try:
        parent_info = os.lstat(parent)
    except OSError as exc:
        raise FileNotFoundError("socket-missing") from exc
    if not stat.S_ISDIR(parent_info.st_mode):
        raise PermissionError("socket-untrusted")
    if expected_uid is not None:
        if parent_info.st_uid not in (0, expected_uid):
            raise PermissionError("socket-untrusted")
        if expected_uid == 0 and (parent_info.st_mode & stat.S_IWOTH):
            raise PermissionError("socket-untrusted")
    elif parent_info.st_mode & stat.S_IWOTH and not parent_info.st_mode & stat.S_ISVTX:
        raise PermissionError("socket-untrusted")
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise PermissionError("socket-untrusted") from exc
    if not stat.S_ISSOCK(info.st_mode):
        raise PermissionError("socket-untrusted")
    if info.st_mode & stat.S_IWOTH:
        raise PermissionError("socket-untrusted")
    if expected_uid is not None and info.st_uid != expected_uid:
        raise PermissionError("socket-untrusted")
    return raw


def socket_available(socket_path: str | Path = DEFAULT_SOCKET, *, expected_uid: int | None = 0) -> bool:
    """True when the socket exists and passes ownership and permission checks."""
    try:
        _verify_socket_path(socket_path, expected_uid=expected_uid)
    except (OSError, ValueError):
        return False
    return True


def _parse_reply(raw: bytes, *, leased_body: bytes | None = None) -> BrokerDecision:
    if not raw or len(raw) > MAX_REPLY_BYTES or not raw.endswith(b"\n"):
        return BrokerDecision(False, "unavailable", "bad-reply", "reply-framing")
    line = raw[:-1]
    if b"\n" in line or b"\r" in line:
        return BrokerDecision(False, "unavailable", "bad-reply", "reply-multiline")
    try:
        parsed = bounded.loads(line, MAX_REPLY_BYTES)
    except (ValueError, UnicodeError):
        return BrokerDecision(False, "unavailable", "bad-reply", "reply-json")
    if (
        leased_body is not None
        and isinstance(parsed, dict)
        and parsed.get("status") == "approved"
        and parsed.pop("request_sha256", None) != hashlib.sha256(leased_body).hexdigest()
    ):
        return BrokerDecision(False, "unavailable", "bad-reply", "reply-mismatch")
    if not isinstance(parsed, dict) or set(parsed.keys()) != {"status", "code"}:
        return BrokerDecision(False, "unavailable", "bad-reply", "reply-shape")
    status = parsed.get("status")
    code = parsed.get("code")
    if (
        not isinstance(status, str)
        or status not in _VALID_STATUSES
        or not isinstance(code, str)
        or _REPLY_CODE.fullmatch(code) is None
    ):
        return BrokerDecision(False, "unavailable", "bad-reply", "reply-values")
    approved = status == "approved" and code == "ok"
    return BrokerDecision(approved, status, code, "" if approved else f"broker-{status}")


class StreamSocket(Protocol):
    def settimeout(self, value: float | None) -> None: ...
    def send(self, data: memoryview) -> int: ...
    def recv(self, size: int) -> bytes: ...


def send_request_on_socket(
    sock: StreamSocket,
    body: bytes,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    clock: Callable[[], float] = time.monotonic,
) -> BrokerDecision:
    """Send one canonical request frame and read one bounded reply line within a single deadline."""
    try:
        request = canonical.parse_request(body)
        leased = is_allowed_lease_scope(request["route"])
        if leased != ("lease" in request):
            raise canonical.Refusal("lease-denied")
        if leased:
            if not isinstance(sock, socket.socket):
                raise canonical.Refusal("socket-untrusted")
            try:
                _, peer_uid, _ = transport.peer_credentials(sock)
                if not _lease_peer_allowed(peer_uid):
                    raise canonical.Refusal("peer-uid-mismatch")
            except OSError:
                raise canonical.Refusal("socket-untrusted") from None
    except canonical.Refusal as exc:
        return BrokerDecision(False, "refused", exc.code, "request-invalid")
    if timeout <= 0 or timeout > MAX_TIMEOUT_SECONDS:
        timeout = min(MAX_TIMEOUT_SECONDS, max(0.5, DEFAULT_TIMEOUT_SECONDS))
    raw = _exchange(sock, body, clock() + timeout, clock, MAX_REPLY_BYTES)
    return raw if isinstance(raw, BrokerDecision) else _parse_reply(raw, leased_body=body if leased else None)


def _exchange(
    sock: StreamSocket, body: bytes, end: float, clock: Callable[[], float], limit: int
) -> bytes | BrokerDecision:
    frame = struct.pack(">I", len(body)) + body
    view = memoryview(frame)
    try:
        while view:
            left = end - clock()
            if left <= 0:
                return BrokerDecision(False, "unavailable", "timeout", "send-timeout")
            sock.settimeout(left)
            sent = sock.send(view)
            if sent <= 0:
                return BrokerDecision(False, "unavailable", "unavailable", "socket-closed")
            view = view[sent:]

        chunks: list[bytes] = []
        total = 0
        while True:
            left = end - clock()
            if left <= 0:
                return BrokerDecision(False, "unavailable", "timeout", "recv-timeout")
            sock.settimeout(left)
            chunk = sock.recv(min(4096, (limit + 1) - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                return BrokerDecision(False, "unavailable", "bad-reply", "reply-oversize")
    except TimeoutError:
        return BrokerDecision(False, "unavailable", "timeout", "socket-timeout")
    except OSError:
        return BrokerDecision(False, "unavailable", "unavailable", "socket-error")
    return b"".join(chunks)


def _resolve_peer_uids(
    expected_uid: int | None,
    expected_peer_uid: int | None,
    expected_peer_user: str | None,
) -> frozenset[int] | None:
    """Resolve accepted SO_PEERCRED UIDs independently from the root-owned socket path owner.

    In production the systemd socket unit is owned by root (expected_uid=0) while the broker daemon runs
    unprivileged as DEFAULT_PEER_USER (`safo-approval-broker`). Returns None only when UID checks are disabled.
    """
    if expected_peer_uid is not None:
        return frozenset({expected_peer_uid})
    if expected_uid is None:
        return None
    if expected_uid != 0:
        return frozenset({expected_uid})
    if not expected_peer_user:
        return frozenset()
    try:
        return frozenset({pwd.getpwnam(expected_peer_user).pw_uid})
    except KeyError:
        return frozenset()


def request_approval(
    *,
    model: str,
    route: str,
    prompt: str,
    client: str,
    issue: str = "",
    task: str = "dispatch-approval",
    system: str = "",
    socket_path: str | Path = DEFAULT_SOCKET,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    expected_uid: int | None = 0,
    expected_peer_uid: int | None = None,
    expected_peer_user: str | None = DEFAULT_PEER_USER,
    now: dt.datetime | None = None,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    lease_id: str | None = None,
    cost_usd: str | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> BrokerDecision:
    """Validate, submit, and evaluate one approval broker request. Always fails closed on any error."""
    try:
        body = build_request(
            model=model,
            route=route,
            prompt=prompt,
            client=client,
            issue=issue,
            task=task,
            system=system,
            now=now,
            ttl_seconds=ttl_seconds,
            lease_id=lease_id,
            cost_usd=cost_usd,
        )
    except canonical.Refusal as exc:
        return BrokerDecision(False, "refused", exc.code, "request-invalid")
    except Exception:
        return BrokerDecision(False, "unavailable", "request-error", "request-error")

    try:
        leased = is_allowed_lease_scope(route)
        if leased != (lease_id is not None):
            return BrokerDecision(False, "refused", "lease-denied", "request-invalid")
        verified_path = _verify_socket_path(socket_path, expected_uid=0 if leased else expected_uid)
    except FileNotFoundError:
        return BrokerDecision(False, "unavailable", "unavailable", "socket-missing")
    except (PermissionError, ValueError, OSError):
        return BrokerDecision(False, "unavailable", "socket-untrusted", "socket-untrusted")

    bounded_timeout = min(MAX_TIMEOUT_SECONDS, max(0.2, timeout))
    end = clock() + bounded_timeout
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    except OSError:
        return BrokerDecision(False, "unavailable", "unavailable", "socket-create-failed")
    try:
        left = end - clock()
        if left <= 0:
            return BrokerDecision(False, "unavailable", "timeout", "connect-timeout")
        sock.settimeout(left)
        sock.connect(verified_path)
        # Leased requests use the mandatory broker identity check in send_request_on_socket.
        allowed_peer_uids = None if leased else _resolve_peer_uids(expected_uid, expected_peer_uid, expected_peer_user)
        if allowed_peer_uids is not None:
            _, peer_uid, _ = transport.peer_credentials(sock)
            if peer_uid not in allowed_peer_uids:
                return BrokerDecision(False, "unavailable", "socket-untrusted", "peer-uid-mismatch")
        remaining = end - clock()
        if remaining <= 0:
            return BrokerDecision(False, "unavailable", "timeout", "connect-timeout")
        return send_request_on_socket(sock, body, timeout=remaining, clock=clock)
    except TimeoutError:
        return BrokerDecision(False, "unavailable", "timeout", "socket-timeout")
    except OSError:
        return BrokerDecision(False, "unavailable", "unavailable", "socket-connect-failed")
    finally:
        sock.close()


def request_action_approval(
    *,
    action_payload: str,
    route: str = REPO_ADD_ROUTE,
    model: str = REPO_ADD_MODEL,
    client: str = REPO_ADD_CLIENT,
    task: str = REPO_ADD_ROUTE,
    issue: str = "",
    socket_path: str | Path = DEFAULT_SOCKET,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    expected_uid: int | None = 0,
    expected_peer_uid: int | None = None,
    expected_peer_user: str | None = DEFAULT_PEER_USER,
    now: dt.datetime | None = None,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    lease_id: str | None = None,
    cost_usd: str | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> BrokerDecision:
    """Submit an exact-parameter canonical action payload to the approval broker (fail-closed)."""
    if not isinstance(action_payload, str) or not action_payload:
        return BrokerDecision(False, "refused", "schema", "request-invalid")
    return request_approval(
        model=model,
        route=route,
        prompt=action_payload,
        client=client,
        issue=issue,
        task=task,
        socket_path=socket_path,
        timeout=timeout,
        expected_uid=expected_uid,
        expected_peer_uid=expected_peer_uid,
        expected_peer_user=expected_peer_user,
        now=now,
        ttl_seconds=ttl_seconds,
        lease_id=lease_id,
        cost_usd=cost_usd,
        clock=clock,
    )


def _lease_socket_path() -> str:
    return _verify_socket_path(DEFAULT_SOCKET, expected_uid=0)


def _lease_peer_allowed(uid: int) -> bool:
    # An activated socket can identify the root listener instead of the service.
    if uid in {os.getuid(), os.geteuid()}:
        return False
    return uid == 0 or uid in (_resolve_peer_uids(0, None, DEFAULT_PEER_USER) or ())


def _lease_result(raw: bytes, body: bytes, action: str, params: Record) -> Record | list[Record]:
    if not raw.endswith(b"\n") or raw.count(b"\n") != 1 or b"\r" in raw:
        raise LeaseError("invalid broker reply")
    reply = bounded.loads(raw[:-1], transport.MAX_FRAME_BYTES)
    if (
        type(reply) is not dict
        or reply.keys() != {"status", "code", "request_sha256", "result"}
        or reply["status"] != "approved"
        or reply["code"] != "ok"
        or reply["request_sha256"] != hashlib.sha256(body).hexdigest()
    ):
        raise LeaseError("broker refused lease request or returned an invalid reply")
    result = reply["result"]
    if action == "lease_list":
        if not isinstance(result, list):
            raise LeaseError("invalid broker list")
        for record in result:
            validate_record(record)
        return result
    if not isinstance(result, dict):
        raise LeaseError("invalid broker record")
    validate_record(result)
    if action == "lease_grant":
        if result != params["record"]:
            raise LeaseError("broker grant mismatch")
    elif result["lease_id"] != params["lease_id"]:
        raise LeaseError("broker lease ID mismatch")
    elif action == "lease_revoke":
        if result["revoked_at"] is None:
            raise LeaseError("broker revocation missing")
    elif (
        result["revoked_at"] is not None
        or params["scope"] not in result["scope"]
        or params["issue"] not in result["issues"]
        or (action != "lease_verify" and result["calls_used"] < 1)
    ):
        raise LeaseError("broker lease mismatch")
    return result


def lease_request(action: str, *, socket_path: str | None = None, **params: Any) -> Record | list[Record]:
    """One fresh connection per request. Never retry an ambiguous debit or fall back locally."""
    try:
        request = {"version": 1, "action": action, "params": params, "nonce": secrets.token_hex(16)}
        body = canonical._encode(request).encode()
        canonical.parse_lease_request(body)
        path = _lease_socket_path() if socket_path is None else _verify_socket_path(socket_path, expected_uid=0)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            end = time.monotonic() + DEFAULT_TIMEOUT_SECONDS
            sock.settimeout(DEFAULT_TIMEOUT_SECONDS)
            sock.connect(path)
            _, uid, _ = transport.peer_credentials(sock)
            if not _lease_peer_allowed(uid):
                raise LeaseError("a separate privileged lease broker is required")
            raw = _exchange(sock, body, end, time.monotonic, transport.MAX_FRAME_BYTES)
        if isinstance(raw, BrokerDecision):
            raise LeaseError("lease broker unavailable or invalid reply")
        return _lease_result(raw, body, action, params)
    except LeaseError:
        raise
    except (OSError, ValueError, TypeError, RecursionError):
        raise LeaseError("privileged lease broker required or invalid lease request") from None


def authorize_brokered_action(
    scope: str, issue: str, estimated_cost_usd: str, *, lease_id: str, socket_path: str | None = None
) -> Record:
    """Debit exactly once immediately before dispatch. The receipt is never an input credential."""
    options = {} if socket_path is None else {"socket_path": socket_path}
    result = lease_request(
        "lease_consume", lease_id=lease_id, scope=scope, issue=issue, cost_usd=estimated_cost_usd, **options
    )
    if not isinstance(result, dict):
        raise LeaseError("invalid broker authorization")
    return result


@dataclass(frozen=True)
class ApprovalBrokerClient:
    """Lease client bound to the default broker or an explicitly selected trusted socket."""

    socket_path: str | None = None

    def authorize_brokered_action(self, scope: str, issue: str, estimated_cost_usd: str, *, lease_id: str) -> Record:
        options = {} if self.socket_path is None else {"socket_path": self.socket_path}
        return authorize_brokered_action(scope, issue, estimated_cost_usd, lease_id=lease_id, **options)


__all__ = [
    "DEFAULT_PEER_USER",
    "DEFAULT_SOCKET",
    "DEFAULT_TIMEOUT_SECONDS",
    "MAX_REPLY_BYTES",
    "PARTIAL_GATE_NOTICE",
    "REPO_ADD_CLIENT",
    "REPO_ADD_MODEL",
    "REPO_ADD_ROUTE",
    "ApprovalBrokerClient",
    "BrokerDecision",
    "authorize_brokered_action",
    "build_request",
    "lease_request",
    "request_action_approval",
    "request_approval",
    "send_request_on_socket",
    "socket_available",
]
