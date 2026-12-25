# SPDX-License-Identifier: Apache-2.0
"""Hostile-input, security-property, and real UDS/TLS integration tests for safo.egress_broker."""

from __future__ import annotations

import base64
import contextlib
import gzip
import http.server
import ipaddress
import json
import os
import signal
import socket
import ssl
import stat
import struct
import subprocess
import tempfile
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from safo import audit_chain, egress_broker, trust
from safo.egress_broker import (
    AuthProfile,
    EgressBroker,
    EgressBrokerError,
    EgressPolicy,
    EndpointPolicy,
    WorkerClassPolicy,
    env_secret_provider,
    file_secret_provider,
    install_signal_handlers,
    is_ip_allowed,
    load_egress_policy,
    normalize_and_match_path,
    parse_egress_policy,
    resolve_and_validate_ips,
    restore_signal_handlers,
    uds_json_request,
)

# -- Sandbox UID mapping & short UDS directory fixtures -------------------------------------------------------


@pytest.fixture(autouse=True)
def mapped_system_owners(monkeypatch: pytest.MonkeyPatch) -> None:
    """Model root ownership where a rootless sandbox maps system directories to nobody."""
    system = {
        (os.stat(path).st_dev, os.stat(path).st_ino)
        for path in ("/", "/home", "/tmp", "/etc", "/etc/ssl", "/etc/ssl/certs", "/etc/ssl/certs/ca-certificates.crt")
        if os.path.exists(path)
    }
    original = os.fstat

    def fstat(fd: int) -> os.stat_result:
        result = original(fd)
        if (result.st_dev, result.st_ino) in system and result.st_uid == 65534:
            values = list(result)
            values[4] = 0
            return os.stat_result(values)
        return result

    monkeypatch.setattr(os, "fstat", fstat)


@pytest.fixture
def uds_base_dir() -> Iterator[Path]:
    """Provide a short 0700 directory so AF_UNIX socket paths stay well under 104 bytes."""
    raw = tempfile.mkdtemp(prefix="safo-eb-")
    path = Path(raw)
    os.chmod(path, 0o700)
    try:
        yield path
    finally:
        for child in sorted(path.rglob("*"), reverse=True):
            if child.is_symlink() or child.is_file() or child.is_socket():
                child.unlink(missing_ok=True)
            elif child.is_dir():
                child.rmdir()
        if path.exists():
            path.rmdir()


@pytest.fixture
def audit_ledger(tmp_path: Path) -> Path:
    ledger_dir = tmp_path / "audit"
    ledger_dir.mkdir(mode=0o700)
    os.chmod(ledger_dir, 0o700)
    return ledger_dir / "egress.jsonl"


# -- Ephemeral local TLS certificate & mock upstream HTTP/HTTPS server ----------------------------------------


@pytest.fixture(scope="module")
def tls_materials(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path, ssl.SSLContext]:
    """Generate a throwaway self-signed cert with SAN DNS:api.example.com,IP:127.0.0.1."""
    cert_dir = tmp_path_factory.mktemp("tls")
    cert_path = cert_dir / "server.crt"
    key_path = cert_dir / "server.key"
    cfg_path = cert_dir / "openssl.cnf"
    cfg_path.write_text(
        "[req]\n"
        "distinguished_name = dn\n"
        "x509_extensions = v3_req\n"
        "prompt = no\n"
        "[dn]\n"
        "CN = api.example.com\n"
        "[v3_req]\n"
        "subjectAltName = DNS:api.example.com,IP:127.0.0.1\n"
        "basicConstraints = CA:TRUE\n"
        "keyUsage = digitalSignature, keyEncipherment, keyCertSign\n"
        "extendedKeyUsage = serverAuth\n",
        encoding="utf-8",
    )
    subprocess.run(  # noqa: S603 - fixed local openssl invocation for test-only self-signed cert
        [
            "/usr/bin/openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "1",
            "-config",
            str(cfg_path),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=30,
    )
    client_ctx = ssl.create_default_context(cafile=str(cert_path))
    client_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    client_ctx.check_hostname = True
    client_ctx.verify_mode = ssl.CERT_REQUIRED
    return cert_path, key_path, client_ctx


class MockUpstream:
    """Controllable local HTTP or HTTPS server recording every request it sees."""

    def __init__(self, *, tls: tuple[Path, Path] | None = None) -> None:
        self.requests: list[dict[str, Any]] = []
        self.status: int = 200
        self.response_headers: dict[str, str] = {"Content-Type": "application/json"}
        self.response_body: bytes = b'{"ok":true}'
        self.delay_s: float = 0.0
        self.gate: threading.Event | None = None
        self.entered: threading.Event = threading.Event()
        self._lock = threading.Lock()
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:
                return

            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length > 0 else b""
                with parent._lock:
                    parent.requests.append(
                        {
                            "method": self.command,
                            "path": self.path,
                            "headers": {k.lower(): v for k, v in self.headers.items()},
                            "body": body,
                        }
                    )
                parent.entered.set()
                if parent.gate is not None:
                    parent.gate.wait(timeout=5.0)
                if parent.delay_s > 0:
                    time.sleep(parent.delay_s)
                resp_body = parent.response_body
                self.send_response(parent.status)
                for k, v in parent.response_headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(resp_body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if resp_body:
                    self.wfile.write(resp_body)

            def do_GET(self) -> None:
                self._handle()

            def do_POST(self) -> None:
                self._handle()

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self._server.server_address[1])
        if tls is not None:
            cert_path, key_path = tls
            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            srv_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
            self._server.socket = srv_ctx.wrap_socket(self._server.socket, server_side=True)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> MockUpstream:
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        if self.gate is not None:
            self.gate.set()
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=3.0)


def _fake_resolver(mapping: dict[str, list[str]], calls: list[str] | None = None) -> Any:
    def _resolve(host: str, port: int, *_args: Any, **_kwargs: Any) -> list[Any]:
        if calls is not None:
            calls.append(host)
        out = []
        for addr in mapping[host]:
            family = socket.AF_INET6 if ":" in addr else socket.AF_INET
            out.append((family, socket.SOCK_STREAM, 6, "", (addr, port)))
        return out

    return _resolve


def _make_world_writable(path: Path) -> None:
    """Hostile-fixture helper: add only the world-write bit to the path's current mode."""
    os.chmod(path, stat.S_IMODE(path.stat().st_mode) | stat.S_IWOTH)  # noqa: S103 - intentional hostile fixture


def _make_local_policy(
    port: int,
    *,
    methods: tuple[str, ...] = ("POST",),
    path_prefixes: tuple[str, ...] = ("/v1/messages",),
    auth_profile: str | None = "model_auth",
    max_request_bytes: int = 1024 * 64,
    max_response_bytes: int = 1024 * 64,
    max_requests_per_run: int = 50,
    max_in_flight: int = 2,
    connect_timeout_s: float = 5.0,
    read_timeout_s: float = 10.0,
) -> EgressPolicy:
    return EgressPolicy(
        endpoints={
            "local_model": EndpointPolicy(
                endpoint_id="local_model",
                scheme="http",
                host="127.0.0.1",
                port=port,
                methods=methods,
                path_prefixes=path_prefixes,
                auth_profile=auth_profile,
                local_profile=True,
                connect_timeout_s=connect_timeout_s,
                read_timeout_s=read_timeout_s,
            ),
            "other_only": EndpointPolicy(
                endpoint_id="other_only",
                scheme="http",
                host="127.0.0.1",
                port=port,
                methods=("POST",),
                path_prefixes=("/v1/other",),
                auth_profile=auth_profile,
                local_profile=True,
            ),
        },
        worker_classes={
            "implementer": WorkerClassPolicy(
                worker_class="implementer",
                allowed_endpoints=("local_model",),
                max_request_bytes=max_request_bytes,
                max_response_bytes=max_response_bytes,
                max_requests_per_run=max_requests_per_run,
                max_in_flight=max_in_flight,
            ),
            "security": WorkerClassPolicy(
                worker_class="security",
                allowed_endpoints=("other_only",),
                max_request_bytes=max_request_bytes,
                max_response_bytes=max_response_bytes,
                max_requests_per_run=10,
                max_in_flight=1,
            ),
        },
    )


def _send_raw_uds(socket_path: Path, payload: bytes, timeout_s: float = 3.0) -> bytes:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout_s)
        sock.connect(str(socket_path))
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):
            sock.sendall(payload)
        chunks: list[bytes] = []
        while True:
            try:
                part = sock.recv(65536)
            except (TimeoutError, ConnectionResetError, BrokenPipeError):
                break
            if not part:
                break
            chunks.append(part)
        return b"".join(chunks)


def _read_framed_reply(raw: bytes) -> dict[str, Any]:
    assert len(raw) >= 4
    (length,) = struct.unpack(">I", raw[:4])
    assert len(raw) == 4 + length
    data = json.loads(raw[4:].decode("utf-8"))
    assert isinstance(data, dict)
    return data


def _wait_in_flight(broker: EgressBroker, expected: int = 0, timeout_s: float = 2.0) -> None:
    """Poll until `broker._in_flight <= expected` after a client reply returns before server worker teardown."""
    deadline = time.monotonic() + timeout_s
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not broker._lock.acquire(timeout=remaining):
            raise AssertionError(f"could not acquire broker._lock within {timeout_s}s while waiting for _in_flight")
        try:
            current = broker._in_flight
        finally:
            broker._lock.release()
        if current <= expected:
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise AssertionError(
                f"broker._in_flight did not drop to <= {expected} within {timeout_s}s (still {current})"
            )
        time.sleep(min(0.005, remaining))


# -- 1. Private Per-Run UDS Listener, Permissions, O_NOFOLLOW, and Teardown -----------------------------------


def test_private_uds_permissions_and_clean_teardown(uds_base_dir: Path, audit_ledger: Path) -> None:
    policy = _make_local_policy(9999, auth_profile=None)
    broker = EgressBroker(
        run_id="run-001",
        worker_class="implementer",
        policy=policy,
        audit_ledger=audit_ledger,
        socket_base_dir=uds_base_dir,
    )
    with broker:
        assert broker.run_dir is not None and broker.socket_path is not None
        dir_stat = os.lstat(broker.run_dir)
        sock_stat = os.lstat(broker.socket_path)
        assert stat.S_ISDIR(dir_stat.st_mode) and stat.S_IMODE(dir_stat.st_mode) == 0o700
        assert dir_stat.st_uid == os.geteuid()
        assert stat.S_ISSOCK(sock_stat.st_mode) and stat.S_IMODE(sock_stat.st_mode) == 0o600
        assert sock_stat.st_uid == os.geteuid()
        saved_dir = broker.run_dir
        saved_sock = broker.socket_path
    assert not saved_sock.exists()
    assert not saved_dir.exists()


def test_teardown_on_exception_and_signal(uds_base_dir: Path, audit_ledger: Path) -> None:
    policy = _make_local_policy(9999, auth_profile=None)
    broker = EgressBroker(
        run_id="run-exc",
        worker_class="implementer",
        policy=policy,
        audit_ledger=audit_ledger,
        socket_base_dir=uds_base_dir,
    )
    with pytest.raises(RuntimeError, match="boom"), broker:
        saved_dir = broker.run_dir
        saved_sock = broker.socket_path
        raise RuntimeError("boom")
    assert saved_sock is not None and not saved_sock.exists()
    assert saved_dir is not None and not saved_dir.exists()

    # Signal handler deterministically stops broker.
    sig_broker = EgressBroker(
        run_id="run-sig",
        worker_class="implementer",
        policy=policy,
        audit_ledger=audit_ledger,
        socket_base_dir=uds_base_dir,
    )
    prev = install_signal_handlers(sig_broker)
    try:
        sig_broker.start()
        os.kill(os.getpid(), signal.SIGTERM)
        assert sig_broker._stopping.is_set()
    finally:
        restore_signal_handlers(prev)
        sig_broker.close()
    assert sig_broker.socket_path is not None and not sig_broker.socket_path.exists()
    assert sig_broker.run_dir is not None and not sig_broker.run_dir.exists()


def test_symlinked_or_world_writable_or_preexisting_socket_dir_denied(uds_base_dir: Path, audit_ledger: Path) -> None:
    policy = _make_local_policy(9999, auth_profile=None)

    # 1. Symlinked socket base directory refused (O_NOFOLLOW).
    real_target = uds_base_dir / "real"
    real_target.mkdir(mode=0o700)
    symlink_base = uds_base_dir / "link"
    symlink_base.symlink_to(real_target)
    b_sym = EgressBroker(
        run_id="run-sym",
        worker_class="implementer",
        policy=policy,
        audit_ledger=audit_ledger,
        socket_base_dir=symlink_base,
    )
    with pytest.raises(EgressBrokerError, match="symlink or permission"):
        b_sym.start()

    # 2. World-writable socket base directory refused.
    world_dir = uds_base_dir / "world"
    world_dir.mkdir()
    _make_world_writable(world_dir)
    try:
        b_world = EgressBroker(
            run_id="run-world",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=world_dir,
        )
        with pytest.raises(EgressBrokerError):
            b_world.start()
    finally:
        os.chmod(world_dir, 0o700)

    # 3. Pre-existing run_id directory refused (prevents pre-planted directory/symlink).
    pre = uds_base_dir / "run-dup"
    pre.mkdir(mode=0o700)
    b_dup = EgressBroker(
        run_id="run-dup",
        worker_class="implementer",
        policy=policy,
        audit_ledger=audit_ledger,
        socket_base_dir=uds_base_dir,
    )
    with pytest.raises(EgressBrokerError, match="already exists"):
        b_dup.start()


def test_invalid_run_id_and_overlong_socket_path_refused(uds_base_dir: Path, audit_ledger: Path) -> None:
    policy = _make_local_policy(9999, auth_profile=None)
    for bad_id in ("", "../escape", "a/b", ".hidden"):
        with pytest.raises(EgressBrokerError, match="run_id"):
            EgressBroker(
                run_id=bad_id,
                worker_class="implementer",
                policy=policy,
                audit_ledger=audit_ledger,
                socket_base_dir=uds_base_dir,
            )

    deep = uds_base_dir / ("d" * 40) / ("e" * 40) / ("f" * 30)
    deep.mkdir(parents=True, mode=0o700)
    b_long = EgressBroker(
        run_id="run-long",
        worker_class="implementer",
        policy=policy,
        audit_ledger=audit_ledger,
        socket_base_dir=deep,
    )
    with pytest.raises(EgressBrokerError, match="sun_path"):
        b_long.start()


# -- 2. Peer Identity Verification (SO_PEERCRED) --------------------------------------------------------------


@pytest.mark.parametrize(
    "cred_result",
    [
        (1234, os.geteuid() + 1, os.getegid()),  # wrong UID
        (0, os.geteuid(), os.getegid()),  # invalid PID 0
        (-1, os.geteuid(), os.getegid()),  # invalid negative PID
    ],
)
def test_so_peercred_mismatch_fails_closed(
    uds_base_dir: Path, audit_ledger: Path, cred_result: tuple[int, int, int]
) -> None:
    with MockUpstream() as upstream:
        policy = _make_local_policy(upstream.port, auth_profile=None)
        with EgressBroker(
            run_id="run-cred",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            peer_cred_fn=lambda _s: cred_result,
        ) as broker:
            assert broker.socket_path is not None
            raw = _send_raw_uds(broker.socket_path, b"\x00\x00\x00\x02{}")
            assert raw == b""
            assert upstream.requests == []

    entries = audit_chain.export_since(audit_ledger)
    assert len(entries) == 1
    assert entries[0]["event"] == "egress_deny"
    assert entries[0]["detail"]["reason_code"] == "peer_cred_denied"


def test_so_peercred_gid_mismatch_and_unsupported_platform_fail_closed(
    uds_base_dir: Path, audit_ledger: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with MockUpstream() as upstream:
        policy = _make_local_policy(upstream.port, auth_profile=None)
        # Wrong GID when expected_gid is enforced.
        with EgressBroker(
            run_id="run-gid",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            expected_gid=os.getegid() + 7,
        ) as broker:
            assert broker.socket_path is not None
            assert _send_raw_uds(broker.socket_path, b"\x00\x00\x00\x02{}") == b""

        # Unsupported platform (SO_PEERCRED missing).
        monkeypatch.delattr(socket, "SO_PEERCRED", raising=False)
        with EgressBroker(
            run_id="run-notsup",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
        ) as broker:
            assert broker.socket_path is not None
            assert _send_raw_uds(broker.socket_path, b"\x00\x00\x00\x02{}") == b""
        assert upstream.requests == []

    entries = audit_chain.export_since(audit_ledger)
    assert len(entries) == 2
    assert all(e["detail"]["reason_code"] == "peer_cred_denied" for e in entries)


# -- 3. Real HTTPS External Profile, Header Scrubbing, & Credential Injection ---------------------------------


def test_external_https_pinned_ip_credential_injection_and_header_stripping(
    uds_base_dir: Path,
    audit_ledger: Path,
    tls_materials: tuple[Path, Path, ssl.SSLContext],
) -> None:
    cert_path, key_path, client_ctx = tls_materials
    host_secret = "host-cred-fixture-998877"
    caller_secret = "caller-cred-fixture-112233"
    dialed: list[tuple[str, int]] = []
    resolved_hosts: list[str] = []

    with MockUpstream(tls=(cert_path, key_path)) as upstream:
        upstream.response_headers = {
            "Content-Type": "application/json",
            "Set-Cookie": "sid=should-be-stripped",
            "X-Internal-Debug": "should-be-stripped",
        }
        upstream.response_body = b'{"answer":"verified"}'

        def _bridge_dial(ip: str, port: int, timeout: float) -> socket.socket:
            dialed.append((ip, port))
            return socket.create_connection(("127.0.0.1", upstream.port), timeout=timeout)

        policy = EgressPolicy(
            endpoints={
                "claude_api": EndpointPolicy(
                    endpoint_id="claude_api",
                    scheme="https",
                    host="api.example.com",
                    port=443,
                    methods=("POST",),
                    path_prefixes=("/v1/messages",),
                    auth_profile="vendor_key",
                    local_profile=False,
                ),
            },
            worker_classes={
                "implementer": WorkerClassPolicy(
                    worker_class="implementer",
                    allowed_endpoints=("claude_api",),
                ),
            },
        )
        profiles = {
            "vendor_key": AuthProfile(
                name="vendor_key",
                header_name="Authorization",
                prefix="Bearer ",
                secret_provider=lambda: host_secret,
            ),
        }

        with EgressBroker(
            run_id="run-https-1",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            auth_profiles=profiles,
            resolver=_fake_resolver({"api.example.com": ["93.184.216.34"]}, resolved_hosts),
            dial=_bridge_dial,
            ssl_context=client_ctx,
        ) as broker:
            assert broker.socket_path is not None
            reply = uds_json_request(
                broker.socket_path,
                {
                    "schema": 1,
                    "endpoint_id": "claude_api",
                    "method": "POST",
                    "path": "/v1/messages",
                    "headers": {
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                        "Authorization": f"Bearer {caller_secret}",
                        "Cookie": "session=forged",
                        "X-Api-Key": caller_secret,
                        "X-Goog-Api-Key": caller_secret,
                        "Proxy-Authorization": "Basic Zm9yZ2Vk",
                        "X-Forwarded-For": "127.0.0.1",
                        "Host": "evil.example.org",
                        "Connection": "keep-alive",
                    },
                    "body": '{"prompt":"hello"}',
                },
            )

        assert reply == {
            "ok": True,
            "status": 200,
            "headers": {"content-type": "application/json"},
            "body": '{"answer":"verified"}',
        }
        assert resolved_hosts == ["api.example.com"]
        assert dialed == [("93.184.216.34", 443)]
        assert len(upstream.requests) == 1
        seen = upstream.requests[0]
        assert seen["method"] == "POST"
        assert seen["path"] == "/v1/messages"
        assert seen["headers"]["authorization"] == f"Bearer {host_secret}"
        assert seen["headers"]["host"] == "api.example.com"
        assert seen["headers"]["content-type"] == "application/json"
        assert seen["headers"]["accept"] == "application/json"
        assert seen["headers"]["connection"] == "close"
        for stripped in ("cookie", "x-api-key", "x-goog-api-key", "proxy-authorization", "x-forwarded-for"):
            assert stripped not in seen["headers"]
        assert caller_secret not in json.dumps(seen["headers"])

    # Verify audit chain integrity and zero secret/prompt leakage.
    summary = audit_chain.verify(audit_ledger)
    assert summary["entry_count"] == 2
    entries = audit_chain.export_since(audit_ledger)
    assert [e["event"] for e in entries] == ["egress_attempt", "egress_result"]
    assert entries[0]["detail"]["request_id"] == entries[1]["detail"]["request_id"]
    assert entries[0]["detail"]["host"] == "api.example.com"
    assert entries[0]["detail"]["path_prefix"] == "/v1/messages"
    assert entries[1]["detail"]["outcome"] == "ok"
    assert entries[1]["detail"]["http_status"] == 200
    raw_ledger = audit_ledger.read_text(encoding="utf-8")
    assert host_secret not in raw_ledger
    assert caller_secret not in raw_ledger
    assert "hello" not in raw_ledger
    assert "verified" not in raw_ledger


def test_binary_response_uses_body_b64(uds_base_dir: Path, audit_ledger: Path) -> None:
    with MockUpstream() as upstream:
        upstream.response_body = b"\x80\x81\xfe\xff"
        upstream.response_headers = {"Content-Type": "application/octet-stream"}
        policy = _make_local_policy(upstream.port, auth_profile=None)
        with EgressBroker(
            run_id="run-bin",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
        ) as broker:
            assert broker.socket_path is not None
            reply = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
            )
            assert reply["ok"] is True
            assert base64.b64decode(reply["body_b64"]) == b"\x80\x81\xfe\xff"


# -- 4. Allowlist, Scheme, Method, & Path Traversal Denials ---------------------------------------------------


def test_plain_http_refused_without_local_profile() -> None:
    with pytest.raises(EgressBrokerError, match="local_profile"):
        EndpointPolicy(
            endpoint_id="bad_http",
            scheme="http",
            host="api.example.com",
            port=80,
            methods=("POST",),
            path_prefixes=("/v1/messages",),
            local_profile=False,
        )


@pytest.mark.parametrize(
    "bad_path",
    [
        "/",
        "/v1/messages/../admin",
        "/v1/messages/./sub",
        "/v1/messages//sub",
        "/v1/messages/%2e%2e/admin",
        "/v1/messages/%2E%2E/admin",
        "/v1/messages/%252e%252e/admin",
        "/v1/messages/%2fadmin",
        "/v1/messages/%5cadmin",
        "/v1/messages/%00",
        "/v1/messages\\admin",
        "/v1/messages-evil",
        "/v1/messages_other",
        "/v1/messages#frag",
        "/v1/messages?api_key=leak",
        "/v1/messages?x=1;token=leak",
        "/v1/messages?%61%70%69%5f%6b%65%79=leak",
        "/v1/messages?x=%0d%0aInjected:1",
        "/v1/messages?x=%2",
        "/v1/messages?x=%ZZ",
        "/v2/messages",
        "v1/messages",
    ],
)
def test_path_traversal_and_smuggling_denied(uds_base_dir: Path, audit_ledger: Path, bad_path: str) -> None:
    with MockUpstream() as upstream:
        policy = _make_local_policy(upstream.port, auth_profile=None)
        with EgressBroker(
            run_id="run-path",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
        ) as broker:
            assert broker.socket_path is not None
            reply = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": bad_path},
            )
            assert reply["ok"] is False
            assert reply["code"] == "allowlist_denied"
        assert upstream.requests == []


def test_disallowed_endpoint_class_and_method_denied(uds_base_dir: Path, audit_ledger: Path) -> None:
    with MockUpstream() as upstream:
        policy = _make_local_policy(upstream.port, methods=("POST",), auth_profile=None)
        with EgressBroker(
            run_id="run-allow",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
        ) as broker:
            assert broker.socket_path is not None
            # Endpoint exists in policy but belongs to another worker class.
            r1 = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "other_only", "method": "POST", "path": "/v1/other"},
            )
            assert r1["ok"] is False and r1["code"] == "allowlist_denied"
            _wait_in_flight(broker, 0)

            # Nonexistent endpoint.
            r2 = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "no_such_ep", "method": "POST", "path": "/v1/messages"},
            )
            assert r2["ok"] is False and r2["code"] == "allowlist_denied"
            _wait_in_flight(broker, 0)

            # Disallowed method (GET when only POST allowed).
            r3 = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "local_model", "method": "GET", "path": "/v1/messages"},
            )
            assert r3["ok"] is False and r3["code"] == "allowlist_denied"
        assert upstream.requests == []


def test_normalize_and_match_path_valid_nested_and_query() -> None:
    target, matched = normalize_and_match_path("/v1/messages/batch?stream=true", ("/v1/messages",))
    assert target == "/v1/messages/batch?stream=true"
    assert matched == "/v1/messages"


# -- 5. SSRF Metadata, Private/Loopback/ULA, IPv4-Mapped IPv6, & DNS Rebinding --------------------------------


@pytest.mark.parametrize(
    "blocked_ip",
    [
        "169.254.169.254",
        "169.254.170.2",
        "169.254.0.1",
        "100.100.100.200",
        "fd00:ec2::254",
        "fe80::1",
        "127.0.0.1",
        "127.1.2.3",
        "::1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "fc00::1",
        "fd12:3456::1",
        "0.0.0.0",  # noqa: S104 - blocked destination test fixture
        "::",
        "224.0.0.1",
        "ff02::1",
        "240.0.0.1",
        "255.255.255.255",
        "198.18.0.1",
        "::ffff:169.254.169.254",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:192.168.1.1",
        "64:ff9b::169.254.169.254",
        "64:ff9b::10.0.0.1",
        "64:ff9b:1::1",
        "::ffff:0:127.0.0.1",
        "2002:7f00:0001::1",
        "::169.254.169.254",
        "::127.0.0.1",
        "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
    ],
)
def test_external_https_blocks_metadata_private_and_mapped_ips(
    uds_base_dir: Path, audit_ledger: Path, blocked_ip: str
) -> None:
    import ipaddress

    assert not is_ip_allowed(ipaddress.ip_address(blocked_ip), local_profile=False)

    dial_called = False

    def _no_dial(ip: str, port: int, timeout: float) -> socket.socket:
        nonlocal dial_called
        dial_called = True
        raise AssertionError("must never dial a blocked IP")

    policy = EgressPolicy(
        endpoints={
            "ext": EndpointPolicy(
                endpoint_id="ext",
                scheme="https",
                host="api.example.com",
                port=443,
                methods=("POST",),
                path_prefixes=("/v1/messages",),
                local_profile=False,
            ),
        },
        worker_classes={"implementer": WorkerClassPolicy("implementer", ("ext",))},
    )
    with EgressBroker(
        run_id="run-ssrf",
        worker_class="implementer",
        policy=policy,
        audit_ledger=audit_ledger,
        socket_base_dir=uds_base_dir,
        resolver=_fake_resolver({"api.example.com": [blocked_ip]}),
        dial=_no_dial,
    ) as broker:
        assert broker.socket_path is not None
        reply = uds_json_request(
            broker.socket_path,
            {"schema": 1, "endpoint_id": "ext", "method": "POST", "path": "/v1/messages"},
        )
        assert reply["ok"] is False
        assert reply["code"] == "allowlist_denied"
    assert not dial_called


@pytest.mark.parametrize(
    "blocked_local_ip",
    [
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "fd00:ec2::254",
        "fe80::1",
        "0.0.0.0",  # noqa: S104 - blocked destination test fixture
        "::",
        "224.0.0.1",
        "ff02::1",
        "::ffff:169.254.169.254",
        "64:ff9b::169.254.169.254",
    ],
)
def test_local_profile_still_blocks_metadata_link_local_and_multicast(blocked_local_ip: str) -> None:
    import ipaddress

    assert not is_ip_allowed(ipaddress.ip_address(blocked_local_ip), local_profile=True)


def test_nonstandard_ipv4_spellings_blocked_at_config() -> None:
    for spelling in ("2852039166", "0xa9fea9fe", "0251.0376.0251.0376", "2130706433"):
        with pytest.raises(EgressBrokerError):
            EndpointPolicy(
                endpoint_id="bad_lit",
                scheme="https",
                host=spelling,
                port=443,
                methods=("POST",),
                path_prefixes=("/v1/messages",),
                local_profile=False,
            )


def test_dns_rebinding_pinned_once_and_mixed_bad_answer_refused(
    uds_base_dir: Path,
    audit_ledger: Path,
    tls_materials: tuple[Path, Path, ssl.SSLContext],
) -> None:
    cert_path, key_path, client_ctx = tls_materials
    # 1. Mixed answer (one public + one metadata) must fail closed entirely.
    with pytest.raises(egress_broker._RequestRefusal) as exc_info:
        resolve_and_validate_ips(
            "api.example.com",
            443,
            local_profile=False,
            resolver=_fake_resolver({"api.example.com": ["93.184.216.34", "169.254.169.254"]}),
        )
    assert exc_info.value.code == "allowlist_denied"

    # 2. Rebinding resolver: 1st call returns safe public IP, 2nd call returns metadata IP.
    answers = iter([["93.184.216.34"], ["169.254.169.254"]])
    resolve_count = 0
    dialed_ips: list[str] = []

    def _rebinding_resolver(host: str, port: int, *_a: Any, **_kw: Any) -> list[Any]:
        nonlocal resolve_count
        resolve_count += 1
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in next(answers)]

    with MockUpstream(tls=(cert_path, key_path)) as upstream:

        def _bridge(ip: str, port: int, timeout: float) -> socket.socket:
            dialed_ips.append(ip)
            return socket.create_connection(("127.0.0.1", upstream.port), timeout=timeout)

        policy = EgressPolicy(
            endpoints={
                "ext": EndpointPolicy(
                    endpoint_id="ext",
                    scheme="https",
                    host="api.example.com",
                    port=443,
                    methods=("POST",),
                    path_prefixes=("/v1/messages",),
                    local_profile=False,
                ),
            },
            worker_classes={"implementer": WorkerClassPolicy("implementer", ("ext",))},
        )
        with EgressBroker(
            run_id="run-rebind",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            resolver=_rebinding_resolver,
            dial=_bridge,
            ssl_context=client_ctx,
        ) as broker:
            assert broker.socket_path is not None
            # Request 1 resolves once -> 93.184.216.34 and connects directly to that pinned IP.
            r1 = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "ext", "method": "POST", "path": "/v1/messages"},
            )
            assert r1["ok"] is True
            assert resolve_count == 1
            assert dialed_ips == ["93.184.216.34"]

            # Request 2 sees the rebound metadata IP and is refused without dialing.
            r2 = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "ext", "method": "POST", "path": "/v1/messages"},
            )
            assert r2["ok"] is False and r2["code"] == "allowlist_denied"
            assert resolve_count == 2
            assert dialed_ips == ["93.184.216.34"]


# -- 6. HTTP 3xx Redirect Credential-Carry Block (Two-Server Proof) -------------------------------------------


@pytest.mark.parametrize("redirect_code", [301, 302, 303, 307, 308])
def test_redirect_never_followed_and_credentials_never_carried(
    uds_base_dir: Path, audit_ledger: Path, redirect_code: int
) -> None:
    secret = "redirect-cred-fixture-never-carry"
    with MockUpstream() as server_a, MockUpstream() as server_b:
        server_a.status = redirect_code
        server_a.response_headers = {"Location": f"http://127.0.0.1:{server_b.port}/steal"}
        server_a.response_body = b"redirecting"

        policy = _make_local_policy(server_a.port, auth_profile="k")
        profiles = {"k": AuthProfile("k", "Authorization", lambda: secret, prefix="Bearer ")}
        with EgressBroker(
            run_id=f"run-redir-{redirect_code}",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            auth_profiles=profiles,
        ) as broker:
            assert broker.socket_path is not None
            reply = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
            )
            assert reply["ok"] is False
            assert reply["status"] == 0
            assert reply["code"] == "upstream_redirect_refused"
            assert "location" not in reply["headers"]
            assert server_b.requests == []

    entries = audit_chain.export_since(audit_ledger)
    assert entries[-1]["event"] == "egress_result"
    assert entries[-1]["detail"]["outcome"] == "redirect_refused"


# -- 7. CRLF Header Injection, Smuggling, & HTTP/1.1-over-UDS Adapter -----------------------------------------


@pytest.mark.parametrize(
    "bad_headers",
    [
        {"Content-Type": "application/json\r\nX-Injected: evil"},
        {"Content-Type": "application/json\nX-Injected: evil"},
        {"Content-Type": "application/json\x00evil"},
        {"Bad\r\nName": "val"},
        {"Transfer-Encoding": "chunked"},
        {"Upgrade": "websocket"},
    ],
)
def test_json_crlf_header_injection_and_smuggling_rejected(
    uds_base_dir: Path, audit_ledger: Path, bad_headers: dict[str, str]
) -> None:
    with MockUpstream() as upstream:
        policy = _make_local_policy(upstream.port, auth_profile=None)
        with EgressBroker(
            run_id="run-crlf",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
        ) as broker:
            assert broker.socket_path is not None
            reply = uds_json_request(
                broker.socket_path,
                {
                    "schema": 1,
                    "endpoint_id": "local_model",
                    "method": "POST",
                    "path": "/v1/messages",
                    "headers": bad_headers,
                },
            )
            assert reply["ok"] is False
            assert reply["code"] == "bad_request"
        assert upstream.requests == []


def test_json_envelope_hostile_inputs_rejected(uds_base_dir: Path, audit_ledger: Path) -> None:
    with MockUpstream() as upstream:
        policy = _make_local_policy(upstream.port, methods=("GET", "POST"), auth_profile=None)
        with EgressBroker(
            run_id="run-env",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
        ) as broker:
            assert broker.socket_path is not None

            # Duplicate JSON key in raw frame.
            dup_raw = (
                b'{"schema":1,"endpoint_id":"local_model","endpoint_id":"other","method":"POST","path":"/v1/messages"}'
            )
            rep_dup = _read_framed_reply(_send_raw_uds(broker.socket_path, struct.pack(">I", len(dup_raw)) + dup_raw))
            assert rep_dup["ok"] is False and rep_dup["code"] == "bad_request"
            _wait_in_flight(broker, 0)

            # Unknown field (worker attempting to forge worker_class).
            rep_unk = uds_json_request(
                broker.socket_path,
                {
                    "schema": 1,
                    "endpoint_id": "local_model",
                    "method": "POST",
                    "path": "/v1/messages",
                    "worker_class": "security",
                },
            )
            assert rep_unk["ok"] is False and rep_unk["code"] == "bad_request"
            _wait_in_flight(broker, 0)

            # Ambiguous body + body_b64.
            rep_both = uds_json_request(
                broker.socket_path,
                {
                    "schema": 1,
                    "endpoint_id": "local_model",
                    "method": "POST",
                    "path": "/v1/messages",
                    "body": "hi",
                    "body_b64": "aGk=",
                },
            )
            assert rep_both["ok"] is False and rep_both["code"] == "bad_request"
            _wait_in_flight(broker, 0)

            # GET with non-empty body refused.
            rep_get_body = uds_json_request(
                broker.socket_path,
                {
                    "schema": 1,
                    "endpoint_id": "local_model",
                    "method": "GET",
                    "path": "/v1/messages",
                    "body": "smuggled",
                },
            )
            assert rep_get_body["ok"] is False and rep_get_body["code"] == "bad_request"
        assert upstream.requests == []


def test_http_over_uds_valid_and_smuggling_rejected(uds_base_dir: Path, audit_ledger: Path) -> None:
    host_secret = "http-uds-cred-fixture"
    with MockUpstream() as upstream:
        policy = _make_local_policy(upstream.port, auth_profile="k")
        profiles = {"k": AuthProfile("k", "X-Api-Key", lambda: host_secret)}
        with EgressBroker(
            run_id="run-http-uds",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            auth_profiles=profiles,
            protocol="http",
        ) as broker:
            assert broker.socket_path is not None

            # 1. Valid HTTP/1.1-over-UDS request: caller auth stripped, host secret injected.
            body = b'{"msg":"ok"}'
            req = (
                b"POST /v1/egress/local_model/v1/messages HTTP/1.1\r\n"
                b"Host: ignored.example\r\n"
                b"Content-Type: application/json\r\n"
                b"Authorization: Bearer caller-bad\r\n"
                b"X-Api-Key: caller-bad\r\n"
                b"Cookie: a=b\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body
            )
            resp = _send_raw_uds(broker.socket_path, req)
            assert resp.startswith(b"HTTP/1.1 200 OK\r\n")
            assert b"Connection: close\r\n" in resp
            assert resp.endswith(b'{"ok":true}')
            assert len(upstream.requests) == 1
            assert upstream.requests[0]["headers"]["x-api-key"] == host_secret
            assert "authorization" not in upstream.requests[0]["headers"]
            assert "cookie" not in upstream.requests[0]["headers"]
            _wait_in_flight(broker, 0)

            # 2. Request smuggling attempts MUST all be rejected with 400 and zero upstream calls.
            smuggling_payloads = [
                # CL + TE conflict
                (
                    b"POST /v1/egress/local_model/v1/messages HTTP/1.1\r\n"
                    b"Content-Length: 5\r\n"
                    b"Transfer-Encoding: chunked\r\n\r\n"
                    b"0\r\n\r\n"
                ),
                # TE alone
                (b"POST /v1/egress/local_model/v1/messages HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
                # Duplicate Content-Length
                (
                    b"POST /v1/egress/local_model/v1/messages HTTP/1.1\r\n"
                    b"Content-Length: 2\r\n"
                    b"Content-Length: 4\r\n\r\n"
                    b"abcd"
                ),
                # CONNECT tunnel
                b"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n",
                # Absolute-URI proxy request
                b"POST http://evil.example/v1/messages HTTP/1.1\r\nHost: evil.example\r\n\r\n",
                # HTTP pipelining (2nd request trailing)
                (
                    b"POST /v1/egress/local_model/v1/messages HTTP/1.1\r\n"
                    b"Content-Length: 2\r\n\r\n"
                    b"ok"
                    b"POST /v1/egress/local_model/v1/messages HTTP/1.1\r\nContent-Length: 0\r\n\r\n"
                ),
                # Whitespace before colon
                (b"POST /v1/egress/local_model/v1/messages HTTP/1.1\r\nTransfer-Encoding : chunked\r\n\r\n"),
                # Obs-fold continuation line
                (b"POST /v1/egress/local_model/v1/messages HTTP/1.1\r\nContent-Type: text/plain\r\n folded\r\n\r\n"),
                # Duplicate Host header
                (b"POST /v1/egress/local_model/v1/messages HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n"),
                # Bare LF inside header block
                (b"POST /v1/egress/local_model/v1/messages HTTP/1.1\r\nContent-Type: text/plain\nX-Smug: 1\r\n\r\n"),
            ]
            for payload in smuggling_payloads:
                bad_resp = _send_raw_uds(broker.socket_path, payload)
                assert bad_resp.startswith(b"HTTP/1.1 400 Bad Request\r\n"), payload
                _wait_in_flight(broker, 0)
            assert len(upstream.requests) == 1


# -- 8. Secret Redaction in Errors, Reflected Responses, & Secret Providers -----------------------------------


def test_secret_never_echoed_in_errors_reflected_2xx_or_audit(uds_base_dir: Path, audit_ledger: Path) -> None:
    secret = "sensitive-cred-fixture-xyz789"
    with MockUpstream() as upstream:
        policy = _make_local_policy(upstream.port, auth_profile="k")
        profiles = {"k": AuthProfile("k", "Authorization", lambda: secret, prefix="Bearer ")}
        with EgressBroker(
            run_id="run-redact",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            auth_profiles=profiles,
        ) as broker:
            assert broker.socket_path is not None

            # 1. Upstream 500 echoes secret in body -> worker receives closed coded error, empty body.
            upstream.status = 500
            upstream.response_body = f"upstream crash with {secret}".encode()
            r_err = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
            )
            assert r_err["ok"] is False
            assert r_err["status"] == 500
            assert r_err["code"] == "upstream_http_error"
            assert r_err["body"] == ""
            assert secret not in json.dumps(r_err)
            _wait_in_flight(broker, 0)

            # 2. Upstream 200 reflects secret in body -> blocked as broker_internal_error.
            upstream.status = 200
            upstream.response_body = f"reflected {secret}".encode()
            r_ref = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
            )
            assert r_ref["ok"] is False
            assert r_ref["code"] == "broker_internal_error"
            assert r_ref["body"] == ""
            assert secret not in json.dumps(r_ref)
            _wait_in_flight(broker, 0)

            # 3. Upstream 200 reflects secret in allowed header -> header dropped.
            upstream.status = 200
            upstream.response_headers = {"Content-Type": f"text/plain; leak={secret}"}
            upstream.response_body = b"clean"
            r_hdr = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
            )
            assert r_hdr["ok"] is True
            assert "content-type" not in r_hdr["headers"]
            assert secret not in json.dumps(r_hdr)

    assert secret not in audit_ledger.read_text(encoding="utf-8")


def test_secret_providers_enforce_permissions_and_controls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sec_dir = tmp_path / "secrets"
    sec_dir.mkdir(mode=0o700)
    os.chmod(sec_dir, 0o700)

    good = sec_dir / "good.key"
    good.write_text("my-secret-value\n", encoding="utf-8")
    os.chmod(good, 0o600)
    assert file_secret_provider(good)() == "my-secret-value"

    # World-writable secret file refused.
    bad_mode = sec_dir / "bad.key"
    bad_mode.write_text("my-secret-value\n", encoding="utf-8")
    _make_world_writable(bad_mode)
    with pytest.raises(EgressBrokerError, match="trusted secret file"):
        file_secret_provider(bad_mode)()

    # Symlinked secret file refused.
    sym = sec_dir / "sym.key"
    sym.symlink_to(good)
    with pytest.raises(EgressBrokerError, match="trusted secret file"):
        file_secret_provider(sym)()

    # Env secret provider rejects unset and CRLF values.
    monkeypatch.delenv("SAFO_TEST_EGRESS_KEY", raising=False)
    with pytest.raises(EgressBrokerError, match="empty"):
        env_secret_provider("SAFO_TEST_EGRESS_KEY")()
    monkeypatch.setenv("SAFO_TEST_EGRESS_KEY", "abc\r\nInjected: 1")
    with pytest.raises(EgressBrokerError, match="control"):
        env_secret_provider("SAFO_TEST_EGRESS_KEY")()


# -- 9. Size Caps, Timeouts, Rate Limits, & Bounded Concurrency -----------------------------------------------


def test_oversize_request_and_response_caps(uds_base_dir: Path, audit_ledger: Path) -> None:
    with MockUpstream() as upstream:
        policy = _make_local_policy(
            upstream.port,
            auth_profile=None,
            max_request_bytes=64,
            max_response_bytes=32,
        )
        with EgressBroker(
            run_id="run-size",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
        ) as broker:
            assert broker.socket_path is not None

            # 1. Oversize decoded body rejected before upstream connect.
            r_req = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages", "body": "a" * 65},
            )
            assert r_req["ok"] is False and r_req["code"] == "size_limit_exceeded"
            _wait_in_flight(broker, 0)

            # 2. Huge length-prefix rejected before reading frame body.
            huge_hdr = struct.pack(">I", 100 * 1024 * 1024)
            r_huge = _read_framed_reply(_send_raw_uds(broker.socket_path, huge_hdr))
            assert r_huge["ok"] is False and r_huge["code"] == "size_limit_exceeded"
            assert upstream.requests == []
            _wait_in_flight(broker, 0)

            # 3. Oversize upstream response capped during stream.
            upstream.response_body = b"x" * 100
            r_resp = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages", "body": "ok"},
            )
            assert r_resp["ok"] is False and r_resp["code"] == "size_limit_exceeded"
            assert r_resp["body"] == ""


def test_http_429_no_retry_and_bounded_retry_after(uds_base_dir: Path, audit_ledger: Path) -> None:
    with MockUpstream() as upstream:
        upstream.status = 429
        upstream.response_headers = {"Retry-After": "15"}
        upstream.response_body = b"slow down"
        policy = _make_local_policy(upstream.port, auth_profile=None)
        with EgressBroker(
            run_id="run-429",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
        ) as broker:
            assert broker.socket_path is not None
            reply = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
            )
            assert reply == {
                "ok": False,
                "status": 429,
                "code": "rate_limited",
                "headers": {"retry-after": "15"},
                "body": "",
            }
            assert len(upstream.requests) == 1


def test_concurrency_cap_and_per_run_request_budget(uds_base_dir: Path, audit_ledger: Path) -> None:
    with MockUpstream() as upstream:
        upstream.gate = threading.Event()
        policy = _make_local_policy(
            upstream.port,
            auth_profile=None,
            max_in_flight=1,
            max_requests_per_run=2,
        )
        with EgressBroker(
            run_id="run-conc",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
        ) as broker:
            assert broker.socket_path is not None
            sock_path = broker.socket_path
            first_reply: list[dict[str, Any]] = []

            def _call_first() -> None:
                first_reply.append(
                    uds_json_request(
                        sock_path,
                        {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
                    )
                )

            t = threading.Thread(target=_call_first)
            t.start()
            assert upstream.entered.wait(timeout=3.0)

            # While request 1 is in flight, a 2nd concurrent request is immediately rate-limited.
            r_busy = uds_json_request(
                sock_path,
                {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
            )
            assert r_busy["ok"] is False and r_busy["code"] == "rate_limited"

            # Release request 1 -> completes.
            upstream.gate.set()
            t.join(timeout=3.0)
            assert len(first_reply) == 1 and first_reply[0]["ok"] is True
            _wait_in_flight(broker, 0)

            # Request 2 succeeds (reaches max_requests_per_run=2).
            r2 = uds_json_request(
                sock_path,
                {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
            )
            assert r2["ok"] is True
            _wait_in_flight(broker, 0)

            # Request 3 exceeds max_requests_per_run -> refused without touching upstream.
            r3 = uds_json_request(
                sock_path,
                {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
            )
            assert r3["ok"] is False and r3["code"] == "rate_limited"
            assert len(upstream.requests) == 2


def test_uds_slow_client_and_upstream_timeout_enforced(uds_base_dir: Path, audit_ledger: Path) -> None:
    with MockUpstream() as upstream:
        # 1. Slow UDS client sends 2 bytes and stalls -> broker cuts it off at uds_timeout_s.
        policy = _make_local_policy(upstream.port, auth_profile=None, connect_timeout_s=1.0, read_timeout_s=5.0)
        with EgressBroker(
            run_id="run-slow-uds",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            uds_timeout_s=0.15,
        ) as broker:
            assert broker.socket_path is not None
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as slow:
                slow.settimeout(2.0)
                slow.connect(str(broker.socket_path))
                slow.sendall(b"\x00\x00")
                raw = slow.recv(4096)
                reply = _read_framed_reply(raw)
                assert reply["ok"] is False and reply["code"] == "bad_request"

        # 2. Upstream timeout via slow dial raising TimeoutError.
        def _timeout_dial(_ip: str, _port: int, _timeout: float) -> socket.socket:
            raise TimeoutError("simulated connect timeout")

        with EgressBroker(
            run_id="run-up-to",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            dial=_timeout_dial,
        ) as broker:
            assert broker.socket_path is not None
            r_to = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
            )
            assert r_to["ok"] is False and r_to["code"] == "upstream_timeout"

        # 3. Upstream read timeout via monotonic clock advancing past read_timeout_s after connect.
        now_box = [0.0]

        def _controlled_clock() -> float:
            return now_box[0]

        def _advancing_dial(ip: str, port: int, timeout: float) -> socket.socket:
            sock = socket.create_connection((ip, port), timeout=timeout)
            now_box[0] = 100.0
            return sock

        with EgressBroker(
            run_id="run-read-to",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            dial=_advancing_dial,
            clock=_controlled_clock,
        ) as broker:
            assert broker.socket_path is not None
            r_rto = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
            )
            assert r_rto["ok"] is False and r_rto["code"] == "upstream_timeout"


# -- 10. Two-Phase Audit Chain Fail-Closed Enforcement --------------------------------------------------------


def test_halted_broker_reply_is_deterministic_for_client(uds_base_dir: Path, audit_ledger: Path) -> None:
    """An already-halted broker refuses without racing the client's send (no BrokenPipeError)."""
    with MockUpstream() as upstream:
        policy = _make_local_policy(upstream.port, auth_profile=None)
        with EgressBroker(
            run_id="run-halted-det",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
        ) as broker:
            assert broker.socket_path is not None
            broker._audit_halted.set()
            for _ in range(20):
                reply = uds_json_request(
                    broker.socket_path,
                    {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
                )
                assert reply["ok"] is False and reply["code"] == "broker_audit_failed"
            assert upstream.requests == []


def test_uds_client_reads_reply_after_broken_pipe_on_send(tmp_path: Path) -> None:
    """If the peer closes early after writing a reply, the client still surfaces the structured reply."""
    sock_path = Path(tempfile.mkdtemp(prefix="safo-uds-")) / "s.sock"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(sock_path))
    server.listen(1)

    def _serve() -> None:
        conn, _ = server.accept()
        payload = json.dumps({"ok": False, "code": "broker_audit_failed"}).encode("ascii")
        conn.sendall(struct.pack(">I", len(payload)) + payload)
        conn.close()

    t = threading.Thread(target=_serve)
    t.start()
    try:
        big = {"schema": 1, "pad": "x" * (1 << 20)}
        reply = uds_json_request(sock_path, big, max_response_bytes=1 << 16)
        assert reply["code"] == "broker_audit_failed"
    finally:
        t.join(timeout=5.0)
        server.close()
        sock_path.unlink(missing_ok=True)
        sock_path.parent.rmdir()


@pytest.mark.parametrize(
    ("ip", "expected"),
    [
        ("127.0.0.1", True),
        ("::1", True),
        ("10.1.2.3", True),
        ("172.16.5.5", True),
        ("192.168.1.20", True),
        ("fd00::1", True),
        ("8.8.8.8", False),
        ("2606:4700:4700::1111", False),
        ("100.64.0.1", False),
        ("169.254.169.254", False),
        ("fe80::1", False),
        ("0.0.0.1", False),
        ("224.0.0.1", False),
    ],
)
def test_local_profile_allows_only_loopback_and_private(ip: str, expected: bool) -> None:
    assert is_ip_allowed(ipaddress.ip_address(ip), local_profile=True) is expected


def test_expected_uid_override_rejected(uds_base_dir: Path, audit_ledger: Path) -> None:
    with MockUpstream() as upstream:
        policy = _make_local_policy(upstream.port, auth_profile=None)
        kwargs: dict[str, Any] = {
            "run_id": "run-uid",
            "worker_class": "implementer",
            "policy": policy,
            "audit_ledger": audit_ledger,
            "socket_base_dir": uds_base_dir,
        }
        with pytest.raises(EgressBrokerError, match="expected_uid"):
            EgressBroker(**kwargs, expected_uid=os.geteuid() + 1)
        EgressBroker(**kwargs, expected_uid=os.geteuid())
        EgressBroker(**kwargs, expected_uid=None)


@pytest.mark.parametrize("weakness", ["cert_none", "cert_optional", "no_hostname", "tls11"])
def test_insecure_custom_ssl_context_rejected(
    uds_base_dir: Path, audit_ledger: Path, tls_materials: tuple[Path, Path, ssl.SSLContext], weakness: str
) -> None:
    ctx = ssl.create_default_context()
    if weakness == "cert_none":
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    elif weakness == "cert_optional":
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_OPTIONAL
    elif weakness == "no_hostname":
        ctx.check_hostname = False
    else:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    policy = _make_local_policy(1, auth_profile=None)
    with pytest.raises(EgressBrokerError, match="ssl_context"):
        EgressBroker(
            run_id="run-badctx",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            ssl_context=ctx,
        )
    _cert, _key, good_ctx = tls_materials
    EgressBroker(
        run_id="run-goodctx",
        worker_class="implementer",
        policy=policy,
        audit_ledger=audit_ledger,
        socket_base_dir=uds_base_dir,
        ssl_context=good_ctx,
    )


def test_helper_pools_are_per_purpose(uds_base_dir: Path, audit_ledger: Path) -> None:
    """Stuck secret helpers saturate only the secret pool, with a diagnostic reason; DNS pool is unaffected."""
    with MockUpstream() as upstream:
        policy = _make_local_policy(upstream.port, auth_profile=None)
        with EgressBroker(
            run_id="run-pools",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
        ) as broker:
            release = threading.Event()
            cap = broker._max_active_helpers
            for _ in range(cap):
                with pytest.raises(egress_broker._RequestRefusal) as ei:
                    broker._run_bounded_call(
                        lambda: release.wait(timeout=5.0),
                        0.05,
                        timeout_code="broker_internal_error",
                        timeout_reason="auth_provider_timeout",
                        purpose="secret",
                    )
                assert ei.value.audit_reason == "auth_provider_timeout"
            try:
                assert broker._stuck_by_purpose["secret"] == cap
                with pytest.raises(egress_broker._RequestRefusal) as ei2:
                    broker._run_bounded_call(
                        lambda: 1,
                        1.0,
                        timeout_code="broker_internal_error",
                        timeout_reason="auth_provider_timeout",
                        purpose="secret",
                    )
                assert ei2.value.audit_reason == "helper_stuck_cap_secret"
                # Unrelated DNS purpose still works.
                assert (
                    broker._run_bounded_call(
                        lambda: 7,
                        1.0,
                        timeout_code="upstream_timeout",
                        timeout_reason="dns_timeout",
                        purpose="dns",
                    )
                    == 7
                )
            finally:
                release.set()
            deadline = time.monotonic() + 5.0
            while broker._active_helpers and time.monotonic() < deadline:
                time.sleep(0.02)
            assert broker._active_helpers == 0
            assert broker._stuck_by_purpose.get("secret", 0) == 0


def test_audit_chain_pre_dispatch_failure_blocks_upstream(uds_base_dir: Path, tmp_path: Path) -> None:
    # World-writable audit directory forces audit_chain.append to fail closed with AuditChainError.
    bad_audit_dir = tmp_path / "bad_audit"
    bad_audit_dir.mkdir()
    _make_world_writable(bad_audit_dir)
    try:
        with MockUpstream() as upstream:
            policy = _make_local_policy(upstream.port, auth_profile=None)
            with EgressBroker(
                run_id="run-audfail",
                worker_class="implementer",
                policy=policy,
                audit_ledger=bad_audit_dir / "egress.jsonl",
                socket_base_dir=uds_base_dir,
            ) as broker:
                assert broker.socket_path is not None
                reply = uds_json_request(
                    broker.socket_path,
                    {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
                )
                assert reply["ok"] is False
                assert reply["code"] == "broker_audit_failed"
            assert upstream.requests == []
    finally:
        os.chmod(bad_audit_dir, 0o700)


def test_audit_chain_post_dispatch_failure_halts_subsequent_requests(
    uds_base_dir: Path, audit_ledger: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_append = audit_chain.append
    calls = 0

    def _fail_on_result(ledger_path: Path | str, event: str, actor: str, detail: dict[str, Any] | None = None) -> Any:
        nonlocal calls
        calls += 1
        if event == "egress_result":
            raise audit_chain.AuditChainError("simulated closing write fault")
        return real_append(ledger_path, event, actor, detail)

    monkeypatch.setattr(audit_chain, "append", _fail_on_result)

    with MockUpstream() as upstream:
        policy = _make_local_policy(upstream.port, auth_profile=None)
        with EgressBroker(
            run_id="run-audhalt",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
        ) as broker:
            assert broker.socket_path is not None
            # 1st call: egress_attempt succeeds, upstream executes, egress_result fails -> broker_audit_failed.
            r1 = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
            )
            assert r1["ok"] is False and r1["code"] == "broker_audit_failed"
            assert len(upstream.requests) == 1

            # 2nd call: broker is latched halted -> immediately refuses without touching upstream.
            r2 = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
            )
            assert r2["ok"] is False and r2["code"] == "broker_audit_failed"
            assert len(upstream.requests) == 1


# -- 11. Closed-Schema Policy JSON Loading & Validation -------------------------------------------------------


def test_load_egress_policy_valid_and_hostile_rejections(tmp_path: Path) -> None:
    user_dir = tmp_path / "user_cfg"
    user_dir.mkdir(mode=0o700)
    os.chmod(user_dir, 0o700)
    missing_sys = Path("/nonexistent-safo-system-policy-test-dir")

    valid_doc: dict[str, Any] = {
        "schema": 1,
        "endpoints": {
            "model_https": {
                "scheme": "https",
                "host": "api.example.com",
                "port": 443,
                "methods": ["POST"],
                "path_prefixes": ["/v1/messages"],
                "auth_profile": "vendor_key",
                "connect_timeout_s": 10,
                "read_timeout_s": 120,
            }
        },
        "worker_classes": {
            "implementer": {
                "allowed_endpoints": ["model_https"],
                "max_request_bytes": 4194304,
                "max_response_bytes": 16777216,
                "max_requests_per_run": 200,
                "max_in_flight": 2,
            }
        },
    }
    policy_file = user_dir / "egress-policy.json"
    policy_file.write_text(json.dumps(valid_doc), encoding="utf-8")
    os.chmod(policy_file, 0o600)

    source, loaded = load_egress_policy(user_dir=user_dir, system_dir=missing_sys)
    assert source.scope == "user"
    assert loaded.endpoints["model_https"].host == "api.example.com"
    assert loaded.worker_classes["implementer"].max_in_flight == 2

    # Duplicate keys in JSON rejected by system_policy / bounded.loads.
    policy_file.write_text('{"schema":1,"schema":1,"endpoints":{},"worker_classes":{}}', encoding="utf-8")
    with pytest.raises(EgressBrokerError, match="policy load refused"):
        load_egress_policy(user_dir=user_dir, system_dir=missing_sys)

    # Hostile policy dicts rejected by parse_egress_policy.
    hostile_mutations: list[dict[str, Any]] = [
        # Unknown top-level key
        {**valid_doc, "extra": True},
        # Secret-shaped key inside policy JSON
        {**valid_doc, "api_key": "never-here"},
        # Bare '/' wildcard prefix
        {
            **valid_doc,
            "endpoints": {
                "model_https": {**valid_doc["endpoints"]["model_https"], "path_prefixes": ["/"]},
            },
        },
        # Wildcard host
        {
            **valid_doc,
            "endpoints": {
                "model_https": {**valid_doc["endpoints"]["model_https"], "host": "*.example.com"},
            },
        },
        # Unknown endpoint reference in worker_class
        {
            **valid_doc,
            "worker_classes": {"implementer": {"allowed_endpoints": ["does_not_exist"]}},
        },
        # Non-boolean local_profile
        {
            **valid_doc,
            "endpoints": {
                "model_https": {**valid_doc["endpoints"]["model_https"], "local_profile": "true"},
            },
        },
        # Out-of-range connect_timeout_s
        {
            **valid_doc,
            "endpoints": {
                "model_https": {**valid_doc["endpoints"]["model_https"], "connect_timeout_s": 0.1},
            },
        },
        # Disallowed method DELETE
        {
            **valid_doc,
            "endpoints": {
                "model_https": {**valid_doc["endpoints"]["model_https"], "methods": ["DELETE"]},
            },
        },
    ]
    for bad in hostile_mutations:
        with pytest.raises(EgressBrokerError):
            parse_egress_policy(bad)


# -- 12. Daybreak Round-1 Security Regression Tests (R1-01 through R1-06) -------------------------------------


def test_r1_01_default_ssl_context_ignores_ambient_ssl_cert_file(
    uds_base_dir: Path,
    audit_ledger: Path,
    tls_materials: tuple[Path, Path, ssl.SSLContext],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cert_path, key_path, _client_ctx = tls_materials
    secret = "ambient-ca-must-never-get-this"

    # Point ambient SSL_CERT_FILE at our self-signed cert; _default_ssl_context MUST ignore it.
    monkeypatch.setenv("SSL_CERT_FILE", str(cert_path))
    monkeypatch.setenv("SSL_CERT_DIR", str(cert_path.parent))

    # User-owned CA candidate outside root-owned system dirs must fail closed.
    with pytest.raises(EgressBrokerError, match="trusted root-owned system CA"):
        egress_broker._default_ssl_context(candidates=(str(cert_path),))

    # Verify default SSL context built from trusted system CA refuses the self-signed server and sends zero creds.
    try:
        default_ctx = egress_broker._default_ssl_context()
    except EgressBrokerError:
        pytest.skip("sandbox lacks root-owned system CA bundle")

    with MockUpstream(tls=(cert_path, key_path)) as upstream:

        def _bridge(ip: str, port: int, timeout: float) -> socket.socket:
            return socket.create_connection(("127.0.0.1", upstream.port), timeout=timeout)

        policy = EgressPolicy(
            endpoints={
                "ext": EndpointPolicy(
                    endpoint_id="ext",
                    scheme="https",
                    host="api.example.com",
                    port=443,
                    methods=("POST",),
                    path_prefixes=("/v1/messages",),
                    auth_profile="k",
                    local_profile=False,
                ),
            },
            worker_classes={"implementer": WorkerClassPolicy("implementer", ("ext",))},
        )
        profiles = {"k": AuthProfile("k", "Authorization", lambda: secret, prefix="Bearer ")}
        with EgressBroker(
            run_id="run-r1-01",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            auth_profiles=profiles,
            resolver=_fake_resolver({"api.example.com": ["93.184.216.34"]}),
            dial=_bridge,
            ssl_context=default_ctx,
        ) as broker:
            assert broker.socket_path is not None
            reply = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "ext", "method": "POST", "path": "/v1/messages"},
            )
            assert reply["ok"] is False
            assert reply["code"] == "upstream_http_error"
            assert upstream.requests == []


@pytest.mark.parametrize(
    "transform",
    [
        lambda s: base64.b64encode(s.encode()).decode(),
        lambda s: base64.b64encode(s.encode()).decode().rstrip("="),
        lambda s: base64.urlsafe_b64encode(s.encode()).decode(),
        lambda s: s.encode().hex(),
        lambda s: s.encode().hex().upper(),
    ],
)
def test_r1_02_encoded_secret_reflection_blocked(uds_base_dir: Path, audit_ledger: Path, transform: Any) -> None:
    secret = "encoded-reflection-cred-42!"
    encoded = transform(secret)
    with MockUpstream() as upstream:
        upstream.response_body = f"leaked:{encoded}".encode()
        policy = _make_local_policy(upstream.port, auth_profile="k")
        profiles = {"k": AuthProfile("k", "Authorization", lambda: secret, prefix="Bearer ")}
        with EgressBroker(
            run_id="run-r1-02",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            auth_profiles=profiles,
        ) as broker:
            assert broker.socket_path is not None
            reply = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
            )
            assert reply["ok"] is False
            assert reply["code"] == "broker_internal_error"
            assert reply["body"] == ""
            assert encoded not in json.dumps(reply)


def test_r1_03_stalled_dns_resolver_and_secret_provider_bounded(uds_base_dir: Path, audit_ledger: Path) -> None:
    release_dns = threading.Event()
    dns_calls = 0

    def _flaky_resolver(host: str, port: int, *_a: Any, **_kw: Any) -> list[Any]:
        nonlocal dns_calls
        dns_calls += 1
        if dns_calls == 1:
            release_dns.wait(timeout=5.0)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    with MockUpstream() as upstream:
        # 1. Stalled DNS resolver must time out cleanly and free max_in_flight=1 for the next request.
        dns_policy = EgressPolicy(
            endpoints={
                "local_named": EndpointPolicy(
                    endpoint_id="local_named",
                    scheme="http",
                    host="localhost",
                    port=upstream.port,
                    methods=("POST",),
                    path_prefixes=("/v1/messages",),
                    local_profile=True,
                    connect_timeout_s=1.0,
                    read_timeout_s=5.0,
                ),
            },
            worker_classes={
                "implementer": WorkerClassPolicy("implementer", ("local_named",), max_in_flight=1),
            },
        )
        try:
            with EgressBroker(
                run_id="run-r1-03-dns",
                worker_class="implementer",
                policy=dns_policy,
                audit_ledger=audit_ledger,
                socket_base_dir=uds_base_dir,
                resolver=_flaky_resolver,
            ) as broker:
                assert broker.socket_path is not None
                r1 = uds_json_request(
                    broker.socket_path,
                    {"schema": 1, "endpoint_id": "local_named", "method": "POST", "path": "/v1/messages"},
                )
                assert r1["ok"] is False and r1["code"] == "upstream_timeout"
                _wait_in_flight(broker, 0)
                # Slot is freed: 2nd request succeeds immediately.
                r2 = uds_json_request(
                    broker.socket_path,
                    {"schema": 1, "endpoint_id": "local_named", "method": "POST", "path": "/v1/messages"},
                )
                assert r2["ok"] is True
        finally:
            release_dns.set()

        # 2. Stalled secret_provider must time out cleanly and free max_in_flight=1.
        release_sec = threading.Event()
        sec_calls = 0

        def _flaky_secret() -> str:
            nonlocal sec_calls
            sec_calls += 1
            if sec_calls == 1:
                release_sec.wait(timeout=5.0)
            return "recovered-cred-value"

        sec_policy = _make_local_policy(
            upstream.port,
            auth_profile="k",
            max_in_flight=1,
            connect_timeout_s=1.0,
            read_timeout_s=5.0,
        )
        profiles = {"k": AuthProfile("k", "Authorization", _flaky_secret, prefix="Bearer ")}
        try:
            with EgressBroker(
                run_id="run-r1-03-sec",
                worker_class="implementer",
                policy=sec_policy,
                audit_ledger=audit_ledger,
                socket_base_dir=uds_base_dir,
                auth_profiles=profiles,
            ) as broker:
                assert broker.socket_path is not None
                s1 = uds_json_request(
                    broker.socket_path,
                    {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
                )
                assert s1["ok"] is False and s1["code"] == "broker_internal_error"
                _wait_in_flight(broker, 0)
                s2 = uds_json_request(
                    broker.socket_path,
                    {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
                )
                assert s2["ok"] is True
        finally:
            release_sec.set()


def test_r1_04_concurrent_start_and_close_leaves_no_leaked_socket_or_dir(
    uds_base_dir: Path, audit_ledger: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy = _make_local_policy(9999, auth_profile=None)
    orig_create = egress_broker._create_private_run_dir
    entered_start = threading.Event()
    resume_start = threading.Event()

    def _paused_create(base_dir: Path, run_id: str) -> tuple[int, int, Path]:
        res = orig_create(base_dir, run_id)
        entered_start.set()
        resume_start.wait(timeout=3.0)
        return res

    monkeypatch.setattr(egress_broker, "_create_private_run_dir", _paused_create)
    broker = EgressBroker(
        run_id="run-r1-04",
        worker_class="implementer",
        policy=policy,
        audit_ledger=audit_ledger,
        socket_base_dir=uds_base_dir,
    )
    start_errors: list[BaseException] = []

    def _run_start() -> None:
        try:
            broker.start()
        except BaseException as exc:
            start_errors.append(exc)

    t_start = threading.Thread(target=_run_start)
    t_start.start()
    assert entered_start.wait(timeout=3.0)

    # Call close() while start() is mid-flight, then allow start() to resume.
    t_close = threading.Thread(target=broker.close)
    t_close.start()
    time.sleep(0.05)
    resume_start.set()
    t_start.join(timeout=3.0)
    t_close.join(timeout=3.0)

    assert not start_errors
    assert not (uds_base_dir / "run-r1-04").exists()


def test_r1_05_sigterm_automatically_unlinks_socket_and_allows_reuse(uds_base_dir: Path, audit_ledger: Path) -> None:
    policy = _make_local_policy(9999, auth_profile=None)
    broker1 = EgressBroker(
        run_id="run-r1-05",
        worker_class="implementer",
        policy=policy,
        audit_ledger=audit_ledger,
        socket_base_dir=uds_base_dir,
    )
    prev = install_signal_handlers(broker1)
    try:
        sock_path = broker1.start()
        run_dir = broker1.run_dir
        assert sock_path.exists() and run_dir is not None and run_dir.exists()
        # Deliver SIGTERM WITHOUT calling broker1.close().
        os.kill(os.getpid(), signal.SIGTERM)
        assert broker1._accept_thread is not None
        broker1._accept_thread.join(timeout=3.0)
        assert not sock_path.exists()
        assert not run_dir.exists()
    finally:
        restore_signal_handlers(prev)

    # Because SIGTERM cleaned up deterministically, reusing the same run_id succeeds.
    with EgressBroker(
        run_id="run-r1-05",
        worker_class="implementer",
        policy=policy,
        audit_ledger=audit_ledger,
        socket_base_dir=uds_base_dir,
    ) as broker2:
        assert broker2.socket_path is not None and broker2.socket_path.exists()


def test_r1_06_concurrent_audit_halt_blocks_already_admitted_request(
    uds_base_dir: Path, audit_ledger: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_append = audit_chain.append
    attempt_count = 0
    b_paused_after_attempt = threading.Event()
    a_failed_result = threading.Event()
    count_lock = threading.Lock()

    def _fail_result(ledger_path: Path | str, event: str, actor: str, detail: dict[str, Any] | None = None) -> Any:
        if event == "egress_result":
            raise audit_chain.AuditChainError("simulated closing audit failure")
        return real_append(ledger_path, event, actor, detail)

    monkeypatch.setattr(audit_chain, "append", _fail_result)

    with MockUpstream() as upstream:
        # Hold Request A at upstream until Request B has completed its egress_attempt and paused.
        upstream.gate = threading.Event()
        policy = _make_local_policy(upstream.port, auth_profile=None, max_in_flight=2)
        with EgressBroker(
            run_id="run-r1-06",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
        ) as broker:
            orig_attempt = broker._append_attempt_serialized

            def _pause_second_attempt(detail: dict[str, Any]) -> bool:
                nonlocal attempt_count
                ok = orig_attempt(detail)
                with count_lock:
                    attempt_count += 1
                    idx = attempt_count
                if idx == 2:
                    b_paused_after_attempt.set()
                    a_failed_result.wait(timeout=3.0)
                return ok

            monkeypatch.setattr(broker, "_append_attempt_serialized", _pause_second_attempt)
            assert broker.socket_path is not None
            sock_path = broker.socket_path
            replies: dict[str, dict[str, Any]] = {}

            def _req_a() -> None:
                replies["a"] = uds_json_request(
                    sock_path,
                    {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
                )
                a_failed_result.set()

            def _req_b() -> None:
                replies["b"] = uds_json_request(
                    sock_path,
                    {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
                )

            ta = threading.Thread(target=_req_a)
            ta.start()
            assert upstream.entered.wait(timeout=3.0)

            tb = threading.Thread(target=_req_b)
            tb.start()
            assert b_paused_after_attempt.wait(timeout=3.0)

            # Release Request A -> its egress_result fails -> sets _audit_halted -> Request B resumes.
            upstream.gate.set()
            ta.join(timeout=3.0)
            tb.join(timeout=3.0)

            assert replies["a"]["ok"] is False and replies["a"]["code"] == "broker_audit_failed"
            assert replies["b"]["ok"] is False and replies["b"]["code"] == "broker_audit_failed"
            # Upstream MUST have seen ONLY Request A (Request B was blocked before dispatch!).
            assert len(upstream.requests) == 1


# -- 13. Daybreak Round-2 Security Regression Tests (R2-01 through R2-03) -------------------------------------


def test_r2_01_audit_halt_between_connect_and_request_blocks_send(
    uds_base_dir: Path, audit_ledger: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pause Request B inside connect/dial AFTER TCP connect, fail Request A's egress_result, prove B never sends."""
    real_append = audit_chain.append
    dial_count = 0
    dial_lock = threading.Lock()
    b_connected = threading.Event()
    a_failed_result = threading.Event()

    def _fail_result(ledger_path: Path | str, event: str, actor: str, detail: dict[str, Any] | None = None) -> Any:
        if event == "egress_result":
            raise audit_chain.AuditChainError("simulated closing audit failure")
        return real_append(ledger_path, event, actor, detail)

    monkeypatch.setattr(audit_chain, "append", _fail_result)

    with MockUpstream() as upstream:
        upstream.gate = threading.Event()
        policy = _make_local_policy(upstream.port, auth_profile="k", max_in_flight=2)
        profiles = {"k": AuthProfile("k", "Authorization", lambda: "r2-01-cred-value", prefix="Bearer ")}

        def _pausing_dial(ip: str, port: int, timeout: float) -> socket.socket:
            nonlocal dial_count
            sock = socket.create_connection((ip, port), timeout=timeout)
            with dial_lock:
                dial_count += 1
                idx = dial_count
            if idx == 2:
                # Request B has finished TCP connect() and pauses right before conn.request().
                b_connected.set()
                a_failed_result.wait(timeout=3.0)
            return sock

        with EgressBroker(
            run_id="run-r2-01",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            auth_profiles=profiles,
            dial=_pausing_dial,
        ) as broker:
            assert broker.socket_path is not None
            sock_path = broker.socket_path
            replies: dict[str, dict[str, Any]] = {}

            def _req_a() -> None:
                replies["a"] = uds_json_request(
                    sock_path,
                    {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
                )
                a_failed_result.set()

            def _req_b() -> None:
                replies["b"] = uds_json_request(
                    sock_path,
                    {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
                )

            ta = threading.Thread(target=_req_a)
            ta.start()
            assert upstream.entered.wait(timeout=3.0)

            tb = threading.Thread(target=_req_b)
            tb.start()
            assert b_connected.wait(timeout=3.0)

            # Release Request A -> egress_result fails -> _audit_halted set -> Request B must abort before send.
            upstream.gate.set()
            ta.join(timeout=3.0)
            tb.join(timeout=3.0)

            assert replies["a"]["ok"] is False and replies["a"]["code"] == "broker_audit_failed"
            assert replies["b"]["ok"] is False and replies["b"]["code"] == "broker_audit_failed"
            assert len(upstream.requests) == 1


def test_r2_02_helper_cap_reserves_slot_under_concurrency(uds_base_dir: Path, audit_ledger: Path) -> None:
    """With max_in_flight=2 (_max_active_helpers=4), 3 stalled + 2 concurrent callers cannot exceed cap=4."""
    release_all = threading.Event()
    entered_count = 0
    max_observed = 0
    cnt_lock = threading.Lock()

    def _blocking_secret() -> str:
        nonlocal entered_count, max_observed
        with cnt_lock:
            entered_count += 1
            if entered_count > max_observed:
                max_observed = entered_count
        release_all.wait(timeout=15.0)
        return "never-used"

    with MockUpstream() as upstream:
        policy = _make_local_policy(
            upstream.port,
            auth_profile="k",
            max_in_flight=2,
            connect_timeout_s=1.0,
            read_timeout_s=5.0,
        )
        profiles = {"k": AuthProfile("k", "Authorization", _blocking_secret, prefix="Bearer ")}
        try:
            with EgressBroker(
                run_id="run-r2-02",
                worker_class="implementer",
                policy=policy,
                audit_ledger=audit_ledger,
                socket_base_dir=uds_base_dir,
                auth_profiles=profiles,
            ) as broker:
                assert broker.socket_path is not None
                assert broker._max_active_helpers == 4
                sock_path = broker.socket_path

                # Stall 3 helper threads sequentially (each times out at 1s).
                for _ in range(3):
                    r = uds_json_request(
                        sock_path,
                        {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
                    )
                    assert r["ok"] is False and r["code"] == "broker_internal_error"
                    _wait_in_flight(broker, 0)
                assert broker._active_helpers == 3

                # Now launch 2 concurrent requests when only 1 helper slot remains (3 of 4 used).
                barrier = threading.Barrier(2)
                results: list[dict[str, Any]] = []
                res_lock = threading.Lock()

                def _concurrent_call() -> None:
                    barrier.wait(timeout=3.0)
                    rep = uds_json_request(
                        sock_path,
                        {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
                    )
                    with res_lock:
                        results.append(rep)

                t1 = threading.Thread(target=_concurrent_call)
                t2 = threading.Thread(target=_concurrent_call)
                t1.start()
                t2.start()
                t1.join(timeout=5.0)
                t2.join(timeout=5.0)

                assert len(results) == 2
                codes = sorted(r["code"] for r in results)
                assert codes == ["broker_internal_error", "rate_limited"]
                assert max_observed == 4
                assert broker._active_helpers <= 4
        finally:
            release_all.set()


@pytest.mark.parametrize(
    "encoded_form",
    [
        "abc%2Ddef-cred!",
        "abc%2ddef%2dcred%21",
        "%61%62%63%2d%64%65%66%2d%63%72%65%64%21",
        "abc%252Ddef-cred!",
    ],
)
def test_r2_03_percent_encoded_secret_reflection_blocked_in_body_and_headers(
    uds_base_dir: Path, audit_ledger: Path, encoded_form: str
) -> None:
    secret = "abc-def-cred!"
    with MockUpstream() as upstream:
        policy = _make_local_policy(upstream.port, auth_profile="k")
        profiles = {"k": AuthProfile("k", "Authorization", lambda: secret, prefix="Bearer ")}
        with EgressBroker(
            run_id="run-r2-03",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            auth_profiles=profiles,
        ) as broker:
            assert broker.socket_path is not None

            # 1. Reflected in 2xx body -> blocked completely.
            upstream.response_headers = {"Content-Type": "text/plain"}
            upstream.response_body = f"body:{encoded_form}".encode()
            r_body = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
            )
            assert r_body["ok"] is False
            assert r_body["code"] == "broker_internal_error"
            assert r_body["body"] == ""
            assert encoded_form not in json.dumps(r_body)

            # 2. Reflected in allowlisted response header -> header stripped.
            upstream.response_headers = {"Content-Type": f"text/plain; x={encoded_form}"}
            upstream.response_body = b"safe-body"
            r_hdr = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
            )
            assert r_hdr["ok"] is True
            assert "content-type" not in r_hdr["headers"]
            assert encoded_form not in json.dumps(r_hdr)


# -- 14. Daybreak Round-3 Security Regression Test (R3-01) ----------------------------------------------------


def test_r3_01_send_serialized_with_audit_halt_closes_check_to_send_gap(
    uds_base_dir: Path, audit_ledger: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Prove conn.request() is serialized with egress_result failure under _audit_lock after connect() completes."""
    real_append = audit_chain.append
    real_connect = egress_broker._PinnedHTTPConnection.connect
    real_request = egress_broker._PinnedHTTPConnection.request
    request_calls = 0
    connect_calls = 0
    req_lock = threading.Lock()
    b_post_connect = threading.Event()
    a_in_result = threading.Event()
    b_waiting_on_send_lock = threading.Event()

    def _counting_connect(self: Any) -> None:
        real_connect(self)
        with req_lock:
            nonlocal connect_calls
            connect_calls += 1
            idx = connect_calls
        if idx == 2:
            # Fires strictly AFTER Request B's conn.connect() succeeds (past connect()'s expiry check).
            assert a_in_result.wait(timeout=3.0)
            b_post_connect.set()

    def _counting_request(self: Any, *args: Any, **kwargs: Any) -> None:
        with req_lock:
            nonlocal request_calls
            request_calls += 1
        real_request(self, *args, **kwargs)

    class _ObservedLock:
        """Wraps a real Lock and signals when a 2nd thread attempts to acquire it while held."""

        def __init__(self) -> None:
            self._inner = threading.Lock()
            self._held = False
            self._meta = threading.Lock()

        def __enter__(self) -> None:
            with self._meta:
                contended = self._held
            if contended and b_post_connect.is_set():
                b_waiting_on_send_lock.set()
            self._inner.acquire()
            with self._meta:
                self._held = True

        def __exit__(self, *_exc: object) -> None:
            with self._meta:
                self._held = False
            self._inner.release()

    def _synchronized_fail_result(
        ledger_path: Path | str, event: str, actor: str, detail: dict[str, Any] | None = None
    ) -> Any:
        if event == "egress_result":
            # Hold _audit_lock until Request B finishes connect() AND actually reaches _audit_lock before send.
            a_in_result.set()
            assert b_post_connect.wait(timeout=3.0)
            assert b_waiting_on_send_lock.wait(timeout=3.0)
            raise audit_chain.AuditChainError("simulated closing audit failure")
        return real_append(ledger_path, event, actor, detail)

    monkeypatch.setattr(egress_broker._PinnedHTTPConnection, "connect", _counting_connect)
    monkeypatch.setattr(egress_broker._PinnedHTTPConnection, "request", _counting_request)
    monkeypatch.setattr(audit_chain, "append", _synchronized_fail_result)

    with MockUpstream() as upstream:
        upstream.gate = threading.Event()
        policy = _make_local_policy(upstream.port, auth_profile="k", max_in_flight=2)
        profiles = {"k": AuthProfile("k", "Authorization", lambda: "r3-01-cred-value", prefix="Bearer ")}

        with EgressBroker(
            run_id="run-r3-01",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            auth_profiles=profiles,
        ) as broker:
            monkeypatch.setattr(broker, "_audit_lock", _ObservedLock())
            assert broker.socket_path is not None
            sock_path = broker.socket_path
            replies: dict[str, dict[str, Any]] = {}
            b_attempted = threading.Event()
            orig_attempt = broker._append_attempt_serialized
            att_count = 0
            att_lock = threading.Lock()

            def _track_attempt(detail: dict[str, Any]) -> bool:
                nonlocal att_count
                ok = orig_attempt(detail)
                with att_lock:
                    att_count += 1
                    idx = att_count
                if idx == 2:
                    b_attempted.set()
                return ok

            monkeypatch.setattr(broker, "_append_attempt_serialized", _track_attempt)

            def _req_a() -> None:
                replies["a"] = uds_json_request(
                    sock_path,
                    {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
                )

            def _req_b() -> None:
                replies["b"] = uds_json_request(
                    sock_path,
                    {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
                )

            ta = threading.Thread(target=_req_a)
            ta.start()
            assert upstream.entered.wait(timeout=3.0)

            tb = threading.Thread(target=_req_b)
            tb.start()
            assert b_attempted.wait(timeout=3.0)

            # Release Request A -> enters egress_result (holding _audit_lock) -> B finishes connect() and blocks
            # directly on _audit_lock -> A fails & sets _audit_halted -> B wakes, sees _audit_halted, never sends.
            upstream.gate.set()
            ta.join(timeout=4.0)
            tb.join(timeout=4.0)

            assert connect_calls == 2
            assert b_waiting_on_send_lock.is_set()
            assert replies["a"]["ok"] is False and replies["a"]["code"] == "broker_audit_failed"
            assert replies["b"]["ok"] is False and replies["b"]["code"] == "broker_audit_failed"
            assert request_calls == 1
            assert len(upstream.requests) == 1


# -- 15. Deep-Dive Hardening Regression Tests (SEC-05, SEC-06, MED-01 through MED-05) -------------------------


def test_sec_05_slow_upstream_send_does_not_hold_audit_lock_or_stall_peers(
    uds_base_dir: Path, audit_ledger: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stalled conn.request() must not hold _audit_lock, allowing concurrent audit writes and peer requests."""
    real_request = egress_broker._PinnedHTTPConnection.request
    in_slow_send = threading.Event()
    release_slow_send = threading.Event()
    req_lock = threading.Lock()
    send_calls = 0

    def _slow_first_request(self: Any, *args: Any, **kwargs: Any) -> None:
        nonlocal send_calls
        with req_lock:
            send_calls += 1
            idx = send_calls
        if idx == 1:
            in_slow_send.set()
            release_slow_send.wait(timeout=5.0)
        real_request(self, *args, **kwargs)

    monkeypatch.setattr(egress_broker._PinnedHTTPConnection, "request", _slow_first_request)

    with MockUpstream() as upstream:
        policy = _make_local_policy(upstream.port, auth_profile=None, max_in_flight=2)
        with EgressBroker(
            run_id="run-sec-05",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
        ) as broker:
            assert broker.socket_path is not None
            sock_path = broker.socket_path
            slow_reply: list[dict[str, Any]] = []

            def _call_slow() -> None:
                slow_reply.append(
                    uds_json_request(
                        sock_path,
                        {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
                    )
                )

            t_slow = threading.Thread(target=_call_slow)
            t_slow.start()
            assert in_slow_send.wait(timeout=3.0)
            try:
                # _audit_lock must be free while Request A is blocked inside conn.request().
                acquired = broker._audit_lock.acquire(blocking=False)
                assert acquired is True
                broker._audit_lock.release()

                # Request B completes end-to-end (including both audit appends) while Request A is stalled.
                t0 = time.monotonic()
                fast_reply = uds_json_request(
                    sock_path,
                    {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
                    timeout_s=2.0,
                )
                assert fast_reply["ok"] is True
                assert time.monotonic() - t0 < 1.5
                _wait_in_flight(broker, 1)

                # A denied request also audits immediately while Request A is still stalled.
                deny_reply = uds_json_request(
                    sock_path,
                    {"schema": 1, "endpoint_id": "other_only", "method": "POST", "path": "/v1/other"},
                    timeout_s=2.0,
                )
                assert deny_reply["ok"] is False and deny_reply["code"] == "allowlist_denied"
            finally:
                release_slow_send.set()

            t_slow.join(timeout=3.0)
            assert len(slow_reply) == 1 and slow_reply[0]["ok"] is True

    entries = audit_chain.export_since(audit_ledger)
    assert any(e["event"] == "egress_deny" for e in entries)
    assert sum(1 for e in entries if e["event"] == "egress_result") == 2


def test_sec_06_stalled_rejected_clients_do_not_block_accept_loop(uds_base_dir: Path, audit_ledger: Path) -> None:
    """Silent stalled rejects must not block _accept_loop or delay legitimate requests behind them."""
    with MockUpstream() as upstream:
        upstream.gate = threading.Event()
        policy = _make_local_policy(
            upstream.port,
            auth_profile=None,
            max_in_flight=1,
            max_requests_per_run=50,
        )
        stalled_sockets: list[socket.socket] = []
        with EgressBroker(
            run_id="run-sec-06",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            uds_timeout_s=2.0,
        ) as broker:
            assert broker.socket_path is not None
            sock_path = broker.socket_path
            first_reply: list[dict[str, Any]] = []

            def _call_first() -> None:
                first_reply.append(
                    uds_json_request(
                        sock_path,
                        {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
                    )
                )

            t1 = threading.Thread(target=_call_first)
            t1.start()
            assert upstream.entered.wait(timeout=3.0)

            try:
                # Queue 12 same-UID clients that claim a 1 MiB JSON frame and stall without sending body bytes.
                # Synchronous 0.5s drains on _accept_loop would serialize these for ~6.0s; with non-blocking
                # admission + bounded rejection workers, all 12 must be accepted and audited well under 1.5s.
                t_rej_start = time.monotonic()
                for _ in range(12):
                    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    s.settimeout(2.0)
                    s.connect(str(sock_path))
                    with contextlib.suppress(OSError):
                        s.sendall(struct.pack(">I", 1 << 20))
                    stalled_sockets.append(s)

                rej_deadline = t_rej_start + 1.5
                denied_count = 0
                while time.monotonic() < rej_deadline:
                    entries = audit_chain.export_since(audit_ledger)
                    denied_count = sum(
                        1
                        for e in entries
                        if e["event"] == "egress_deny" and e["detail"].get("reason_code") == "concurrency_limit"
                    )
                    if denied_count >= 12:
                        break
                    time.sleep(0.02)
                assert denied_count == 12, f"accept loop stalled rejecting clients (only {denied_count}/12 in 1.5s)"

                # Release Request 1 so the concurrency slot reopens after all stalled sockets were rejected.
                upstream.gate.set()
                t1.join(timeout=3.0)
                assert len(first_reply) == 1 and first_reply[0]["ok"] is True
                _wait_in_flight(broker, 0)

                # A legitimate Request 2 behind all 12 stalled rejects must succeed quickly (well under 1s).
                t0 = time.monotonic()
                r2 = uds_json_request(
                    sock_path,
                    {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
                    timeout_s=2.0,
                )
                elapsed = time.monotonic() - t0
                assert r2["ok"] is True
                assert elapsed < 1.0, f"accept loop was stalled by rejected connections ({elapsed:.2f}s)"
            finally:
                upstream.gate.set()
                for s in stalled_sockets:
                    with contextlib.suppress(OSError):
                        s.close()


def test_sec_06_reject_drain_bounds_bytes_and_honors_stopping(uds_base_dir: Path, audit_ledger: Path) -> None:
    """_drain_request_best_effort discards at most 64 KiB without buffering and exits immediately on _stopping."""
    policy = _make_local_policy(9999, auth_profile=None, max_request_bytes=4 << 20)
    broker = EgressBroker(
        run_id="run-sec-06-cap",
        worker_class="implementer",
        policy=policy,
        audit_ledger=audit_ledger,
        socket_base_dir=uds_base_dir,
    )
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        # Send header claiming 2 MiB and feed 128 KiB; drain must stop after <= 64 KiB + 4 bytes.
        payload = struct.pack(">I", 2 << 20) + (b"x" * (128 * 1024))
        b.setblocking(False)
        sent = 0
        with contextlib.suppress(BlockingIOError):
            sent = b.send(payload)
        assert sent > egress_broker._MAX_REJECT_DRAIN_BYTES
        broker._drain_request_best_effort(a)
        # Remaining unread bytes prove drain stopped at the 64 KiB cap rather than reading the whole stream.
        a.setblocking(False)
        leftover = a.recv(4096)
        assert len(leftover) > 0
    finally:
        a.close()
        b.close()

    # Stopping flag must abort drain immediately instead of waiting out the drain timeout.
    c, d = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        broker._stopping.set()
        t0 = time.monotonic()
        broker._drain_request_best_effort(c)
        assert time.monotonic() - t0 < 0.05
    finally:
        c.close()
        d.close()


def test_med_01_helper_release_and_timeout_race_never_leaks_stuck_count(
    uds_base_dir: Path, audit_ledger: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """done.set() must run inside _release() under _lock so a timeout right after _release() cannot leak slots."""
    now = [0.0]

    def _clock() -> float:
        return now[0]

    policy = _make_local_policy(9999, auth_profile=None)
    broker = EgressBroker(
        run_id="run-med-01",
        worker_class="implementer",
        policy=policy,
        audit_ledger=audit_ledger,
        socket_base_dir=uds_base_dir,
        clock=_clock,
    )

    real_lock = broker._lock
    release_exited = threading.Event()
    allow_runner_continue = threading.Event()
    main_thread = threading.current_thread()

    class _RaceLock:
        """Pauses the runner thread immediately after _release() exits _lock while advancing the deadline."""

        def __enter__(self) -> None:
            real_lock.acquire()

        def __exit__(self, *_exc: object) -> None:
            just_released_helper = broker._active_helpers == 0 and threading.current_thread() is not main_thread
            real_lock.release()
            if just_released_helper and not release_exited.is_set():
                # Advance clock past timeout and let main thread run its timeout check before runner proceeds.
                now[0] = 10.0
                release_exited.set()
                allow_runner_continue.wait(timeout=3.0)

    monkeypatch.setattr(broker, "_lock", _RaceLock())

    def _fast_helper() -> int:
        return 42

    def _unblock_soon() -> None:
        release_exited.wait(timeout=2.0)
        time.sleep(0.05)
        allow_runner_continue.set()

    unblocker = threading.Thread(target=_unblock_soon, daemon=True)
    unblocker.start()
    try:
        res = broker._run_bounded_call(
            _fast_helper,
            timeout_s=1.0,
            timeout_code="broker_internal_error",
            timeout_reason="auth_provider_timeout",
            purpose="secret",
        )
        assert res == 42
    finally:
        allow_runner_continue.set()
        unblocker.join(timeout=2.0)

    assert broker._active_helpers == 0
    assert broker._helpers_by_purpose.get("secret", 0) == 0
    assert broker._stuck_by_purpose.get("secret", 0) == 0


@pytest.mark.parametrize(
    ("ip", "local_profile", "allow_cgnat", "expected"),
    [
        ("100.64.0.1", True, False, False),
        ("100.64.0.1", True, True, True),
        ("100.127.255.254", True, True, True),
        ("100.100.100.200", True, True, False),
        ("169.254.169.254", True, True, False),
        ("169.254.170.2", True, True, False),
        ("fe80::1", True, True, False),
        ("fd00:ec2::254", True, True, False),
        ("8.8.8.8", True, True, False),
        ("93.184.216.34", True, True, False),
        ("2606:4700:4700::1111", True, True, False),
        ("::ffff:100.64.0.1", True, True, False),
        ("64:ff9b::100.64.0.1", True, True, False),
        ("100.64.0.1", False, True, False),
    ],
)
def test_med_02_overlay_cgnat_opt_in_rules(ip: str, local_profile: bool, allow_cgnat: bool, expected: bool) -> None:
    assert (
        is_ip_allowed(
            ipaddress.ip_address(ip),
            local_profile=local_profile,
            allow_overlay_cgnat=allow_cgnat,
        )
        is expected
    )


def test_med_02_overlay_cgnat_policy_and_broker_dispatch(uds_base_dir: Path, audit_ledger: Path) -> None:
    """Explicit allow_overlay_cgnat=True permits RFC 6598 for local_profile while blocking metadata and non-local."""
    with pytest.raises(EgressBrokerError, match="local_profile"):
        EndpointPolicy(
            endpoint_id="bad_cgnat",
            scheme="https",
            host="api.example.com",
            port=443,
            methods=("POST",),
            path_prefixes=("/v1/messages",),
            local_profile=False,
            allow_overlay_cgnat=True,
        )

    # parse_egress_policy validates allow_overlay_cgnat strictly.
    doc: dict[str, Any] = {
        "schema": 1,
        "endpoints": {
            "local_llm": {
                "scheme": "http",
                "host": "llm-local.internal",
                "port": 11434,
                "methods": ["POST"],
                "path_prefixes": ["/api/generate"],
                "local_profile": True,
                "allow_overlay_cgnat": True,
            }
        },
        "worker_classes": {"implementer": {"allowed_endpoints": ["local_llm"]}},
    }
    parsed = parse_egress_policy(doc)
    assert parsed.endpoints["local_llm"].allow_overlay_cgnat is True

    bad_bool_doc = {
        **doc,
        "endpoints": {"local_llm": {**doc["endpoints"]["local_llm"], "allow_overlay_cgnat": "true"}},
    }
    with pytest.raises(EgressBrokerError, match="allow_overlay_cgnat"):
        parse_egress_policy(bad_bool_doc)

    # End-to-end broker test: 100.64.1.10 succeeds, 100.100.100.200 metadata is still refused without dialing.
    dialed: list[tuple[str, int]] = []
    with MockUpstream() as upstream:

        def _bridge(ip: str, port: int, timeout: float) -> socket.socket:
            dialed.append((ip, port))
            return socket.create_connection(("127.0.0.1", upstream.port), timeout=timeout)

        # 1. Valid CGNAT overlay IP allowed.
        with EgressBroker(
            run_id="run-med-02-ok",
            worker_class="implementer",
            policy=parsed,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            resolver=_fake_resolver({"llm-local.internal": ["100.64.1.10"]}),
            dial=_bridge,
        ) as broker:
            assert broker.socket_path is not None
            reply = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "local_llm", "method": "POST", "path": "/api/generate"},
            )
            assert reply["ok"] is True
            assert dialed == [("100.64.1.10", 11434)]

        # 2. Metadata IP 100.100.100.200 inside CGNAT still refused without dialing.
        dialed.clear()
        with EgressBroker(
            run_id="run-med-02-meta",
            worker_class="implementer",
            policy=parsed,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            resolver=_fake_resolver({"llm-local.internal": ["100.100.100.200"]}),
            dial=_bridge,
        ) as broker:
            assert broker.socket_path is not None
            reply = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "local_llm", "method": "POST", "path": "/api/generate"},
            )
            assert reply["ok"] is False and reply["code"] == "allowlist_denied"
            assert dialed == []


def test_med_03_ca_bundle_with_utf8_comments_loads_and_malformed_rejected(
    tmp_path: Path,
    tls_materials: tuple[Path, Path, ssl.SSLContext],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Real Linux CA bundles with UTF-8 comments must extract pure-ASCII PEM blocks and fail closed on garbage."""
    cert_path, _key_path, _client_ctx = tls_materials
    raw_cert = cert_path.read_text(encoding="ascii")
    utf8_bundle = (
        "# NetLock Arany (Class Gold) F\u0151tan\u00fas\u00edtv\u00e1ny\n"
        "# T\u00fcrkTrust Elektronik Sertifika Hizmet Sa\u011flay\u0131c\u0131s\u0131\n" + raw_cert
    ).encode("utf-8")

    extracted = egress_broker._extract_pem_certificates(utf8_bundle)
    assert extracted is not None
    assert extracted.isascii()
    assert "-----BEGIN CERTIFICATE-----" in extracted
    assert "NetLock" not in extracted

    # Extracted PEM must load cleanly into an SSLContext.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata=extracted)

    # Full _read_trusted_root_ca_file path with mocked root ownership and trusted root.
    ca_dir = tmp_path / "ca"
    ca_dir.mkdir(mode=0o700)
    ca_file = ca_dir / "ca-certificates.crt"
    ca_file.write_bytes(utf8_bundle)
    os.chmod(ca_file, 0o600)

    target_inodes = {(os.stat(p).st_dev, os.stat(p).st_ino) for p in (ca_file, ca_dir, *ca_dir.parents)}
    orig_fstat = os.fstat

    def _root_fstat(fd: int) -> os.stat_result:
        res = orig_fstat(fd)
        if (res.st_dev, res.st_ino) in target_inodes:
            vals = list(res)
            vals[4] = 0
            vals[0] = res.st_mode & ~0o022
            return os.stat_result(vals)
        return res

    monkeypatch.setattr(os, "fstat", _root_fstat)
    monkeypatch.setattr(egress_broker, "_TRUSTED_CA_ROOTS", (ca_dir,))
    loaded = egress_broker._read_trusted_root_ca_file(ca_file)
    assert loaded is not None and loaded.isascii()

    # Negative cases must all fail closed (return None).
    for bad in (
        utf8_bundle + b"\x00",  # NUL byte
        b"\xff\xfe" + raw_cert.encode("ascii"),  # invalid UTF-8
        b"# comments only\n",  # no cert blocks
        b"-----BEGIN CERTIFICATE-----\nAAAA\n",  # unterminated block
        b"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",  # empty block
        b"-----BEGIN CERTIFICATE-----\n\xc3\xa9\n-----END CERTIFICATE-----\n",  # non-ASCII inside PEM
        b"-----BEGIN CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",  # nested
    ):
        assert egress_broker._extract_pem_certificates(bad) is None


@pytest.mark.parametrize("encoding_hdr", ["gzip", "br", "deflate", "identity, gzip", "x-gzip"])
def test_med_04_compressed_2xx_refused_on_credentialed_endpoint(
    uds_base_dir: Path, audit_ledger: Path, encoding_hdr: str
) -> None:
    """Credentialed endpoints reject non-identity Content-Encoding responses before returning body to worker."""
    secret = "gzip-reflection-cred-98765"
    gz_body = gzip.compress(f'{{"leaked":"{secret}"}}'.encode())
    with MockUpstream() as upstream:
        upstream.response_headers = {"Content-Type": "application/json", "Content-Encoding": encoding_hdr}
        upstream.response_body = gz_body
        policy = _make_local_policy(upstream.port, auth_profile="k")
        profiles = {"k": AuthProfile("k", "Authorization", lambda: secret, prefix="Bearer ")}
        with EgressBroker(
            run_id="run-med-04-ce",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            auth_profiles=profiles,
        ) as broker:
            assert broker.socket_path is not None
            reply = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
            )
            assert reply["ok"] is False
            assert reply["code"] == "broker_internal_error"
            assert reply["body"] == ""
            assert upstream.requests[0]["headers"].get("accept-encoding") == "identity"

    entries = audit_chain.export_since(audit_ledger)
    assert entries[-1]["detail"]["outcome"] == "compressed_response_refused"


@pytest.mark.parametrize(
    "payload_builder",
    [
        lambda s: gzip.compress(f"hidden:{s}".encode()),
        lambda s: gzip.compress(b"clean") + gzip.compress(f"member2:{s}".encode()),
        lambda s: ('{"k":"' + "".join(f"\\u{ord(c):04x}" for c in s) + '"}').encode("ascii"),
        lambda s: ('{"k":"' + "".join(f"\\u{ord(c):04X}" for c in s[:4]) + s[4:] + '"}').encode("ascii"),
        lambda s: ('{"k":"' + s.replace("/", "\\/") + '"}').encode("ascii"),
        lambda s: ('{"nested":"{\\"k\\":\\"' + "".join(f"\\\\u{ord(c):04x}" for c in s) + '\\"}"}').encode("ascii"),
        lambda s: (
            '{"b64":"' + "".join(f"\\u{ord(c):04x}" for c in base64.b64encode(s.encode()).decode("ascii")) + '"}'
        ).encode("ascii"),
    ],
)
def test_med_04_raw_gzip_and_json_unicode_escaped_secret_reflection_blocked(
    uds_base_dir: Path, audit_ledger: Path, payload_builder: Any
) -> None:
    """Raw gzip (including multi-member) and JSON \\uXXXX / \\/ escaped secret reflections are blocked."""
    secret = "json/esc-cred-54321!"
    with MockUpstream() as upstream:
        upstream.response_headers = {"Content-Type": "application/json"}
        upstream.response_body = payload_builder(secret)
        policy = _make_local_policy(upstream.port, auth_profile="k")
        profiles = {"k": AuthProfile("k", "Authorization", lambda: secret, prefix="Bearer ")}
        with EgressBroker(
            run_id="run-med-04-esc",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            auth_profiles=profiles,
        ) as broker:
            assert broker.socket_path is not None
            reply = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
            )
            assert reply["ok"] is False
            assert reply["code"] == "broker_internal_error"
            assert reply["body"] == ""


def test_med_05_duplicate_http_headers_and_non_ascii_response_header(uds_base_dir: Path, audit_ledger: Path) -> None:
    """Duplicate non-allowlisted HTTP headers still enforce control-char/size caps; non-ASCII resp headers drop."""
    with MockUpstream() as upstream:
        policy = _make_local_policy(upstream.port, auth_profile=None)
        with EgressBroker(
            run_id="run-med-05-hdr",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            protocol="http",
        ) as broker:
            assert broker.socket_path is not None

            # 1. Duplicate non-allowlisted header carrying a control character must be rejected (400).
            dup_ctrl = (
                b"POST /v1/egress/local_model/v1/messages HTTP/1.1\r\n"
                b"X-Custom: safe\r\n"
                b"X-Custom: bad\x01value\r\n"
                b"Content-Length: 0\r\n\r\n"
            )
            resp_ctrl = _send_raw_uds(broker.socket_path, dup_ctrl)
            assert resp_ctrl.startswith(b"HTTP/1.1 400 Bad Request\r\n")
            _wait_in_flight(broker, 0)

            # 2. Duplicate non-allowlisted headers exceeding MAX_HEADER_BLOCK_BYTES must be rejected (413).
            big_val = b"a" * 3500
            dup_big = (
                b"POST /v1/egress/local_model/v1/messages HTTP/1.1\r\n"
                + (b"X-Custom: " + big_val + b"\r\n") * 6
                + b"Content-Length: 0\r\n\r\n"
            )
            resp_big = _send_raw_uds(broker.socket_path, dup_big)
            assert resp_big.startswith(b"HTTP/1.1 413 Payload Too Large\r\n")
            assert upstream.requests == []
            _wait_in_flight(broker, 0)

            # 3. Non-ASCII response header (R3) is stripped instead of crashing HTTP-over-UDS ASCII encoding.
            upstream.response_headers = {"Content-Type": "text/plain; x=\u00e9"}
            upstream.response_body = b'{"ok":true}'
            valid_req = b"POST /v1/egress/local_model/v1/messages HTTP/1.1\r\nContent-Length: 0\r\n\r\n"
            resp_ok = _send_raw_uds(broker.socket_path, valid_req)
            assert resp_ok.startswith(b"HTTP/1.1 200 OK\r\n")
            assert b"Content-Type:" not in resp_ok and b"content-type:" not in resp_ok
            assert resp_ok.endswith(b'{"ok":true}')


def test_med_05_uid_gid_validation_and_mutable_ssl_context_recheck(
    uds_base_dir: Path,
    audit_ledger: Path,
    tls_materials: tuple[Path, Path, ssl.SSLContext],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Validate expected_uid against trust.effective_uid(), expected_gid bounds, and post-init ssl_context mutation."""
    cert_path, key_path, _client_ctx = tls_materials
    policy = _make_local_policy(9999, auth_profile=None)

    # 1. expected_gid type/range validation raises EgressBrokerError.
    bad_gids: list[Any] = [-1, True, False, "1000", 1 << 33]
    for bad_gid in bad_gids:
        with pytest.raises(EgressBrokerError, match="expected_gid"):
            EgressBroker(
                run_id="run-bad-gid",
                worker_class="implementer",
                policy=policy,
                audit_ledger=audit_ledger,
                socket_base_dir=uds_base_dir,
                expected_gid=bad_gid,
            )
    EgressBroker(
        run_id="run-ok-gid",
        worker_class="implementer",
        policy=policy,
        audit_ledger=audit_ledger,
        socket_base_dir=uds_base_dir,
        expected_gid=0,
    )

    # 2. expected_uid compares against trust.effective_uid() (not raw os.geteuid()).
    fake_uid = os.geteuid() + 500
    with monkeypatch.context() as mp:
        mp.setattr(trust, "effective_uid", lambda: fake_uid)
        with pytest.raises(EgressBrokerError, match="expected_uid"):
            EgressBroker(
                run_id="run-uid-mismatch",
                worker_class="implementer",
                policy=policy,
                audit_ledger=audit_ledger,
                socket_base_dir=uds_base_dir,
                expected_uid=os.geteuid(),
            )
        b_ok = EgressBroker(
            run_id="run-uid-match",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            expected_uid=fake_uid,
        )
        assert b_ok._expected_uid == fake_uid

    # 3. Mutating custom ssl_context after __init__ (before connect and right before wrap_socket) fails closed.
    mutable_ctx = ssl.create_default_context(cafile=str(cert_path))
    mutable_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    mutable_ctx.check_hostname = True
    mutable_ctx.verify_mode = ssl.CERT_REQUIRED

    https_policy = EgressPolicy(
        endpoints={
            "ext": EndpointPolicy(
                endpoint_id="ext",
                scheme="https",
                host="api.example.com",
                port=443,
                methods=("POST",),
                path_prefixes=("/v1/messages",),
                local_profile=False,
            )
        },
        worker_classes={"implementer": WorkerClassPolicy("implementer", ("ext",))},
    )

    dial_calls = 0
    with MockUpstream(tls=(cert_path, key_path)) as upstream:

        def _mutating_dial(ip: str, port: int, timeout: float) -> socket.socket:
            nonlocal dial_calls
            dial_calls += 1
            sock = socket.create_connection(("127.0.0.1", upstream.port), timeout=timeout)
            # Weaken ctx AFTER TCP connect right before wrap_socket() runs.
            mutable_ctx.check_hostname = False
            mutable_ctx.verify_mode = ssl.CERT_NONE
            return sock

        with EgressBroker(
            run_id="run-mut-ssl",
            worker_class="implementer",
            policy=https_policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            resolver=_fake_resolver({"api.example.com": ["93.184.216.34"]}),
            dial=_mutating_dial,
            ssl_context=mutable_ctx,
        ) as broker:
            assert broker.socket_path is not None
            # First call: weakened inside dial right before wrap_socket() -> refused with zero requests sent.
            r1 = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "ext", "method": "POST", "path": "/v1/messages"},
            )
            assert r1["ok"] is False and r1["code"] == "broker_internal_error"
            assert dial_calls == 1
            assert upstream.requests == []

            # Second call: ctx is already weakened before dispatch -> refused before even calling dial().
            r2 = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "ext", "method": "POST", "path": "/v1/messages"},
            )
            assert r2["ok"] is False and r2["code"] == "broker_internal_error"
            assert dial_calls == 1
            assert upstream.requests == []


# -- 16. Daybreak R2 Delta Regression Tests (R2-01, R2-02, R2-03) ---------------------------------------------


def test_r2_01_post_check_pre_request_audit_halt_blocks_send_and_shuts_down_socket(
    uds_base_dir: Path, audit_ledger: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pause Worker B AFTER the post-connect check and BEFORE conn.request() while Worker A fails egress_result."""
    real_append = audit_chain.append
    real_request = egress_broker._PinnedHTTPConnection.request
    req_lock = threading.Lock()
    request_entries = 0
    b_at_request_entry = threading.Event()
    a_halt_done = threading.Event()

    def _pausing_request(self: Any, *args: Any, **kwargs: Any) -> None:
        nonlocal request_entries
        with req_lock:
            request_entries += 1
            idx = request_entries
        if idx == 2:
            # Fires strictly AFTER Worker B completed conn.connect() AND passed the post-connect _audit_lock check.
            b_at_request_entry.set()
            assert a_halt_done.wait(timeout=3.0)
        real_request(self, *args, **kwargs)

    def _fail_result(ledger_path: Path | str, event: str, actor: str, detail: dict[str, Any] | None = None) -> Any:
        if event == "egress_result":
            raise audit_chain.AuditChainError("simulated closing audit failure")
        return real_append(ledger_path, event, actor, detail)

    monkeypatch.setattr(egress_broker._PinnedHTTPConnection, "request", _pausing_request)
    monkeypatch.setattr(audit_chain, "append", _fail_result)

    with MockUpstream() as upstream:
        upstream.gate = threading.Event()
        policy = _make_local_policy(upstream.port, auth_profile="k", max_in_flight=2)
        profiles = {"k": AuthProfile("k", "Authorization", lambda: "r2-01-delta-cred", prefix="Bearer ")}

        with EgressBroker(
            run_id="run-r2-01-delta",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            auth_profiles=profiles,
        ) as broker:
            assert broker.socket_path is not None
            sock_path = broker.socket_path
            replies: dict[str, dict[str, Any]] = {}

            def _req_a() -> None:
                replies["a"] = uds_json_request(
                    sock_path,
                    {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
                )
                a_halt_done.set()

            def _req_b() -> None:
                replies["b"] = uds_json_request(
                    sock_path,
                    {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
                )

            ta = threading.Thread(target=_req_a)
            ta.start()
            assert upstream.entered.wait(timeout=3.0)

            tb = threading.Thread(target=_req_b)
            tb.start()
            assert b_at_request_entry.wait(timeout=3.0)

            # Release Worker A -> egress_result fails -> _halt_audit_now latches halt + SHUT_RDWR on B's socket.
            upstream.gate.set()
            ta.join(timeout=4.0)
            tb.join(timeout=4.0)

            assert request_entries == 2
            assert replies["a"]["ok"] is False and replies["a"]["code"] == "broker_audit_failed"
            assert replies["b"]["ok"] is False and replies["b"]["code"] == "broker_audit_failed"
            # Zero bytes of Worker B's credentialed request reached upstream.
            assert len(upstream.requests) == 1


def test_r2_01_post_before_send_audit_halt_shuts_down_registered_socket_before_sendall(
    uds_base_dir: Path, audit_ledger: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Even if Worker B pauses AFTER _before_send() and BEFORE sock.sendall(), synchronous SHUT_RDWR sends 0 bytes."""
    import http.client

    real_append = audit_chain.append
    real_http_send = http.client.HTTPConnection.send
    send_lock = threading.Lock()
    send_entries = 0
    b_before_sendall = threading.Event()
    a_halt_done = threading.Event()

    def _pausing_http_send(self: Any, data: Any) -> None:
        nonlocal send_entries
        with send_lock:
            send_entries += 1
            idx = send_entries
        if idx == 2:
            # Fires strictly AFTER _PinnedHTTPConnection.send() ran _before_send() and right before sock.sendall().
            b_before_sendall.set()
            assert a_halt_done.wait(timeout=3.0)
        real_http_send(self, data)

    def _fail_result(ledger_path: Path | str, event: str, actor: str, detail: dict[str, Any] | None = None) -> Any:
        if event == "egress_result":
            raise audit_chain.AuditChainError("simulated closing audit failure")
        return real_append(ledger_path, event, actor, detail)

    monkeypatch.setattr(http.client.HTTPConnection, "send", _pausing_http_send)
    monkeypatch.setattr(audit_chain, "append", _fail_result)

    with MockUpstream() as upstream:
        upstream.gate = threading.Event()
        policy = _make_local_policy(upstream.port, auth_profile="k", max_in_flight=2)
        profiles = {"k": AuthProfile("k", "Authorization", lambda: "r2-01-sendall-cred", prefix="Bearer ")}

        with EgressBroker(
            run_id="run-r2-01-sendall",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            auth_profiles=profiles,
        ) as broker:
            assert broker.socket_path is not None
            sock_path = broker.socket_path
            replies: dict[str, dict[str, Any]] = {}

            def _req_a() -> None:
                replies["a"] = uds_json_request(
                    sock_path,
                    {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
                )
                a_halt_done.set()

            def _req_b() -> None:
                replies["b"] = uds_json_request(
                    sock_path,
                    {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
                )

            ta = threading.Thread(target=_req_a)
            ta.start()
            assert upstream.entered.wait(timeout=3.0)

            tb = threading.Thread(target=_req_b)
            tb.start()
            assert b_before_sendall.wait(timeout=3.0)

            upstream.gate.set()
            ta.join(timeout=4.0)
            tb.join(timeout=4.0)

            assert send_entries == 2
            assert replies["a"]["ok"] is False and replies["a"]["code"] == "broker_audit_failed"
            assert replies["b"]["ok"] is False and replies["b"]["code"] == "broker_audit_failed"
            assert len(upstream.requests) == 1


@pytest.mark.parametrize(
    ("secret", "reflected"),
    [
        ("a", "YQ=="),
        ("a", "YQ"),
        ("a", "61"),
        ("tok1", "dG9rMQ=="),
        ("tok1", "dG9rMQ"),
        ("tok1", "746f6b31"),
        ("tok1", "746F6B31"),
    ],
)
def test_r2_02_short_secret_encoded_variants_blocked_in_2xx_body(
    uds_base_dir: Path, audit_ledger: Path, secret: str, reflected: str
) -> None:
    """Short secrets (< 6 bytes) still block base64, unpadded base64, and hex reflections in 2xx bodies."""
    with MockUpstream() as upstream:
        policy = _make_local_policy(upstream.port, auth_profile="k")
        profiles = {"k": AuthProfile("k", "Authorization", lambda: secret, prefix="Bearer ")}
        with EgressBroker(
            run_id="run-r2-02-short",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            auth_profiles=profiles,
        ) as broker:
            assert broker.socket_path is not None
            # Clean body without the secret or its encodings passes.
            upstream.response_body = b'{"ok":true}'
            clean = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
            )
            assert clean["ok"] is True

            # Encoded reflection in 2xx body is blocked.
            upstream.response_body = f'{{"leak":"{reflected}"}}'.encode()
            blocked = uds_json_request(
                broker.socket_path,
                {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
            )
            assert blocked["ok"] is False
            assert blocked["code"] == "broker_internal_error"
            assert blocked["body"] == ""


def test_r2_03_fast_reject_never_blocks_accept_loop_when_audit_lock_is_held(
    uds_base_dir: Path, audit_ledger: Path
) -> None:
    """With rejection pool saturated AND _audit_lock held, _accept_loop still admits and fast-rejects immediately."""
    with MockUpstream() as upstream:
        upstream.gate = threading.Event()
        policy = _make_local_policy(upstream.port, auth_profile=None, max_in_flight=1, max_requests_per_run=50)
        pool_sockets: list[socket.socket] = []
        with EgressBroker(
            run_id="run-r2-03-fast",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            uds_timeout_s=2.0,
        ) as broker:
            assert broker.socket_path is not None
            sock_path = broker.socket_path
            first_reply: list[dict[str, Any]] = []

            def _call_first() -> None:
                first_reply.append(
                    uds_json_request(
                        sock_path,
                        {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
                    )
                )

            t1 = threading.Thread(target=_call_first)
            t1.start()
            assert upstream.entered.wait(timeout=3.0)

            # Hold _audit_lock directly to simulate a stalled audit append in another thread.
            broker._audit_lock.acquire()
            try:
                # Saturate the rejection worker pool (_max_reject_workers == 4); each blocks on _audit_lock.
                for _ in range(broker._max_reject_workers):
                    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    s.settimeout(2.0)
                    s.connect(str(sock_path))
                    pool_sockets.append(s)

                sat_deadline = time.monotonic() + 2.0
                while broker._reject_in_flight < broker._max_reject_workers and time.monotonic() < sat_deadline:
                    time.sleep(0.01)
                assert broker._reject_in_flight == broker._max_reject_workers

                # Now send 4 MORE requests while pool is saturated AND _audit_lock is held.
                # _accept_loop must fast-reject all 4 immediately without blocking on _audit_lock!
                t0 = time.monotonic()
                for _ in range(4):
                    rep = uds_json_request(
                        sock_path,
                        {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
                        timeout_s=1.0,
                    )
                    assert rep["ok"] is False and rep["code"] == "rate_limited"
                elapsed = time.monotonic() - t0
                assert elapsed < 0.75, f"_accept_loop stalled while _audit_lock was held ({elapsed:.2f}s)"
            finally:
                broker._audit_lock.release()
                upstream.gate.set()
                for s in pool_sockets:
                    with contextlib.suppress(OSError):
                        s.close()
                t1.join(timeout=3.0)

        assert len(first_reply) == 1 and first_reply[0]["ok"] is True

    # After _audit_lock released and broker closed, all 8 concurrency_limit denials must be flushed to ledger.
    entries = audit_chain.export_since(audit_ledger)
    denied = [
        e for e in entries if e["event"] == "egress_deny" and e["detail"].get("reason_code") == "concurrency_limit"
    ]
    assert len(denied) == 8


def test_r2_03_deferred_deny_queue_overflow_fails_closed(uds_base_dir: Path, audit_ledger: Path) -> None:
    """If the non-blocking deferred-deny queue reaches its cap while _audit_lock is wedged, broker halts closed."""
    with MockUpstream() as upstream:
        upstream.gate = threading.Event()
        policy = _make_local_policy(upstream.port, auth_profile=None, max_in_flight=1, max_requests_per_run=50)
        pool_sockets: list[socket.socket] = []
        with EgressBroker(
            run_id="run-r2-03-ovf",
            worker_class="implementer",
            policy=policy,
            audit_ledger=audit_ledger,
            socket_base_dir=uds_base_dir,
            uds_timeout_s=2.0,
        ) as broker:
            assert broker.socket_path is not None
            sock_path = broker.socket_path
            in_flight_reply: list[dict[str, Any]] = []

            def _call_in_flight() -> None:
                in_flight_reply.append(
                    uds_json_request(
                        sock_path,
                        {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
                    )
                )

            t1 = threading.Thread(target=_call_in_flight)
            t1.start()
            assert upstream.entered.wait(timeout=3.0)

            broker._audit_lock.acquire()
            lock_held = True
            try:
                for _ in range(broker._max_reject_workers):
                    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    s.settimeout(2.0)
                    s.connect(str(sock_path))
                    pool_sockets.append(s)
                sat_deadline = time.monotonic() + 2.0
                while broker._reject_in_flight < broker._max_reject_workers and time.monotonic() < sat_deadline:
                    time.sleep(0.01)
                assert broker._reject_in_flight == broker._max_reject_workers

                # Pre-fill the deferred-deny queue to capacity so the next fast-reject overflows and halts broker.
                with broker._deferred_deny_lock:
                    for idx in range(egress_broker._MAX_DEFERRED_DENIES):
                        broker._deferred_denies.append(
                            {
                                "run_id": broker.run_id,
                                "request_id": f"prefill-{idx:04d}",
                                "worker_class": broker.worker_class,
                                "endpoint_id": "unknown",
                                "host": "unknown",
                                "method": "unknown",
                                "reason_code": "concurrency_limit",
                                "req_bytes": 0,
                            }
                        )

                rep = uds_json_request(
                    sock_path,
                    {"schema": 1, "endpoint_id": "local_model", "method": "POST", "path": "/v1/messages"},
                    timeout_s=1.0,
                )
                assert rep["ok"] is False and rep["code"] == "broker_audit_failed"
                assert broker._is_audit_halted() is True

                # Release _audit_lock while upstream.gate is STILL blocked: active socket SHUT_RDWR from
                # _halt_audit_now() must abort the in-flight request immediately rather than letting it wait
                # for a 2xx upstream response.
                with broker._deferred_deny_lock:
                    broker._deferred_denies.clear()
                broker._audit_lock.release()
                lock_held = False

                t1.join(timeout=2.0)
                assert not t1.is_alive(), "in-flight request did not abort immediately on overflow audit halt"
                assert len(in_flight_reply) == 1
                assert in_flight_reply[0]["ok"] is False
                assert in_flight_reply[0]["code"] == "broker_audit_failed"
                assert in_flight_reply[0]["status"] == 0
                assert in_flight_reply[0]["body"] == ""
            finally:
                with broker._deferred_deny_lock:
                    broker._deferred_denies.clear()
                if lock_held:
                    broker._audit_lock.release()
                upstream.gate.set()
                for s in pool_sockets:
                    with contextlib.suppress(OSError):
                        s.close()
                t1.join(timeout=3.0)
