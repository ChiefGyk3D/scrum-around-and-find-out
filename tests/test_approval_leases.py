# SPDX-License-Identifier: Apache-2.0
"""Bounded approval leases with deterministic signing and isolated state."""

import datetime as dt
import fcntl
import hashlib
import io
import json
import os
import socket
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier, Thread
from typing import Any
from unittest.mock import MagicMock, Mock

import pytest

from safo import cli
from safo.approvalbroker import client, leases, server, transport
from safo.approvalbroker.lease_signer import detect_capabilities
from safo.approvalbroker.leases import LeaseError, LeaseStore
from test_key_ux import mapped_system_owners as mapped_system_owners

SCOPE = "kimi-api-overflow"
ISSUE = "acme/demo#12"


class FakeSigner:
    def __init__(self, firmware: str = "5.7") -> None:
        self.firmware = firmware

    def sign(self, payload: bytes) -> dict[str, str]:
        return {
            "key_fingerprint": "SHA256:" + "A" * 43,
            "firmware_generation": self.firmware,
            "canonical_digest": hashlib.sha256(payload).hexdigest(),
            "signature": hashlib.sha256(b"fixture:" + payload).hexdigest(),
        }

    def verify(self, payload: bytes, meta: dict[str, str]) -> bool:
        return meta == self.sign(payload)


@pytest.fixture
def store(tmp_path: Path) -> LeaseStore:
    return LeaseStore(tmp_path / "leases", FakeSigner(), allow_same_uid_for_tests=True)


def test_default_store_denied(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "leases"
    with pytest.raises(LeaseError, match="separate broker UID"):
        LeaseStore(path, FakeSigner()).list()
    assert not path.exists()
    fixture = LeaseStore(path, FakeSigner(), allow_same_uid_for_tests=True)
    ident = grant(fixture)
    direct = LeaseStore(path, FakeSigner())
    for operation in (direct.verify, direct.consume_lease):
        with pytest.raises(LeaseError, match="separate broker UID"):
            operation(ident, SCOPE, ISSUE)
    assert fixture.list()[0]["calls_used"] == 0
    assert "WARNING: same-UID lease store enabled for tests only" in capsys.readouterr().err


def grant(store: LeaseStore, **options: Any) -> str:
    terms = dict(scope=[SCOPE], issues=[ISSUE], ttl="1h", budget_usd="1.25", max_calls=2)
    record = store.grant(**{**terms, **options})
    return str(record["lease_id"])


def test_only_brokered_scopes_are_leasable() -> None:
    assert {SCOPE, "subq-api-overflow", "openrouter-api-overflow", "branch-push"} == leases.ALLOWED_LEASE_SCOPES


def test_lifecycle(store: LeaseStore) -> None:
    ident = grant(store, note="private note", scope=["branch-push", SCOPE], issues=[ISSUE, "acme/demo#13"])
    before = store.verify(ident, "branch-push", "acme/demo#13")
    assert before["expires_at"] - before["created_at"] == 3600
    assert before["budget_usd_cap"] == 1_250_000
    assert before["calls_used"] == before["budget_usd_spent"] == 0
    assert store.list() == [before]
    after = store.consume_lease(ident, SCOPE, ISSUE, "0.000001")
    assert after["calls_used"] == after["budget_usd_spent"] == 1
    assert store.verify(ident, SCOPE, ISSUE) == after
    assert store.revoke(ident)["revoked_at"] is not None
    with pytest.raises(LeaseError):
        store.consume_lease(ident, SCOPE, ISSUE)
    with pytest.raises(LeaseError):
        store.verify(ident, SCOPE, ISSUE)
    audit = store.ledger.read_text()
    for event in ("lease.grant", "lease.consume", "lease.revoke", "lease.refuse"):
        assert event in audit
    assert "private note" not in audit + (store.directory / f"{ident}.json").read_text()


@pytest.mark.parametrize(
    "scope", ["merge", "guard-edit", "prd-secrets", "exemptions", "admin", "*", "branch-*", "remote-suite"]
)
def test_forbidden_scope(store: LeaseStore, scope: str) -> None:
    with pytest.raises(LeaseError):
        grant(store, scope=[SCOPE, scope])
    assert store.list() == []


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("issues", []),
        ("issues", ["acme/*#12"]),
        ("issues", ["acme/demo#*"]),
        ("issues", ["acme/demo#0"]),
        ("issues", ["#12"]),
        ("scope", []),
        ("ttl", "0s"),
        ("ttl", "43201s"),
        ("ttl", "1.5h"),
        ("budget_usd", "NaN"),
        ("budget_usd", "1.0000001"),
        ("budget_usd", "-1"),
        ("max_calls", 0),
        ("max_calls", True),
    ],
)
def test_invalid_terms(store: LeaseStore, field: str, value: object) -> None:
    with pytest.raises(LeaseError):
        grant(store, **{field: value})


@pytest.mark.parametrize(
    ("scope", "issue", "cost"),
    [
        ("branch-push", ISSUE, "0"),
        (SCOPE, "acme/demo#123", "0"),
        (SCOPE, "acme/other#12", "0"),
        (SCOPE, "other/demo#12", "0"),
        (SCOPE, ISSUE, "-1"),
        (SCOPE, ISSUE, "1.250001"),
    ],
)
def test_refusal_never_charges(store: LeaseStore, scope: str, issue: str, cost: str) -> None:
    ident = grant(store)
    for check in (store.verify, store.consume_lease):
        with pytest.raises(LeaseError):
            check(ident, scope, issue, cost)
    assert store.verify(ident, SCOPE, ISSUE)["calls_used"] == 0


def test_expiry_boundary(store: LeaseStore, monkeypatch: pytest.MonkeyPatch) -> None:
    ident = grant(store)
    end = store.verify(ident, SCOPE, ISSUE)["expires_at"]
    monkeypatch.setattr(time, "time", lambda: end)
    with pytest.raises(LeaseError):
        store.consume_lease(ident, SCOPE, ISSUE)


def test_budget(store: LeaseStore) -> None:
    ident = grant(store)
    store.consume_lease(ident, SCOPE, ISSUE, "1.25")
    with pytest.raises(LeaseError):
        store.consume_lease(ident, SCOPE, ISSUE, "0.000001")


@pytest.mark.parametrize("body", [None, b"{", b"{}", b"[]", b'{"lease_id":1,"lease_id":2}'])
def test_missing_or_malformed(store: LeaseStore, body: bytes | None) -> None:
    ident = grant(store)
    path = store.directory / f"{ident}.json"
    if body is None:
        path.unlink()
    else:
        path.write_bytes(body)
    with pytest.raises(LeaseError):
        store.consume_lease(ident, SCOPE, ISSUE)


@pytest.mark.parametrize("key", ["signature", "canonical_digest", "calls_used", "budget_usd_spent", "max_calls"])
def test_tampering(store: LeaseStore, key: str) -> None:
    ident = grant(store)
    store.consume_lease(ident, SCOPE, ISSUE, "1")
    path = store.directory / f"{ident}.json"
    record = json.loads(path.read_text())
    if key in record["signer_meta"]:
        record["signer_meta"][key] = "0" * 64
    else:
        record[key] = 3 if key == "max_calls" else 0
    path.write_text(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
    with pytest.raises(LeaseError):
        store.verify(ident, SCOPE, ISSUE)


@pytest.mark.parametrize("suffix", [".json", ".lock"])
@pytest.mark.parametrize("symlink", [False, True])
def test_unsafe_file(store: LeaseStore, suffix: str, symlink: bool) -> None:
    ident = grant(store)
    path = store.directory / (ident + suffix)
    if symlink:
        path.symlink_to(path.rename(path.with_suffix(".target")))
    else:
        path.chmod(0o644)
    with pytest.raises(LeaseError):
        store.consume_lease(ident, SCOPE, ISSUE)


def test_busy_lock_fails_closed(store: LeaseStore) -> None:
    ident = grant(store)
    other = LeaseStore(store.directory, FakeSigner(), allow_same_uid_for_tests=True, lock_timeout=0.02)
    with (store.directory / f"{ident}.lock").open() as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with pytest.raises(LeaseError):
            other.consume_lease(ident, SCOPE, ISSUE)
    assert store.verify(ident, SCOPE, ISSUE)["calls_used"] == 0


def test_concurrent_last_call(store: LeaseStore) -> None:
    ident = grant(store, max_calls=1)
    barrier = Barrier(4, timeout=5)

    def attempt(_: int) -> bool:
        other = LeaseStore(store.directory, FakeSigner(), allow_same_uid_for_tests=True)
        barrier.wait()
        try:
            other.consume_lease(ident, SCOPE, ISSUE)
        except LeaseError:
            return False
        return True

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert sum(pool.map(attempt, range(4))) == 1
    assert store.list()[0]["calls_used"] == 1
    with pytest.raises(LeaseError):
        store.verify(ident, SCOPE, ISSUE)


def test_busy_ledger_fails_closed(store: LeaseStore) -> None:
    ident = grant(store)
    other = LeaseStore(store.directory, FakeSigner(), allow_same_uid_for_tests=True, lock_timeout=0.01)
    fd = os.open(store.directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        with pytest.raises(LeaseError):
            other.consume_lease(ident, SCOPE, ISSUE)
    finally:
        os.close(fd)
    assert store.verify(ident, SCOPE, ISSUE)["calls_used"] == 0


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


def approve(home: Path, *args: str, expected: int = 0, answer: str = "") -> str:
    out, err = Terminal(), io.StringIO()
    code = cli.main(["approve", *args], env={"HOME": str(home)}, stdin=Terminal(answer), out=out, err=err)
    assert code == expected, err.getvalue()
    if expected:
        assert err.getvalue()
    return out.getvalue()


GRANT = [
    "grant",
    "--scope",
    SCOPE,
    "--scope",
    "branch-push",
    "--issues",
    ISSUE + ",acme/demo#13",
    "--ttl",
    "1h",
    "--budget-usd",
    "1.25",
    "--max-calls",
    "2",
]


class MemoryConnection(MagicMock):
    """Exercise both ends of the framed protocol without kernel socket access."""

    def _get_child_mock(self, **kwargs: Any) -> MagicMock:
        return MagicMock(**kwargs)

    def __init__(self, family: int, kind: int) -> None:
        super().__init__()
        request, response = io.BytesIO(), io.BytesIO()
        peer = Mock()
        peer.recv.side_effect = request.read
        peer.send.side_effect = response.write

        def receive(size: int) -> bytes:
            if not peer.close.called:
                request.seek(0)
                server.Server({}, log=io.StringIO()).handle_connection(peer, "clients", os.geteuid())
                response.seek(0)
            return response.read(size)

        self.__enter__.return_value = self
        self.send.side_effect = request.write
        self.recv.side_effect = receive


@pytest.fixture(params=["memory", "unix"])
def broker_socket(
    store: LeaseStore, monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> Iterator[LeaseStore]:
    monkeypatch.setattr(server, "broker_store", lambda uid: store)
    monkeypatch.setattr(client, "_lease_socket_path", lambda: client.DEFAULT_SOCKET)
    monkeypatch.setattr(client, "_verify_socket_path", lambda path, *, expected_uid: str(path))
    if request.param == "memory":
        module = Mock()
        module.socket = MemoryConnection
        monkeypatch.setattr(client, "socket", module)
        monkeypatch.setattr(transport, "peer_credentials", lambda sock: (os.getpid(), os.geteuid(), os.getegid()))
        yield store
        return

    # Keep the socket address within the Unix path limit even for long pytest basetemps.
    with TemporaryDirectory(dir="/tmp") as directory, socket.socket(socket.AF_UNIX) as listener:
        path = str(Path(directory) / "broker.sock")
        listener.bind(path)
        listener.listen()
        monkeypatch.setattr(server, "REQUESTS_PER_MINUTE", 100)
        monkeypatch.setattr(client, "DEFAULT_SOCKET", path)
        daemon = server.Server({"clients": listener}, log=io.StringIO())
        thread = Thread(target=daemon.serve, daemon=True)
        thread.start()
        try:
            yield store
        finally:
            daemon.stop()
            thread.join(timeout=server.GRACE_SECONDS + 1)
            assert not thread.is_alive()


def test_same_uid_peer_refused(broker_socket: LeaseStore) -> None:
    ident = grant(broker_socket)
    assert not client._lease_peer_allowed(os.geteuid())
    denied = request_action(ident)
    assert not denied.approved and denied.code == "peer-uid-mismatch"
    with pytest.raises(LeaseError, match="separate privileged lease broker"):
        client.authorize_brokered_action(SCOPE, ISSUE, "0", lease_id=ident)
    assert broker_socket.list()[0]["calls_used"] == 0
    with pytest.raises(LeaseError, match="separate privileged lease broker"):
        client.lease_request("lease_list")


@pytest.fixture
def broker(broker_socket: LeaseStore, monkeypatch: pytest.MonkeyPatch) -> LeaseStore:
    monkeypatch.setattr(client, "_lease_peer_allowed", lambda uid: uid == os.geteuid())
    return broker_socket


@pytest.mark.parametrize("reason", ["budget", "calls", "revoked"])
def test_broker_limits(broker: LeaseStore, reason: str) -> None:
    record = leases.signed_grant(FakeSigner(), SCOPE, [ISSUE], "1h", "1.25", 1 if reason == "calls" else 2)
    assert client.lease_request("lease_grant", record=record) == record
    ident = record["lease_id"]
    used = client.authorize_brokered_action(SCOPE, ISSUE, "1.25", lease_id=ident)
    assert used["calls_used"] == 1 and used["budget_usd_spent"] == 1_250_000
    if reason == "revoked":
        client.lease_request("lease_revoke", lease_id=ident)
    with pytest.raises(LeaseError):
        client.lease_request("lease_grant", record=record)
    with pytest.raises(LeaseError):
        client.authorize_brokered_action(SCOPE, ISSUE, "0.000001" if reason == "budget" else "0", lease_id=ident)
    current = broker.list()[0]
    assert current["calls_used"] == 1 and current["budget_usd_spent"] == 1_250_000
    assert (current["revoked_at"] is not None) == (reason == "revoked")


@pytest.mark.parametrize("scope", sorted(leases.FORBIDDEN_LEASE_SCOPES))
def test_broker_forbidden_scope(broker: LeaseStore, scope: str) -> None:
    record = leases.signed_grant(FakeSigner(), SCOPE, [ISSUE], "1h", "1", 1)
    forbidden = {**record, "scope": [scope]}
    forbidden["signer_meta"] = FakeSigner().sign(leases._payload(forbidden))
    with pytest.raises(LeaseError):
        client.lease_request("lease_grant", record=forbidden)
    assert broker.list() == []
    client.lease_request("lease_grant", record=record)
    with pytest.raises(LeaseError):
        client.authorize_brokered_action(scope, ISSUE, "0", lease_id=record["lease_id"])
    assert broker.list()[0]["calls_used"] == 0


def request_action(ident: str, *, route: str = SCOPE, issue: str = ISSUE, cost: str = "0.25") -> client.BrokerDecision:
    return client.request_action_approval(
        action_payload="task payload",
        route=route,
        issue=issue,
        lease_id=ident,
        cost_usd=cost,
        socket_path=client.DEFAULT_SOCKET,
    )


@pytest.mark.parametrize("route", [SCOPE, "subq-api-overflow", "openrouter-api-overflow", "branch-push"])
def test_action_single_debit_and_exhaustion(broker: LeaseStore, route: str) -> None:
    ident = grant(broker, scope=[route], max_calls=1)
    decision = request_action(ident, route=route)
    assert decision.approved and decision.code == "ok"
    denied = request_action(ident, route=route)
    assert not denied.approved and denied.code == "lease-denied"
    current = broker.list()[0]
    assert current["calls_used"] == 1 and current["budget_usd_spent"] == 250_000
    assert broker.ledger.read_text().count("lease.consume") == 1


def test_concurrent_action_last_call(broker: LeaseStore) -> None:
    ident = grant(broker, max_calls=1)
    barrier = Barrier(2, timeout=5)

    def attempt(_: int) -> str:
        barrier.wait()
        return request_action(ident).code

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(attempt, range(2))) == ["lease-denied", "ok"]
    assert broker.list()[0]["calls_used"] == 1
    assert broker.ledger.read_text().count("lease.consume") == 1


@pytest.mark.parametrize("hours", [-1, 1])
def test_action_outside_request_window(broker: LeaseStore, hours: int) -> None:
    ident = grant(broker)
    decision = client.request_action_approval(
        action_payload="task payload",
        route=SCOPE,
        issue=ISSUE,
        lease_id=ident,
        cost_usd="0.25",
        socket_path=client.DEFAULT_SOCKET,
        now=dt.datetime.now(dt.UTC) + dt.timedelta(hours=hours),
    )
    assert not decision.approved and decision.code == "lease-denied"
    assert broker.list()[0]["calls_used"] == 0


@pytest.mark.parametrize("reason", ["revoked", "wrong-issue", "wrong-scope", "unknown", "budget"])
def test_action_refused_without_debit(broker: LeaseStore, reason: str) -> None:
    ident = grant(broker)
    if reason == "revoked":
        client.lease_request("lease_revoke", lease_id=ident)
    before = broker.list()
    denied = request_action(
        "0" * 32 if reason == "unknown" else ident,
        route="branch-push" if reason == "wrong-scope" else SCOPE,
        issue="acme/demo#13" if reason == "wrong-issue" else ISSUE,
        cost="1.250001" if reason == "budget" else "0.25",
    )
    assert not denied.approved and denied.code == "lease-denied"
    assert broker.list() == before
    assert "lease.consume" not in broker.ledger.read_text()


def test_cli_lifecycle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, broker: LeaseStore) -> None:
    monkeypatch.setattr("safo.approvalbroker.lease_signer.HardwareSigner", Mock(return_value=FakeSigner()))
    assert approve(tmp_path, "list").strip() == "No leases."
    assert approve(tmp_path, "revoke").strip() == "No active leases to revoke."
    assert json.loads(approve(tmp_path, "list", "--json")) == []
    summary = approve(tmp_path, *GRANT)
    records = json.loads(approve(tmp_path, "list", "--json"))
    ident = records[0]["lease_id"]
    assert ident in summary and ISSUE in summary
    assert not (tmp_path / ".local/state/safo/leases").exists()
    assert (broker.directory / f"{ident}.json").stat().st_mode & 0o777 == 0o600
    assert ident in approve(tmp_path, "list")
    use = [ident, "--scope", SCOPE, "--issue", ISSUE, "--cost-usd", "1"]
    assert "calls=0/2" in approve(tmp_path, "verify", *use)
    assert "calls=1/2" in approve(tmp_path, "consume", *use)
    approve(tmp_path, "revoke", ident)
    approve(tmp_path, "verify", *use, expected=2)


@pytest.mark.parametrize("key", ["travel", "/example/key"])
def test_cli_grant_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, broker: LeaseStore, key: str) -> None:
    signer = Mock(return_value=FakeSigner())
    monkeypatch.setattr("safo.approvalbroker.lease_signer.HardwareSigner", signer)
    approve(tmp_path, *GRANT, "--key", key, "--estimate")
    signer.assert_not_called()
    approve(tmp_path, *GRANT, "--key", key)
    signer.assert_called_once()
    assert signer.call_args.kwargs["key"] == key
    assert signer.call_args.kwargs["ctx"].home == tmp_path
    assert len(broker.list()) == 1


def test_cli_confirm_one(tmp_path: Path, broker: LeaseStore) -> None:
    ident = grant(broker)
    approve(tmp_path, "revoke", expected=2)
    approve(tmp_path, "revoke", answer="y", expected=2)
    approve(tmp_path, "revoke", answer="invalid\n", expected=2)
    declined = approve(tmp_path, "revoke", answer="n\n")
    assert ident in declined and "[Y/n]" in declined
    assert broker.list()[0]["revoked_at"] is None
    assert ident in approve(tmp_path, "revoke", answer="\n")
    assert broker.list()[0]["revoked_at"] is not None


@pytest.mark.parametrize("answer", ["2", "all"])
def test_cli_picker(tmp_path: Path, broker: LeaseStore, answer: str) -> None:
    first, second = sorted((grant(broker), grant(broker)))
    for bad in ("", "0\n", "3\n", "yes\n"):
        approve(tmp_path, "revoke", answer=bad, expected=2)
    assert all(r["revoked_at"] is None for r in broker.list())
    output = approve(tmp_path, "revoke", answer=answer + "\n")
    assert f"1. {first}" in output and f"2. {second}" in output
    assert [r["revoked_at"] is not None for r in broker.list()] == [answer == "all", True]


def test_cli_revoke_all(tmp_path: Path, broker: LeaseStore, monkeypatch: pytest.MonkeyPatch) -> None:
    now = int(time.time())
    monkeypatch.setattr(time, "time", lambda: now)
    expired = grant(broker, ttl="1s")
    revoked = grant(broker)
    broker.revoke(revoked)
    active = {grant(broker), grant(broker)}
    now += 1
    output = approve(tmp_path, "revoke", "--all", "--non-interactive")
    assert expired not in output and revoked not in output
    assert {line.split()[0] for line in output.splitlines()} == active
    assert {r["lease_id"] for r in broker.list() if r["revoked_at"] is None} == {expired}
    assert approve(tmp_path, "revoke", "--all").strip() == "No active leases to revoke."


def test_cli_revoke_noninteractive(tmp_path: Path, broker: LeaseStore) -> None:
    ident = grant(broker)
    err = io.StringIO()
    assert (
        cli.main(
            ["approve", "revoke"], env={"HOME": str(tmp_path)}, stdin=io.StringIO("yes\n"), out=Terminal(), err=err
        )
        == 2
    )
    assert "lease ID or --all" in err.getvalue()
    approve(tmp_path, "revoke", "--non-interactive", answer="yes\n", expected=2)
    approve(tmp_path, "revoke", ident, "--all", expected=2)
    assert broker.list()[0]["revoked_at"] is None
    approve(tmp_path, "revoke", ident, "--non-interactive")
    assert broker.list()[0]["revoked_at"] is not None


def test_cli_no_side_effects(tmp_path: Path) -> None:
    for args in (
        [*GRANT, "--non-interactive"],
        [*GRANT, "--list"],
        [*GRANT, "--all"],
        ["list", "--all"],
        ["list", "--key", "travel"],
        ["revoke", "--key", "travel"],
        ["--list", "--json"],
        ["revoke"],
        ["grant"],
        ["verify", "a" * 32],
        ["list", "--scope", SCOPE],
    ):
        approve(tmp_path, *args, expected=2)
    assert cli.main(["--dry-run", "approve", *GRANT], env={"HOME": str(tmp_path)}) == 2
    assert not (tmp_path / ".local").exists()


@pytest.mark.parametrize("action", ["consume", "revoke"])
def test_rollback(store: LeaseStore, action: str) -> None:
    ident = grant(store)
    path = store.directory / f"{ident}.json"
    old = path.read_bytes()
    if action == "consume":
        store.consume_lease(ident, SCOPE, ISSUE)
    else:
        store.revoke(ident)
    path.write_bytes(old)
    with pytest.raises(LeaseError, match="audit"):
        store.consume_lease(ident, SCOPE, ISSUE)


def test_unsafe_directory(store: LeaseStore) -> None:
    ident = grant(store)
    store.directory.chmod(0o755)
    with pytest.raises(LeaseError):
        store.verify(ident, SCOPE, ISSUE)


def test_ledger_failure_prevents_consumption(store: LeaseStore) -> None:
    ident = grant(store)
    path = store.directory / f"{ident}.json"
    before = path.read_bytes()
    store.ledger.write_bytes(b"{}\n")
    with pytest.raises(LeaseError):
        store.consume_lease(ident, SCOPE, ISSUE)
    assert path.read_bytes() == before


@pytest.mark.parametrize(
    ("comment", "generation", "ctap23"),
    [
        ("", "pre-5.8", False),
        ("firmware=5.7.3", "5.7", False),
        ("firmware=5.8.0 versions=FIDO_2_3", "5.8", True),
    ],
)
def test_firmware_matrix(tmp_path: Path, comment: str, generation: str, ctap23: bool) -> None:
    capabilities = detect_capabilities(comment)
    assert capabilities.ctap23 is ctap23
    store = LeaseStore(tmp_path / "leases", FakeSigner(capabilities.firmware_generation), allow_same_uid_for_tests=True)
    ident = grant(store)
    assert store.verify(ident, SCOPE, ISSUE)["signer_meta"]["firmware_generation"] == generation
    assert store.consume_lease(ident, SCOPE, ISSUE)["signer_meta"]["firmware_generation"] == generation
