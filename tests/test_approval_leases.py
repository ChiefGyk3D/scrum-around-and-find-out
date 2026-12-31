# SPDX-License-Identifier: Apache-2.0
"""Bounded approval leases with deterministic signing and isolated state."""

import fcntl
import hashlib
import io
import json
import os
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from typing import Any

import pytest

from safo import cli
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
    return LeaseStore(tmp_path / "leases", FakeSigner())


def grant(store: LeaseStore, **options: Any) -> str:
    terms = dict(scope=[SCOPE], issues=[ISSUE], ttl="1h", budget_usd="1.25", max_calls=2)
    record = store.grant(**{**terms, **options})
    return str(record["lease_id"])


def test_lifecycle(store: LeaseStore) -> None:
    ident = grant(store, note="private note", scope=["remote-suite", SCOPE], issues=[ISSUE, "acme/demo#13"])
    before = store.verify(ident, "remote-suite", "acme/demo#13")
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


@pytest.mark.parametrize("scope", ["merge", "guard-edit", "prd-secrets", "exemptions", "admin", "*", "branch-*"])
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
    other = LeaseStore(store.directory, FakeSigner(), lock_timeout=0.02)
    with (store.directory / f"{ident}.lock").open() as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with pytest.raises(LeaseError):
            other.consume_lease(ident, SCOPE, ISSUE)
    assert store.verify(ident, SCOPE, ISSUE)["calls_used"] == 0


def test_concurrent_last_call(store: LeaseStore) -> None:
    ident = grant(store, max_calls=1)
    barrier = Barrier(4, timeout=5)

    def attempt(_: int) -> bool:
        other = LeaseStore(store.directory, FakeSigner())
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
    other = LeaseStore(store.directory, FakeSigner(), lock_timeout=0.01)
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


def approve(home: Path, *args: str, expected: int = 0) -> str:
    out, err = Terminal(), io.StringIO()
    code = cli.main(["approve", *args], env={"HOME": str(home)}, stdin=Terminal(), out=out, err=err)
    assert code == expected, err.getvalue()
    if expected:
        assert err.getvalue()
    return out.getvalue()


GRANT = [
    "grant",
    "--scope",
    SCOPE,
    "--scope",
    "remote-suite",
    "--issues",
    ISSUE + ",acme/demo#13",
    "--ttl",
    "1h",
    "--budget-usd",
    "1.25",
    "--max-calls",
    "2",
]


def test_cli_lifecycle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("safo.approvalbroker.lease_signer.HardwareSigner", FakeSigner)
    assert json.loads(approve(tmp_path, "list", "--json")) == []
    summary = approve(tmp_path, *GRANT)
    records = json.loads(approve(tmp_path, "list", "--json"))
    ident = records[0]["lease_id"]
    assert ident in summary and ISSUE in summary
    assert (tmp_path / ".local/state/safo/leases" / f"{ident}.json").stat().st_mode & 0o777 == 0o600
    assert ident in approve(tmp_path, "list")
    use = [ident, "--scope", SCOPE, "--issue", ISSUE, "--cost-usd", "1"]
    assert "calls=0/2" in approve(tmp_path, "verify", *use)
    assert "calls=1/2" in approve(tmp_path, "consume", *use)
    approve(tmp_path, "revoke", ident)
    approve(tmp_path, "verify", *use, expected=2)


def test_cli_no_side_effects(tmp_path: Path) -> None:
    for args in (
        [*GRANT, "--non-interactive"],
        [*GRANT, "--list"],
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
    store = LeaseStore(tmp_path / "leases", FakeSigner(capabilities.firmware_generation))
    ident = grant(store)
    assert store.verify(ident, SCOPE, ISSUE)["signer_meta"]["firmware_generation"] == generation
    assert store.consume_lease(ident, SCOPE, ISSUE)["signer_meta"]["firmware_generation"] == generation
