# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import hashlib
import json
import os
import stat
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from safo import bounded
from safo.audit_chain import (
    AuditChainError,
    append,
    checkpoint,
    export_since,
    format_syslog_event,
    recover,
    run_cli,
    verify,
)


@pytest.fixture(autouse=True)
def mapped_system_owners(monkeypatch: pytest.MonkeyPatch) -> None:
    """Model root ownership where the sandbox maps system owners to nobody."""
    system = {(os.stat(path).st_dev, os.stat(path).st_ino) for path in ("/", "/home")}
    original = os.fstat

    def fstat(fd: int) -> os.stat_result:
        result = original(fd)
        if (result.st_dev, result.st_ino) in system and result.st_uid == 65534:
            values = list(result)
            values[4] = 0
            return os.stat_result(values)
        return result

    monkeypatch.setattr(os, "fstat", fstat)


def test_chain_and_checkpoint(tmp_path: Path) -> None:
    path = tmp_path / "events"
    first = append(path, "start", "runner", {"job": "café"})
    assert first["prev_hash"] == "0" * 64
    payload = json.dumps({k: v for k, v in first.items() if k != "entry_hash"}, sort_keys=True, separators=(",", ":"))
    assert first["entry_hash"] == hashlib.sha256(payload.encode()).hexdigest()
    anchor = checkpoint(path)
    sibling = tmp_path / "events.checkpoint.json"
    assert sibling.read_bytes() == (json.dumps(anchor, sort_keys=True, separators=(",", ":")) + "\n").encode()
    assert all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in (path, sibling))
    assert anchor["tip_hash"] == first["entry_hash"]
    second = append(path, "finish", "runner")
    assert second["prev_hash"] == first["entry_hash"]
    assert verify(path) == {"tip_seq": 2, "entry_count": 2, "tip_hash": second["entry_hash"]}
    assert export_since(path, 1) == [second]
    assert export_since(path, 2) == []
    assert path.read_text().splitlines() == [format_syslog_event(x) for x in (first, second)]
    assert checkpoint(path)["tip_seq"] == 2


@pytest.mark.parametrize("damage", ["edit", "delete", "partial", "duplicate", "large", "space", "gap", "empty"])
def test_corrupt_chain(tmp_path: Path, damage: str) -> None:
    path = tmp_path / "events"
    for name in ("start", "middle", "end"):
        append(path, name, "runner")
    a, b, c = path.read_bytes().splitlines(keepends=True)
    raw = {
        "edit": a + b + c.replace(b"end", b"End"),
        "delete": a + c,
        "partial": a + b + c[:-1],
        "duplicate": a.replace(b"{", b'{"seq":1,', 1),
        "large": b"x" * 16385,
        "space": b" " + a,
        "gap": a + b.replace(b'"seq":2', b'"seq":3'),
        "empty": b"",
    }[damage]
    path.write_bytes(raw)
    with pytest.raises(AuditChainError):
        verify(path)
    with pytest.raises(AuditChainError):
        append(path, "again", "runner")
    with pytest.raises(AuditChainError):
        checkpoint(path)
    with pytest.raises(AuditChainError):
        export_since(path, 99)
    assert path.read_bytes() == raw


def test_rollback_and_replacement(tmp_path: Path) -> None:
    path = tmp_path / "events"
    append(path, "start", "a")
    prefix = path.read_bytes()
    append(path, "end", "a")
    checkpoint(path)
    path.write_bytes(prefix)
    with pytest.raises(AuditChainError):
        checkpoint(path)
    other = tmp_path / "other"
    for _ in range(3):
        append(other, "new", "b")
    path.write_bytes(other.read_bytes())
    with pytest.raises(AuditChainError):
        verify(path)
    path.unlink()
    with pytest.raises(AuditChainError):
        append(path, "start", "a")
    assert not path.exists()


@pytest.mark.parametrize("key", ["access_TOKEN", "secret", "Password", "PRIVATE_KEY", "api-key", "apiKey"])
def test_secret(tmp_path: Path, key: str) -> None:
    with pytest.raises(AuditChainError):
        append(tmp_path / "events", "start", "a", {"nested": [{key: "value"}]})


def test_bad_input(tmp_path: Path) -> None:
    path = tmp_path / "events"
    for event, actor, value in [("a\n", "b", ""), ("a", "b\x7f", ""), ("a", "b", "\0"), ("a", "b", "x" * 16384)]:
        with pytest.raises(AuditChainError):
            append(path, event, actor, {"data": value})
    assert not path.exists()


@pytest.mark.parametrize("target", ["directory", "events", "events.checkpoint.json"])
def test_permissions_and_links(tmp_path: Path, target: str) -> None:
    directory = tmp_path / "directory"
    directory.mkdir(mode=0o700)
    path = directory / "events"
    append(path, "start", "runner")
    checkpoint(path)
    item = directory if target == "directory" else directory / target
    mode = item.stat().st_mode
    item.chmod(mode | stat.S_IROTH)
    with pytest.raises(AuditChainError):
        verify(path)
    item.chmod(mode)
    saved = item.rename(tmp_path / "saved")
    item.symlink_to(saved)
    with pytest.raises(AuditChainError):
        append(path, "finish", "runner")
    with pytest.raises(AuditChainError):
        verify(path)


def test_concurrent(tmp_path: Path) -> None:
    path = tmp_path / "events"
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda i: append(path, "run", "runner", {"id": i}), range(32)))
    records = export_since(path)
    assert [x["seq"] for x in records] == list(range(1, 33))
    assert {x["detail"]["id"] for x in records} == set(range(32))


def test_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "events"
    args = ["--ledger", str(path)]
    add = ["append", *args, "--actor", "runner", "--event", "start", "--json", "--detail"]
    for invalid in ('{"a":1,"a":2}', "null", "[]"):
        assert run_cli([*add, invalid]) == 2
    assert run_cli([*add, '{"name":"::test::"}']) == 0
    assert bounded.loads(capsys.readouterr().out)["detail"]["name"] == "::test::"
    for cmd in ("verify", "checkpoint"):
        assert run_cli([cmd, *args, "--json"]) == 0
        assert bounded.loads(capsys.readouterr().out)["tip_seq"] == 1
    append(path, "end", "runner")
    assert run_cli(["export", *args, "--after-seq", "1"]) == 0
    assert bounded.loads(capsys.readouterr().out)["seq"] == 2
    path.write_bytes(path.read_bytes()[:-1])
    for cmd in ("verify", "checkpoint", "export"):
        assert run_cli([cmd, *args]) == 2
        captured = capsys.readouterr()
        assert captured.err and not captured.out


def test_failed_first_checkpoint_allows_retry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "events"

    def fail_replace(*args: object, **kwargs: object) -> None:
        assert path.stat().st_size > 0
        raise OSError("replace failed")

    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", fail_replace)
        with pytest.raises(AuditChainError):
            append(path, "start", "runner")
    assert list(tmp_path.iterdir()) == []

    first = append(path, "retry", "runner")
    assert first["seq"] == 1
    assert export_since(path) == [first]


def test_failed_sync_after_first_checkpoint_preserves_pair(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "events"
    fsync = os.fsync

    def fail_final_sync(fd: int) -> None:
        if (tmp_path / "events.checkpoint.json").exists():
            raise OSError("directory sync failed")
        fsync(fd)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", fail_final_sync)
        with pytest.raises(AuditChainError):
            append(path, "start", "runner")
    assert verify(path)["tip_seq"] == 1


@pytest.mark.parametrize("read", [verify, export_since])
def test_uncheckpointed_tail_is_rejected(tmp_path: Path, read: Callable[[Path], object]) -> None:
    path = tmp_path / "events"
    sibling = tmp_path / "events.checkpoint.json"
    append(path, "start", "runner")
    saved = sibling.read_bytes()
    append(path, "finish", "runner")
    sibling.write_bytes(saved)

    with pytest.raises(AuditChainError, match="ledger tip ahead of published checkpoint"):
        read(path)


def test_failed_checkpoint_preserves_previous(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "events"
    first = append(path, "start", "runner")
    prior_tip = verify(path)
    prefix = path.read_bytes()
    sibling = tmp_path / "events.checkpoint.json"
    saved = sibling.read_bytes()

    def fail_replace(*args: object, **kwargs: object) -> None:
        raise OSError("replace failed")

    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", fail_replace)
        with pytest.raises(AuditChainError, match="could not publish"):
            append(path, "finish", "runner")
    assert sibling.read_bytes() == saved
    assert set(tmp_path.iterdir()) == {path, sibling}
    assert path.read_bytes() == prefix
    assert verify(path) == prior_tip

    second = append(path, "finish", "runner")
    assert second["seq"] == 2
    assert export_since(path) == [first, second]


def test_failed_sync_after_checkpoint_update_preserves_pair(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "events"
    append(path, "start", "runner")
    fsync = os.fsync

    def fail_directory_sync(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError("directory sync failed")
        fsync(fd)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", fail_directory_sync)
        with pytest.raises(AuditChainError, match="could not publish"):
            append(path, "finish", "runner")
    assert verify(path)["tip_seq"] == 2


def test_malformed_checkpoint_cannot_be_overwritten(tmp_path: Path) -> None:
    path = tmp_path / "events"
    append(path, "start", "runner")
    checkpoint(path)
    sibling = tmp_path / "events.checkpoint.json"
    invalid = sibling.read_bytes().replace(b'"tip_seq":1', b'"tip_seq":true')
    sibling.write_bytes(invalid)
    with pytest.raises(AuditChainError):
        checkpoint(path)
    assert sibling.read_bytes() == invalid


def test_required_checkpoint_advances_and_cannot_be_deleted(tmp_path: Path) -> None:
    path = tmp_path / "events"
    sibling = tmp_path / "events.checkpoint.json"
    for event in ("start", "finish"):
        record = append(path, event, "runner")
        saved = bounded.loads(sibling.read_bytes())
        assert saved["tip_seq"] == record["seq"]
        assert saved["tip_hash"] == record["entry_hash"]

    sibling.unlink()
    for raw in (path.read_bytes(), path.read_bytes().splitlines(keepends=True)[0]):
        path.write_bytes(raw)
        for read in (verify, export_since, checkpoint):
            with pytest.raises(AuditChainError, match="missing checkpoint"):
                read(path)
        with pytest.raises(AuditChainError, match="missing checkpoint"):
            append(path, "again", "runner")
        assert path.read_bytes() == raw and not sibling.exists()


def test_external_anchor_checks_prefix_and_joint_replacement(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "events"
    append(path, "start", "runner")
    trusted = append(path, "finish", "runner")
    args = ["--ledger", str(path), "--anchor-seq", "2", "--anchor-hash", trusted["entry_hash"]]
    append(path, "later", "runner")
    assert run_cli(["verify", *args]) == 0
    assert run_cli(["export", *args, "--limit", "1"]) == 0
    capsys.readouterr()

    other = tmp_path / "other"
    for count in (1, 2, 3):
        append(other, "replacement", "runner")
        path.write_bytes(other.read_bytes())
        (tmp_path / "events.checkpoint.json").write_bytes((tmp_path / "other.checkpoint.json").read_bytes())
        assert verify(path)["tip_seq"] == count
        for command in ("verify", "export"):
            assert run_cli([command, *args]) == 2
            captured = capsys.readouterr()
            assert captured.err and not captured.out


def test_anchor_validation(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "events"
    digest = append(path, "start", "runner")["entry_hash"]
    for read in (verify, export_since):
        for seq, value in ((None, digest), (1, None), (True, digest), (0, digest), (1, "A" * 64), (1, "a" * 63)):
            with pytest.raises(AuditChainError, match="anchor"):
                read(path, expected_seq=seq, expected_hash=value)
    for command in ("verify", "export"):
        for flag in (["--anchor-seq", "1"], ["--anchor-hash", digest]):
            assert run_cli([command, "--ledger", str(path), *flag]) == 2
            assert not capsys.readouterr().out


def test_export_pages_and_cursor(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "events"
    records = [append(path, "event", "runner") for _ in range(7)]
    with pytest.raises(AuditChainError, match="cursor ahead of ledger tip"):
        export_since(path, 10)
    assert export_since(path, 7) == []
    assert export_since(path, limit=10_000) == records
    args = ["export", "--ledger", str(path), "--limit"]
    for limit in (0, 10_001, True):
        with pytest.raises(AuditChainError, match="limit"):
            export_since(path, limit=limit)
    for invalid in ("0", "10001"):
        assert run_cli([*args, invalid]) == 2
        assert not capsys.readouterr().out
    for cursor in (0, 3, 6):
        assert run_cli([*args, "3", "--after-seq", str(cursor)]) == 0
        assert [bounded.loads(line) for line in capsys.readouterr().out.splitlines()] == records[cursor : cursor + 3]
    path.write_bytes(path.read_bytes()[:-1])
    assert run_cli([*args, "1"]) == 2
    assert not capsys.readouterr().out


def test_failed_sync_after_write_rolls_back_existing_ledger(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "events"
    first = append(path, "start", "runner")
    prior_tip = verify(path)
    prefix = path.read_bytes()
    sibling = tmp_path / "events.checkpoint.json"
    saved = sibling.read_bytes()

    real_fsync = os.fsync
    failed_once = False

    def fail_ledger_sync(fd: int) -> None:
        nonlocal failed_once
        if not failed_once and not stat.S_ISDIR(os.fstat(fd).st_mode):
            failed_once = True
            raise OSError("ledger fsync failed")
        real_fsync(fd)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", fail_ledger_sync)
        with pytest.raises(AuditChainError, match="could not publish"):
            append(path, "finish", "runner")

    assert failed_once
    assert path.read_bytes() == prefix
    assert sibling.read_bytes() == saved
    assert verify(path) == prior_tip
    second = append(path, "finish", "runner")
    assert second["seq"] == 2
    assert export_since(path) == [first, second]


def test_partial_write_failure_rolls_back_existing_ledger(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "events"
    append(path, "start", "runner")
    prior_tip = verify(path)
    prefix = path.read_bytes()

    real_write = os.write
    calls = 0

    def fail_second_chunk(fd: int, data: object) -> int:
        nonlocal calls
        calls += 1
        if calls == 1:
            return real_write(fd, bytes(data)[:5])  # type: ignore[arg-type]
        raise OSError("mid-write disk fault")

    with monkeypatch.context() as patch:
        patch.setattr(os, "write", fail_second_chunk)
        with pytest.raises(AuditChainError, match="could not publish"):
            append(path, "finish", "runner")

    assert calls == 2
    assert path.read_bytes() == prefix
    assert verify(path) == prior_tip


def test_checkpoint_recovery_requires_trusted_tip_anchor(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "events"
    sibling = tmp_path / "events.checkpoint.json"
    first = append(path, "start", "runner")
    saved = sibling.read_bytes()
    second = append(path, "finish", "runner")
    # Simulate a crash leaving entry 2 durable while checkpoint stayed at entry 1.
    sibling.write_bytes(saved)

    with pytest.raises(AuditChainError, match="ledger tip ahead of published checkpoint"):
        verify(path)
    with pytest.raises(AuditChainError, match="ledger tip ahead of published checkpoint"):
        checkpoint(path)
    # Wrong tip anchor or stale prefix anchor must be refused.
    with pytest.raises(AuditChainError, match="external anchor"):
        checkpoint(path, expected_seq=1, expected_hash=first["entry_hash"])
    with pytest.raises(AuditChainError, match="external anchor mismatch"):
        checkpoint(path, expected_seq=2, expected_hash="0" * 64)
    # Exact trusted tip anchor recovers and publishes the new checkpoint.
    recovered = checkpoint(path, expected_seq=2, expected_hash=second["entry_hash"])
    assert recovered["tip_seq"] == 2
    assert recovered["tip_hash"] == second["entry_hash"]
    assert verify(path)["tip_seq"] == 2

    # CLI recovery path with missing checkpoint also works when exact external tip anchor matches.
    sibling.unlink()
    recover_args = [
        "checkpoint",
        "--ledger",
        str(path),
        "--anchor-seq",
        "2",
        "--anchor-hash",
        second["entry_hash"],
        "--json",
    ]
    assert run_cli(recover_args) == 0
    assert bounded.loads(capsys.readouterr().out)["tip_seq"] == 2
    assert verify(path)["tip_seq"] == 2


def test_partial_write_with_failed_rollback_recovers_checkpointed_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "events"
    first = append(path, "start", "runner")
    prefix = path.read_bytes()

    real_write = os.write
    real_ftruncate = os.ftruncate
    write_calls = 0
    trunc_calls = 0

    def fail_second_write(fd: int, data: object) -> int:
        nonlocal write_calls
        write_calls += 1
        if write_calls == 1:
            return real_write(fd, bytes(data)[:5])  # type: ignore[arg-type]
        raise OSError("mid-write disk fault")

    def fail_first_truncate(fd: int, length: int) -> None:
        nonlocal trunc_calls
        trunc_calls += 1
        if trunc_calls == 1:
            raise OSError("truncate disk fault")
        real_ftruncate(fd, length)

    with monkeypatch.context() as patch:
        patch.setattr(os, "write", fail_second_write)
        patch.setattr(os, "ftruncate", fail_first_truncate)
        with pytest.raises(AuditChainError, match="rollback failed"):
            append(path, "finish", "runner")

    assert write_calls == 2 and trunc_calls == 1
    assert len(path.read_bytes()) > len(prefix)
    with pytest.raises(AuditChainError):
        verify(path)
    with pytest.raises(AuditChainError):
        append(path, "finish", "runner")

    # Wrong anchor is refused and does not modify the ledger.
    damaged = path.read_bytes()
    with pytest.raises(AuditChainError, match="external anchor mismatch"):
        recover(path, 1, "0" * 64)
    assert path.read_bytes() == damaged

    # Trusted anchor verifies the checkpointed prefix, truncates the corrupt tail, and restores writes.
    cli_args = [
        "recover",
        "--ledger",
        str(path),
        "--anchor-seq",
        "1",
        "--anchor-hash",
        first["entry_hash"],
        "--json",
    ]
    assert run_cli(cli_args) == 0
    assert bounded.loads(capsys.readouterr().out)["tip_seq"] == 1
    assert path.read_bytes() == prefix
    assert verify(path)["tip_seq"] == 1
    second = append(path, "finish", "runner")
    assert second["seq"] == 2
    assert export_since(path) == [first, second]

    # Recovery refuses to roll back behind the published checkpoint.
    with pytest.raises(AuditChainError, match="behind published checkpoint"):
        recover(path, 1, first["entry_hash"])
    with pytest.raises(AuditChainError, match="behind published checkpoint"):
        recover(path, 0, "0" * 64)


def test_first_append_failed_rollback_reports_and_recovers_to_genesis(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "events"
    real_write = os.write
    real_unlink = os.unlink
    write_calls = 0
    unlink_calls = 0

    def fail_second_write(fd: int, data: object) -> int:
        nonlocal write_calls
        write_calls += 1
        if write_calls == 1:
            return real_write(fd, bytes(data)[:5])  # type: ignore[arg-type]
        raise OSError("first-append mid-write fault")

    def fail_first_unlink(target: object, *args: object, **kwargs: object) -> None:
        nonlocal unlink_calls
        unlink_calls += 1
        if unlink_calls == 1:
            raise OSError("unlink fault")
        real_unlink(target, *args, **kwargs)  # type: ignore[arg-type]

    with monkeypatch.context() as patch:
        patch.setattr(os, "write", fail_second_write)
        patch.setattr(os, "unlink", fail_first_unlink)
        with pytest.raises(AuditChainError, match="rollback failed"):
            append(path, "start", "runner")

    assert write_calls == 2 and unlink_calls == 1
    assert path.exists() and not (tmp_path / "events.checkpoint.json").exists()
    with pytest.raises(AuditChainError, match="missing checkpoint"):
        verify(path)
    with pytest.raises(AuditChainError, match="missing checkpoint"):
        append(path, "retry", "runner")
    with pytest.raises(AuditChainError, match="genesis recovery requires"):
        recover(path, 0, "a" * 64)

    cli_args = ["recover", "--ledger", str(path), "--anchor-seq", "0", "--anchor-hash", "0" * 64, "--json"]
    assert run_cli(cli_args) == 0
    assert bounded.loads(capsys.readouterr().out) == {"entry_count": 0, "tip_seq": 0, "tip_hash": "0" * 64}
    assert not path.exists()

    first = append(path, "retry", "runner")
    assert first["seq"] == 1
    assert verify(path)["tip_seq"] == 1
