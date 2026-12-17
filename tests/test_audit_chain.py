# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import hashlib
import json
import os
import stat
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from safo.audit_chain import AuditChainError, append, checkpoint, export_since, format_syslog_event, run_cli, verify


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
    assert json.loads(capsys.readouterr().out)["detail"]["name"] == "::test::"
    for cmd in ("verify", "checkpoint"):
        assert run_cli([cmd, *args, "--json"]) == 0
        assert json.loads(capsys.readouterr().out)["tip_seq"] == 1
    append(path, "end", "runner")
    assert run_cli(["export", *args, "--after-seq", "1"]) == 0
    assert json.loads(capsys.readouterr().out)["seq"] == 2
    path.write_bytes(path.read_bytes()[:-1])
    for cmd in ("verify", "checkpoint", "export"):
        assert run_cli([cmd, *args]) == 2
        captured = capsys.readouterr()
        assert captured.err and not captured.out


def test_failed_checkpoint_preserves_previous(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "events"
    append(path, "start", "runner")
    checkpoint(path)
    sibling = tmp_path / "events.checkpoint.json"
    saved = sibling.read_bytes()
    append(path, "finish", "runner")

    def fail_replace(*args: object, **kwargs: object) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr(os, "replace", fail_replace)
    with pytest.raises(AuditChainError):
        checkpoint(path)
    assert sibling.read_bytes() == saved
    assert set(tmp_path.iterdir()) == {path, sibling}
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
