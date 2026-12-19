# SPDX-License-Identifier: Apache-2.0
"""Exercise the memory CLI against real, isolated SQLite files."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
import sys
from collections.abc import Iterator
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import pytest

from safo import bounded, mem, trust
from sshkeys import write_ed25519


class Store:
    def __init__(self, base: Path, capture: pytest.CaptureFixture[str]) -> None:
        self.base = base
        self.capture = capture
        self.db = base / "alpha.sqlite3"

    def run(self, *args: str, zone: str = "alpha", status: int = 0) -> Any:
        code = mem.main(["--base-dir", str(self.base), f"--zone={zone}", "--json", *args])
        output = self.capture.readouterr()
        assert code == status, output
        if status:
            assert output.err.strip() or output.out.strip()
            return None
        return bounded.loads(output.out)

    def add(self, body: str, zone: str = "alpha") -> None:
        self.run("add", "--title", "Example", "--body", body, zone=zone)


@pytest.fixture(autouse=True)
def mapped_ancestor_owner(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Model only root-mapped ancestors (uid 65534) of pytest scratch in user-namespace sandboxes.

    The real trust policy still checks every directory and file, including the test base.
    """
    mapped = {(info.st_dev, info.st_ino) for parent in tmp_path.parents if (info := parent.stat()).st_uid == 65534}
    if not mapped:
        return
    real_stat = os.fstat

    def host_stat(fd: int) -> os.stat_result:
        info = real_stat(fd)
        if (info.st_dev, info.st_ino) in mapped:
            fields = list(info)
            fields[stat.ST_UID] = 0
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(os, "fstat", host_stat)
    usr_path = Path("/usr")
    if usr_path.exists() and usr_path.stat().st_uid == 65534:
        real_owner = trust._owner_uid
        monkeypatch.setattr(
            trust, "_owner_uid", lambda info: 0 if info.st_uid in (65534, os.geteuid()) else real_owner(info)
        )


@pytest.fixture
def store(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> Iterator[Store]:
    with TemporaryDirectory(dir=tmp_path) as root:
        yield Store(Path(root) / "zones", capsys)


@pytest.mark.parametrize(
    "zone", ["", ".", "..", "../outside", "a/b", "a\\b", "two words", "a\nb", "a\n", "A", "é", "_a", "-a", "x" * 65]
)
def test_invalid_zone_does_not_create_database(store: Store, zone: str) -> None:
    store.run("init", zone=zone, status=2)
    assert not list(store.base.parent.rglob("*.sqlite3"))


def test_zone_name_boundary(store: Store) -> None:
    zone = "0_" + "x-" * 31
    store.run("init", zone=zone)
    assert store.run("zones") == [zone]


def test_zones_are_independent(store: Store) -> None:
    for zone, body in (("alpha", "apples"), ("beta", "oranges")):
        store.run("init", zone=zone)
        store.add(body, zone=zone)
        assert store.run("get", "1", zone=zone)["body"] == body
    assert sorted(store.run("zones")) == ["alpha", "beta"]
    assert store.run("search", "oranges") == []
    assert store.run("search", "apples", zone="beta") == []
    assert store.run("get", "1")["body"] == "apples"
    assert not store.db.samefile(store.base / "beta.sqlite3")
    assert stat.S_IMODE(store.base.stat().st_mode) == 0o700
    assert stat.S_IMODE(store.db.stat().st_mode) == 0o600


def test_fts_and_metadata(store: Store) -> None:
    store.run("init")
    store.run(
        "add", "--title", "Café", "--body", "A lunar eclipse", "--tag", "sky", "--tag", "notes", "--source", "log"
    )
    store.add("A lunary example")
    entry = store.run("get", "1")
    assert entry["title"] == "Café"
    assert sorted(entry["tags"]) == ["notes", "sky"]
    assert entry["source"] == "log"
    assert entry["untrusted_evidence"] is True
    assert [row["seq"] for row in store.run("search", "LUNAR")] == [1]
    assert [row["seq"] for row in store.run("search", "Café")] == [1]
    with closing(sqlite3.connect(store.db)) as db:
        assert db.execute("SELECT 1 FROM sqlite_master WHERE lower(sql) LIKE '%using fts5%'").fetchone()


def test_checkpoint_tracks_verified_chain(store: Store) -> None:
    store.run("init")
    store.run("verify")
    assert store.run("checkpoint")["seq"] == 0
    store.add("first")
    first = store.run("get", "1")
    assert first["prev_hash"] == "0" * 64
    fields = {key: first[key] for key in ("seq", "ts", "title", "body", "tags", "source", "prev_hash")}
    canonical = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
    assert first["entry_hash"] == hashlib.sha256(canonical).hexdigest()
    store.add("second")
    store.run("verify")
    second = store.run("get", "2")
    assert second["prev_hash"] == first["entry_hash"]
    assert second["entry_hash"] != first["entry_hash"]
    checkpoint = store.run("checkpoint")
    assert checkpoint["zone"] == "alpha"
    assert checkpoint["signature"] is None
    for field in ("seq", "ts", "entry_hash"):
        assert checkpoint[field] == second[field]


@pytest.mark.parametrize(
    "mutation",
    [
        "UPDATE entries SET body='edited' WHERE seq=1",
        "UPDATE entries SET entry_hash=lower(hex(zeroblob(32))) WHERE seq=2",
        "UPDATE entries SET prev_hash=lower(hex(zeroblob(32))) WHERE seq=3",
        "DELETE FROM entries WHERE seq=2",
        "DELETE FROM entries WHERE seq=3",
        "UPDATE head SET seq=1",
        "INSERT INTO entries_fts(entries_fts) VALUES('delete-all')",
        "truncate",
    ],
)
def test_rejects_damaged_history(store: Store, mutation: str) -> None:
    store.run("init")
    for body in ("first", "second", "third"):
        store.add(body)
    store.run("verify")
    if mutation == "truncate":
        with store.db.open("r+b") as file:
            file.truncate(64)
    else:
        with closing(sqlite3.connect(store.db)) as db, db:
            assert db.execute(mutation).rowcount == 1
    store.run("verify", status=2)
    store.run("get", "1", status=2)
    store.run("search", "first", status=2)
    store.run("checkpoint", status=2)
    store.run("add", "--title", "Extra", "--body", "new", status=2)
    dest = store.base.parent / "archive.sqlite3"
    store.run("backup", "--dest", str(dest), status=2)
    assert not dest.exists()


@pytest.mark.parametrize("unsafe", ["directory mode", "directory symlink", "file mode", "symlink", "hardlink"])
def test_refuses_unsafe_paths(store: Store, unsafe: str) -> None:
    store.run("init")
    store.add("original")
    original = store.db.read_bytes()
    other = store.base.parent / "other"
    if unsafe == "directory mode":
        store.base.chmod(0o750)
    elif unsafe == "directory symlink":
        store.base.rename(other)
        store.base.symlink_to(other, target_is_directory=True)
    elif unsafe == "file mode":
        store.db.chmod(0o640)
    elif unsafe == "symlink":
        store.db.rename(other)
        store.db.symlink_to(other)
    else:
        other.hardlink_to(store.db)
    store.run("verify", status=2)
    store.run("add", "--title", "Unsafe", "--body", "new", status=2)
    assert store.db.read_bytes() == original


@pytest.mark.needs_ssh_keygen
def test_signed_checkpoint(store: Store) -> None:
    store.run("init")
    empty = store.db.read_bytes()
    store.add("signed")
    key = write_ed25519(store.base.parent / "key")
    allowed = store.base.parent / "allowed"
    allowed.write_text("reader " + key.with_suffix(".pub").read_text())
    allowed.chmod(0o600)
    checkpoint = store.run("checkpoint", "--sign-key", str(key))
    assert isinstance(checkpoint["signature"], str) and checkpoint["signature"]
    saved = store.base.parent / "checkpoint.json"
    saved.write_text(json.dumps(checkpoint))
    saved.chmod(0o600)
    args = ["checkpoint", "--verify-sig", str(saved), "--allowed-signers", str(allowed), "--identity"]
    store.run(*args, "reader")
    store.run(*args, "reader", "--require-hardware-key", status=2)
    store.add("after signing")
    store.run(*args, "reader")
    store.run(*args, "unknown", status=2)
    latest = store.db.read_bytes()
    store.db.write_bytes(empty)
    store.run("verify")
    store.run(*args, "reader", status=2)
    store.db.write_bytes(latest)
    checkpoint["entry_hash"] = "f" * 64
    saved.write_text(json.dumps(checkpoint))
    store.run(*args, "reader", status=2)


@pytest.mark.parametrize("command", [False, True])
def test_backup_is_independent_snapshot(store: Store, command: bool) -> None:
    store.run("init")
    store.add("archived")
    restore = Store(store.base.parent / "restore", store.capture)
    restore.base.mkdir(mode=0o700)
    dest = restore.db
    if command:
        copy = "import shutil, sys; shutil.copy(sys.argv[2], sys.argv[1])"
        store.run("backup", "--command", json.dumps([sys.executable, "-c", copy, str(dest)]))
    else:
        store.run("backup", "--dest", str(dest))
        assert stat.S_IMODE(dest.stat().st_mode) == 0o600
    store.add("later")
    restore.run("verify")
    assert restore.run("checkpoint")["seq"] == 1
    with closing(sqlite3.connect(dest)) as db:
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert db.execute("SELECT body FROM entries").fetchall() == [("archived",)]


def test_backup_preserves_existing_destination(store: Store) -> None:
    store.run("init")
    store.add("new")
    dest = store.base.parent / "existing"
    dest.write_text("earlier backup")
    dest.chmod(0o600)
    store.run("backup", "--dest", str(dest), status=2)
    assert dest.read_text() == "earlier backup"


def test_errors_are_visible(store: Store) -> None:
    store.run("init")
    store.run("get", "1", status=2)
    store.add("preserve")
    store.run("backup", "--command", "[]", status=2)
    store.run("backup", "--command", json.dumps([sys.executable, "-c", "raise SystemExit(7)"]), status=2)
    assert list(store.base.iterdir()) == [store.db]
    store.run("verify")


@pytest.mark.parametrize("field", ["--title", "--body", "--source", "--tag"])
def test_rejected_content_stays_out_of_store_and_diagnostics(store: Store, field: str) -> None:
    store.run("init")
    before = store.db.read_bytes()
    marker = "password=example-invalid"
    fields = {"--title": "Example", "--body": "Body", field: marker}
    args = [part for pair in fields.items() for part in pair]
    code = mem.main(["--base-dir", str(store.base), "--zone", "alpha", "add", *args])
    output = store.capture.readouterr()
    assert code == 2 and output.err.strip()
    assert marker not in output.err + output.out
    assert store.db.read_bytes() == before


def test_no_zone_aliases(store: Store) -> None:
    store.run("init")
    store.add("private")
    other = store.base / "beta.sqlite3"
    store.run("backup", "--dest", str(other), status=2)
    assert not other.exists()
    store.db.rename(other)
    store.run("verify", zone="beta", status=2)


def test_init_is_exclusive_and_rejects_traversal(store: Store) -> None:
    store.run("init")
    store.add("keep me")
    store.run("init", status=2)
    assert store.run("get", "1")["body"] == "keep me"
    store.base = store.base / ".." / "outside"
    store.run("init", status=2)
    assert not store.base.exists()


def test_invalid_arguments_hide_paths_and_data(store: Store) -> None:
    store.run("init")
    store.run("add", "--title", "bad", "--body", "hidden\0data", status=2)
    assert not store.run("verify")["seq"]
    marker = str(store.base / "private-value")
    assert mem.main(["get", marker]) == 2
    captured = store.capture.readouterr()
    assert captured.err and marker not in captured.err + captured.out


def test_workflow_delimiters_round_trip(store: Store) -> None:
    store.run("init")
    store.add("::example::\nnext")
    assert store.run("get", "1")["body"] == "::example::\nnext"


def test_default_directory_and_required_zone(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: store.base.parent))
    assert mem.main(["init"]) == 2
    assert mem.main(["--zone", "lab", "init"]) == 0
    assert (store.base.parent / ".local/state/safo/mem/lab.sqlite3").is_file()
    assert mem.main(["--zone", "lab", "verify"]) == 0
