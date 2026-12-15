# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

import pytest

from safo import runrecord
from test_localusage import mapped_system_owners as mapped_system_owners

NOW = 1_800_000_000
BODY = b"one two three four five six seven eight nine ten"


@pytest.fixture
def store(tmp_path: Path) -> Path:
    return tmp_path / "calls.jsonl"


def row(answer: bytes = BODY, /, **fields: object) -> bytes:
    record = {
        "kind": "call",
        "status": "ok",
        "schema": 2,
        "epoch": NOW - 10,
        "task": "draft",
        "id": "call-1",
        "input_sha256": hashlib.sha256(b"prompt").hexdigest(),
        "input_sketch": runrecord.sketch(b"prompt"),
        "output_sha256": hashlib.sha256(answer).hexdigest(),
        "output_bytes": len(answer),
        "sketch": runrecord.sketch(answer),
        **fields,
    }
    return json.dumps(record).encode() + b"\n"


def find(store: Path, body: bytes = BODY, window: int = 14400) -> runrecord.Verdict:
    return runrecord.find_record(body, now=NOW, window=window, store=store)


def test_exact(store: Path) -> None:
    store.write_bytes(row())
    result = find(store, b"  " + BODY + b"\n")
    assert (result.kind, result.call_id, result.age_s) == ("exact", "call-1", 10)


def test_unrelated(store: Path) -> None:
    store.write_bytes(row(b"a completely different answer with unrelated words"))
    assert find(store).kind == "absent"


def test_legacy(store: Path) -> None:
    legacy = json.loads(row())
    del legacy["schema"]
    store.write_text(json.dumps(legacy) + "\n")
    assert find(store).kind == "absent"


def test_missing(store: Path) -> None:
    assert find(store).kind == "store-missing"


def test_symlink(store: Path) -> None:
    target = store.with_name("target")
    target.write_bytes(row())
    store.symlink_to(target)
    assert find(store).kind == "store-unsafe"


@pytest.mark.parametrize("mode", [0o620, 0o602])
def test_writable(store: Path, mode: int) -> None:
    store.write_bytes(row())
    store.chmod(mode)
    assert find(store).kind == "store-unsafe"


def test_fifo(store: Path) -> None:
    os.mkfifo(store)
    start = time.monotonic()
    assert find(store).kind == "store-unsafe"
    assert time.monotonic() - start < 1


@pytest.mark.parametrize(("bad", "expected"), [(5, "exact"), (6, "store-corrupt")])
def test_corruption(store: Path, bad: int, expected: str) -> None:
    store.write_bytes(b"broken\n" * bad + row() * (100 - bad))
    assert find(store).kind == expected


def test_expired(store: Path) -> None:
    store.write_bytes(row(epoch=NOW - 11))
    assert find(store, window=10).kind == "absent"


def test_rotated(store: Path) -> None:
    store.write_bytes(row(b"unrelated"))
    store.with_name("calls.jsonl.1").write_bytes(row())
    assert find(store).kind == "exact"


def test_second_rotation(store: Path) -> None:
    # Retention keeps .1 and .2, so the reader must cover both.
    store.write_bytes(row(b"unrelated"))
    store.with_name("calls.jsonl.1").write_bytes(row(b"also unrelated"))
    store.with_name("calls.jsonl.2").write_bytes(row())
    assert find(store).kind == "exact"
    store.with_name("calls.jsonl.2").write_bytes(row(b"gone"))
    assert find(store).kind == "absent"


PROMPT = b"please rewrite this status note so that it reads clearly for the whole team today"


def test_prefix_padded_echo_rejected(store: Path) -> None:
    padded = b"here is the result as requested " + PROMPT
    store.write_bytes(
        row(padded, input_sha256=hashlib.sha256(PROMPT).hexdigest(), input_sketch=runrecord.sketch(PROMPT))
    )
    assert find(store, padded).kind == "absent"
    suffixed = PROMPT + b" thanks"
    store.write_bytes(
        row(suffixed, input_sha256=hashlib.sha256(PROMPT).hexdigest(), input_sketch=runrecord.sketch(PROMPT))
    )
    assert find(store, suffixed).kind == "absent"


def test_echo_flag_rejected(store: Path) -> None:
    store.write_bytes(row(echo=True))
    assert find(store).kind == "absent"


def test_unrelated_input_sketch_still_matches(store: Path) -> None:
    # Negative case: the echo check must not reject a genuine answer.
    padded = b"here is the result as requested " + PROMPT
    store.write_bytes(
        row(padded, input_sha256=hashlib.sha256(b"other").hexdigest(), input_sketch=runrecord.sketch(BODY))
    )
    assert find(store, padded).kind == "exact"


def test_missing_input_sketch_ineligible(store: Path) -> None:
    record = json.loads(row())
    del record["input_sketch"]
    store.write_text(json.dumps(record) + "\n")
    assert find(store).kind == "absent"


def test_sketch_contract() -> None:
    assert runrecord.sketch(b" ONE two\tThree four\nfive ") == [13479945219217138664]
    assert runrecord.sketch(b"one two three four") == []
    values = runrecord.sketch(b" ".join(str(i).encode() for i in range(100)))
    assert len(values) == len(set(values)) == 32
    assert values == sorted(values)


@pytest.mark.parametrize(("shared", "size", "expected"), [(3, 20, "derived"), (2, 20, "absent"), (3, 19, "absent")])
def test_derived_thresholds(store: Path, shared: int, size: int, expected: str) -> None:
    # Six distinct shingles, 48 bytes. Half the shingles and at least 19.2 bytes required.
    store.write_bytes(row(b"edited", sketch=runrecord.sketch(BODY)[:shared], output_bytes=size))
    assert find(store).kind == expected


def test_edited_and_stronger_match(store: Path) -> None:
    store.write_bytes(row(BODY + b" eleven", caller="worker"))
    result = find(store)
    assert result.kind == "derived"
    assert "other-caller" in result.note
    store.with_name("calls.jsonl.1").write_bytes(row(id="older", epoch=NOW - 11))
    assert find(store).call_id == "older"


@pytest.mark.parametrize(
    "fields",
    [
        {"kind": "outcome"},
        {"status": "error"},
        {"schema": 1},
        {"epoch": NOW + 1},
        {"task": " "},
        {"input_sha256": hashlib.sha256(BODY).hexdigest()},
    ],
)
def test_ineligible(store: Path, fields: dict[str, object]) -> None:
    store.write_bytes(row(**fields))
    assert find(store).kind == "absent"


def test_window_cap_and_stop(store: Path) -> None:
    store.write_bytes(b"bad\n" * 10 + row(epoch=NOW - 86401))
    assert find(store, window=999999).kind == "absent"


def test_unreadable(store: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store.write_bytes(row())

    def denied(*args: object, **kwargs: object) -> bytes:
        raise PermissionError("private")

    monkeypatch.setattr(os, "pread", denied)
    result = find(store)
    assert result.kind == "store-unreadable"
    assert "private" not in result.note


def test_long_row_across_blocks(store: Path) -> None:
    store.write_bytes(row() * 19 + b"x" * 150000 + b"\n")
    result = find(store)
    assert result.kind == "exact"
    assert "malformed=1" in result.note


def test_wrong_file_owner(store: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store.write_bytes(row())
    original = os.fstat
    inode = store.stat().st_ino

    def wrong_owner(fd: int) -> os.stat_result:
        info = original(fd)
        if info.st_ino != inode:
            return info
        values = list(info)
        values[4] = os.getuid() + 1
        return os.stat_result(values)

    monkeypatch.setattr(os, "fstat", wrong_owner)
    assert find(store).kind == "store-unsafe"


def test_deadline(store: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store.write_bytes(row())
    ticks = iter([0.0, 2.0])
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks))
    assert find(store).kind == "store-unreadable"


def test_newest_exact_at_window_boundary(store: Path) -> None:
    store.write_bytes(row(id="first") + row(id="second"))
    assert find(store, window=10).call_id == "second"


def test_empty_sketch_cannot_match(store: Path) -> None:
    store.write_bytes(row(b"short"))
    assert find(store, b"tiny").kind == "absent"


def test_tail_budget(store: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    limit = 8 * 1024 * 1024
    with store.open("wb") as handle:
        handle.write(row())
        handle.seek(limit, os.SEEK_CUR)
        handle.write(b"\n" + row(b"unrelated") * 19)
    consumed = 0
    original = os.pread

    def measured(fd: int, size: int, offset: int) -> bytes:
        nonlocal consumed
        consumed += size
        return original(fd, size, offset)

    monkeypatch.setattr(os, "pread", measured)
    assert find(store).kind == "absent"
    assert consumed == limit


def test_rotated_symlink_degrades_match(store: Path) -> None:
    store.write_bytes(row())
    store.with_name("calls.jsonl.1").symlink_to(store)
    assert find(store).kind == "store-unsafe"
