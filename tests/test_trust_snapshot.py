# SPDX-License-Identifier: Apache-2.0
"""A trusted file is one stable snapshot: its descriptor metadata is the same before and after the read (#762).

The hooks run at the exact moment of the race: after the descriptor passed its checks and before the first read, and
after the first read has begun. Each change must be refused, never accepted."""

from __future__ import annotations

import os
import types
from collections.abc import Callable
from pathlib import Path

import pytest

import safo.trust as trust
from safo.errors import ConfigError

BODY = b"repos: {}\n" * 20


def make(tmp_path: Path) -> Path:
    d = tmp_path / "d"
    d.mkdir(mode=0o700)
    f = d / "agents.yaml"
    f.write_bytes(BODY)
    f.chmod(0o600)
    return f


def rewrite_same_size(f: Path) -> None:
    fd = os.open(f, os.O_WRONLY)
    try:
        os.write(fd, b"X" * len(BODY))
    finally:
        os.close(fd)


def grow(f: Path) -> None:
    with open(f, "ab") as handle:
        handle.write(b"# more\n")


def shrink(f: Path) -> None:
    os.truncate(f, len(BODY) // 2)


def chmod_group_readable(f: Path) -> None:
    f.chmod(0o640)  # still not group- or world-writable: only the mode comparison can see it


def touch_mtime(f: Path) -> None:
    os.utime(f, ns=(1_000_000_000, 1_000_000_000))


CHANGES: list[tuple[str, Callable[[Path], None]]] = [
    ("content", rewrite_same_size),
    ("grow", grow),
    ("shrink", shrink),
    ("mode", chmod_group_readable),
    ("mtime", touch_mtime),
]


@pytest.mark.parametrize("name,change", CHANGES, ids=[c[0] for c in CHANGES])
def test_a_change_between_the_check_and_the_read_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, change: Callable[[Path], None]
) -> None:
    f = make(tmp_path)
    real_check = trust._check_file
    fired: list[str] = []

    def check_then_change(fd: int) -> os.stat_result:
        info = real_check(fd)  # the file passes its checks ...
        fired.append(name)
        change(f)  # ... and is changed in place before anything is read
        return info

    monkeypatch.setattr(trust, "_check_file", check_then_change)
    with pytest.raises(ConfigError):
        trust.read_trusted_regular_file(f, 1_048_576)
    assert fired == [name]


@pytest.mark.parametrize("name,change", CHANGES, ids=[c[0] for c in CHANGES])
def test_a_change_after_the_read_has_begun_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, change: Callable[[Path], None]
) -> None:
    f = make(tmp_path)
    real_read = os.read
    fired: list[str] = []

    def read_then_change(fd: int, n: int) -> bytes:
        data = real_read(fd, n)
        if not fired:
            fired.append(name)
            change(f)
        return data

    monkeypatch.setattr(os, "read", read_then_change)
    with pytest.raises(ConfigError):
        trust.read_trusted_regular_file(f, 1_048_576)
    assert fired == [name]


def test_an_unchanged_file_is_read_whole(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    f = make(tmp_path)
    real_check = trust._check_file
    real_fstat = os.fstat
    real_read = os.read
    file_fd: list[int] = []
    events: list[str] = []

    def watched_check(fd: int) -> os.stat_result:
        file_fd.append(fd)
        return real_check(fd)

    def watched_fstat(fd: int) -> os.stat_result:
        if file_fd and fd == file_fd[0]:
            events.append("fstat")
        return real_fstat(fd)

    def watched_read(fd: int, n: int) -> bytes:
        if file_fd and fd == file_fd[0]:
            events.append("read")
        return real_read(fd, n)

    monkeypatch.setattr(trust, "_check_file", watched_check)
    monkeypatch.setattr(os, "fstat", watched_fstat)
    monkeypatch.setattr(os, "read", watched_read)
    assert trust.read_trusted_regular_file(f, 1_048_576) == BODY
    assert len(file_fd) == 1
    assert events[0] == "fstat"
    assert "read" in events
    assert events[-1] == "fstat"
    assert events.count("fstat") >= 2


def test_a_file_over_the_cap_is_refused_before_it_is_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    f = make(tmp_path)
    reads: list[int] = []
    real_read = os.read

    def watched(fd: int, n: int) -> bytes:
        reads.append(n)
        return real_read(fd, n)

    monkeypatch.setattr(os, "read", watched)
    with pytest.raises(trust.TooLargeError):
        trust.read_trusted_regular_file(f, len(BODY) - 1)
    assert reads == []


def test_bytes_read_that_differ_from_the_size_are_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    f = make(tmp_path)
    real_read = os.read
    monkeypatch.setattr(os, "read", lambda fd, n: real_read(fd, n)[:-1])  # a short read that stops early
    with pytest.raises(ConfigError):
        trust.read_trusted_regular_file(f, 1_048_576)


# -- every field of the comparison on its own -----------------------------------------------------------------------

FIELDS = ["st_dev", "st_ino", "st_size", "st_mode", "st_uid", "st_mtime_ns", "st_ctime_ns"]


def stat_like(**over: int) -> types.SimpleNamespace:
    base = dict.fromkeys(FIELDS, 7)
    base.update(over)
    return types.SimpleNamespace(**base)


def test_the_snapshot_covers_exactly_these_fields() -> None:
    assert len(set(trust._snapshot(stat_like()))) == 1  # all seven present, all read
    assert len(trust._snapshot(stat_like())) == len(FIELDS)


@pytest.mark.parametrize("field", FIELDS)
def test_a_difference_in_any_single_field_is_a_difference(field: str) -> None:
    a, b = stat_like(), stat_like(**{field: 8})
    assert trust._snapshot(a) != trust._snapshot(b)
    assert trust._snapshot(a) == trust._snapshot(stat_like())  # and equal stats compare equal
