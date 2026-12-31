# SPDX-License-Identifier: Apache-2.0
"""Local usage audit counts only trustworthy records."""

import datetime as dt
import grp
import json
import os
import pwd
import time
from pathlib import Path

import pytest

from safo.localusage import local_usage

TODAY = dt.date(2026, 12, 7)
DAY = "2026-12-06"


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


def records(tmp_path: Path, calls: list[dict[str, object]], writes: list[dict[str, object]]) -> dict[str, str]:
    tmp_path.chmod(0o700)
    paths = [tmp_path / "calls", tmp_path / "writes"]
    for path, rows in zip(paths, (calls, writes), strict=True):
        path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        os.chmod(path, 0o600)
    return {"HOME": str(tmp_path), "SAFO_LOCAL_CALLS_LOG": str(paths[0]), "SAFO_TEXT_GUARD_LOG": str(paths[1])}


def call(caller: object = "lead", timestamp: str = "2026-12-06T12:00:00") -> dict[str, object]:
    return {"ts": timestamp, "caller": caller, "status": "ok"}


def write(**kwargs: object) -> dict[str, object]:
    return {"epoch": 1796558400.0, "decision": "allow", "kind": "gh issue create", "sidechain": False, **kwargs}


def test_threshold_and_call_attribution(tmp_path: Path) -> None:
    env = records(tmp_path, [], [write()] * 10)
    finding: tuple[list[str], list[str]] = ([f"LOCALFIRST {DAY}: 10 lead text writes and no lead llm-local calls"], [])
    assert local_usage(env, TODAY) == finding
    assert local_usage(records(tmp_path, [call()], [write()] * 10), TODAY) == (
        [],
        ["local-first-usage: ok (counts only)"],
    )
    assert local_usage(records(tmp_path, [call("analyst")], [write()] * 10), TODAY) == finding
    assert local_usage(records(tmp_path, [], [write()] * 9), TODAY)[0] == []
    assert (
        local_usage(records(tmp_path, [], [write()] * 9 + [write(sidechain=True), write(decision="deny")]), TODAY)[0]
        == []
    )


def test_bad_logs_fail_closed(tmp_path: Path) -> None:
    env = records(tmp_path, [], [write()] * 10)
    path = Path(env["SAFO_LOCAL_CALLS_LOG"])
    for content in ('{"ts":', json.dumps({"ts": 123, "caller": "lead", "status": "ok"}) + "\n"):
        path.write_text(content)
        assert local_usage(env, TODAY) == ([], ["local-first-usage: no data"])
    path.write_text("")
    path.chmod(0o602)
    assert local_usage(env, TODAY) == ([], ["local-first-usage: no data"])
    path.chmod(0o600)
    link = tmp_path / "link"
    link.symlink_to(path)
    env["SAFO_LOCAL_CALLS_LOG"] = str(link)
    assert local_usage(env, TODAY) == ([], ["local-first-usage: no data"])


def test_local_timestamp_converts_to_utc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    previous = os.environ.get("TZ")
    try:
        monkeypatch.setenv("TZ", "America/New_York")
        time.tzset()
        env = records(tmp_path, [call(timestamp="2026-12-05T23:30:00")], [write()] * 10)
        assert local_usage(env, TODAY) == ([], ["local-first-usage: ok (counts only)"])
    finally:
        if previous is None:
            monkeypatch.delenv("TZ", raising=False)
        else:
            monkeypatch.setenv("TZ", previous)
        time.tzset()


def test_output_does_not_include_input(tmp_path: Path) -> None:
    env = records(tmp_path, [], [write(prompt="secret prompt")] * 10)
    output = str(local_usage(env, TODAY))
    assert "secret prompt" not in output and str(tmp_path) not in output


def test_legacy_rows_and_local_guard_days(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    previous = os.environ.get("TZ")
    try:
        monkeypatch.setenv("TZ", "America/New_York")
        time.tzset()
        legacy_call: dict[str, object] = {"ts": "2026-12-06T22:30:00", "status": "ok"}
        legacy_write: dict[str, object] = {"ts": "2026-12-06T22:30:00", "decision": "allow", "kind": "gh issue create"}
        ok: tuple[list[str], list[str]] = ([], ["local-first-usage: ok (counts only)"])
        assert local_usage(records(tmp_path, [legacy_call], [legacy_write]), TODAY) == ok
        assert local_usage(records(tmp_path, [legacy_call], [legacy_write] * 10), TODAY) == (
            [],
            ["local-first-usage: 1 day(s) skipped, calls before caller attribution"],
        )
        assert local_usage(records(tmp_path, [call(timestamp="2026-12-06T22:30:00")], [legacy_write] * 10), TODAY) == ok
        assert local_usage(records(tmp_path, [], [{**legacy_write, "epoch": 1796558400.0}] * 10), TODAY)[0] == [
            f"LOCALFIRST {DAY}: 10 lead text writes and no lead llm-local calls"
        ]
    finally:
        if previous is None:
            monkeypatch.delenv("TZ", raising=False)
        else:
            monkeypatch.setenv("TZ", previous)
        time.tzset()


def test_legacy_invalid_fields_fail_closed(tmp_path: Path) -> None:
    no_data: tuple[list[str], list[str]] = ([], ["local-first-usage: no data"])
    calls: list[dict[str, object]] = [
        {"status": "ok"},
        {"ts": 1, "status": "ok"},
        {"ts": "2026-12-06T12:00:00", "status": "ok", "caller": 1},
    ]
    for row in calls:
        assert local_usage(records(tmp_path, [row], []), TODAY) == no_data
    writes: list[dict[str, object]] = [
        {},
        {"ts": 1},
        {"ts": "2026-12-06T12:00:00+00:00"},
        {"epoch": True},
        {"epoch": 1, "decision": None},
        {"epoch": 1, "kind": 1},
        {"epoch": 1, "sidechain": None},
    ]
    for row in writes:
        assert local_usage(records(tmp_path, [], [row]), TODAY) == no_data
    assert local_usage(records(tmp_path, [call(None)], [{"epoch": 1}]), TODAY) == (
        [],
        ["local-first-usage: ok (counts only)"],
    )


def test_calls_without_status_are_legacy(tmp_path: Path) -> None:
    timestamp = "2026-12-06T12:00:00"
    assert local_usage(records(tmp_path, [{"ts": timestamp, "task": "example"}], [{"ts": timestamp}]), TODAY) == (
        [],
        ["local-first-usage: ok (counts only)"],
    )
    assert local_usage(records(tmp_path, [{"ts": timestamp, "caller": "lead"}], [write()] * 10), TODAY) == (
        [f"LOCALFIRST {DAY}: 10 lead text writes and no lead llm-local calls"],
        [],
    )
    assert local_usage(records(tmp_path, [{"ts": timestamp, "status": None}], []), TODAY) == (
        [],
        ["local-first-usage: no data"],
    )


def test_unattributable_calls_skip_only_candidate_days(tmp_path: Path) -> None:
    legacy: dict[str, object] = {"ts": "2026-12-06T12:00:00", "prompt": "private row text"}
    note = "local-first-usage: 1 day(s) skipped, calls before caller attribution"
    assert local_usage(records(tmp_path, [legacy], [write()] * 10), TODAY) == ([], [note])
    assert local_usage(records(tmp_path, [call("analyst")], [write()] * 10), TODAY)[0] == [
        f"LOCALFIRST {DAY}: 10 lead text writes and no lead llm-local calls"
    ]
    second: dict[str, object] = {"ts": "2026-12-05T12:00:00", "prompt": "private row text"}
    writes = [write()] * 10 + [write(epoch=1796472000.0)] * 10
    output = local_usage(records(tmp_path, [legacy, second], writes), TODAY)
    assert output == ([], ["local-first-usage: 2 day(s) skipped, calls before caller attribution"])
    assert str(tmp_path) not in str(output) and "private row text" not in str(output)
    output = local_usage(records(tmp_path, [legacy], writes), TODAY)
    assert len(output[0]) == 1 and output[1] == [note]


def test_parent_directory_safety(tmp_path: Path) -> None:
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    env = records(private, [], [write()] * 10)
    assert local_usage(env, TODAY)[0]
    alias = tmp_path / "alias"
    alias.symlink_to(private, target_is_directory=True)
    env["SAFO_LOCAL_CALLS_LOG"] = str(alias / "calls")
    assert local_usage(env, TODAY) == ([], ["local-first-usage: no data"])
    env["SAFO_LOCAL_CALLS_LOG"] = str(private / "calls")
    env["HOME"] = str(tmp_path)
    private.chmod(0o702)
    assert local_usage(env, TODAY) == ([], ["local-first-usage: no data"])
    private.chmod(0o700)


def test_private_group_and_sticky_ancestor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mock_group(monkeypatch)
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    directory = home / "logs"
    directory.mkdir()
    env = records(directory, [], [write()] * 10)
    env["HOME"] = str(home)
    directory.chmod(0o775)
    Path(env["SAFO_LOCAL_CALLS_LOG"]).chmod(0o664)
    assert local_usage(env, TODAY)[0]
    if os.getuid() != 0:
        tmp_path.chmod(0o1777)
        assert local_usage(env, TODAY) == ([], ["local-first-usage: no data"])


def mock_group(monkeypatch: pytest.MonkeyPatch, members: list[str] | None = None, other_gid: bool = False) -> None:
    gid = os.getgid()
    uid = os.getuid()
    user = pwd.struct_passwd(("current", "x", uid, gid, "", "/", "/bin/sh"))
    other = pwd.struct_passwd(("other", "x", uid + 1, gid if other_gid else gid + 1, "", "/", "/bin/sh"))
    monkeypatch.setattr(pwd, "getpwuid", lambda _: user)
    monkeypatch.setattr(pwd, "getpwall", lambda: [user, other])
    monkeypatch.setattr(grp, "getgrgid", lambda _: grp.struct_group(("current", "x", gid, members or [])))


@pytest.mark.parametrize("case", ["member", "primary", "lookup", "different_gid"])
def test_group_writable_untrusted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    mock_group(monkeypatch, ["other"] if case == "member" else None, case == "primary")
    if case == "lookup":

        def fail(_: int) -> grp.struct_group:
            raise KeyError("missing")

        monkeypatch.setattr(grp, "getgrgid", fail)
    env = records(tmp_path, [], [write()] * 10)
    path = Path(env["SAFO_LOCAL_CALLS_LOG"])
    path.chmod(0o660)
    if case == "different_gid":
        original = os.fstat
        inode = path.stat().st_ino

        def fstat(fd: int) -> os.stat_result:
            result = original(fd)
            if result.st_ino == inode:
                values = list(result)
                values[5] = os.getgid() + 1
                return os.stat_result(values)
            return result

        monkeypatch.setattr(os, "fstat", fstat)
    assert local_usage(env, TODAY) == ([], ["local-first-usage: no data"])


@pytest.mark.parametrize(
    "timestamp",
    ["2026-12-06", "2026-12-06 12:00:00", "2026-12-06T12:00:00.1", "2026-12-06T12:00:00Z", "2026-12-06T12:00:00+00:00"],
)
def test_exact_timestamps(tmp_path: Path, timestamp: str) -> None:
    no_data: tuple[list[str], list[str]] = ([], ["local-first-usage: no data"])
    assert local_usage(records(tmp_path, [call(timestamp=timestamp)], []), TODAY) == no_data
    assert local_usage(records(tmp_path, [], [{"ts": timestamp}]), TODAY) == no_data


def test_call_row_kinds(tmp_path: Path) -> None:
    timestamp = "2026-12-06T12:00:00"
    outcome: dict[str, object] = {"ts": timestamp, "kind": "outcome"}
    assert local_usage(records(tmp_path, [outcome], [write()] * 10), TODAY) == (
        [f"LOCALFIRST {DAY}: 10 lead text writes and no lead llm-local calls"],
        [],
    )
    assert local_usage(records(tmp_path, [{**outcome, "kind": "other"}], []), TODAY) == (
        [],
        ["local-first-usage: no data"],
    )
    assert local_usage(records(tmp_path, [{**outcome, "kind": 1}], []), TODAY) == ([], ["local-first-usage: no data"])
    assert local_usage(records(tmp_path, [{**outcome, "kind": None}], [write()] * 10), TODAY) == (
        [],
        ["local-first-usage: 1 day(s) skipped, calls before caller attribution"],
    )
    assert local_usage(records(tmp_path, [{"kind": "outcome", "ts": "bad"}], []), TODAY) == (
        [],
        ["local-first-usage: no data"],
    )


def test_readable_log_file_is_accepted(tmp_path: Path) -> None:
    env = records(tmp_path, [], [write()] * 10)
    Path(env["SAFO_LOCAL_CALLS_LOG"]).chmod(0o644)
    assert local_usage(env, TODAY)[0]


def test_audit_uses_context_date(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import argparse
    import io
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    from safo.context import Context
    from safo.modes import audit

    ctx = MagicMock(spec=Context)
    ctx.client = MagicMock()
    ctx.today = dt.date(2020, 1, 20)
    rows: list[dict[str, object]] = [{"ts": "2020-01-10T12:00:00", "decision": "allow", "kind": "gh issue create"}] * 10
    rows += [{"ts": "2020-01-01T12:00:00", "decision": "allow", "kind": "gh issue create"}] * 10
    ctx.env = records(tmp_path, [], rows)
    ctx.board = MagicMock()
    ctx.board.ui_only = []
    ctx.board.rules.gate_check = True
    output = io.StringIO()
    ctx.say.side_effect = lambda line: print(line, file=output)
    live = SimpleNamespace(items_total=0, fields=[], views=[])
    monkeypatch.setattr(audit, "load_live", lambda *_: live)
    monkeypatch.setattr(audit, "compare_structure", lambda *_: None)
    monkeypatch.setattr(audit, "list_board_items", lambda *_: [])
    monkeypatch.setattr(audit, "collect_work", lambda *_: ([], []))
    monkeypatch.setattr(audit, "build_plan", lambda *_: SimpleNamespace(lines=lambda: [], anomalies=[]))
    monkeypatch.setattr(audit, "check_tracking", lambda *_: None)
    audit.run(ctx, argparse.Namespace())
    assert "LOCALFIRST 2020-01-10" in output.getvalue()
    assert "LOCALFIRST 2020-01-01" not in output.getvalue()
