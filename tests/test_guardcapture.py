# SPDX-License-Identifier: Apache-2.0
"""Stage-0 guard command capture: local, opt-in, redacted and unable to change a verdict."""

from __future__ import annotations

import datetime as dt
import json
import os
import threading
from pathlib import Path
from typing import Any

import pytest
import yaml

from agentsdata import agents_dict
from hooksdata import agents_file, hooks
from safo import guardcapture as gc
from safo import localfiles
from safo.agentsfile import parse_agents
from safo.errors import ConfigError
from safo.modes import hooks as hooks_mode

NOW = dt.datetime(2026, 11, 28, 12, 34, 56, tzinfo=dt.UTC)


@pytest.fixture(autouse=True)
def _roomy_capture_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    """The capture worker is joined, not slept on, so a large budget costs nothing when it finishes early. The
    production 0.5 s budget made these tests depend on runner speed (issue 731: a slow Python 3.14 runner under
    xdist dropped the row). The budget itself is tested below, with the slowness made deterministic."""
    monkeypatch.setattr(hooks_mode, "CAPTURE_TIMEOUT_SECONDS", 60.0)


def enabled(path: Path, *, max_bytes: int = 100_000, retention_days: int = 7) -> gc.Config:
    return gc.Config(True, max_bytes, retention_days, path)


def rows(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for file in sorted(path.glob("capture-*.jsonl")) for line in file.read_text().splitlines()]


def test_off_by_default_writes_nothing(tmp_path: Path) -> None:
    gc.record(gc.Config(), "echo harmless", "Bash", "allow", "", NOW)
    assert list(tmp_path.iterdir()) == []


def test_config_is_strict_and_disabled_by_default(tmp_path: Path) -> None:
    assert parse_agents(agents_dict()).guard_capture.enabled is False
    data = agents_dict()
    data["guard_capture"] = {
        "enabled": True,
        "max_bytes": 4096,
        "retention_days": 3,
        "directory": str(tmp_path / "capture"),
    }
    configured = parse_agents(data).guard_capture
    assert configured == gc.Config(True, 4096, 3, tmp_path / "capture")
    data["guard_capture"]["surprise"] = True
    with pytest.raises(ConfigError, match="unknown key"):
        parse_agents(data)


def test_secret_value_is_replaced_and_never_written(tmp_path: Path) -> None:
    token = "synthetic" + "Token9876543210"
    command = f"tool --token={token}"
    gc.record(enabled(tmp_path / "capture"), command, "Bash", "deny", "vendor-api", NOW)
    raw = next((tmp_path / "capture").glob("capture-*.jsonl")).read_text()
    assert token not in raw
    assert gc.REDACTED in raw
    assert rows(tmp_path / "capture")[0]["text"] != command


def test_overlapping_secret_detectors_do_not_leave_part_of_a_token(tmp_path: Path) -> None:
    token = "BearerToken98765432101234567890"
    command = f"curl -H 'Authorization: Bearer {token}' example.invalid"
    gc.record(enabled(tmp_path / "capture"), command, "Bash", "deny", "vendor-api", NOW)
    raw = next((tmp_path / "capture").glob("capture-*.jsonl")).read_text()
    assert token not in raw
    assert "BearerToken" not in raw


def test_unscannable_command_records_no_text(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(_text: str, _deny: object = ()) -> str:
        raise RuntimeError("scanner failed")

    monkeypatch.setattr(gc, "redact", fail)
    gc.record(enabled(tmp_path / "capture"), "echo private", "Bash", "allow", "", NOW)
    row = rows(tmp_path / "capture")[0]
    assert "text" not in row
    assert row["text_omitted"] == "scan-error"


def test_scanner_timeout_records_no_text(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    release = threading.Event()

    def stall(_text: str, _deny: object = ()) -> str:
        release.wait(1)
        return "must not be written"

    monkeypatch.setattr(gc, "redact", stall)
    gc.record(enabled(tmp_path / "capture"), "echo private", "Bash", "allow", "", NOW)
    release.set()
    row = rows(tmp_path / "capture")[0]
    assert "text" not in row
    assert row["text_omitted"] == "scan-timeout"


def test_oversize_command_records_no_text(tmp_path: Path) -> None:
    gc.record(enabled(tmp_path / "capture"), "x" * (gc.TEXT_CAP + 1), "Bash", "allow", "", NOW)
    assert rows(tmp_path / "capture")[0]["text_omitted"] == "oversize"


@pytest.mark.parametrize("mode", [0o755, 0o770])
def test_wide_directory_is_refused(tmp_path: Path, mode: int) -> None:
    directory = tmp_path / "capture"
    directory.mkdir(mode=mode)
    directory.chmod(mode)
    with pytest.raises(PermissionError):
        gc.record(enabled(directory), "echo safe", "Bash", "allow", "", NOW)
    assert list(directory.iterdir()) == []


def test_directory_owned_by_someone_else_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    directory = tmp_path / "capture"
    directory.mkdir(mode=0o700)
    real = os.fstat

    def foreign(fd: int) -> os.stat_result:
        value = real(fd)
        values = list(value)
        values[4] = os.geteuid() + 1
        return os.stat_result(values)

    monkeypatch.setattr(os, "fstat", foreign)
    with pytest.raises(PermissionError):
        gc.record(enabled(directory), "echo safe", "Bash", "allow", "", NOW)


def test_symlinked_directory_is_refused(tmp_path: Path) -> None:
    target = tmp_path / "real"
    target.mkdir(mode=0o700)
    link = tmp_path / "capture"
    link.symlink_to(target, target_is_directory=True)
    with pytest.raises(PermissionError):
        gc.record(enabled(link), "echo safe", "Bash", "allow", "", NOW)
    assert list(target.iterdir()) == []


def test_files_and_directory_are_owner_only(tmp_path: Path) -> None:
    directory = tmp_path / "capture"
    gc.record(enabled(directory), "echo safe", "Bash", "allow", "", NOW)
    assert directory.stat().st_mode & 0o777 == 0o700
    assert next(directory.glob("capture-*.jsonl")).stat().st_mode & 0o777 == 0o600


def test_rotation_deletes_oldest_file_first(tmp_path: Path) -> None:
    directory = tmp_path / "capture"
    cfg = enabled(directory, max_bytes=600)
    for second in range(12):
        gc.record(cfg, "echo " + "x" * 100, "Bash", "allow", "", NOW + dt.timedelta(seconds=second))
    files = sorted(directory.glob("capture-*.jsonl"))
    assert sum(file.stat().st_size for file in files) <= cfg.max_bytes
    assert all("12:34:56" not in file.read_text() for file in files)


def test_retention_removes_expired_capture(tmp_path: Path) -> None:
    directory = tmp_path / "capture"
    gc.record(enabled(directory), "old command", "Bash", "allow", "", NOW - dt.timedelta(days=8))
    gc.record(enabled(directory), "new command", "Bash", "allow", "", NOW)
    assert [row["text"] for row in rows(directory)] == ["new command"]


def test_wipe_removes_only_capture_files(tmp_path: Path) -> None:
    directory = tmp_path / "capture"
    gc.record(enabled(directory), "echo safe", "Bash", "allow", "", NOW)
    keep = directory / "keep.txt"
    keep.write_text("keep")
    assert gc.wipe(directory) == 1
    assert keep.read_text() == "keep"
    assert list(directory.glob("capture-*.jsonl")) == []


def test_status_reports_counts_and_bytes_but_no_text(tmp_path: Path) -> None:
    directory = tmp_path / "capture"
    command = "unique private command words"
    gc.record(enabled(directory), command, "Bash", "allow", "", NOW)
    report = gc.status(directory)
    assert report.files == 1 and report.records == 1 and report.bytes > 0
    assert command not in report.render()


def test_concurrent_appends_are_complete_json_lines(tmp_path: Path) -> None:
    directory = tmp_path / "capture"
    cfg = enabled(directory)
    threads = [
        threading.Thread(target=gc.record, args=(cfg, f"echo command-{n}", "Bash", "allow", "", NOW)) for n in range(20)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    captured = rows(directory)
    assert len(captured) == 20
    assert {row["text"] for row in captured} == {f"echo command-{n}" for n in range(20)}


def test_id_is_hash_of_redacted_text_plus_unique_counter(tmp_path: Path) -> None:
    directory = tmp_path / "capture"
    cfg = enabled(directory)
    gc.record(cfg, "echo same", "Bash", "allow", "", NOW)
    gc.record(cfg, "echo same", "Bash", "allow", "", NOW)
    captured = rows(directory)
    assert captured[0]["id"] != captured[1]["id"]
    assert all(str(row["id"]).startswith(gc.text_hash("echo same") + "-") for row in captured)


def test_safe_record_swallows_writer_failure() -> None:
    def broken(*_args: object, **_kwargs: object) -> None:
        raise OSError("broken")

    failures = gc.FailureCounter()
    gc.safe_record(gc.Config(True, 1000, 1, Path("/never")), "x", "Bash", "allow", "", NOW, broken, failures)
    assert failures.value == 1


@pytest.mark.parametrize(
    "command",
    ["printf harmless", "sleep 20", "curl https://example.invalid/v1/models"],
)
def test_guard_answer_is_identical_with_capture_off_on_and_broken(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    config = agents_file(tmp_path / "agents.yaml")
    monkeypatch.setattr(
        hooks_mode, "load_agents_for", lambda _ctx, _args: parse_agents(yaml.safe_load(config.read_text()))
    )
    payload = json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "session_id": "capture-test",
            "tool_name": "Bash",
            "tool_input": {"command": command},
        }
    )
    off = hooks("guard", "--agents", str(config), home=home, stdin=payload)
    assert not (tmp_path / "capture").exists()
    # agents.yaml is YAML; keep this literal edit independent of the production parser.
    parsed = yaml.safe_load(config.read_text())
    parsed["guard_capture"] = {
        "enabled": True,
        "max_bytes": 100_000,
        "retention_days": 7,
        "directory": str(tmp_path / "capture"),
    }
    config.write_text(yaml.safe_dump(parsed))
    config.chmod(0o600)
    on = hooks("guard", "--agents", str(config), home=home, stdin=payload)
    assert len(rows(tmp_path / "capture")) == 1

    def broken(*_args: object, **_kwargs: object) -> None:
        raise OSError("capture writer failed")

    monkeypatch.setattr(gc, "record", broken)
    failed = hooks("guard", "--agents", str(config), home=home, stdin=payload)
    assert on == off == failed


def test_hooks_capture_status_and_wipe_print_no_command_text(
    _private_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _private_home
    config = agents_file(home / "agents.yaml")
    parsed = yaml.safe_load(config.read_text())
    directory = home / "capture"
    parsed["guard_capture"] = {
        "enabled": True,
        "max_bytes": 100_000,
        "retention_days": 7,
        "directory": str(directory),
    }
    config.write_text(yaml.safe_dump(parsed))
    config.chmod(0o600)
    document = parse_agents(parsed)
    monkeypatch.setattr(hooks_mode, "load_agents_for", lambda _ctx, _args: document)
    command = "unique command text"
    gc.record(enabled(directory), command, "Bash", "allow", "", NOW)
    status_result = hooks("capture-status", "--agents", str(config), home=home)
    assert status_result[0] == 0 and "files=1 records=1 bytes=" in status_result[1], status_result
    assert command not in status_result[1] + status_result[2]
    wipe_result = hooks("capture-wipe", "--agents", str(config), home=home)
    assert wipe_result[0] == 0 and "removed 1 capture file" in wipe_result[1]
    assert list(directory.glob("capture-*.jsonl")) == []


def _capture_on(tmp_path: Path, home: Path) -> tuple[Path, Path]:
    config = agents_file(home / "agents.yaml")
    parsed = yaml.safe_load(config.read_text())
    parsed["guard_capture"] = {
        "enabled": True,
        "max_bytes": 100_000,
        "retention_days": 7,
        "directory": str(tmp_path / "capture"),
    }
    config.write_text(yaml.safe_dump(parsed))
    config.chmod(0o600)
    return config, tmp_path / "capture"


def _guard_bash(config: Path, home: Path, command: str, env: dict[str, str] | None = None) -> None:
    payload = json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "session_id": "capture-deny",
            "tool_name": "Bash",
            "tool_input": {"command": command},
        }
    )
    hooks("guard", "--agents", str(config), home=home, stdin=payload, env=env)


def test_configured_deny_value_is_never_written_verbatim(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    value = "Quillfern-7731"
    config, directory = _capture_on(tmp_path, home)
    _guard_bash(config, home, f"deploy {value} now", env={"SAFO_DRAFT_DENY": value})
    captured = rows(directory)
    assert len(captured) == 1, captured
    assert value not in json.dumps(captured)
    assert captured[0].get("text_omitted") == "scan-error"


def _slow_config_load(
    monkeypatch: pytest.MonkeyPatch, seconds: float
) -> tuple[threading.Event, list[threading.Thread]]:
    """Slow only the capture worker's config load. It waits on the returned gate (at most `seconds`, so a forgotten
    release still ends), and the threads it slowed are returned so a test can release and join them."""
    real = localfiles.load_agents_for
    gate = threading.Event()
    slowed: list[threading.Thread] = []

    def slow(*args: Any, **kwargs: Any) -> Any:
        if threading.current_thread().name == "safo-guard-capture":
            slowed.append(threading.current_thread())
            gate.wait(seconds)
        return real(*args, **kwargs)

    monkeypatch.setattr("safo.modes.hooks.load_agents_for", slow)
    return gate, slowed


def test_slow_config_load_still_records_within_the_budget(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir()
    config, directory = _capture_on(tmp_path, home)
    _slow_config_load(monkeypatch, 0.7)  # longer than the production budget, shorter than the test one
    _guard_bash(config, home, "echo slow")
    assert len(rows(directory)) == 1


def test_production_budget_drops_a_record_that_misses_it_and_counts_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    config, directory = _capture_on(tmp_path, home)  # the capture target is under tmp_path
    monkeypatch.setattr(hooks_mode, "CAPTURE_TIMEOUT_SECONDS", 0.2)
    gate, slowed = _slow_config_load(monkeypatch, 30.0)
    before = gc.FAILURES.value
    try:
        _guard_bash(config, home, "echo late")
        assert gc.FAILURES.value == before + 1
        assert rows(directory) == []
    finally:
        gate.set()  # release the late worker, then wait for it so nothing writes after the test
        for worker in slowed:
            worker.join(10)
    assert slowed
    assert not any(worker.is_alive() for worker in slowed)


def test_empty_bash_command_still_reaches_the_recorder(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    config, directory = _capture_on(tmp_path, home)
    _guard_bash(config, home, "")
    captured = rows(directory)
    assert len(captured) == 1, captured
    assert captured[0]["text"] == ""
    assert captured[0]["tool"] == "Bash"


def test_capture_directory_path_with_symlinked_ancestor_is_refused(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    with pytest.raises(PermissionError):
        gc.record(enabled(link / "capture"), "echo safe", "Bash", "allow", "", NOW)
    assert not (real / "capture").exists()


def test_private_key_block_omits_the_whole_text_including_body(tmp_path: Path) -> None:
    header = "-----BEGIN " + "RSA PRIVATE" + " KEY-----"
    body = ["MIIEowIBAAKCAQEAsynthbodyline1", "QwertyZxcvb2ndSynthBodyLine"]
    command = "tool --key\n" + header + "\n" + "\n".join(body)
    gc.record(enabled(tmp_path / "capture"), command, "Bash", "allow", "", NOW)
    raw = next((tmp_path / "capture").glob("capture-*.jsonl")).read_text()
    assert header not in raw
    for line in body:
        assert line not in raw
    record = rows(tmp_path / "capture")[0]
    assert "text" not in record and record["text_omitted"] == "scan-error"


def test_text_without_a_private_key_header_is_still_recorded(tmp_path: Path) -> None:
    gc.record(enabled(tmp_path / "capture"), "echo harmless", "Bash", "allow", "", NOW)
    assert rows(tmp_path / "capture")[0]["text"] == "echo harmless"


@pytest.fixture(autouse=True)
def _isolate_guard_watchdog(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> None:
    from safo.modes import hooks as guard_mode

    monkeypatch.setattr(guard_mode, "WATCHDOG_ENABLED", "watchdog" in request.node.name)
