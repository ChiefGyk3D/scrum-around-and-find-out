# SPDX-License-Identifier: Apache-2.0
"""Interactive approval setup delegates to existing commands."""

import argparse
import datetime as dt
import io
from pathlib import Path

import pytest

from safo import hooks
from safo.context import LocalContext
from safo.errors import ConfigError
from safo.modes import approve


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


def record(calls: list[str], value: str, result: int) -> int:
    calls.append(value)
    return result


def test_setup_fresh_key_and_warning(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    output = Terminal()
    ctx = LocalContext(output, {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC), stdin=Terminal("\nyes\nno\n"))
    calls: list[str] = []
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    states = iter([(None, 0), (None, 1)])
    monkeypatch.setattr(approve, "_setup_state", lambda ctx, args: next(states))
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", tmp_path / "roster")
    monkeypatch.setattr(approve, "_doctor", lambda ctx, args: record(calls, "doctor", 0))
    monkeypatch.setattr(approve, "_method", lambda ctx, args: record(calls, "method:" + args.key_command, 0))
    monkeypatch.setattr(
        approve, "_setup_add", lambda ctx, args, bootstrap: record(calls, "bootstrap" if bootstrap else "add", 0)
    )
    assert approve._setup(ctx, argparse.Namespace()) == 0
    assert calls == ["doctor", "bootstrap", "method:key", "add", "doctor"]
    assert "ONE key" in output.getvalue() and "DIFFERENT physical device" in output.getvalue()
    assert "stored apart" in output.getvalue()
    assert "secret-value-123" not in output.getvalue()


def test_setup_token_and_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    output = Terminal()
    ctx = LocalContext(output, {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC), stdin=Terminal("token\n"))
    calls: list[str] = []
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(approve, "_setup_state", lambda ctx, args: (None, 0))
    monkeypatch.setattr(approve, "_doctor", lambda ctx, args: record(calls, "doctor", 0))
    monkeypatch.setattr(approve, "_method", lambda ctx, args: record(calls, "method:" + args.key_command, 7))
    assert approve._setup(ctx, argparse.Namespace()) == 7
    assert calls == ["doctor", "method:token"]
    ctx.stdin = Terminal("token\n")
    monkeypatch.setattr(approve, "_method", lambda ctx, args: 0)
    assert approve._setup(ctx, argparse.Namespace()) == 0
    assert "proves nothing about who typed it" in output.getvalue()
    assert "safo approve setup" in output.getvalue()


def test_setup_decline_spare(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    output = Terminal()
    ctx = LocalContext(output, {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC), stdin=Terminal("\nno\n"))
    calls: list[str] = []
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    states = iter([(None, 0), (None, 1)])
    monkeypatch.setattr(approve, "_setup_state", lambda ctx, args: next(states))
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", tmp_path / "roster")
    monkeypatch.setattr(approve, "_doctor", lambda ctx, args: record(calls, "doctor", 0))
    monkeypatch.setattr(approve, "_method", lambda ctx, args: record(calls, "method", 0))
    monkeypatch.setattr(approve, "_setup_add", lambda ctx, args, bootstrap: record(calls, "bootstrap", 0))
    assert approve._setup(ctx, argparse.Namespace()) == 0
    assert calls == ["doctor", "bootstrap", "method", "doctor"]
    assert "ONE key" in output.getvalue() and "stored apart" in output.getvalue()


def test_setup_nonterminal_is_read_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import hashlib

    config = tmp_path / "config"
    config.write_text("unchanged")
    before = (set(tmp_path.rglob("*")), hashlib.sha256(config.read_bytes()).digest())
    out = io.StringIO()
    ctx = LocalContext(out, {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC), stdin=io.StringIO())
    monkeypatch.setattr(approve, "_doctor", lambda *args: pytest.fail("doctor called"))
    monkeypatch.setattr(approve, "_method", lambda *args: pytest.fail("method called"))
    monkeypatch.setattr(approve, "_setup_add", lambda *args: pytest.fail("add called"))
    assert approve._setup(ctx, argparse.Namespace()) == 0
    commands = [
        "safo approve keys add --bootstrap",
        "safo approve method key",
        "safo approve keys add",
        "safo approve doctor",
    ]
    assert [line for line in out.getvalue().splitlines() if line.startswith("safo approve ")] == commands
    assert (set(tmp_path.rglob("*")), hashlib.sha256(config.read_bytes()).digest()) == before


@pytest.mark.parametrize("count", [1, 2])
def test_setup_rerun_only_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, count: int) -> None:
    out = Terminal()
    ctx = LocalContext(out, {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC), stdin=Terminal("no\n"))
    roster = tmp_path / "roster"
    roster.write_text("existing")
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", roster)
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(approve, "_setup_state", lambda ctx, args: ("key", count))
    calls: list[str] = []
    monkeypatch.setattr(approve, "_doctor", lambda *args: record(calls, "doctor", 0))
    monkeypatch.setattr(approve, "_method", lambda *args: pytest.fail("method called"))
    monkeypatch.setattr(approve, "_setup_add", lambda *args: pytest.fail("add called"))
    assert approve._setup(ctx, argparse.Namespace()) == 0
    assert ("Enroll another key now?" in out.getvalue()) == (count == 1)
    assert calls == ["doctor", "doctor"]


def test_setup_reports_absent_floor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out = Terminal()
    ctx = LocalContext(out, {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC), stdin=Terminal("token\n"))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(approve, "_setup_state", lambda *args: (None, 0))
    monkeypatch.setattr(approve, "_doctor", lambda *args: 0)
    monkeypatch.setattr(approve, "_method", lambda *args: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    assert approve._setup(ctx, argparse.Namespace()) == 0
    assert "note: no root policy floor is set;" in out.getvalue()
    assert "a program running as you can still edit this file" in out.getvalue()
    assert "see docs/key-approval-apply.md step 3" in out.getvalue()


def test_setup_refuses_unusable_enrollment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = tmp_path / "config"
    config.write_bytes(b"hooks: {}\n")
    out = Terminal()
    ctx = LocalContext(out, {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC), stdin=Terminal("\n"))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", tmp_path / "roster")
    monkeypatch.setattr(approve, "_setup_state", lambda *args: (None, 0))
    monkeypatch.setattr(approve, "_doctor", lambda *args: 0)
    monkeypatch.setattr(approve, "_setup_add", lambda *args: 0)
    monkeypatch.setattr(approve, "_method", lambda *args: pytest.fail("method written without usable key"))
    with pytest.raises(ConfigError, match="no usable key"):
        approve._setup(ctx, argparse.Namespace())
    assert config.read_bytes() == b"hooks: {}\n"


@pytest.mark.parametrize("failure", ["declined", "keygen", "sudo", "bootstrap"])
def test_setup_enrollment_failure_preserves_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    config = tmp_path / "config"
    original = b"hooks: {}\n# preserved\n"
    config.write_bytes(original)
    ctx = LocalContext(Terminal(), {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC), stdin=Terminal("\n"))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", tmp_path / "roster")
    monkeypatch.setattr(approve, "_setup_state", lambda *args: (None, 0))
    monkeypatch.setattr(approve, "_doctor", lambda *args: 0)
    monkeypatch.setattr(approve, "_method", lambda *args: pytest.fail("method written after " + failure))

    def fail_add(ctx: LocalContext, args: argparse.Namespace, bootstrap: bool) -> int:
        assert bootstrap
        raise ConfigError(failure)

    monkeypatch.setattr(approve, "_setup_add", fail_add)
    with pytest.raises(ConfigError, match=failure):
        approve._setup(ctx, argparse.Namespace())
    assert config.read_bytes() == original
