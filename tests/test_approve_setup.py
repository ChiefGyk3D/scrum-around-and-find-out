# SPDX-License-Identifier: Apache-2.0
"""Interactive approval setup delegates to existing commands."""

import argparse
import datetime as dt
import io
from pathlib import Path

import pytest

from safo import hooks
from safo.context import LocalContext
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
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", tmp_path / "roster")
    monkeypatch.setattr(approve, "_doctor", lambda ctx, args: record(calls, "doctor", 0))
    monkeypatch.setattr(approve, "_method", lambda ctx, args: record(calls, "method:" + args.key_command, 0))
    monkeypatch.setattr(
        approve, "_setup_add", lambda ctx, args, bootstrap: record(calls, "bootstrap" if bootstrap else "add", 0)
    )
    assert approve._setup(ctx, argparse.Namespace()) == 0
    assert calls == ["doctor", "method:key", "bootstrap", "add", "doctor"]
    assert "ONE key" in output.getvalue() and "DIFFERENT physical device" in output.getvalue()
    assert "stored apart" in output.getvalue()
    assert "secret-value-123" not in output.getvalue()


def test_setup_token_and_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    output = Terminal()
    ctx = LocalContext(output, {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC), stdin=Terminal("token\n"))
    calls: list[str] = []
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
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
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", tmp_path / "roster")
    monkeypatch.setattr(approve, "_doctor", lambda ctx, args: record(calls, "doctor", 0))
    monkeypatch.setattr(approve, "_method", lambda ctx, args: record(calls, "method", 0))
    monkeypatch.setattr(approve, "_setup_add", lambda ctx, args, bootstrap: record(calls, "bootstrap", 0))
    assert approve._setup(ctx, argparse.Namespace()) == 0
    assert calls == ["doctor", "method", "bootstrap", "doctor"]
    assert "ONE key" in output.getvalue() and "stored apart" in output.getvalue()
