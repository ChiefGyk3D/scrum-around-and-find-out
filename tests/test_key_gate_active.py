# SPDX-License-Identifier: Apache-2.0
"""Read-only key gate probe."""

from __future__ import annotations

import argparse
from types import SimpleNamespace
from typing import cast

import pytest

from safo import hooks as dispatch_hooks
from safo.context import LocalContext
from safo.modes import hooks


@pytest.mark.parametrize(
    ("method", "form", "count", "expected"),
    [
        ("key", "new (safo-guard)", 1, 0),
        ("token", "new (safo-guard)", 1, 1),
        ("key", "absent", 1, 1),
        ("key", "ineffective", 1, 1),
        ("key", "unknown", 1, 1),
        ("key", "new (safo-guard)", 0, 1),
        ("key", "new (safo-guard)", None, 1),
    ],
)
def test_key_gate_probe(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    method: str,
    form: str,
    count: int | None,
    expected: int,
) -> None:
    monkeypatch.setattr(
        hooks, "load_agents_for", lambda *_: SimpleNamespace(hooks=SimpleNamespace(approval_method=method))
    )
    monkeypatch.setattr(hooks, "installed_form", lambda *_: form)
    monkeypatch.setattr(dispatch_hooks, "enrolled_key_count", lambda: count)
    assert hooks.run_key_gate_active(cast(LocalContext, SimpleNamespace()), argparse.Namespace()) == expected
    out = capsys.readouterr()
    assert out.out == ("key-gate-active: yes\n" if expected == 0 else "")
    assert bool(out.err) == bool(expected)
    if out.err:
        assert len(out.err.splitlines()) == 1


def test_probe_error_is_closed(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def fail(*args: object) -> None:
        raise OSError("private detail")

    monkeypatch.setattr(hooks, "load_agents_for", fail)
    assert hooks.run_key_gate_active(cast(LocalContext, SimpleNamespace()), argparse.Namespace()) == 1
    assert capsys.readouterr().err == "key gate inactive: key gate could not be checked\n"


def test_probe_does_not_touch_approval_or_log(
    monkeypatch: pytest.MonkeyPatch, tmp_path: object, capsys: pytest.CaptureFixture[str]
) -> None:
    from pathlib import Path

    root = Path(str(tmp_path))
    approval = root / "approval"
    log = root / "log"
    approval.write_text("approval")
    log.write_text("log")
    monkeypatch.setattr(
        hooks, "load_agents_for", lambda *_: SimpleNamespace(hooks=SimpleNamespace(approval_method="key"))
    )
    monkeypatch.setattr(hooks, "installed_form", lambda *_: "new (safo-guard)")
    monkeypatch.setattr(dispatch_hooks, "enrolled_key_count", lambda: 1)
    assert hooks.run_key_gate_active(cast(LocalContext, SimpleNamespace()), argparse.Namespace()) == 0
    assert approval.read_text() == "approval"
    assert log.read_text() == "log"
    assert capsys.readouterr().out == "key-gate-active: yes\n"
