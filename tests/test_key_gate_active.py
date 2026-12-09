# SPDX-License-Identifier: Apache-2.0
"""Read-only key gate probe."""

from __future__ import annotations

import argparse
from types import SimpleNamespace
from typing import cast

import pytest

from safo import hooks as dispatch_hooks
from safo import output
from safo.context import LocalContext
from safo.modes import hooks


@pytest.fixture(autouse=True)
def hermetic_policy(monkeypatch: pytest.MonkeyPatch, tmp_path: object) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(dispatch_hooks, "approval_policy", lambda: ("none", frozenset()))


@pytest.mark.parametrize(
    ("method", "count", "floor", "active", "guard_key"),
    [
        (None, 1, "none", True, True),
        (None, 0, "none", False, False),
        ("token", 1, "none", False, False),
        ("token", 1, "key", True, True),
        ("key", 0, "none", False, True),
        # The guard blocks for a key when the roster is unreadable, but the probe cannot promise a usable key.
        (None, None, "none", False, True),
        ("key", 1, "invalid", False, False),
    ],
)
def test_probe_matches_guard_resolution(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    method: str | None,
    count: int | None,
    floor: str,
    active: bool,
    guard_key: bool,
) -> None:
    from dataclasses import replace

    from agentsdata import agents_with

    original = agents_with()
    doc = replace(original, hooks=replace(original.hooks, approval_method=method))
    monkeypatch.setattr(hooks, "load_agents_for", lambda *_: doc)
    monkeypatch.setattr(hooks, "installed_form", lambda *_: "new (safo-guard)")
    monkeypatch.setattr(dispatch_hooks, "enrolled_key_count", lambda: count)
    monkeypatch.setattr(dispatch_hooks, "approval_policy", lambda: (floor, frozenset()))
    monkeypatch.setattr(dispatch_hooks, "_consume_key_approval", lambda *args: (None, False))
    result = hooks.run_key_gate_active(cast(LocalContext, SimpleNamespace()), argparse.Namespace())
    out = capsys.readouterr()
    assert result == (0 if active else 1)
    assert out.out == ("key-gate-active: yes\n" if active else "")
    if floor == "invalid":
        assert "invalid" in out.err
    verdict = dispatch_hooks.check_dispatch(
        doc, {"model": "opus", "prompt": "OPUS-APPROVED local-llm: n/a - code"}, False
    )
    assert (dispatch_hooks.APPROVAL in verdict.rules) == guard_key
    assert active == (guard_key and count is not None and count > 0 and floor != "invalid")


@pytest.mark.parametrize("active", [True, False])
def test_probe_routes_through_output(monkeypatch: pytest.MonkeyPatch, active: bool) -> None:
    import sys

    calls: list[tuple[object, str]] = []
    monkeypatch.setattr(output, "write", lambda stream, text: calls.append((stream, text)))
    monkeypatch.setattr(
        hooks, "load_agents_for", lambda *_: SimpleNamespace(hooks=SimpleNamespace(approval_method="key"))
    )
    monkeypatch.setattr(hooks, "installed_form", lambda *_: "new (safo-guard)")
    monkeypatch.setattr(dispatch_hooks, "enrolled_key_count", lambda: 1 if active else 0)
    assert hooks.run_key_gate_active(cast(LocalContext, SimpleNamespace()), argparse.Namespace()) == (
        0 if active else 1
    )
    assert calls == [
        (sys.stdout, "key-gate-active: yes")
        if active
        else (sys.stderr, "key gate inactive: key roster is unreadable or empty")
    ]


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


@pytest.mark.parametrize("case", ["active", "token", "no_guard", "empty", "unreadable"])
def test_real_cli_key_gate(tmp_path: object, case: str) -> None:
    import json
    import os
    import subprocess
    import sys
    from pathlib import Path

    from geminidata import fake_sk_key
    from hooksdata import agents_file
    from safo import geminisign

    root = Path(str(tmp_path))
    agents = agents_file(root / "agents", approval_method="token" if case == "token" else "key")
    settings = root / "settings"
    settings.write_text(
        json.dumps(dispatch_hooks.merge_settings({}, "safo hooks probe", "safo-guard")[0] if case != "no_guard" else {})
    )
    signers = root / "signers"
    revoked = root / "revoked"
    revoked.write_text("")
    _, key = fake_sk_key()
    signers.write_text(
        "invalid\n"
        if case == "unreadable"
        else ""
        if case == "empty"
        else f'# safo: owner require-pin\nowner namespaces="{geminisign.MODEL_APPROVAL_NAMESPACE}" '
        f"sk-ssh-ed25519@openssh.com {key}\n"
    )
    (root / "sitecustomize.py").write_text(
        "import os\nfrom pathlib import Path\nfrom safo import hooks, geminisign\n"
        "hooks.MODEL_SIGNERS = Path(os.environ['HOME']) / 'signers'\n"
        "hooks.MODEL_REVOKED = Path(os.environ['HOME']) / 'revoked'\n"
        "hooks.APPROVAL_POLICY_PATH = Path(os.environ['HOME']) / 'policy'\n"
        "from safo import agentsfile\n"
        "agentsfile.read_trusted_regular_file = lambda p, limit: Path(p).read_bytes()\n"
        "geminisign.read_trust_file = lambda p, uid, what: Path(p).read_bytes()\n"
        "original = geminisign.Trust\n"
        "geminisign.Trust = lambda *a, **kw: original(*a, uid=os.getuid(), **kw)\n"
    )
    env = {"HOME": str(root), "PATH": os.environ.get("PATH", ""), "PYTHONPATH": f"{root}{os.pathsep}src"}
    result = subprocess.run(  # noqa: S603 - the interpreter and arguments are controlled by the test
        [
            sys.executable,
            "-m",
            "safo",
            "hooks",
            "key-gate-active",
            "--agents",
            str(agents),
            "--settings",
            str(settings),
        ],
        env=env,
        input="",
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == (0 if case == "active" else 1)
    assert result.stdout == ("key-gate-active: yes\n" if case == "active" else "")
    assert result.stderr == (
        ""
        if case == "active"
        else {
            "token": "key gate inactive: key method is not configured\n",
            "no_guard": "key gate inactive: dispatch guard is not installed\n",
            "empty": "key gate inactive: key roster is unreadable or empty\n",
            "unreadable": "key gate inactive: key roster is unreadable or empty\n",
        }[case]
    )


def test_old_guard_line_still_routes() -> None:
    assert hooks.guard_words(["hooks", "guard", "--agents", "example"]) == ["--agents", "example"]
