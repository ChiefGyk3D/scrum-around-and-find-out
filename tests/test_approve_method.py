# SPDX-License-Identifier: Apache-2.0
"""Method selection uses the effective configuration."""

import io
from pathlib import Path

import pytest

from safo import agentsfile, cli, hooks


def test_method_creates_overlay(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    base = tmp_path / "agents.yaml"
    overlay = tmp_path / "agents.local.yaml"
    base.write_text("version: 1\nagents: {}\nshapes: {}\n")
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    out = io.StringIO()
    err = io.StringIO()
    code = cli.main(
        ["approve", "method", "key", "--agents", str(base), "--agents-local", str(overlay)],
        env={"HOME": str(tmp_path)},
        out=out,
        err=err,
    )
    assert code == 0, err.getvalue()
    assert overlay.read_text() == "hooks:\n  approval_method: key\n"
    assert base.read_text() == "version: 1\nagents: {}\nshapes: {}\n"


def test_method_edits_and_guard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 1)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "agents.yaml"
    overlay = tmp_path / "agents.local.yaml"
    base.write_bytes(b"version: 1\r\nagents: {}\r\nshapes: {}\r\nhooks:\r\n  approval_method: key # base\r\n")
    overlay.write_bytes(b"hooks:\r\n  approval_method: key # keep\r\n")
    env = {"HOME": str(tmp_path)}
    argv = ["approve", "method", "token", "--agents", str(base), "--agents-local", str(overlay)]
    original = overlay.read_bytes()
    out, err = io.StringIO(), io.StringIO()
    assert cli.main([*argv, "--check"], env=env, out=out, err=err) == 0
    assert overlay.read_bytes() == original and not (tmp_path / "safo-config-backup").exists()
    assert cli.main(argv, env=env, out=io.StringIO(), err=err) != 0
    assert overlay.read_bytes() == original
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    out = io.StringIO()
    assert cli.main(argv, env=env, out=out, err=err) == 0, err.getvalue()
    assert overlay.read_bytes() == b"hooks:\r\n  approval_method: token # keep\r\n"
    assert b"approval_method: key # base" in base.read_bytes()
    assert "SHA-256:" in out.getvalue()
    assert next((tmp_path / "safo-config-backup").iterdir()).read_bytes() == original
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("key", frozenset()))
    assert cli.main([*argv, "--accept-weaker"], env=env, out=io.StringIO(), err=err) != 0


def test_method_readback_restores(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from safo.modes import approve

    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "agents.yaml"
    original = b"version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: token # keep\n"
    base.write_bytes(original)
    real_write = approve._atomic_method_write
    calls = 0

    def corrupt(path: Path, content: bytes, mode: int) -> None:
        nonlocal calls
        calls += 1
        real_write(path, b"bad" if calls == 1 else content, mode)

    monkeypatch.setattr(approve, "_atomic_method_write", corrupt)
    code = cli.main(
        ["approve", "method", "key", "--agents", str(base), "--agents-local", str(tmp_path / "local")],
        env={"HOME": str(tmp_path)},
        out=io.StringIO(),
        err=io.StringIO(),
    )
    assert code != 0 and base.read_bytes() == original and calls == 2
