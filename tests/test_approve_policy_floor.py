# SPDX-License-Identifier: Apache-2.0
"""Approval policy floor command."""

import io
from pathlib import Path

import pytest

from safo import cli, hooks
from safo.modes import approve


def test_policy_print_script_for_new_floor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tmp_path.chmod(0o700)
    monkeypatch.setattr(approve, "TRUST_WALK_ROOT", tmp_path)
    monkeypatch.setattr(hooks, "APPROVAL_POLICY_PATH", str(tmp_path / "policy"))
    out, err = io.StringIO(), io.StringIO()
    result = cli.main(
        ["approve", "policy", "--floor", "key", "--print-script"], env={"HOME": str(tmp_path)}, out=out, err=err
    )
    assert result == 0, err.getvalue()
    assert "flock" in out.getvalue()


def test_policy_script_transaction() -> None:
    script = approve._floor_script(Path("/etc/safo/approval-policy.json"), "a" * 64, frozenset({"model"}))
    for part in ("flock -x", "sha256sum", "policy-backup.XXXXXX", "mv -f --", "read-back failed", "rollback failed"):
        assert part in script
    assert "hostname" not in script
    assert "/home/" not in script


def test_policy_rejects_other_floor() -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main(["approve", "policy", "--floor", "token"], out=io.StringIO(), err=io.StringIO())
    assert exc.value.code == 2


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


def test_policy_refuses_agents(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hooks, "APPROVAL_POLICY_PATH", str(tmp_path / "policy"))
    err = io.StringIO()
    result = cli.main(
        ["approve", "policy", "--floor", "key"],
        env={"HOME": str(tmp_path), "SAFO_AGENTS": "1"},
        stdin=Terminal("yes\n"),
        out=Terminal(),
        err=err,
    )
    assert result != 0
    assert "agent" in err.getvalue().lower()


def test_policy_existing_floor_is_noop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("key", frozenset()))
    out = io.StringIO()
    result = cli.main(["approve", "policy", "--floor", "key"], env={"HOME": str(tmp_path)}, out=out, err=io.StringIO())
    assert result == 0
    assert "already" in out.getvalue().lower()
