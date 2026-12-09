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


def test_policy_without_print_is_stub() -> None:
    out = io.StringIO()
    assert cli.main(["approve", "policy", "--floor", "key"], out=out, err=io.StringIO()) == 2
    assert "not implemented in this slice" in out.getvalue()
