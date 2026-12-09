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
