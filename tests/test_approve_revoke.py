# SPDX-License-Identifier: Apache-2.0
"""Key removal must not silently lock the owner out."""

import io
from pathlib import Path

import pytest

from safo import cli, geminisign, hooks


def test_last_active_key_requires_explicit_confirmation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    key = geminisign.Enrolled("one", "sk-ssh-ed25519@openssh.com", b"key", "a2V5", "SHA256:test")
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((key,), frozenset(), True))
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", tmp_path / "signers")
    monkeypatch.setattr(hooks, "MODEL_REVOKED", tmp_path / "revoked")
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(["approve", "keys", "revoke", "one"], env={"HOME": str(tmp_path)}, out=out, err=err)
    assert code != 0
    assert "lock out" in err.getvalue()
