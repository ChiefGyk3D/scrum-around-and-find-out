# SPDX-License-Identifier: Apache-2.0
"""Exercise generated trust updates through the shell."""

import base64
import hashlib
import os
import subprocess
from pathlib import Path

import pytest

from safo import hooks
from safo.modes import approve


def script_for(root: Path, monkeypatch: pytest.MonkeyPatch, owner: int | None = None) -> str:
    monkeypatch.setattr(approve, "TRUST_WALK_ROOT", root)
    monkeypatch.setattr(approve, "TRUST_OWNER_UID", os.getuid() if owner is None else owner)
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", root / "trust" / "signers")
    monkeypatch.setattr(hooks, "MODEL_REVOKED", root / "trust" / "revoked")
    target = hooks.MODEL_SIGNERS
    return approve._trust_update_script(
        target,
        hashlib.sha256(b"before").hexdigest(),
        base64.b64encode(b"after").decode(),
        hashlib.sha256(b"after").hexdigest(),
        target.parent / "backups",
        target.parent / ".keys.lock",
    ).replace('chown root:root "$temp"', ":")


def run_script(script: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["/bin/sh"], input=script, text=True, capture_output=True, check=False)


def snapshot(root: Path) -> dict[str, bytes]:
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file() and not p.is_symlink()}


@pytest.mark.parametrize("defect", ["writable", "ancestor", "owner", "lock", "backup_mode", "backup_link"])
def test_script_refuses_unsafe_paths_without_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, defect: str
) -> None:
    tmp_path.chmod(0o700)
    trust = tmp_path / "trust"
    trust.mkdir(mode=0o700)
    (trust / "signers").write_bytes(b"before")
    (trust / "revoked").write_bytes(b"")
    script = script_for(tmp_path, monkeypatch, os.getuid() + 1 if defect == "owner" else None)
    if defect == "writable":
        trust.chmod(0o770)
    elif defect == "ancestor":
        trust.rename(tmp_path / "actual")
        trust.symlink_to(tmp_path / "actual", target_is_directory=True)
    elif defect == "lock":
        (trust / ".keys.lock").symlink_to(trust / "revoked")
    elif defect == "backup_mode":
        (trust / "backups").mkdir(mode=0o755)
    elif defect == "backup_link":
        (trust / "backups").symlink_to(trust, target_is_directory=True)
    before = snapshot(tmp_path)
    result = run_script(script)
    assert result.returncode == 1, result.stderr
    assert snapshot(tmp_path) == before


def test_script_random_backup_and_plain_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tmp_path.chmod(0o700)
    trust = tmp_path / "trust"
    trust.mkdir(mode=0o700)
    (trust / "signers").write_bytes(b"before")
    (trust / "revoked").write_bytes(b"")
    backups = trust / "backups"
    backups.mkdir(mode=0o700)
    outside = tmp_path / "outside"
    outside.write_bytes(b"untouched")
    (backups / "model-allowed-signers.old").symlink_to(outside)
    script = script_for(tmp_path, monkeypatch)
    assert "mkdir -p" not in script
    assert all(value not in script for value in ("realpath", "readlink -f", "cd -P"))
    for _ in range(2):
        (trust / "signers").write_bytes(b"before")
        result = run_script(script)
        assert result.returncode == 0, result.stderr
    assert outside.read_bytes() == b"untouched"
    assert len([p for p in backups.iterdir() if not p.is_symlink()]) == 2


def test_accepted_trust_path_matches_realpath(tmp_path: Path) -> None:
    tmp_path.chmod(0o700)
    actual = tmp_path / "actual"
    actual.mkdir(mode=0o700)
    (actual / "signers").write_bytes(b"before")
    link = tmp_path / "link"
    link.symlink_to(actual, target_is_directory=True)
    for path in (actual / "signers", link / "signers"):
        if approve.trust_path_problem(path, os.getuid(), tmp_path) is None:
            assert os.path.realpath(path) == str(path)
    assert approve.trust_path_problem(actual / "signers", os.getuid(), tmp_path) is None
