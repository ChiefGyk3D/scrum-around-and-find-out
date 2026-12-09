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


def test_policy_apply_success(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess

    from safo import geminisign

    target = tmp_path / "policy"
    monkeypatch.setattr(hooks, "APPROVAL_POLICY_PATH", target)
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    calls: list[str] = []
    monkeypatch.setattr(approve, "_sudo_preflight", lambda *args: calls.append("preflight"))

    def sudo(argv: list[str], *, input: str, text: bool, check: bool) -> subprocess.CompletedProcess[str]:
        assert argv == ["sudo", "--", "/bin/sh", "-s", "--"] and text and not check
        calls.append("apply")
        script = input.replace("'0 755'", f"'{tmp_path.stat().st_uid} {tmp_path.stat().st_mode & 0o777:o}'")
        script = script.replace('chown 0:0 "$temp"', ":").replace(
            "'0:0 644'", f"'{tmp_path.stat().st_uid}:{tmp_path.stat().st_gid} 644'"
        )
        process = subprocess.Popen(["/bin/sh", "-s", "--"], stdin=subprocess.PIPE)
        process.communicate(script.encode(), timeout=20)
        return subprocess.CompletedProcess(argv, process.returncode)

    monkeypatch.setattr(subprocess, "run", sudo)
    out, err = Terminal(), io.StringIO()
    code = cli.main(
        ["approve", "policy", "--floor", "key"], env={"HOME": str(tmp_path)}, stdin=Terminal("yes\n"), out=out, err=err
    )
    assert code == 0, err.getvalue()
    assert calls == ["preflight", "apply"]
    assert hooks.approval_policy() == ("key", frozenset())
    assert "verified" in out.getvalue()


def test_policy_apply_no_terminal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hooks, "APPROVAL_POLICY_PATH", tmp_path / "policy")
    err = io.StringIO()
    assert (
        cli.main(["approve", "policy", "--floor", "key"], env={"HOME": str(tmp_path)}, out=io.StringIO(), err=err) != 0
    )
    assert "terminal" in err.getvalue()


def test_policy_apply_preflight_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from safo.errors import ConfigError

    monkeypatch.setattr(hooks, "APPROVAL_POLICY_PATH", tmp_path / "policy")
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)

    def fail(*args: object) -> None:
        raise ConfigError("sudo preflight failed")

    monkeypatch.setattr(approve, "_sudo_preflight", fail)
    err = io.StringIO()
    assert (
        cli.main(
            ["approve", "policy", "--floor", "key"],
            env={"HOME": str(tmp_path)},
            stdin=Terminal("yes\n"),
            out=Terminal(),
            err=err,
        )
        != 0
    )
    assert "preflight failed" in err.getvalue()
    assert not (tmp_path / "policy").exists()


def test_policy_script_rollback_and_precondition(tmp_path: Path) -> None:
    import hashlib
    import subprocess

    target = tmp_path / "policy"
    original = b"old policy\n"
    target.write_bytes(original)
    target.chmod(0o644)
    script = approve._floor_script(target, hashlib.sha256(original).hexdigest(), frozenset())
    owner = f"{tmp_path.stat().st_uid}:{tmp_path.stat().st_gid}"
    script = script.replace("'0 755'", f"'{tmp_path.stat().st_uid} {tmp_path.stat().st_mode & 0o777:o}'")
    script = (
        script.replace('"$orig_owner" = 0:0', f'"$orig_owner" = {owner}')
        .replace('chown 0:0 "$temp"', ":")
        .replace('chown "$orig_owner" "$restore"', ":")
        .replace("'0:0 644'", f"'{owner} 644'")
    )
    broken = script.replace("replaced=1\n[", 'replaced=1\nprintf corrupt > "$target"\n[', 1)
    assert broken != script
    process = subprocess.Popen(["/bin/sh", "-s"], stdin=subprocess.PIPE, stderr=subprocess.PIPE)
    process.communicate(broken.encode(), timeout=20)
    assert process.returncode != 0
    assert target.read_bytes() == original
    target.write_bytes(b"changed\n")
    process = subprocess.Popen(["/bin/sh", "-s"], stdin=subprocess.PIPE, stderr=subprocess.PIPE)
    _, error = process.communicate(script.encode(), timeout=20)
    assert process.returncode != 0 and b"policy changed" in error
    assert target.read_bytes() == b"changed\n"


def test_policy_python_readback_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess

    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(approve, "_sudo_preflight", lambda *args: None)
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0))
    err = io.StringIO()
    assert (
        cli.main(
            ["approve", "policy", "--floor", "key"],
            env={"HOME": str(tmp_path)},
            stdin=Terminal("yes\n"),
            out=Terminal(),
            err=err,
        )
        != 0
    )
    assert "read-back failed" in err.getvalue()
