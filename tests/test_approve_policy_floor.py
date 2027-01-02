# SPDX-License-Identifier: Apache-2.0
"""Approval policy floor command."""

import io
from collections.abc import Iterator
from pathlib import Path

import pytest

from safo import cli, hooks
from safo.modes import approve


@pytest.fixture(autouse=True)
def fake_policy_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    tmp_path.chmod(0o755)
    monkeypatch.setattr(approve, "TRUST_OWNER_UID", os.getuid())
    monkeypatch.setattr(approve, "TRUST_OWNER_GID", os.getgid())
    monkeypatch.setattr(approve, "TRUST_WALK_ROOT", tmp_path)
    monkeypatch.setattr(hooks, "APPROVAL_POLICY_PATH", tmp_path / "policy")


def test_policy_print_script_for_new_floor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tmp_path.chmod(0o755)
    monkeypatch.setattr(approve, "TRUST_WALK_ROOT", tmp_path)
    monkeypatch.setattr(hooks, "APPROVAL_POLICY_PATH", str(tmp_path / "policy"))
    out, err = io.StringIO(), io.StringIO()
    result = cli.main(
        ["approve", "policy", "--floor", "key", "--print-script"], env={"HOME": str(tmp_path)}, out=out, err=err
    )
    assert result == 0, err.getvalue()
    assert "flock" in out.getvalue()


def test_policy_script_transaction(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(approve, "TRUST_WALK_ROOT", Path("/"))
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
    monkeypatch.setattr(approve, "_setup_state", lambda *args: ("key", 1))
    key = tmp_path / "key"
    key.write_text("handle")
    (tmp_path / "key.pub").write_text("ssh-key a2V5")
    enrolled = geminisign.Enrolled("one", "sk-ssh-ed25519@openssh.com", b"key", "a2V5", "fingerprint")
    roster = geminisign.Roster((enrolled,), frozenset(), True)
    monkeypatch.setattr(geminisign, "load_roster", lambda *args, **kwargs: roster)
    monkeypatch.setattr(approve, "usable_local_keys", lambda *args: ([enrolled], {b"key"}))
    monkeypatch.setattr(approve, "_local_key_paths", lambda *args: [str(key)])
    signed: list[bytes] = []

    def sign(path: str, payload: bytes, namespace: str, env: object) -> str:
        signed.append(payload)
        return "signature"

    def verify(trust: object, payload: bytes, signature: str, **kwargs: object) -> None:
        assert signature == "signature" and payload == signed[0]

    monkeypatch.setattr(geminisign, "sign", sign)
    monkeypatch.setattr(geminisign, "verify", verify)
    calls: list[str] = []
    monkeypatch.setattr(approve, "_sudo_preflight", lambda *args: calls.append("preflight"))

    def sudo(argv: list[str], *, input: str, text: bool, check: bool) -> subprocess.CompletedProcess[str]:
        assert argv == ["sudo", "--", "/bin/sh", "-s", "--"] and text and not check
        calls.append("apply")
        script = input.replace(
            '[ "$(stat -c %u "$current")" = 0 ]', f'[ "$(stat -c %u "$current")" = {tmp_path.stat().st_uid} ]'
        ).replace("'0 755'", f"'{tmp_path.stat().st_uid} {tmp_path.stat().st_mode & 0o777:o}'")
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
    assert len(signed) == 1 and signed[0].startswith(b"safo policy floor readiness check ")
    assert hooks.approval_policy() == ("key", frozenset())
    assert "verified" in out.getvalue()


def test_policy_apply_no_terminal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(approve, "_floor_readiness_proof", lambda *args: pytest.fail("signed without terminal"))
    monkeypatch.setattr(approve, "_setup_state", lambda *args: ("key", 1))
    monkeypatch.setattr(hooks, "APPROVAL_POLICY_PATH", tmp_path / "policy")
    err = io.StringIO()
    assert (
        cli.main(["approve", "policy", "--floor", "key"], env={"HOME": str(tmp_path)}, out=io.StringIO(), err=err) != 0
    )
    assert "terminal" in err.getvalue()


def test_policy_apply_preflight_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(approve, "_floor_readiness_proof", lambda *args: None)
    monkeypatch.setattr(approve, "_setup_state", lambda *args: ("key", 1))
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
    script = script.replace(
        '[ "$(stat -c %u "$current")" = 0 ]', f'[ "$(stat -c %u "$current")" = {tmp_path.stat().st_uid} ]'
    )
    script = script.replace("'0 755'", f"'{tmp_path.stat().st_uid} {tmp_path.stat().st_mode & 0o777:o}'")
    script = (
        script.replace('"$orig_owner" = 0:0', f'"$orig_owner" = {owner}')
        .replace('chown 0:0 "$temp"', ":")
        .replace('chown "$orig_owner" "$restore"', ":")
        .replace("'0:0 644'", f"'{owner} 644'")
    )
    broken = script.replace("replaced=1\n", 'replaced=1\nprintf corrupt > "$target"\n', 1)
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


def test_floor_sync_order() -> None:
    script = approve._floor_script(Path("/policy"), "a" * 64, frozenset()).split("trap cleanup EXIT", 1)[1]
    assert script.index('sync -f "$temp"') < script.index('mv -f -- "$temp" "$target"')
    assert script.index('mv -f -- "$temp" "$target"') < script.index('sync -f "$directory"')
    assert script.index('sync -f "$directory"') < script.index("echo 'read-back verified'")


@pytest.mark.parametrize("failure", ["temp", "directory"])
def test_floor_sync_failure_rolls_back(tmp_path: Path, failure: str) -> None:
    import hashlib
    import os
    import subprocess

    target = tmp_path / "policy"
    original = b"old policy\n"
    target.write_bytes(original)
    target.chmod(0o644)
    script = approve._floor_script(target, hashlib.sha256(original).hexdigest(), frozenset())
    owner = f"{os.getuid()}:{os.getgid()}"
    script = script.replace('[ "$(stat -c %u "$current")" = 0 ]', f'[ "$(stat -c %u "$current")" = {os.getuid()} ]')
    script = script.replace("'0 755'", f"'{os.getuid()} {tmp_path.stat().st_mode & 0o777:o}'")
    script = script.replace('"$orig_owner" = 0:0', f'"$orig_owner" = {owner}')
    script = script.replace('chown 0:0 "$temp"', ":").replace('chown "$orig_owner" "$restore"', ":")
    script = script.replace("'0:0 644'", f"'{owner} 644'")
    command = f'sync -f "${failure}"'
    assert command in script
    prefix, transaction = script.split("trap cleanup EXIT", 1)
    script = prefix + "trap cleanup EXIT" + transaction.replace(command, "false", 1)
    result = subprocess.run(["/bin/sh", "-s"], input=script, text=True, capture_output=True, check=False)
    assert result.returncode != 0
    assert "sync failed" in result.stderr
    assert "read-back verified" not in result.stdout
    assert target.read_bytes() == original


def test_policy_python_readback_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(approve, "_floor_readiness_proof", lambda *args: None)
    monkeypatch.setattr(approve, "_setup_state", lambda *args: ("key", 1))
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


@pytest.mark.parametrize("count", [None, 0])
def test_policy_refuses_unready_roster(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, count: int | None) -> None:
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    monkeypatch.setattr(approve, "_setup_state", lambda *args: ("key", count))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    out, err = Terminal(), io.StringIO()
    assert (
        cli.main(
            ["approve", "policy", "--floor", "key"], env={"HOME": str(tmp_path)}, stdin=Terminal(), out=out, err=err
        )
        == 2
    )
    assert "roster" in err.getvalue() if count is None else "usable" in err.getvalue()
    assert "Type yes" not in out.getvalue()


def test_policy_lockout_phrase_required(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    monkeypatch.setattr(approve, "_setup_state", lambda *args: ("key", 0))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    err = io.StringIO()
    result = cli.main(
        ["approve", "policy", "--floor", "key", "--i-understand-lockout"],
        env={"HOME": str(tmp_path)},
        stdin=Terminal("yes\nwrong\n"),
        out=Terminal(),
        err=err,
    )
    assert result == 2
    assert "declined" in err.getvalue()


def test_policy_lockout_phrase_proceeds(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(approve, "_floor_readiness_proof", lambda *args: pytest.fail("signed during override"))
    import subprocess

    states: Iterator[tuple[str, frozenset[str]]] = iter([("none", frozenset()), ("key", frozenset())])
    monkeypatch.setattr(hooks, "approval_policy", lambda: next(states))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(approve, "_sudo_preflight", lambda *args: None)
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0))
    phrase = "every gated dispatch will be denied until root removes the policy"
    err = io.StringIO()
    out = Terminal()
    assert (
        cli.main(
            ["approve", "policy", "--floor", "key", "--i-understand-lockout"],
            env={"HOME": str(tmp_path)},
            stdin=Terminal("yes\n" + phrase + "\n"),
            out=out,
            err=err,
        )
        == 0
    ), err.getvalue()
    assert "trust_digest()" not in out.getvalue()


@pytest.mark.parametrize("case", ["missing", "unreadable", "empty", "revoked", "no_handle", "usable"])
def test_policy_roster_readiness_cases(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    from types import SimpleNamespace

    from safo import geminisign
    from safo.errors import ConfigError

    monkeypatch.setattr(
        approve,
        "load_agents_for",
        lambda *args: SimpleNamespace(hooks=SimpleNamespace(approval_method="key", approval_key_file="")),
    )
    roster_path = tmp_path / "roster"
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", roster_path)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    if case != "missing":
        roster_path.write_text("roster")
    key = geminisign.Enrolled("one", "sk-ssh-ed25519@openssh.com", b"key", "a2V5", "fingerprint")
    roster = geminisign.Roster(
        () if case == "empty" else (key,), frozenset({"fingerprint"}) if case == "revoked" else frozenset(), True
    )

    def load(*args: object, **kwargs: object) -> geminisign.Roster:
        if case == "unreadable":
            raise OSError("unreadable")
        return roster

    monkeypatch.setattr(geminisign, "load_roster", load)
    if case == "usable":
        monkeypatch.setattr(approve, "usable_local_keys", lambda *args: ([key], {b"key"}))
        monkeypatch.setattr(approve, "_floor_readiness_proof", lambda *args: None)

    def stop(*args: object) -> None:
        raise ConfigError("reached preflight")

    monkeypatch.setattr(approve, "_sudo_preflight", stop)
    err = io.StringIO()
    code = cli.main(
        ["approve", "policy", "--floor", "key"],
        env={"HOME": str(tmp_path)},
        stdin=Terminal("yes\n"),
        out=Terminal(),
        err=err,
    )
    assert code == 2
    assert ("reached preflight" in err.getvalue()) == (case == "usable")


def test_floor_preparation_rejects_extended_acl_and_hardlink(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    target = tmp_path / "policy"
    target.write_text("{}")
    target.chmod(0o644)
    monkeypatch.setattr(approve, "TRUST_OWNER_UID", os.getuid())
    monkeypatch.setattr(approve, "TRUST_WALK_ROOT", tmp_path)
    helper = tmp_path / "getfacl"
    helper.write_text('#!/bin/sh\nprintf "user::rwx\\ngroup::r-x\\nother::r-x\\nuser:123:rwx\\n"\n')
    helper.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    assert "ACL" in (approve._floor_problem(target) or "")
    helper.write_text('#!/bin/sh\nprintf "user::rwx\\ngroup::r-x\\nother::r-x\\n"\n')
    os.link(target, tmp_path / "alias")
    assert "link" in (approve._floor_problem(target) or "")


@pytest.mark.parametrize("case", ["directory", "file", "hardlink", "missing"])
def test_policy_noop_refuses_unsafe_metadata(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    import os

    target = tmp_path / "policy"
    target.write_text("{}")
    target.chmod(0o644)
    helper = tmp_path / "getfacl"
    extra = f'[ "$4" = "{tmp_path if case == "directory" else target}" ] && echo user:123:rwx\n'
    helper.write_text('#!/bin/sh\nprintf "user::rwx\\ngroup::r-x\\nother::r-x\\n"\n' + extra + "exit 0\n")
    helper.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    if case == "hardlink":
        os.link(target, tmp_path / "alias")
    if case == "missing":
        helper.rename(tmp_path / "unavailable")
        monkeypatch.setattr(approve, "_ACL_CHECK", approve._ACL_CHECK.replace("getfacl -p -c", "missing_getfacl -p -c"))
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("key", frozenset()))
    out, err = io.StringIO(), io.StringIO()
    assert cli.main(["approve", "policy", "--floor", "key"], out=out, err=err) != 0
    assert "already" not in out.getvalue()
    assert ("link" if case == "hardlink" else "ACL") in err.getvalue()


@pytest.mark.parametrize("case", ["clean", "directory", "file", "temporary_link", "readback_acl", "missing"])
def test_floor_script_acl_and_links(tmp_path: Path, case: str) -> None:
    import hashlib
    import os
    import subprocess

    target = tmp_path / "policy"
    original = b"old policy\n"
    target.write_bytes(original)
    target.chmod(0o644)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    helper = bindir / "getfacl"
    helper.write_text(
        '#!/bin/sh\nprintf "user::rwx\\ngroup::r-x\\nother::r-x\\n"\n'
        + (f'[ "$4" = "{tmp_path}" ] && echo user:123:rwx\n' if case == "directory" else "")
        + (f'[ "$4" = "{target}" ] && echo user:123:rwx\n' if case == "file" else "")
        + (
            f'[ "$4" = "{target}" ] && [ -e "{tmp_path}/changed" ] && echo user:123:rwx\n'
            if case == "readback_acl"
            else ""
        )
        + "exit 0\n"
    )
    helper.chmod(0o755)
    script = approve._floor_script(target, hashlib.sha256(original).hexdigest(), frozenset())
    owner = f"{os.getuid()}:{os.getgid()}"
    script = script.replace("PATH=/usr/sbin:/usr/bin:/sbin:/bin", f"PATH={bindir}:/usr/sbin:/usr/bin:/sbin:/bin")
    script = script.replace('[ "$(stat -c %u "$current")" = 0 ]', f'[ "$(stat -c %u "$current")" = {os.getuid()} ]')
    script = script.replace("'0 755'", f"'{os.getuid()} {tmp_path.stat().st_mode & 0o777:o}'")
    script = script.replace('"$orig_owner" = 0:0', f'"$orig_owner" = {owner}')
    script = script.replace('chown 0:0 "$temp"', ":").replace('chown "$orig_owner" "$restore"', ":")
    script = script.replace("'0:0 644'", f"'{owner} 644'")
    if case == "temporary_link":
        script = script.replace("printf %s ", 'ln "$temp" "$directory/alias"\nprintf %s ', 1)
    if case == "readback_acl":
        script = script.replace("replaced=1\n", 'replaced=1\ntouch "$directory/changed"\n', 1)
    if case == "missing":
        script = script.replace("getfacl -p -c", "missing_getfacl -p -c")
    result = subprocess.run(["/bin/sh", "-s"], input=script, text=True, capture_output=True, check=False)
    if case == "clean":
        assert result.returncode == 0, result.stderr
        assert b'"method_floor": "key"' in target.read_bytes()
    else:
        assert result.returncode != 0
        if case == "temporary_link":
            assert "unsafe temporary link count" in result.stderr
        assert target.read_bytes() == original


def test_policy_requires_fresh_signing_proof(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from safo.errors import ConfigError

    monkeypatch.setattr(approve, "_setup_state", lambda *args: ("key", 1))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)

    def fail(*args: object) -> None:
        raise ConfigError("readiness proof failed")

    monkeypatch.setattr(approve, "_floor_readiness_proof", fail, raising=False)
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
    assert "readiness proof failed" in err.getvalue()
    assert not (tmp_path / "policy").exists()


def test_readiness_message_is_not_approval() -> None:
    from safo import keyapproval

    with pytest.raises((ValueError, TypeError)):
        keyapproval.parse("safo policy floor readiness check " + "a" * 32 + " 2026-12-10T00:00:00Z")


@pytest.mark.parametrize("option", ["--check", "--print-script"])
def test_policy_preview_never_signs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, option: str) -> None:
    from safo import geminisign

    def unexpected(*args: object, **kwargs: object) -> None:
        pytest.fail("preview attempted signing")

    monkeypatch.setattr(geminisign, "sign", unexpected)
    assert (
        cli.main(
            ["approve", "policy", "--floor", "key", option],
            env={"HOME": str(tmp_path)},
            out=io.StringIO(),
            err=io.StringIO(),
        )
        == 0
    )


@pytest.mark.parametrize("failure", ["sign", "verify"])
def test_policy_signing_or_verification_failure_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    from safo import gemini, geminisign

    key = tmp_path / "key"
    key.write_text("handle")
    (tmp_path / "key.pub").write_text("ssh-key a2V5")
    enrolled = geminisign.Enrolled("one", "sk-ssh-ed25519@openssh.com", b"key", "a2V5", "fingerprint")
    roster = geminisign.Roster((enrolled,), frozenset(), True)
    monkeypatch.setattr(approve, "_setup_state", lambda *args: ("key", 1))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(geminisign, "load_roster", lambda *args, **kwargs: roster)
    monkeypatch.setattr(approve, "usable_local_keys", lambda *args: ([enrolled], {b"key"}))
    monkeypatch.setattr(approve, "_local_key_paths", lambda *args: [str(key)])

    def sign(*args: object) -> str:
        if failure == "sign":
            raise gemini.RefusedError("token unavailable")
        return "signature"

    def verify(*args: object, **kwargs: object) -> None:
        raise gemini.RefusedError("signature invalid")

    monkeypatch.setattr(geminisign, "sign", sign)
    monkeypatch.setattr(geminisign, "verify", verify)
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
    assert ("token unavailable" if failure == "sign" else "signature invalid") in err.getvalue()
    assert "--i-understand-lockout" in err.getvalue()
    assert not (tmp_path / "policy").exists()


def test_floor_rollback_sync_order() -> None:
    script = approve._floor_script(Path("/policy"), "a" * 64, frozenset())
    rollback = script.split("cleanup() {", 1)[1].split("trap cleanup EXIT", 1)[0]
    absent, restored = rollback.split("        else\n", 1)
    assert absent.index('unlink "$target"') < absent.index('sync -f "$directory"')
    assert restored.index('mv -f -- "$restore" "$target"') < restored.index('sync -f "$target"')
    assert restored.index('sync -f "$target"') < restored.index('sync -f "$directory"')


def test_floor_absent_rollback_and_sync_failure(tmp_path: Path) -> None:
    import os
    import subprocess

    target = tmp_path / "policy"
    script = approve._floor_script(target, None, frozenset())
    script = script.replace('[ "$(stat -c %u "$current")" = 0 ]', f'[ "$(stat -c %u "$current")" = {os.getuid()} ]')
    script = script.replace("'0 755'", f"'{os.getuid()} {tmp_path.stat().st_mode & 0o777:o}'")
    script = script.replace('chown 0:0 "$temp"', ":")
    script = script.replace("'0:0 644'", f"'{os.getuid()}:{os.getgid()} 644'")
    script = script.replace("replaced=1\n", 'replaced=1\nprintf corrupt > "$target"\n', 1)
    marker = tmp_path / "synced"
    rollback_sync = 'sync -f "$directory"'
    assert script.count(rollback_sync) >= 2
    script = script.replace(rollback_sync, f"{rollback_sync} && touch {marker}", 1)
    result = subprocess.run(["/bin/sh", "-s"], input=script, text=True, capture_output=True, check=False)
    assert result.returncode != 0 and not target.exists() and marker.exists()
    marker.unlink()
    script = script.replace(f"{rollback_sync} && touch {marker}", "false", 1)
    result = subprocess.run(["/bin/sh", "-s"], input=script, text=True, capture_output=True, check=False)
    assert result.returncode == 2 and "rollback failed" in result.stderr


def test_floor_trust_digest_guard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import hashlib
    import os
    import subprocess

    roster = tmp_path / "roster"
    roster.write_bytes(b"original")
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", roster)
    monkeypatch.setattr(hooks, "MODEL_REVOKED", tmp_path / "revoked")
    digest = hashlib.sha256(b"original").hexdigest()
    script = approve._floor_script(tmp_path / "policy", None, frozenset(), digest, "absent")
    script = script.replace('[ "$(stat -c %u "$current")" = 0 ]', f'[ "$(stat -c %u "$current")" = {os.getuid()} ]')
    script = script.replace("'0 755'", f"'{os.getuid()} {tmp_path.stat().st_mode & 0o777:o}'")
    script = script.replace('chown 0:0 "$temp"', ":").replace("'0:0 644'", f"'{os.getuid()}:{os.getgid()} 644'")
    roster.write_bytes(b"changed")
    result = subprocess.run(["/bin/sh", "-s"], input=script, text=True, capture_output=True, check=False)
    assert result.returncode != 0 and "trust roster changed" in result.stderr
    assert not (tmp_path / "policy").exists()
    assert "trust roster changed since the readiness proof; stop and rerun" in script
    assert script.index("flock -x -w 10 9") < script.index("trust roster changed") < script.index('mv -f -- "$temp"')
    roster.write_bytes(b"original")
    (tmp_path / "revoked").write_bytes(b"new revocation")
    result = subprocess.run(["/bin/sh", "-s"], input=script, text=True, capture_output=True, check=False)
    assert result.returncode != 0 and "trust roster changed" in result.stderr
    (tmp_path / "revoked").unlink()
    result = subprocess.run(["/bin/sh", "-s"], input=script, text=True, capture_output=True, check=False)
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "policy").exists()


def test_policy_interactive_summary_hides_raw_script(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import hashlib
    import json

    target = tmp_path / "policy"
    monkeypatch.setattr(hooks, "APPROVAL_POLICY_PATH", target)
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    expected_digest = hashlib.sha256(
        (json.dumps({"version": 1, "method_floor": "key", "gated_models": []}) + "\n").encode()
    ).hexdigest()

    out = Terminal()
    err = io.StringIO()
    code = cli.main(
        ["approve", "policy", "--floor", "key", "--i-understand-lockout"],
        env={"HOME": str(tmp_path)},
        stdin=Terminal("no\n"),
        out=out,
        err=err,
    )
    assert code != 0
    assert "declined" in err.getvalue()
    rendered = out.getvalue()
    assert "Action: set approval policy floor" in rendered
    assert f"Target: {target}" in rendered
    assert f"Backup dir: {tmp_path}" in rendered
    assert f"Expected SHA-256: {expected_digest}" in rendered
    assert "Pass --print-script to inspect the full sudo update script before applying." in rendered
    assert "Type yes to apply:" in rendered
    assert "#!/bin/sh" not in rendered
    assert "base64 -d" not in rendered
    assert "Key:" not in rendered

    script_out = io.StringIO()
    assert (
        cli.main(
            ["approve", "policy", "--floor", "key", "--print-script"],
            env={"HOME": str(tmp_path)},
            out=script_out,
            err=io.StringIO(),
        )
        == 0
    )
    assert "#!/bin/sh" in script_out.getvalue()
    assert "base64 -d" in script_out.getvalue()
