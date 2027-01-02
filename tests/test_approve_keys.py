# SPDX-License-Identifier: Apache-2.0
"""Read-only model key listing."""

import base64
import io
import os
from pathlib import Path

import pytest

from safo import cli, gemini, geminisign, hooks


def _key(byte: int) -> tuple[str, str]:
    def field(data: bytes) -> bytes:
        return len(data).to_bytes(4, "big") + data

    blob = field(b"ssh-ed25519") + field(bytes([byte]) * 32)
    return base64.b64encode(blob).decode(), geminisign.fingerprint_of(blob)


@pytest.fixture(autouse=True)
def _trust_tree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    from safo.modes import approve

    tmp_path.chmod(0o700)
    signers = tmp_path / "safe-signers"
    revoked = tmp_path / "safe-revoked"
    signers.write_text("")
    revoked.write_text("")
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", signers)
    monkeypatch.setattr(hooks, "MODEL_REVOKED", revoked)
    monkeypatch.setattr(approve, "TRUST_OWNER_UID", os.getuid())
    monkeypatch.setattr(approve, "TRUST_WALK_ROOT", tmp_path)


def test_keys_list_and_failures(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    first, fp1 = _key(1)
    second, fp2 = _key(2)
    signers, revoked = tmp_path / "signers", tmp_path / "revoked"
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", signers)
    monkeypatch.setattr(hooks, "MODEL_REVOKED", revoked)
    namespace = geminisign.MODEL_APPROVAL_NAMESPACE
    roster = (
        f'# safo: one require-pin\n# safo: two require-pin\none namespaces="{namespace}" '
        f'ssh-ed25519 {first} enrolled 2026-12-08\ntwo namespaces="{namespace}" ssh-ed25519 {second}\n'
    )
    files = {signers: roster.encode(), revoked: (fp2 + "\n").encode()}

    def read(path: Path, uid: int, what: str) -> bytes:
        assert uid == 0
        assert what in ("allowed-signers file", "revocation list")
        if path not in files:
            raise gemini.RefusedError("private detail")
        return files[path]

    monkeypatch.setattr(geminisign, "read_trust_file", read)

    def run() -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(["approve", "keys", "list"], env={"HOME": str(tmp_path)}, out=out, err=err)
        return code, out.getvalue(), err.getvalue()

    files[revoked] = b""
    for comment in ("user@host", "enrolled 2026-02-30", "enrolled 2026-12-08 extra"):
        files[signers] = (
            f'# safo: one require-pin\none namespaces="{namespace}" ssh-ed25519 {first} {comment}\n'.encode()
        )
        code, output, err = run()
        assert (code, output, err) == (0, f"LABEL FINGERPRINT STATE ENROLLED\none {fp1} active unknown\n", "")
        assert "user@host" not in output
    files[signers], files[revoked] = roster.encode(), (fp2 + "\n").encode()
    assert run() == (
        0,
        f"LABEL FINGERPRINT STATE ENROLLED\none {fp1} active 2026-12-08\ntwo {fp2} revoked unknown\n",
        "",
    )
    files[signers] = b""
    assert run() == (0, "LABEL FINGERPRINT STATE ENROLLED\n", "")
    del files[signers]
    code, out, err = run()
    assert code != 0 and out == "" and "model key roster unavailable" in err and "private detail" not in err
    files[signers] = b"malformed\n"
    code, out, err = run()
    assert code != 0 and out == "" and "model key roster unavailable" in err
    files[signers] = roster.encode()

    def wrong_owner(path: Path, uid: int, what: str) -> bytes:
        raise gemini.RefusedError("wrong owner")

    monkeypatch.setattr(geminisign, "read_trust_file", wrong_owner)
    code, out, err = run()
    assert code != 0 and out == "" and "model key roster unavailable" in err


@pytest.mark.parametrize("command", ["add", "revoke", "remove"])
@pytest.mark.parametrize("print_script", [True, False])
def test_key_changes_do_not_write_script_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str, print_script: bool
) -> None:
    import subprocess

    from safo.modes import approve

    class Terminal(io.StringIO):
        def isatty(self) -> bool:
            return True

    def field(value: bytes) -> bytes:
        return len(value).to_bytes(4, "big") + value

    blob = field(b"sk-ssh-ed25519@openssh.com") + field(b"x" * 32) + field(b"ssh:test")
    encoded = base64.b64encode(blob).decode()
    key = geminisign.Enrolled("one", "sk-ssh-ed25519@openssh.com", blob, encoded, "SHA256:test")
    signers, revoked = tmp_path / "signers", tmp_path / "revoked"
    signers.write_text(
        ""
        if command == "add"
        else (
            f'# safo: one require-pin\none namespaces="{geminisign.MODEL_APPROVAL_NAMESPACE}" '
            f"{key.key_type} {encoded}\n"
        )
    )
    revoked.write_text("")
    handle = tmp_path / "handle"
    handle.write_text("handle")
    Path(str(handle) + ".pub").write_text(f"{key.key_type} {encoded}\n")
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", signers)
    monkeypatch.setattr(hooks, "MODEL_REVOKED", revoked)
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(approve, "_sudo_preflight", lambda *args: None)
    monkeypatch.setattr(approve, "_guard_lockout", lambda *args: None)
    keys = () if command == "add" else (key,)
    monkeypatch.setattr(
        geminisign,
        "load_roster",
        lambda *a, **kw: geminisign.Roster(
            keys, frozenset({key.fingerprint}) if command == "remove" else frozenset(), True
        ),
    )
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    calls: list[str] = []

    def run(argv: list[str], *, input: str, text: bool, check: bool) -> subprocess.CompletedProcess[str]:
        assert argv == ["sudo", "--", "/bin/sh", "-s", "--"] and text and not check
        calls.append(input)
        return subprocess.CompletedProcess(argv, 1)

    monkeypatch.setattr(subprocess, "run", run)
    args = ["approve", "keys", command]
    args += ["--label", "new", "--key", str(handle)] if command == "add" else ["one"]
    if print_script:
        args.append("--print-script")
    before = set(tmp_path.rglob("*"))
    out = Terminal()
    code = cli.main(
        args,
        env={"HOME": str(tmp_path), "XDG_STATE_HOME": str(state)},
        stdin=Terminal("yes\n"),
        out=out,
        err=io.StringIO(),
    )
    assert (code == 0) == print_script
    assert len(calls) == (0 if print_script else 1)
    rendered = out.getvalue()
    if print_script:
        assert "#!/bin/sh" in rendered
        assert "base64 -d" in rendered
    else:
        expected_action = {"add": "enroll key", "revoke": "revoke key", "remove": "remove key"}[command]
        expected_target = revoked if command == "revoke" else signers
        expected_label = "new" if command == "add" else "one"
        expected_fp = geminisign.fingerprint_of(blob) if command == "add" else key.fingerprint
        assert "#!/bin/sh" not in rendered
        assert "base64 -d" not in rendered
        assert f"Action: {expected_action}" in rendered
        assert f"Target: {expected_target}" in rendered
        assert f"Key: {expected_label} {expected_fp}" in rendered
        assert f"Backup dir: {expected_target.parent / 'backups'}" in rendered
        assert "Expected SHA-256: " in rendered
        assert "Pass --print-script to inspect the full sudo update script before applying." in rendered
        assert "Type yes to apply:" in rendered
        assert "#!/bin/sh" in calls[0]
        assert "base64 -d" in calls[0]
    assert set(tmp_path.rglob("*")) == before


def test_sudo_preflight_refuses_passwordless(monkeypatch: pytest.MonkeyPatch) -> None:
    import argparse
    import datetime as dt
    import subprocess

    from safo.context import LocalContext
    from safo.errors import ConfigError
    from safo.modes import approve

    def probe(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert argv == ["sudo", "-k", "-n", "--", "/bin/sh", "-s", "--"]
        assert argv[:1] + argv[3:] == ["sudo", "--", "/bin/sh", "-s", "--"]
        return subprocess.CompletedProcess(argv, 0, stderr="")

    monkeypatch.setattr(subprocess, "run", probe)
    ctx = LocalContext(env={}, out=io.StringIO(), err=io.StringIO(), now=dt.datetime.now(dt.UTC))
    with pytest.raises(ConfigError, match="sudo runs the key update shell without a password"):
        approve._sudo_preflight(ctx, argparse.Namespace(print_script=False, accept_passwordless_sudo=False))


@pytest.mark.parametrize(
    "outcome", ["required", "other", "timeout", "missing", "decode", "accepted", "wrong", "no_terminal", "print"]
)
def test_sudo_preflight_cases(monkeypatch: pytest.MonkeyPatch, outcome: str) -> None:
    import argparse
    import datetime as dt
    import subprocess

    from safo.context import LocalContext
    from safo.errors import ConfigError
    from safo.modes import approve

    class Terminal(io.StringIO):
        def __enter__(self) -> "Terminal":
            return self

        def __exit__(self, *args: object) -> None:
            pass

        def write(self, text: str) -> int:
            return len(text)

    def probe(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert argv == ["sudo", "-k", "-n", "--", "/bin/sh", "-s", "--"]
        assert kwargs == {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.PIPE,
            "text": True,
            "timeout": 5,
            "check": False,
        }
        if outcome == "timeout":
            raise subprocess.TimeoutExpired(argv, 5)
        if outcome == "missing":
            raise FileNotFoundError
        if outcome == "decode":
            raise UnicodeDecodeError("utf8", b"\xff", 0, 1, "invalid")
        if outcome == "print":
            pytest.fail("probe invoked for print")
        return subprocess.CompletedProcess(
            argv,
            1 if outcome in ("required", "other") else 0,
            stderr="a password is required" if outcome == "required" else "other",
        )

    def terminal(*args: object, **kwargs: object) -> Terminal:
        if outcome == "no_terminal":
            raise OSError
        return Terminal("passwordless sudo accepted\n" if outcome == "accepted" else "wrong\n")

    monkeypatch.setattr(subprocess, "run", probe)
    monkeypatch.setattr("builtins.open", terminal)
    ctx = LocalContext(env={}, out=io.StringIO(), err=io.StringIO(), now=dt.datetime.now(dt.UTC))
    args = argparse.Namespace(
        print_script=outcome == "print", accept_passwordless_sudo=outcome in ("accepted", "wrong", "no_terminal")
    )
    if outcome in ("required", "accepted", "print"):
        approve._sudo_preflight(ctx, args)
    else:
        with pytest.raises(ConfigError):
            approve._sudo_preflight(ctx, args)


@pytest.mark.parametrize("command", ["add", "revoke", "remove"])
def test_preflight_precedes_mutation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str) -> None:
    import subprocess

    from safo.modes import approve

    key = geminisign.Enrolled("one", "sk-ssh-ed25519@openssh.com", b"key", "a2V5", "SHA256:test")
    revoked = frozenset({key.fingerprint}) if command == "remove" else frozenset()
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((key,), revoked, True))
    monkeypatch.setattr(approve, "_trust_update_script", lambda *a: pytest.fail("built before probe"))
    calls: list[list[str]] = []

    def probe(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(argv)
        assert argv == ["sudo", "-k", "-n", "--", "/bin/sh", "-s", "--"]
        return subprocess.CompletedProcess(argv, 0, stderr="")

    monkeypatch.setattr(subprocess, "run", probe)
    args = ["approve", "keys", command] + ([] if command == "add" else ["one"])
    err = io.StringIO()
    assert cli.main(args, env={"HOME": str(tmp_path)}, out=io.StringIO(), err=err) != 0
    assert "sudo runs the key update shell without a password" in err.getvalue()
    assert calls == [["sudo", "-k", "-n", "--", "/bin/sh", "-s", "--"]]


def test_add_probes_before_key_generation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess

    from safo.modes import approve

    class Terminal(io.StringIO):
        def isatty(self) -> bool:
            return True

    calls: list[list[str]] = []

    def run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(argv)
        if argv == ["sudo", "-k", "-n", "--", "/bin/sh", "-s", "--"]:
            return subprocess.CompletedProcess(argv, 1, stderr="a password is required")
        assert argv[0] == "ssh-keygen"
        return subprocess.CompletedProcess(argv, 1)

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((), frozenset(), True))
    assert (
        cli.main(
            ["approve", "keys", "add"], env={"HOME": str(tmp_path)}, stdin=Terminal(), out=Terminal(), err=io.StringIO()
        )
        != 0
    )
    assert [argv[0] for argv in calls] == ["sudo", "ssh-keygen"]


@pytest.mark.parametrize("case", ["group", "world", "ancestor", "roster", "revoked", "directory", "owner"])
def test_trust_path_refusals(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    from safo.modes import approve

    directory = tmp_path / "trust"
    directory.mkdir(mode=0o700)
    signers = directory / "signers"
    revoked = directory / "revoked"
    signers.write_text("")
    revoked.write_text("")
    monkeypatch.setattr(approve, "TRUST_OWNER_UID", os.getuid(), raising=False)
    monkeypatch.setattr(approve, "TRUST_WALK_ROOT", tmp_path, raising=False)
    offending = directory
    if case == "group":
        directory.chmod(0o775)
    elif case == "world":
        directory.chmod(0o757)
    elif case == "ancestor":
        link = tmp_path / "link"
        link.symlink_to(directory, target_is_directory=True)
        signers = link / "signers"
        offending = link
    elif case in ("roster", "revoked"):
        offending = signers if case == "roster" else revoked
        offending.unlink()
        offending.symlink_to(tmp_path / "target")
    elif case == "directory":
        signers.unlink()
        signers.mkdir()
        offending = signers
    else:
        monkeypatch.setattr(approve, "TRUST_OWNER_UID", os.getuid() + 1)
        offending = tmp_path
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", signers)
    monkeypatch.setattr(hooks, "MODEL_REVOKED", revoked)
    monkeypatch.setattr(geminisign, "load_roster", lambda *args, **kwargs: pytest.fail("loaded unsafe roster"))
    for command in ("add", "revoke", "remove"):
        for script in (False, True):
            args = ["approve", "keys", command] + ([] if command == "add" else ["one"])
            if script:
                args.append("--print-script")
            err = io.StringIO()
            assert cli.main(args, env={"HOME": str(tmp_path)}, out=io.StringIO(), err=err) != 0
            assert str(offending) in err.getvalue()
    path = revoked if case == "revoked" else signers
    problem = approve.trust_path_problem(path, approve.TRUST_OWNER_UID, approve.TRUST_WALK_ROOT)
    assert problem is not None and str(offending) in problem


def test_trust_path_accepts_safe_tree(tmp_path: Path) -> None:
    import os

    from safo.modes import approve

    directory = tmp_path / "trust"
    directory.mkdir(mode=0o755)
    path = directory / "signers"
    path.write_text("")
    path.chmod(0o644)
    assert approve.trust_path_problem(path, os.getuid(), tmp_path) is None


def test_probe_matches_actual_mutation_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import argparse
    import datetime as dt
    import subprocess

    from safo.context import LocalContext
    from safo.errors import ConfigError
    from safo.modes import approve

    class Terminal(io.StringIO):
        def isatty(self) -> bool:
            return True

    calls: list[list[str]] = []

    def run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(argv)
        if len(calls) == 1:
            assert kwargs["stdin"] == subprocess.DEVNULL
            assert kwargs["stdout"] == subprocess.DEVNULL
            assert kwargs["timeout"] == 5
            return subprocess.CompletedProcess(argv, 1, stderr="a password is required")
        return subprocess.CompletedProcess(argv, 1)

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    ctx = LocalContext(env={}, stdin=Terminal("yes\n"), out=Terminal(), err=Terminal(), now=dt.datetime.now(dt.UTC))
    args = argparse.Namespace(print_script=False, accept_passwordless_sudo=False)
    approve._sudo_preflight(ctx, args)
    with pytest.raises(ConfigError, match="key change failed"):
        approve._apply_script(ctx, args, "script", tmp_path / "target", "backup", "label", "fingerprint", "digest")
    assert calls[0] == [*calls[1][:1], "-k", "-n", *calls[1][1:]]


def test_format_apply_summary_and_interactive_vs_print_script(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import argparse
    import datetime as dt

    from safo import key_enroll_ux
    from safo.context import LocalContext
    from safo.errors import ConfigError
    from safo.modes import approve

    class Terminal(io.StringIO):
        def isatty(self) -> bool:
            return True

    target = tmp_path / "model-allowed-signers"
    backup = str(tmp_path / "backups")
    digest = "a" * 64
    script = "#!/bin/sh\nprintf %s Ym9keQ== | base64 -d > out\n"

    summary = key_enroll_ux.format_apply_summary(
        action="enroll key",
        target=target,
        expected_sha256=digest,
        backup=backup,
        label="desk-key",
        fingerprint="SHA256:abc123",
    )
    assert summary.startswith("Action: enroll key\n")
    assert f"Target: {target}\n" in summary
    assert "Key: desk-key SHA256:abc123\n" in summary
    assert f"Backup dir: {backup}\n" in summary
    assert f"Expected SHA-256: {digest}\n" in summary
    assert "Pass --print-script to inspect the full sudo update script before applying.\n" in summary

    policy_summary = key_enroll_ux.format_apply_summary(
        action="set approval policy floor",
        target=tmp_path / "approval-policy.json",
        expected_sha256=digest,
        backup=str(tmp_path),
    )
    assert policy_summary.startswith("Action: set approval policy floor\n")
    assert "Key:" not in policy_summary

    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    out = Terminal()
    ctx = LocalContext(env={}, stdin=Terminal("no\n"), out=out, err=Terminal(), now=dt.datetime.now(dt.UTC))
    with pytest.raises(ConfigError, match="key change declined"):
        approve._apply_script(
            ctx,
            argparse.Namespace(print_script=False),
            script,
            target,
            backup,
            "desk-key",
            "SHA256:abc123",
            digest,
            action="enroll key",
        )
    interactive_out = out.getvalue()
    assert summary in interactive_out
    assert "Type yes to apply:" in interactive_out
    assert "#!/bin/sh" not in interactive_out
    assert "base64 -d" not in interactive_out

    print_out = io.StringIO()
    print_ctx = LocalContext(env={}, out=print_out, err=io.StringIO(), now=dt.datetime.now(dt.UTC))
    assert (
        approve._apply_script(
            print_ctx,
            argparse.Namespace(print_script=True),
            script,
            target,
            backup,
            "desk-key",
            "SHA256:abc123",
            digest,
        )
        == 0
    )
    assert print_out.getvalue() == script
