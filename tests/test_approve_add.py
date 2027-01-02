# SPDX-License-Identifier: Apache-2.0
"""Enrollment refuses duplicate labels before invoking external commands."""

import io
import secrets
import stat
import subprocess
from pathlib import Path

import pytest

from safo import cli, geminisign, hooks
from safo.modes import approve


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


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


@pytest.fixture(autouse=True)
def _password_required(monkeypatch: pytest.MonkeyPatch) -> None:
    """These tests isolate key handling from the separately tested sudo probe."""
    monkeypatch.setattr(approve, "_sudo_preflight", lambda *args: None)


@pytest.fixture(autouse=True)
def _forbid_subprocess(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("unexpected subprocess"))


def test_add_duplicate_label_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    key = geminisign.Enrolled("existing", "sk-ssh-ed25519@openssh.com", b"key", "a2V5", "SHA256:test")
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((key,), frozenset(), True))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("unexpected keygen"))
    (tmp_path / "signers").write_text("")
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", tmp_path / "signers")
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(["approve", "keys", "add", "--label", "existing"], env={"HOME": str(tmp_path)}, out=out, err=err)
    assert code != 0 and "duplicate label" in err.getvalue()


def test_add_and_script_rollback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import base64

    def field(value: bytes) -> bytes:
        return len(value).to_bytes(4, "big") + value

    blob = field(b"sk-ssh-ed25519@openssh.com") + field(b"x" * 32) + field(b"ssh:test")
    public = "sk-ssh-ed25519@openssh.com " + base64.b64encode(blob).decode() + " ignored\n"
    roster = tmp_path / "roster"
    roster.write_text("# existing\n")
    roster.chmod(0o644)
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", roster)
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((), frozenset(), True))
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    handle = tmp_path / "handle"

    handle.write_text("handle")
    Path(str(handle) + ".pub").write_text(public)
    scripts: list[str] = []
    fail = True

    def run(argv: list[str], *, input: str, text: bool, check: bool) -> subprocess.CompletedProcess[str]:
        assert argv == ["sudo", "--", "/bin/sh", "-s", "--"] and text and not check
        scripts.append(input)
        # Corrupt the expected read-back digest after the original digest check.
        import re

        broken = re.sub(r"( = )[0-9a-f]{64}( ] \|\| \{ echo 'read-back failed')", r"\g<1>" + "0" * 64 + r"\g<2>", input)
        assert broken != input
        process = subprocess.Popen(["/bin/sh", "-s", "--"], stdin=subprocess.PIPE)
        process.communicate((broken if fail else input).replace('chown root:root "$temp"', ":").encode(), timeout=20)
        return subprocess.CompletedProcess(argv, process.returncode)

    monkeypatch.setattr(subprocess, "run", run)
    out, err = Terminal(), io.StringIO()
    code = cli.main(
        ["approve", "keys", "add", "--label", "backup", "--key", str(handle)],
        env={"HOME": str(tmp_path)},
        stdin=Terminal("yes\n"),
        out=out,
        err=err,
    )
    assert code != 0 and "key change failed" in err.getvalue()
    assert stat.S_IMODE(roster.stat().st_mode) == 0o644
    assert roster.read_text() == "# existing\n"
    assert "enrolling an existing key handle: its creation was not observed" in out.getvalue()
    assert "SHA256:" in out.getvalue()
    assert len(scripts) == 1
    assert "Action: enroll key" in out.getvalue()
    assert f"Target: {roster}" in out.getvalue()
    assert "Pass --print-script to inspect the full sudo update script before applying." in out.getvalue()
    assert "base64 -d" not in out.getvalue()
    assert "#!/bin/sh" not in out.getvalue()
    assert base64.b64encode(b"# existing\n# safo: backup require-pin").decode()[:20] in scripts[0]
    assert "passphrase" not in scripts[0] and "PIN" not in scripts[0]
    fail = False
    assert (
        cli.main(
            ["approve", "keys", "add", "--label", "backup", "--key", str(handle)],
            env={"HOME": str(tmp_path)},
            stdin=Terminal("yes\n"),
            out=Terminal(),
            err=io.StringIO(),
        )
        == 0
    )
    assert stat.S_IMODE(roster.stat().st_mode) == 0o644
    assert [
        key.label
        for key in geminisign.parse_signers(roster.read_text(), enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE)
    ] == ["backup"]


def test_add_rejects_existing_handle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    handle = tmp_path / "handle"
    handle.write_text("existing")
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((), frozenset(), True))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("unexpected subprocess"))
    err = io.StringIO()
    code = cli.main(
        ["approve", "keys", "add", "--key", str(handle)],
        env={"HOME": str(tmp_path)},
        stdin=Terminal(),
        out=Terminal(),
        err=err,
    )
    assert code != 0 and "unused" in err.getvalue()


def test_add_rejects_wrong_key_type(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    handle = tmp_path / "handle"
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((), frozenset(), True))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)

    def fake(argv: list[str], **kwargs: object) -> object:
        from subprocess import CompletedProcess

        assert argv == [
            "ssh-keygen",
            "-t",
            "ed25519-sk",
            "-O",
            "verify-required",
            "-N",
            "",
            "-C",
            "",
            "-f",
            str(handle),
        ]
        Path(str(handle) + ".pub").write_text("ssh-ed25519 a2V5\n")
        return CompletedProcess(argv, 0)

    monkeypatch.setattr(subprocess, "run", fake)
    err = io.StringIO()
    code = cli.main(
        ["approve", "keys", "add", "--key", str(handle)],
        env={"HOME": str(tmp_path)},
        stdin=Terminal(),
        out=Terminal(),
        err=err,
    )
    assert code != 0 and "security key" in err.getvalue()


def test_add_rejects_duplicate_fingerprint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import base64
    from subprocess import CompletedProcess

    def field(value: bytes) -> bytes:
        return len(value).to_bytes(4, "big") + value

    blob = field(b"sk-ssh-ed25519@openssh.com") + field(b"x" * 32) + field(b"ssh:test")
    encoded = base64.b64encode(blob).decode()
    existing = geminisign.Enrolled("old", "sk-ssh-ed25519@openssh.com", blob, encoded, "SHA256:test")
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((existing,), frozenset(), True))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    handle = tmp_path / "handle"

    def fake(argv: list[str], **kwargs: object) -> CompletedProcess[str]:
        assert argv == [
            "ssh-keygen",
            "-t",
            "ed25519-sk",
            "-O",
            "verify-required",
            "-N",
            "",
            "-C",
            "",
            "-f",
            str(handle),
        ]
        Path(str(handle) + ".pub").write_text(f"sk-ssh-ed25519@openssh.com {encoded}\n")
        return CompletedProcess(argv, 0)

    monkeypatch.setattr(subprocess, "run", fake)
    err = io.StringIO()
    code = cli.main(
        ["approve", "keys", "add", "--label", "new", "--key", str(handle)],
        env={"HOME": str(tmp_path)},
        stdin=Terminal(),
        out=Terminal(),
        err=err,
    )
    assert code != 0 and "duplicate fingerprint" in err.getvalue()


@pytest.mark.parametrize(
    "present,pin,comment,success",
    [
        (True, True, "enrolled 2026-12-08", True),
        (False, True, "enrolled 2026-12-08", False),
        (True, False, "enrolled 2026-12-08", False),
        (True, True, "enrolled invalid", False),
    ],
)
def test_check_enrollment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, present: bool, pin: bool, comment: str, success: bool
) -> None:
    import base64

    def field(value: bytes) -> bytes:
        return len(value).to_bytes(4, "big") + value

    blob = field(b"sk-ssh-ed25519@openssh.com") + field(b"x" * 32) + field(b"ssh:test")
    encoded = base64.b64encode(blob).decode()
    namespace = geminisign.MODEL_APPROVAL_NAMESPACE
    roster = (
        f'{"# safo: new require-pin" if pin else ""}\nnew namespaces="{namespace}" '
        f"sk-ssh-ed25519@openssh.com {encoded} {comment}\n"
        if present
        else ""
    )
    from dataclasses import replace

    if present and not pin:
        roster = "# safo: new require-pin\n" + roster
    keys = tuple(geminisign.parse_signers(roster, enroll_namespace=namespace))
    if keys and not pin:
        keys = (replace(keys[0], require_pin=False),)
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster(keys, frozenset(), True))
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("unexpected subprocess"))
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(["approve", "keys", "add", "--check", "new"], env={"HOME": str(tmp_path)}, out=out, err=err)
    assert (code == 0) == success
    if success:
        assert out.getvalue() == f"new {keys[0].fingerprint} enrolled 2026-12-08\n"
    else:
        assert not out.getvalue()


def test_explicit_empty_label_refused_before_generation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((), frozenset(), True))
    monkeypatch.setattr(secrets, "token_hex", lambda *a: pytest.fail("unexpected generation"))
    before = set(tmp_path.rglob("*"))
    err = io.StringIO()
    assert cli.main(["approve", "keys", "add", "--label", ""], env={"HOME": str(tmp_path)}, err=err) != 0
    assert "invalid key label" in err.getvalue()
    assert set(tmp_path.rglob("*")) == before


@pytest.mark.parametrize("command", ["add", "revoke", "remove"])
@pytest.mark.parametrize("label", ["--force", "-x", "bad\nlabel", "Upper", "a/b", ""])
def test_invalid_labels_do_not_generate_or_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str, label: str
) -> None:
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((), frozenset(), True))
    monkeypatch.setattr(secrets, "token_hex", lambda *a: pytest.fail("unexpected generation"))
    before = set(tmp_path.rglob("*"))
    args = ["approve", "keys", command]
    args += ["--label=" + label] if command == "add" else ["--", label]
    assert cli.main(args, env={"HOME": str(tmp_path)}, out=io.StringIO(), err=io.StringIO()) != 0
    assert set(tmp_path.rglob("*")) == before


def test_duplicate_fingerprint_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import base64

    def field(value: bytes) -> bytes:
        return len(value).to_bytes(4, "big") + value

    blob = field(b"sk-ssh-ed25519@openssh.com") + field(b"x" * 32) + field(b"ssh:test")
    encoded = base64.b64encode(blob).decode()
    namespace = geminisign.MODEL_APPROVAL_NAMESPACE
    text = f'# safo: old require-pin\nold namespaces="{namespace}" sk-ssh-ed25519@openssh.com {encoded}\n'
    key = geminisign.parse_signers(text, enroll_namespace=namespace)[0]
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((key,), frozenset(), True))
    handle = tmp_path / "handle"
    handle.write_text("handle")
    Path(str(handle) + ".pub").write_text(f"sk-ssh-ed25519@openssh.com {encoded}\n")
    before = set(tmp_path.rglob("*"))
    err = io.StringIO()
    assert (
        cli.main(
            ["approve", "keys", "add", "--label", "new", "--key", str(handle), "--print-script"],
            env={"HOME": str(tmp_path)},
            out=io.StringIO(),
            err=err,
        )
        != 0
    )
    assert "duplicate fingerprint" in err.getvalue()
    assert set(tmp_path.rglob("*")) == before


def test_reenrolled_fingerprint_remains_revoked_in_verifier(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import base64
    from types import SimpleNamespace

    from safo import gemini

    def field(value: bytes) -> bytes:
        return len(value).to_bytes(4, "big") + value

    blob = field(b"sk-ssh-ed25519@openssh.com") + field(b"x" * 32) + field(b"ssh:test")
    encoded = base64.b64encode(blob).decode()
    namespace = geminisign.MODEL_APPROVAL_NAMESPACE
    signers = tmp_path / "signers"
    revoked = tmp_path / "revoked"
    signers.write_text(f'# safo: new require-pin\nnew namespaces="{namespace}" sk-ssh-ed25519@openssh.com {encoded}\n')
    revoked.write_text(f"sk-ssh-ed25519@openssh.com {encoded}\n")
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    monkeypatch.setattr(
        geminisign, "parse_signature", lambda _: SimpleNamespace(namespace=namespace, hashalg="sha256", blob=blob)
    )
    monkeypatch.setattr(
        geminisign, "_ssh_keygen_verify", lambda *a, **kw: pytest.fail("revoked key reached verification")
    )
    with pytest.raises(gemini.RefusedError, match="revoked"):
        geminisign.verify(geminisign.Trust(signers, revoked), b"brief", "signature", namespace=namespace)


def test_print_add_requires_existing_handle_and_never_runs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import base64

    def field(value: bytes) -> bytes:
        return len(value).to_bytes(4, "big") + value

    kind = "sk-ssh-ed25519@openssh.com"
    blob = field(kind.encode()) + field(b"x" * 32) + field(b"ssh:test")
    handle = tmp_path / "handle"
    handle.write_text("handle")
    Path(str(handle) + ".pub").write_text(f"{kind} {base64.b64encode(blob).decode()}\n")
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir() if p.is_file()}
    out, err = io.StringIO(), io.StringIO()
    assert (
        cli.main(
            ["approve", "keys", "add", "--label", "new", "--key", str(handle), "--print-script"],
            env={"HOME": str(tmp_path)},
            out=out,
            err=err,
        )
        == 0
    )
    assert "#!/bin/sh" in out.getvalue()
    assert before == {p.name: p.read_bytes() for p in tmp_path.iterdir() if p.is_file()}
    err = io.StringIO()
    assert (
        cli.main(
            ["approve", "keys", "add", "--label", "new", "--print-script"],
            env={"HOME": str(tmp_path)},
            out=io.StringIO(),
            err=err,
        )
        != 0
    )
    assert "print-script needs an existing handle" in err.getvalue()


def test_add_new_handle_generates_and_prepares_update(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import base64

    def field(value: bytes) -> bytes:
        return len(value).to_bytes(4, "big") + value

    kind = "sk-ssh-ed25519@openssh.com"
    blob = field(kind.encode()) + field(b"x" * 32) + field(b"ssh:test")
    handle = tmp_path / "handle"
    calls: list[list[str]] = []

    def run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(argv)
        handle.write_text("handle")
        Path(str(handle) + ".pub").write_text(f"{kind} {base64.b64encode(blob).decode()}\n")
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    monkeypatch.setattr(approve, "_apply_script", lambda *args: 0)
    assert (
        cli.main(
            ["approve", "keys", "add", "--label", "new", "--key", str(handle)],
            env={"HOME": str(tmp_path)},
            stdin=Terminal(),
            out=Terminal(),
            err=io.StringIO(),
        )
        == 0
    )
    assert len(calls) == 1 and calls[0][0] == "ssh-keygen"


def test_add_missing_roster_points_to_bootstrap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    signers = tmp_path / "missing-signers"
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", signers)
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(["approve", "keys", "add"], env={"HOME": str(tmp_path)}, out=out, err=err)
    assert code != 0
    assert "--bootstrap" in err.getvalue()


def test_bootstrap_refuses_existing_revocation_list(tmp_path: Path) -> None:
    import os

    directory = tmp_path / "trust"
    directory.mkdir()
    revoked = directory / "model-revoked-signers"
    revoked.write_text("revoked-key\n")
    assert approve.bootstrap_problem(directory, directory / "model-allowed-signers", revoked, os.getuid(), tmp_path)


def test_bootstrap_script_success_and_refusal(tmp_path: Path) -> None:
    import base64
    import hashlib
    import os

    directory = tmp_path / "trust"
    data = b"sample roster\n"
    digest = hashlib.sha256(data).hexdigest()
    script = approve._bootstrap_script(directory, base64.b64encode(data).decode(), digest, os.getuid(), tmp_path)
    script = script.replace("getfacl -p -c", "missing_getfacl -p -c")
    process = subprocess.Popen(["/bin/sh", "-s"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    process.communicate(script.encode(), timeout=20)
    assert process.returncode == 0
    assert (directory / "model-allowed-signers").read_bytes() == data
    assert (directory / "model-revoked-signers").read_bytes() == b""
    process = subprocess.Popen(["/bin/sh", "-s"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    process.communicate(script.encode(), timeout=20)
    assert process.returncode != 0


@pytest.mark.parametrize("condition", ["roster", "revoked", "dangling", "nonempty", "writable", "symlink"])
def test_bootstrap_preconditions(tmp_path: Path, condition: str) -> None:
    import os

    parent = tmp_path / "parent"
    parent.mkdir()
    directory = parent / "trust"
    if condition in ("roster", "revoked", "dangling", "nonempty"):
        directory.mkdir()
        name = "model-revoked-signers" if condition == "revoked" else "model-allowed-signers"
        target = directory / ("other" if condition == "nonempty" else name)
        if condition == "dangling":
            target.symlink_to(directory / "missing")
        else:
            target.write_text("entry\n" if condition == "revoked" else "")
    elif condition == "writable":
        parent.chmod(0o700 | stat.S_IWGRP)
    else:
        parent.rename(tmp_path / "actual")
        parent.symlink_to(tmp_path / "actual", target_is_directory=True)
    assert approve.bootstrap_problem(
        directory, directory / "model-allowed-signers", directory / "model-revoked-signers", os.getuid(), tmp_path
    )


def test_bootstrap_cli_and_following_add(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import base64
    import os

    def field(value: bytes) -> bytes:
        return len(value).to_bytes(4, "big") + value

    directory = tmp_path / "trust"
    signers = directory / "model-allowed-signers"
    revoked = directory / "model-revoked-signers"
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", signers)
    monkeypatch.setattr(hooks, "MODEL_REVOKED", revoked)
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    kind = "sk-ssh-ed25519@openssh.com"
    count = 0

    def run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        nonlocal count
        if argv[0] == "ssh-keygen":
            count += 1
            handle = Path(argv[-1])
            handle.write_text("handle")
            blob = field(kind.encode()) + field(bytes([count]) * 32) + field(b"ssh:test")
            Path(str(handle) + ".pub").write_text(f"{kind} {base64.b64encode(blob).decode()}\n")
            return subprocess.CompletedProcess(argv, 0)
        process = subprocess.Popen(["/bin/sh", "-s", "--"], stdin=subprocess.PIPE)
        process.communicate(str(kwargs["input"]).encode(), timeout=20)
        return subprocess.CompletedProcess(argv, process.returncode)

    monkeypatch.setattr(subprocess, "run", run)
    env = {"HOME": str(tmp_path)}
    for label, extra in (("first", ["--bootstrap"]), ("second", [])):
        err = io.StringIO()
        assert (
            cli.main(
                ["approve", "keys", "add", "--label", label, "--key", str(tmp_path / label), *extra],
                env=env,
                stdin=Terminal("yes\n"),
                out=Terminal(),
                err=err,
            )
            == 0
        ), err.getvalue()
    keys = geminisign.parse_signers(signers.read_text(), enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE)
    assert [key.label for key in keys] == ["first", "second"]
    out = io.StringIO()
    assert cli.main(["approve", "keys", "list"], env=env, out=out, err=io.StringIO()) == 0
    assert "first" in out.getvalue()
    assert revoked.read_bytes() == b""
    assert stat.S_IMODE(directory.stat().st_mode) == (
        stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH
    )
    assert signers.stat().st_uid == revoked.stat().st_uid == os.getuid()


def test_bootstrap_existing_directory_survives_failure(tmp_path: Path) -> None:
    import base64
    import os

    directory = tmp_path / "trust"
    directory.mkdir(mode=0o700)
    script = approve._bootstrap_script(directory, base64.b64encode(b"data").decode(), "0" * 64, os.getuid(), tmp_path)
    process = subprocess.Popen(["/bin/sh", "-s"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    process.communicate(script.encode(), timeout=20)
    assert process.returncode != 0
    assert directory.is_dir() and not list(directory.iterdir())
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700


def test_bootstrap_partial_publication_retry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import base64
    import hashlib
    import os

    directory = tmp_path / "trust"
    data = b"sample roster\n"
    script = approve._bootstrap_script(
        directory, base64.b64encode(data).decode(), hashlib.sha256(data).hexdigest(), os.getuid(), tmp_path
    )
    helper = tmp_path / "getfacl"
    helper.write_text('#!/bin/sh\nprintf "user::rwx\\ngroup::r-x\\nother::r-x\\n"\n')
    helper.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/sbin:/usr/bin:/sbin:/bin")
    script = script.replace("PATH=/usr/sbin:/usr/bin:/sbin:/bin", f"PATH={tmp_path}:/usr/sbin:/usr/bin:/sbin:/bin")
    marker = 'mv -f -- "$tmp_r" "$roster"'
    failed = script.replace(marker, "false # simulated second rename\n" + marker, 1)
    result = subprocess.Popen(["/bin/sh", "-s"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    result.communicate(failed.encode(), timeout=20)
    assert result.returncode != 0
    assert (directory / "model-revoked-signers").read_bytes() == b""
    assert not (directory / "model-allowed-signers").exists()
    assert (
        approve.bootstrap_problem(
            directory, directory / "model-allowed-signers", directory / "model-revoked-signers", os.getuid(), tmp_path
        )
        is None
    )
    result = subprocess.Popen(["/bin/sh", "-s"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    _, stderr = result.communicate(script.encode(), timeout=20)
    assert result.returncode == 0, stderr
    assert (directory / "model-allowed-signers").read_bytes() == data


def test_bootstrap_refuses_nonempty_partial_revocation(tmp_path: Path) -> None:
    import base64
    import hashlib
    import os

    directory = tmp_path / "trust"
    directory.mkdir()
    revoked = directory / "model-revoked-signers"
    revoked.write_text("entry\n")
    data = b"sample roster\n"
    script = approve._bootstrap_script(
        directory, base64.b64encode(data).decode(), hashlib.sha256(data).hexdigest(), os.getuid(), tmp_path
    )
    process = subprocess.Popen(["/bin/sh", "-s"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    _, stderr = process.communicate(script.encode(), timeout=20)
    assert process.returncode != 0 and b"non-empty partial revocation" in stderr
    assert revoked.read_text() == "entry\n"


def test_bootstrap_failure_after_publication_leaves_files(tmp_path: Path) -> None:
    import base64
    import hashlib
    import os

    directory = tmp_path / "trust"
    data = b"sample roster\n"
    script = approve._bootstrap_script(
        directory, base64.b64encode(data).decode(), hashlib.sha256(data).hexdigest(), os.getuid(), tmp_path
    )
    marker = "made_roster=1\n"
    script = script.replace(marker, marker + "false\n", 1)
    result = subprocess.Popen(["/bin/sh", "-s"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    _, stderr = result.communicate(script.encode(), timeout=20)
    assert result.returncode != 0
    assert (directory / "model-allowed-signers").read_bytes() == data
    assert (directory / "model-revoked-signers").read_bytes() == b""
    assert b"warning" in stderr and b"key approval recovery" in stderr


def test_bootstrap_refusal_preserves_foreign_file(tmp_path: Path) -> None:
    import base64
    import hashlib
    import os

    directory = tmp_path / "trust"
    directory.mkdir()
    before = sorted(p.name for p in tmp_path.iterdir())
    data = b"sample roster\n"
    script = approve._bootstrap_script(
        directory, base64.b64encode(data).decode(), hashlib.sha256(data).hexdigest(), os.getuid(), tmp_path
    )
    marker = "flock -x -w 10 8\n"
    assert marker in script
    script = script.replace(marker, marker + 'printf foreign > "$dir/foreign"\n', 1)
    process = subprocess.Popen(["/bin/sh", "-s"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    process.communicate(script.encode(), timeout=20)
    assert process.returncode != 0
    assert sorted(p.name for p in tmp_path.iterdir()) == before
    assert [(p.name, p.read_text()) for p in directory.iterdir()] == [("foreign", "foreign")]


def test_bootstrap_failure_before_writes_preserves_parent(tmp_path: Path) -> None:
    import base64
    import hashlib
    import os

    directory = tmp_path / "trust"
    before = sorted(p.name for p in tmp_path.iterdir())
    data = b"sample roster\n"
    script = approve._bootstrap_script(
        directory, base64.b64encode(data).decode(), hashlib.sha256(data).hexdigest(), os.getuid(), tmp_path
    )
    marker = 'check_dir "$walk"\n'
    assert marker in script
    script = script.replace(marker, marker + "false\n", 1)
    process = subprocess.Popen(["/bin/sh", "-s"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    process.communicate(script.encode(), timeout=20)
    assert process.returncode != 0
    assert sorted(p.name for p in tmp_path.iterdir()) == before


def test_bootstrap_and_updates_lock_same_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    directory = tmp_path / "trust"
    monkeypatch.setattr(approve, "TRUST_WALK_ROOT", tmp_path)
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", directory / "model-allowed-signers")
    monkeypatch.setattr(hooks, "MODEL_REVOKED", directory / "model-revoked-signers")
    bootstrap = approve._bootstrap_script(directory, "", "0" * 64, os.getuid(), tmp_path)
    update = approve._trust_update_script(
        hooks.MODEL_SIGNERS, "0" * 64, "", "0" * 64, directory / "backups", directory / ".keys.lock"
    )
    assert 'exec 8<"$dir"\nflock -x -w 10 8' in bootstrap
    assert 'exec 8<"$trust_dir"\nflock -x -w 10 8' in update
    assert f"trust_dir={directory}" in update


@pytest.mark.parametrize("acl", ["file", "directory", "missing", "error", "clean"])
def test_bootstrap_retry_acl(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, acl: str) -> None:
    import base64
    import hashlib
    import os

    directory = tmp_path / "trust"
    directory.mkdir()
    revoked = directory / "model-revoked-signers"
    revoked.write_text("")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    if acl != "missing":
        getfacl = bindir / "getfacl"
        extra = (
            'case "$4" in *model-revoked-signers) echo user:123:rwx;; esac'
            if acl == "file"
            else ('case "$4" in *trust) echo user:123:rwx;; esac' if acl == "directory" else "")
        )
        getfacl.write_text(
            "#!/bin/sh\n"
            + ("exit 1\n" if acl == "error" else 'printf "user::rwx\\ngroup::r-x\\nother::r-x\\n"\n' + extra + "\n")
        )
        getfacl.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}:/usr/sbin:/usr/bin:/sbin:/bin")
    if acl == "missing":
        monkeypatch.setattr(approve, "_ACL_CHECK", approve._ACL_CHECK.replace("getfacl -p -c", "missing_getfacl -p -c"))
    problem = approve.bootstrap_problem(directory, directory / "model-allowed-signers", revoked, os.getuid(), tmp_path)
    assert (problem is None) == (acl == "clean")
    data = b"roster"
    script = approve._bootstrap_script(
        directory, base64.b64encode(data).decode(), hashlib.sha256(data).hexdigest(), os.getuid(), tmp_path
    )
    script = script.replace("PATH=/usr/sbin:/usr/bin:/sbin:/bin", f"PATH={bindir}:/usr/sbin:/usr/bin:/sbin:/bin")
    if acl == "missing":
        script = script.replace("getfacl -p -c", "missing_getfacl -p -c")
    result = subprocess.Popen(["/bin/sh", "-s"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    _, stderr = result.communicate(script.encode(), timeout=20)
    assert (result.returncode == 0) == (acl == "clean"), stderr


def test_bootstrap_retry_inode_change(tmp_path: Path) -> None:
    import base64
    import hashlib
    import os

    directory = tmp_path / "trust"
    directory.mkdir()
    revoked = directory / "model-revoked-signers"
    revoked.write_text("")
    data = b"roster"
    script = approve._bootstrap_script(
        directory, base64.b64encode(data).decode(), hashlib.sha256(data).hexdigest(), os.getuid(), tmp_path
    )
    script = script.replace("PATH=/usr/sbin:/usr/bin:/sbin:/bin", f"PATH={tmp_path}:/usr/sbin:/usr/bin:/sbin:/bin")
    helper = tmp_path / "getfacl"
    helper.write_text('#!/bin/sh\nprintf "user::rwx\\ngroup::r-x\\nother::r-x\\n"\n')
    helper.chmod(0o755)
    marker = "# All trust writers must take the lock; shell cannot exclude a root writer that ignores it."
    assert marker in script
    script = script.replace(marker, 'mv "$revoked" "$dir/saved"; : > "$revoked"\n' + marker)
    result = subprocess.Popen(["/bin/sh", "-s"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    _, stderr = result.communicate(script.encode(), timeout=20)
    assert result.returncode != 0 and b"changed" in stderr
    assert (directory / "saved").exists() and revoked.exists()
    assert not (directory / "model-allowed-signers").exists()
