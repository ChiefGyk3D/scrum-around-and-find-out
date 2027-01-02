# SPDX-License-Identifier: Apache-2.0
"""Removal requires revocation and restores failed roster writes."""

import io
import stat
import subprocess
from pathlib import Path

import pytest

from safo import cli, geminisign, hooks
from safo.modes import approve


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


@pytest.fixture
def setup_roster(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[geminisign.Enrolled, Path, bytes]:
    import base64

    def field(value: bytes) -> bytes:
        return len(value).to_bytes(4, "big") + value

    blob = field(b"sk-ssh-ed25519@openssh.com") + field(b"x" * 32) + field(b"ssh:test")
    encoded = base64.b64encode(blob).decode()
    key = geminisign.Enrolled("one", "sk-ssh-ed25519@openssh.com", blob, encoded, geminisign.fingerprint_of(blob))
    roster = tmp_path / "roster"
    original = (
        f'# comment\n# safo: one require-pin\none namespaces="{geminisign.MODEL_APPROVAL_NAMESPACE}" '
        f"{key.key_type} {encoded}\n# other untouched\n"
    ).encode()
    roster.write_bytes(original)
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", roster)
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    monkeypatch.setattr(
        geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((key,), frozenset({key.fingerprint}), True)
    )
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("unexpected subprocess"))
    return key, roster, original


def test_remove_script_restores_and_preserves_other_lines(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, setup_roster: tuple[geminisign.Enrolled, Path, bytes]
) -> None:
    _, roster, original = setup_roster
    roster.chmod(0o644)
    monkeypatch.setattr(approve, "_guard_lockout", lambda *args: None)
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)

    class Terminal(io.StringIO):
        def isatty(self) -> bool:
            return True

    scripts: list[str] = []
    fail = True

    def run(argv: list[str], *, input: str, text: bool, check: bool) -> subprocess.CompletedProcess[str]:
        import re

        assert argv == ["sudo", "--", "/bin/sh", "-s", "--"] and text and not check
        scripts.append(input)
        script = input
        if fail:
            script = re.sub(
                r"( = )[0-9a-f]{64}( ] \|\| \{ echo 'read-back failed')", r"\g<1>" + "0" * 64 + r"\g<2>", script
            )
            assert script != input
        process = subprocess.Popen(["/bin/sh", "-s", "--"], stdin=subprocess.PIPE)
        process.communicate(script.replace('chown root:root "$temp"', ":").encode(), timeout=20)
        return subprocess.CompletedProcess(argv, process.returncode)

    monkeypatch.setattr(subprocess, "run", run)
    for fail in (True, False):
        out, err = Terminal(), io.StringIO()
        code = cli.main(
            ["approve", "keys", "remove", "one"], env={"HOME": str(tmp_path)}, stdin=Terminal("yes\n"), out=out, err=err
        )
        assert (code != 0) == fail, err.getvalue()
        assert "Action: remove key" in out.getvalue()
        assert f"Target: {roster}" in out.getvalue()
        assert "Pass --print-script to inspect the full sudo update script before applying." in out.getvalue()
        assert "base64 -d" not in out.getvalue()
        assert "#!/bin/sh" not in out.getvalue()
        assert stat.S_IMODE(roster.stat().st_mode) == 0o644
        if fail:
            assert roster.read_bytes() == original
        else:
            assert roster.read_bytes() == b"# comment\n# other untouched\n"


def test_remove_requires_revoked_and_known(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, setup_roster: tuple[geminisign.Enrolled, Path, bytes]
) -> None:
    key, _, _ = setup_roster
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((key,), frozenset(), True))
    for label, message in (("one", "revoke first"), ("missing", "key not found")):
        err = io.StringIO()
        assert cli.main(["approve", "keys", "remove", label], env={"HOME": str(tmp_path)}, err=err) != 0
        assert message in err.getvalue()


def test_remove_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, setup_roster: tuple[geminisign.Enrolled, Path, bytes]
) -> None:
    assert (
        cli.main(["approve", "keys", "remove", "--check", "one"], env={"HOME": str(tmp_path)}, err=io.StringIO()) != 0
    )
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((), frozenset(), True))
    assert (
        cli.main(
            ["approve", "keys", "remove", "--check", "one"],
            env={"HOME": str(tmp_path)},
            out=io.StringIO(),
            err=io.StringIO(),
        )
        == 0
    )


def test_atomic_script_precondition_and_kill(tmp_path: Path) -> None:
    import base64
    import hashlib
    import shutil

    if not shutil.which("flock"):
        pytest.skip("flock is unavailable")
    target = tmp_path / "roster"
    original = b"original\n"
    target.write_bytes(original)
    before = hashlib.sha256(original).hexdigest()
    scripts = []
    for updated in (b"first\n", b"second\n"):
        scripts.append(
            approve._trust_update_script(
                target,
                before,
                base64.b64encode(updated).decode(),
                hashlib.sha256(updated).hexdigest(),
                tmp_path / "backups",
                tmp_path / ".lock",
            )
        )
    assert '> "$roster"' not in scripts[0] and '>> "$roster"' not in scripts[0]
    scripts = [script.replace('chown root:root "$temp"', ":") for script in scripts]
    killed = scripts[0].replace('mv -f -- "$temp" "$roster"', "kill -KILL $$")
    assert killed != scripts[0]
    process = subprocess.Popen(["/bin/sh", "-s"], stdin=subprocess.PIPE)
    process.communicate(killed.encode(), timeout=15)
    assert process.returncode != 0 and target.read_bytes() == original
    processes = [subprocess.Popen(["/bin/sh", "-s"], stdin=subprocess.PIPE) for _ in scripts]
    for process, script in zip(processes, scripts, strict=True):
        assert process.stdin is not None
        process.stdin.write(script.encode())
        process.stdin.close()
    for process in processes:
        process.wait(timeout=15)
    assert sorted(process.returncode for process in processes) == [0, 1]
    assert target.read_bytes() == (b"first\n" if processes[0].returncode == 0 else b"second\n")


@pytest.mark.parametrize("label", ["one", "two"])
def test_remove_real_roster_reload(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, label: str) -> None:
    import base64

    def field(value: bytes) -> bytes:
        return len(value).to_bytes(4, "big") + value

    kind = "sk-ssh-ed25519@openssh.com"

    def entry(name: str, byte: bytes) -> str:
        blob = field(kind.encode()) + field(byte * 32) + field(b"ssh:test")
        return (
            f'# safo: {name} require-pin   \n{name} namespaces="{geminisign.MODEL_APPROVAL_NAMESPACE}" '
            f"{kind} {base64.b64encode(blob).decode()} enrolled 2026-12-08\n"
        )

    signers, revoked = tmp_path / "signers", tmp_path / "revoked"
    signers.write_text(entry("one", b"x") + entry("two", b"y"))
    keys = geminisign.parse_signers(signers.read_text(), enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE)
    key = next(k for k in keys if k.label == label)
    revoked.write_text(f"{kind} {key.b64}\n")
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", signers)
    monkeypatch.setattr(hooks, "MODEL_REVOKED", revoked)
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)

    class Terminal(io.StringIO):
        def isatty(self) -> bool:
            return True

    def run(argv: list[str], *, input: str, text: bool, check: bool) -> subprocess.CompletedProcess[str]:
        process = subprocess.Popen(["/bin/sh", "-s"], stdin=subprocess.PIPE)
        process.communicate(input.replace('chown root:root "$temp"', ":").encode(), timeout=20)
        return subprocess.CompletedProcess(argv, process.returncode)

    monkeypatch.setattr(subprocess, "run", run)
    err = io.StringIO()
    assert (
        cli.main(
            ["approve", "keys", "remove", label],
            env={"HOME": str(tmp_path)},
            stdin=Terminal("yes\n"),
            out=Terminal(),
            err=err,
        )
        == 0
    ), err.getvalue()
    result = geminisign.load_roster(
        geminisign.Trust(signers, revoked, uid=__import__("os").getuid()),
        enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE,
    )
    assert {k.label for k in result.keys} == ({"one", "two"} - {label})
    assert f"# safo: {label} require-pin" not in signers.read_text()


@pytest.mark.parametrize("separator", ["\n", "# unrelated\n", "# far\n\n# further\n"])
def test_remove_scattered_and_duplicate_directives_real_reload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, separator: str
) -> None:
    import base64

    def field(value: bytes) -> bytes:
        return len(value).to_bytes(4, "big") + value

    kind = "sk-ssh-ed25519@openssh.com"

    def entry(label: str, byte: bytes) -> str:
        blob = field(kind.encode()) + field(byte * 32) + field(b"ssh:test")
        return f'{label} namespaces="{geminisign.MODEL_APPROVAL_NAMESPACE}" {kind} {base64.b64encode(blob).decode()}\n'

    signers, revoked = tmp_path / "signers", tmp_path / "revoked"
    original = (
        " #  safo: one require-pin  \n"
        + separator
        + "# safo: one require-pin\n"
        + separator
        + "# safo: one-more require-pin\n"
        + entry("one-more", b"y")
        + entry("one", b"x")
    )
    signers.write_text(original)
    keys = geminisign.parse_signers(original, enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE)
    revoked.write_text(f"{kind} {next(k.b64 for k in keys if k.label == 'one')}\n")
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", signers)
    monkeypatch.setattr(hooks, "MODEL_REVOKED", revoked)
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    out, err = io.StringIO(), io.StringIO()
    assert (
        cli.main(["approve", "keys", "remove", "one", "--print-script"], env={"HOME": str(tmp_path)}, out=out, err=err)
        == 0
    ), err.getvalue()
    import re

    encoded = re.search(r"printf %s ([A-Za-z0-9+/=]+) \| base64 -d", out.getvalue())
    assert encoded
    updated = base64.b64decode(encoded.group(1)).decode()
    assert updated == separator + separator + "# safo: one-more require-pin\n" + entry("one-more", b"y")
    signers.write_text(updated)
    roster = geminisign.load_roster(
        geminisign.Trust(signers, revoked, uid=__import__("os").getuid()),
        enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE,
    )
    assert [k.label for k in roster.keys] == ["one-more"]
