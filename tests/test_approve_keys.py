# SPDX-License-Identifier: Apache-2.0
"""Read-only model key listing."""

import base64
import io
from pathlib import Path

import pytest

from safo import cli, gemini, geminisign, hooks


def _key(byte: int) -> tuple[str, str]:
    def field(data: bytes) -> bytes:
        return len(data).to_bytes(4, "big") + data

    blob = field(b"ssh-ed25519") + field(bytes([byte]) * 32)
    return base64.b64encode(blob).decode(), geminisign.fingerprint_of(blob)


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
    signers.write_text(f'one namespaces="test" {key.key_type} {encoded}\n')
    revoked.write_text("")
    handle = tmp_path / "handle"
    handle.write_text("handle")
    Path(str(handle) + ".pub").write_text(f"{key.key_type} {encoded}\n")
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", signers)
    monkeypatch.setattr(hooks, "MODEL_REVOKED", revoked)
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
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
    assert "#!/bin/sh" in out.getvalue()
    assert set(tmp_path.rglob("*")) == before
