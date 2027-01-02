# SPDX-License-Identifier: Apache-2.0
"""Revocation scripts are reviewed and restore failed writes."""

import argparse
import io
import stat
import subprocess
from pathlib import Path

import pytest

from safo import cli, geminisign, hooks
from safo.context import LocalContext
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
def setup_keys(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[geminisign.Enrolled, Path]:
    import base64

    def field(value: bytes) -> bytes:
        return len(value).to_bytes(4, "big") + value

    blob = field(b"sk-ssh-ed25519@openssh.com") + field(b"x" * 32) + field(b"ssh:test")
    encoded = base64.b64encode(blob).decode()
    key = geminisign.Enrolled("one", "sk-ssh-ed25519@openssh.com", blob, encoded, geminisign.fingerprint_of(blob))
    revoked = tmp_path / "revoked"
    revoked.write_text("# existing\n")
    monkeypatch.setattr(hooks, "MODEL_REVOKED", revoked)
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("unexpected subprocess"))
    return key, revoked


def test_revoke_script_and_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, setup_keys: tuple[geminisign.Enrolled, Path]
) -> None:
    key, revoked = setup_keys
    revoked.chmod(0o644)
    monkeypatch.setattr(
        geminisign,
        "load_roster",
        lambda *a, **kw: geminisign.Roster(
            (
                key,
                geminisign.Enrolled(
                    "two",
                    key.key_type,
                    b"other",
                    "b3RoZXI=",
                    "SHA256:other",
                    require_pin=True,
                    options='namespaces="safo-model-approval-v1"',
                ),
            ),
            frozenset(),
            True,
        ),
    )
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
            ["approve", "keys", "revoke", "one"], env={"HOME": str(tmp_path)}, stdin=Terminal("yes\n"), out=out, err=err
        )
        assert (code != 0) == fail, err.getvalue()
        assert "Action: revoke key" in out.getvalue()
        assert f"Target: {revoked}" in out.getvalue()
        assert "Pass --print-script to inspect the full sudo update script before applying." in out.getvalue()
        assert "base64 -d" not in out.getvalue()
        assert "#!/bin/sh" not in out.getvalue()
        assert stat.S_IMODE(revoked.stat().st_mode) == 0o644
        if fail:
            assert revoked.read_bytes() == b"# existing\n"
        else:
            assert revoked.read_bytes() == f"# existing\n{key.key_type} {key.b64}\n".encode()
            assert key.blob in geminisign.parse_revoked(revoked.read_text())[0]


@pytest.mark.parametrize("label,revoked", [("missing", False), ("one", True)])
def test_revoke_refuses_inactive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    setup_keys: tuple[geminisign.Enrolled, Path],
    label: str,
    revoked: bool,
) -> None:
    key, _ = setup_keys
    monkeypatch.setattr(
        geminisign,
        "load_roster",
        lambda *a, revoked=revoked, **kw: geminisign.Roster(
            (key,), frozenset({key.fingerprint}) if revoked else frozenset(), True
        ),
    )
    err = io.StringIO()
    assert cli.main(["approve", "keys", "revoke", label], env={"HOME": str(tmp_path)}, err=err) != 0
    assert "active key not found" in err.getvalue()


def test_check_and_future_lockout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, setup_keys: tuple[geminisign.Enrolled, Path]
) -> None:
    key, _ = setup_keys
    assert approve.lockout_blocks(geminisign.Roster((key,), frozenset(), True), key)
    for revoked in (False, True):
        monkeypatch.setattr(
            geminisign,
            "load_roster",
            lambda *a, revoked=revoked, **kw: geminisign.Roster(
                (key,), frozenset({key.fingerprint}) if revoked else frozenset(), True
            ),
        )
        out = io.StringIO()
        code = cli.main(
            ["approve", "keys", "revoke", "--check", "one"], env={"HOME": str(tmp_path)}, out=out, err=io.StringIO()
        )
        assert (code == 0) == revoked
        if revoked:
            assert "revoked" in out.getvalue()


def test_last_key_lockout_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, setup_keys: tuple[geminisign.Enrolled, Path]
) -> None:
    key, _ = setup_keys
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((key,), frozenset(), True))
    err = io.StringIO()
    assert cli.main(["approve", "keys", "revoke", "one"], env={"HOME": str(tmp_path)}, err=err) != 0
    assert "no key can approve" in err.getvalue()


@pytest.mark.parametrize(
    "command,revoked,other,method,flag,answer,terminal,allowed",
    [
        ("revoke", False, False, "token", False, "", False, True),
        ("revoke", False, False, "key", True, "wrong", True, False),
        ("revoke", False, False, "key", True, "lock out all keys", True, True),
        ("revoke", False, False, "key", True, "lock out all keys", False, False),
        ("revoke", False, True, "key", False, "", False, True),
        ("remove", True, False, "key", False, "", False, False),
        ("remove", True, True, "key", False, "", False, True),
        ("remove", True, False, "token", False, "", False, True),
    ],
)
def test_lockout_policy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    setup_keys: tuple[geminisign.Enrolled, Path],
    command: str,
    revoked: bool,
    other: bool,
    method: str,
    flag: bool,
    answer: str,
    terminal: bool,
    allowed: bool,
) -> None:
    from types import SimpleNamespace

    key, _ = setup_keys
    second = geminisign.Enrolled(
        "two",
        key.key_type,
        b"other",
        "b3RoZXI=",
        "SHA256:other",
        require_pin=True,
        options='namespaces="safo-model-approval-v1"',
    )
    roster = geminisign.Roster(
        (key, second) if other else (key,), frozenset({key.fingerprint}) if revoked else frozenset(), True
    )
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: roster)
    config = tmp_path / "config"
    config.touch()
    monkeypatch.setattr(approve, "agents_path", lambda *a: config)
    monkeypatch.setattr(
        approve, "load_agents_for", lambda *a: SimpleNamespace(hooks=SimpleNamespace(approval_method=method))
    )
    monkeypatch.setattr(approve, "_revoke_key", lambda *a: 0)
    monkeypatch.setattr(approve, "_remove_key", lambda *a: 0)

    class Stream(io.StringIO):
        def isatty(self) -> bool:
            return terminal

    args = ["approve", "keys", command, "one"] + (["--i-understand-lockout"] if flag else [])
    code = cli.main(args, env={"HOME": str(tmp_path)}, stdin=Stream(answer + "\n"), out=Stream(), err=io.StringIO())
    assert (code == 0) == allowed


def test_print_script_never_creates_a_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, setup_keys: tuple[geminisign.Enrolled, Path]
) -> None:
    key, revoked = setup_keys
    other = geminisign.Enrolled(
        "two",
        key.key_type,
        b"other",
        "b3RoZXI=",
        "SHA256:other",
        require_pin=True,
        options='namespaces="safo-model-approval-v1"',
    )
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((key, other), frozenset(), True))
    before = set(tmp_path.rglob("*"))
    out = io.StringIO()
    assert (
        cli.main(
            ["approve", "keys", "revoke", "one", "--print-script"],
            env={"HOME": str(tmp_path)},
            out=out,
            err=io.StringIO(),
        )
        == 0
    )
    import base64

    assert base64.b64encode(revoked.read_bytes() + f"{key.key_type} {key.b64}\n".encode()).decode() in out.getvalue()
    assert set(tmp_path.rglob("*")) == before


@pytest.mark.parametrize(
    "answer,terminal,success",
    [("yes\n", True, True), ("no\n", True, False), ("\n", True, False), ("yes\n", False, False)],
)
def test_revoke_pipe_confirmation_and_readback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    setup_keys: tuple[geminisign.Enrolled, Path],
    answer: str,
    terminal: bool,
    success: bool,
) -> None:
    key, revoked = setup_keys
    other = geminisign.Enrolled(
        "two",
        key.key_type,
        b"other",
        "b3RoZXI=",
        "SHA256:other",
        require_pin=True,
        options='namespaces="safo-model-approval-v1"',
    )
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((key, other), frozenset(), True))
    monkeypatch.setattr(approve, "_terminal_available", lambda: terminal)
    calls: list[str] = []

    def run(argv: list[str], *, input: str, text: bool, check: bool) -> subprocess.CompletedProcess[str]:
        assert argv == ["sudo", "--", "/bin/sh", "-s", "--"] and text and not check
        calls.append(input)
        revoked.write_text(f"# existing\n{key.key_type} {key.b64}\n")
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(subprocess, "run", run)

    class Terminal(io.StringIO):
        def isatty(self) -> bool:
            return terminal

    out = Terminal()
    before = set(tmp_path.rglob("*"))
    code = cli.main(
        ["approve", "keys", "revoke", "one"],
        env={"HOME": str(tmp_path)},
        stdin=Terminal(answer),
        out=out,
        err=io.StringIO(),
    )
    assert (code == 0) == success
    assert bool(calls) == success
    if calls:
        assert "Action: revoke key" in out.getvalue()
        assert f"Target: {revoked}" in out.getvalue()
        assert "Pass --print-script to inspect the full sudo update script before applying." in out.getvalue()
        assert "base64 -d" not in out.getvalue()
        assert "#!/bin/sh" not in out.getvalue()
    assert set(tmp_path.rglob("*")) == before


@pytest.mark.parametrize("case", ["expired", "future", "software", "pin", "namespace", "valid"])
def test_lockout_counts_only_current_approval_keys(case: str, monkeypatch: pytest.MonkeyPatch) -> None:
    import datetime as dt
    from dataclasses import replace

    now = dt.datetime(2026, 12, 8, tzinfo=dt.UTC)
    monkeypatch.setattr(approve, "_clock", lambda: now)
    key = geminisign.Enrolled("one", "sk-ssh-ed25519@openssh.com", b"one", "", "one")
    second = geminisign.Enrolled(
        "two",
        key.key_type,
        b"two",
        "",
        "two",
        require_pin=True,
        options='namespaces="safo-model-approval-v1"',
    )
    changes: dict[str, dict[str, object]] = {
        "expired": {"valid_before": now - dt.timedelta(seconds=1)},
        "future": {"valid_after": now + dt.timedelta(seconds=1)},
        "software": {"key_type": "ssh-ed25519"},
        "pin": {"require_pin": False},
        "namespace": {"options": 'namespaces="git"'},
        "valid": {},
    }
    from typing import Any

    updates: dict[str, Any] = changes[case]
    second = replace(second, **updates)
    assert approve.lockout_blocks(geminisign.Roster((key, second), frozenset(), True), key) == (case != "valid")


@pytest.mark.parametrize("command", ["revoke", "remove"])
@pytest.mark.parametrize("override", ["env", "env_local", "cli", "cli_local", "unreadable", "policy"])
def test_lockout_token_requires_authoritative_config_and_policy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    setup_keys: tuple[geminisign.Enrolled, Path],
    override: str,
    command: str,
) -> None:
    from types import SimpleNamespace

    key, _ = setup_keys
    monkeypatch.setattr(
        geminisign,
        "load_roster",
        lambda *a, **kw: geminisign.Roster(
            (key,), frozenset({key.fingerprint}) if command == "remove" else frozenset(), True
        ),
    )
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("key" if override == "policy" else "none", frozenset()))
    monkeypatch.setattr(approve, "_revoke_key", lambda *a: 0)
    monkeypatch.setattr(approve, "_remove_key", lambda *a: 0)
    config = tmp_path / "token"
    config.write_text("hooks:\n  approval_method: token\n")

    def load(ctx: LocalContext, args: argparse.Namespace) -> object:
        if override == "unreadable":
            raise OSError("unreadable")
        method = (
            "token"
            if override == "policy"
            or args.agents
            or args.agents_local
            or ctx.env.get("SAFO_AGENTS")
            or ctx.env.get("SAFO_AGENTS_LOCAL")
            else "key"
        )
        return SimpleNamespace(hooks=SimpleNamespace(approval_method=method))

    monkeypatch.setattr(approve, "load_agents_for", load)
    env = {"HOME": str(tmp_path)}
    args = ["approve", "keys", command, "one"]
    if override == "env_local":
        env["SAFO_AGENTS_LOCAL"] = str(config)
    if override == "cli_local":
        args += ["--agents-local", str(config)]
    if override == "env":
        env["SAFO_AGENTS"] = str(config)
    if override == "cli":
        args += ["--agents", str(config)]
    assert cli.main(args, env=env, out=io.StringIO(), err=io.StringIO()) != 0
