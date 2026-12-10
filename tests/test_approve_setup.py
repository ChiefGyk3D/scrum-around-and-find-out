# SPDX-License-Identifier: Apache-2.0
"""Interactive approval setup delegates to existing commands."""

import argparse
import datetime as dt
import io
from pathlib import Path

import pytest

from safo import hooks
from safo.context import LocalContext
from safo.errors import ConfigError
from safo.modes import approve

pytestmark = pytest.mark.usefixtures("no_fd_leak")


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


def record(calls: list[str], value: str, result: int) -> int:
    calls.append(value)
    return result


def test_setup_fresh_key_and_warning(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    output = Terminal()
    ctx = LocalContext(output, {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC), stdin=Terminal("\nno\nyes\nno\n"))
    calls: list[str] = []
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    states = iter([(None, 0), (None, 1)])
    monkeypatch.setattr(approve, "_setup_state", lambda ctx, args: next(states))
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", tmp_path / "roster")
    monkeypatch.setattr(approve, "_doctor", lambda ctx, args: record(calls, "doctor", 0))
    monkeypatch.setattr(approve, "_method", lambda ctx, args: record(calls, "method:" + args.key_command, 0))
    monkeypatch.setattr(
        approve, "_setup_add", lambda ctx, args, bootstrap: record(calls, "bootstrap" if bootstrap else "add", 0)
    )
    assert approve._setup(ctx, argparse.Namespace()) == 0
    assert calls == ["doctor", "bootstrap", "method:key", "add", "doctor"]
    assert "ONE key" in output.getvalue() and "DIFFERENT physical device" in output.getvalue()
    assert "stored apart" in output.getvalue()
    assert "secret-value-123" not in output.getvalue()


def test_setup_token_and_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    output = Terminal()
    ctx = LocalContext(output, {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC), stdin=Terminal("token\n"))
    calls: list[str] = []
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(approve, "_setup_state", lambda ctx, args: (None, 0))
    monkeypatch.setattr(approve, "_doctor", lambda ctx, args: record(calls, "doctor", 0))
    monkeypatch.setattr(approve, "_method", lambda ctx, args: record(calls, "method:" + args.key_command, 7))
    assert approve._setup(ctx, argparse.Namespace()) == 7
    assert calls == ["doctor", "method:token"]
    ctx.stdin = Terminal("token\n")
    monkeypatch.setattr(approve, "_method", lambda ctx, args: 0)
    assert approve._setup(ctx, argparse.Namespace()) == 0
    assert "proves nothing about who typed it" in output.getvalue()
    assert "safo approve setup" in output.getvalue()


def test_setup_decline_spare(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    output = Terminal()
    ctx = LocalContext(output, {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC), stdin=Terminal("\nno\nno\n"))
    calls: list[str] = []
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    states = iter([(None, 0), (None, 1)])
    monkeypatch.setattr(approve, "_setup_state", lambda ctx, args: next(states))
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", tmp_path / "roster")
    monkeypatch.setattr(approve, "_doctor", lambda ctx, args: record(calls, "doctor", 0))
    monkeypatch.setattr(approve, "_method", lambda ctx, args: record(calls, "method", 0))
    monkeypatch.setattr(approve, "_setup_add", lambda ctx, args, bootstrap: record(calls, "bootstrap", 0))
    assert approve._setup(ctx, argparse.Namespace()) == 0
    assert calls == ["doctor", "bootstrap", "method", "doctor"]
    assert "ONE key" in output.getvalue() and "stored apart" in output.getvalue()


def test_setup_nonterminal_is_read_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import hashlib

    config = tmp_path / "config"
    config.write_text("unchanged")
    before = (set(tmp_path.rglob("*")), hashlib.sha256(config.read_bytes()).digest())
    out = io.StringIO()
    ctx = LocalContext(out, {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC), stdin=io.StringIO())
    monkeypatch.setattr(approve, "_doctor", lambda *args: pytest.fail("doctor called"))
    monkeypatch.setattr(approve, "_method", lambda *args: pytest.fail("method called"))
    monkeypatch.setattr(approve, "_setup_add", lambda *args: pytest.fail("add called"))
    assert approve._setup(ctx, argparse.Namespace()) == 0
    commands = [
        "safo approve keys add --bootstrap",
        "safo approve method key",
        "safo approve keys add",
        "safo approve doctor",
    ]
    assert [line for line in out.getvalue().splitlines() if line.startswith("safo approve ")] == commands
    assert "a program running as you can still weaken the method by editing the configuration" in out.getvalue()
    assert "safo approve policy --floor key" in out.getvalue()
    assert (set(tmp_path.rglob("*")), hashlib.sha256(config.read_bytes()).digest()) == before


@pytest.mark.parametrize("count", [1, 2])
def test_setup_rerun_only_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, count: int) -> None:
    out = Terminal()
    ctx = LocalContext(out, {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC), stdin=Terminal("no\nno\n"))
    roster = tmp_path / "roster"
    roster.write_text("existing")
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", roster)
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(approve, "_setup_state", lambda ctx, args: ("key", count))
    calls: list[str] = []
    monkeypatch.setattr(approve, "_doctor", lambda *args: record(calls, "doctor", 0))
    monkeypatch.setattr(approve, "_method", lambda *args: pytest.fail("method called"))
    monkeypatch.setattr(approve, "_setup_add", lambda *args: pytest.fail("add called"))
    assert approve._setup(ctx, argparse.Namespace()) == 0
    assert ("Enroll another key now?" in out.getvalue()) == (count == 1)
    assert calls == ["doctor", "doctor"]


def test_setup_reports_absent_floor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out = Terminal()
    ctx = LocalContext(out, {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC), stdin=Terminal("token\n"))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(approve, "_setup_state", lambda *args: (None, 0))
    monkeypatch.setattr(approve, "_doctor", lambda *args: 0)
    monkeypatch.setattr(approve, "_method", lambda *args: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    assert approve._setup(ctx, argparse.Namespace()) == 0
    assert "proves nothing about who typed it" in out.getvalue()


def test_setup_refuses_unusable_enrollment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = tmp_path / "config"
    config.write_bytes(b"hooks: {}\n")
    out = Terminal()
    ctx = LocalContext(out, {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC), stdin=Terminal("\n"))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", tmp_path / "roster")
    monkeypatch.setattr(approve, "_setup_state", lambda *args: (None, 0))
    monkeypatch.setattr(approve, "_doctor", lambda *args: 0)
    monkeypatch.setattr(approve, "_setup_add", lambda *args: 0)
    monkeypatch.setattr(approve, "_method", lambda *args: pytest.fail("method written without usable key"))
    with pytest.raises(ConfigError, match="no usable key"):
        approve._setup(ctx, argparse.Namespace())
    assert config.read_bytes() == b"hooks: {}\n"


@pytest.mark.parametrize("failure", ["declined", "keygen", "sudo", "bootstrap"])
def test_setup_enrollment_failure_preserves_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    config = tmp_path / "config"
    original = b"hooks: {}\n# preserved\n"
    config.write_bytes(original)
    ctx = LocalContext(Terminal(), {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC), stdin=Terminal("\n"))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", tmp_path / "roster")
    monkeypatch.setattr(approve, "_setup_state", lambda *args: (None, 0))
    monkeypatch.setattr(approve, "_doctor", lambda *args: 0)
    monkeypatch.setattr(approve, "_method", lambda *args: pytest.fail("method written after " + failure))

    def fail_add(ctx: LocalContext, args: argparse.Namespace, bootstrap: bool) -> int:
        assert bootstrap
        raise ConfigError(failure)

    monkeypatch.setattr(approve, "_setup_add", fail_add)
    with pytest.raises(ConfigError, match=failure):
        approve._setup(ctx, argparse.Namespace())
    assert config.read_bytes() == original


@pytest.mark.parametrize(
    "layout",
    [
        "missing",
        "mismatch",
        "matching",
        "configured",
        "both",
        "symlink",
        "unreadable",
        "owner",
        "config_file",
        "agent_pub",
    ],
)
def test_setup_existing_roster_without_local_handle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, layout: str
) -> None:
    import base64
    import os

    from safo import agentsfile, geminisign

    tmp_path.chmod(0o700)
    kind = "sk-ssh-ed25519@openssh.com"

    def field(value: bytes) -> bytes:
        return len(value).to_bytes(4, "big") + value

    blob = field(kind.encode()) + field(b"x" * 32) + field(b"ssh:test")
    encoded = base64.b64encode(blob).decode()
    roster = tmp_path / "roster"
    roster.write_text(
        f'# safo: key1 require-pin\nkey1 namespaces="{geminisign.MODEL_APPROVAL_NAMESPACE}" {kind} {encoded}\n'
    )
    revoked = tmp_path / "revoked"
    revoked.write_text("")
    config = tmp_path / "agents.yaml"
    original = b"version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: token\n"
    config.write_bytes(original)
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", roster)
    monkeypatch.setattr(hooks, "MODEL_REVOKED", revoked)
    monkeypatch.setattr(approve, "TRUST_OWNER_UID", os.getuid())
    monkeypatch.setattr(approve, "TRUST_WALK_ROOT", tmp_path)
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)

    def fail_add(ctx: LocalContext, args: argparse.Namespace, bootstrap: bool) -> int:
        assert not bootstrap
        assert config.read_bytes() == original
        return 7

    monkeypatch.setattr(approve, "_setup_add", fail_add)
    env = {"HOME": str(tmp_path)}
    if layout != "missing":
        ssh = tmp_path / ".ssh"
        ssh.mkdir(mode=0o700)
        handle = ssh / "safo-model-approval.pub"
        if layout in ("configured", "config_file", "agent_pub"):
            handle = tmp_path / "chosen.pub"
            if layout == "config_file":
                original = original.replace(
                    b"  approval_method: token\n",
                    f"  approval_method: token\n  approval_key_file: {tmp_path / 'chosen'}\n".encode(),
                )
                config.write_bytes(original)
            else:
                env["SAFO_APPROVAL_KEY"] = str(handle if layout == "agent_pub" else tmp_path / "chosen")
        handle.write_text(f"{kind} {base64.b64encode(b'wrong').decode() if layout == 'mismatch' else encoded}\n")
        if layout in ("both", "mismatch", "symlink", "unreadable", "owner"):
            private = handle.with_suffix("")
            if layout == "symlink":
                target = tmp_path / "target"
                target.write_text("handle")
                private.symlink_to(target)
            else:
                private.write_text("handle")
            if layout == "unreadable":
                private.chmod(0o200)
            if layout == "owner":
                monkeypatch.setattr(os, "getuid", lambda: os.stat(private).st_uid + 1)
    output = Terminal()
    ctx = LocalContext(output, env, dt.datetime.now(dt.UTC), stdin=Terminal("key\nno\n"))
    args = argparse.Namespace(agents=str(config), agents_local=str(tmp_path / "local"))
    expected = int(layout in ("both", "agent_pub"))
    assert approve._setup_state(ctx, args)[1] == expected
    doctor_output = Terminal()
    doctor_ctx = LocalContext(doctor_output, env, dt.datetime.now(dt.UTC))
    approve._doctor(doctor_ctx, args)
    assert ("only one usable key" in doctor_output.getvalue()) == bool(expected)
    if layout == "matching":
        assert "public key found but the private handle file is missing" in doctor_output.getvalue()
    if not expected:
        assert approve._setup(ctx, args) == 7
        assert config.read_bytes() == original
        assert "Next step: safo approve keys add" in output.getvalue()
    else:
        approve._setup(ctx, args)
        assert b"approval_method: key" in config.read_bytes()


@pytest.mark.parametrize("options", [["--file", "/tmp/example"], ["--allow-unlocked-replace"]])
def test_setup_rejects_method_options(tmp_path: Path, options: list[str]) -> None:
    from safo import cli

    out, err = io.StringIO(), io.StringIO()
    assert cli.main(["approve", "setup", *options], env={"HOME": str(tmp_path)}, out=out, err=err) == 2
    assert "without options" in err.getvalue()


@pytest.mark.parametrize("answer", ["yes", "no"])
def test_setup_floor_offer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, answer: str) -> None:
    out = Terminal()
    ctx = LocalContext(out, {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC), stdin=Terminal(answer + "\n"))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(approve, "_setup_state", lambda *args: ("key", 2))
    monkeypatch.setattr(approve, "_doctor", lambda *args: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    calls: list[str] = []
    monkeypatch.setattr(approve, "run", lambda ctx, args: record(calls, f"{args.challenge}:{args.floor}", 0))
    assert approve._setup(ctx, argparse.Namespace()) == 0
    assert calls == (["policy:key"] if answer == "yes" else [])
    if answer == "no":
        assert "a program running as you can still weaken the method by editing the configuration" in out.getvalue()
        assert "safo approve policy --floor key" in out.getvalue()


def test_setup_floor_already_set(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out = Terminal()
    ctx = LocalContext(out, {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC), stdin=Terminal())
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(approve, "_setup_state", lambda *args: ("key", 2))
    monkeypatch.setattr(approve, "_doctor", lambda *args: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("key", frozenset()))
    monkeypatch.setattr(approve, "run", lambda *args: pytest.fail("policy called"))
    assert approve._setup(ctx, argparse.Namespace()) == 0
    assert "Apply the key policy floor" not in out.getvalue()


def test_setup_warning_precedes_floor_offer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out = Terminal()
    ctx = LocalContext(out, {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC), stdin=Terminal("no\nno\n"))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(approve, "_setup_state", lambda *args: ("key", 1))
    monkeypatch.setattr(approve, "_doctor", lambda *args: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    assert approve._setup(ctx, argparse.Namespace()) == 0
    assert out.getvalue().index("With ONE key") < out.getvalue().index("Apply the key policy floor")
