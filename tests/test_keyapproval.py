# SPDX-License-Identifier: Apache-2.0
"""The model approval record accepts only the exact signed representation."""

from pathlib import Path

import pytest

from safo import geminisign, keyapproval
from safo.gemini import RefusedError


def test_record_requires_exact_canonical_ascii() -> None:
    record = {
        "version": 1,
        "purpose": geminisign.MODEL_APPROVAL_NAMESPACE,
        "model": "model-a",
        "brief_digest": "a" * 64,
        "reason_sha256": "b" * 64,
        "created": "2026-12-06T12:00:00Z",
        "expires_at": "2026-12-06T12:15:00Z",
        "nonce": "c" * 32,
    }
    text = geminisign.canonical(record)
    assert keyapproval.parse(text).model == "model-a"
    with pytest.raises(ValueError):
        keyapproval.parse(geminisign.canonical({**record, "session": "session-a"}))
    for bad in (text + " ", text.replace('"version":1', '"version":true'), text.replace("model-a", "modél-a")):
        with pytest.raises(ValueError):
            keyapproval.parse(bad)


def test_store_rejects_world_writable_ancestor_before_creation(tmp_path: Path) -> None:
    parent = tmp_path / "shared"
    parent.mkdir()
    parent.chmod(0o777)
    with pytest.raises(keyapproval.StoreUnavailable):
        keyapproval.Store(parent / "missing" / "state", tmp_path / "signers", tmp_path / "revoked")
    assert not (parent / "missing").exists()


def test_store_rejects_symlinked_ancestor(tmp_path: Path) -> None:
    link = tmp_path / "link"
    link.symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(keyapproval.StoreUnavailable):
        keyapproval.Store(link / "missing" / "state", tmp_path / "signers", tmp_path / "revoked")
    assert not (tmp_path / "missing").exists()


def test_store_rechecks_ancestors_on_access(tmp_path: Path) -> None:
    parent = tmp_path / "parent"
    store = keyapproval.Store(parent / "state", tmp_path / "signers", tmp_path / "revoked")
    assert store.challenge_records() == []
    parent.chmod(0o777)
    with pytest.raises(keyapproval.StoreUnavailable):
        store.challenge_records()


def test_model_approval_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import datetime as dt

    now = dt.datetime(2026, 12, 6, 12, 1, tzinfo=dt.UTC)
    payload = geminisign.canonical(
        {
            "version": 1,
            "purpose": geminisign.MODEL_APPROVAL_NAMESPACE,
            "model": "model-a",
            "brief_digest": "a" * 64,
            "reason_sha256": "b" * 64,
            "created": "2026-12-06T12:00:00Z",
            "expires_at": "2026-12-06T12:15:00Z",
            "nonce": "c" * 32,
        }
    )
    monkeypatch.setattr(
        geminisign, "verify", lambda *args, **kwargs: geminisign.Verified("key", "fp", "sk", True, True, True)
    )
    store = keyapproval.Store(tmp_path, tmp_path / "signers", tmp_path / "revoked")
    ident = store.put(payload, "signature")
    assert store.find_valid("model-b", "a" * 64, now) is None
    assert store.find_valid("model-a", "b" * 64, now) is None
    (tmp_path / keyapproval.USED_LOG).write_text("f" * 32 + "\n")
    (tmp_path / keyapproval.USED_LOG).chmod(0o600)
    approval = store.find_valid("model-a", "a" * 64, now)
    assert approval is not None
    assert approval.id == ident
    assert approval.signer == "key"
    assert store.consume(ident)
    assert not store.consume(ident)
    assert store.find_valid("model-a", "a" * 64, now) is None


def test_store_refuses_untrusted_and_unsafe_entries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import datetime as dt
    import os

    now = dt.datetime(2026, 12, 6, 12, 1, tzinfo=dt.UTC)
    payload = geminisign.canonical(
        {
            "version": 1,
            "purpose": geminisign.MODEL_APPROVAL_NAMESPACE,
            "model": "model-a",
            "brief_digest": "a" * 64,
            "reason_sha256": "b" * 64,
            "created": "2026-12-06T12:00:00Z",
            "expires_at": "2026-12-06T12:15:00Z",
            "nonce": "d" * 32,
        }
    )
    store = keyapproval.Store(tmp_path, tmp_path / "signers", tmp_path / "revoked")
    ident = store.put(payload, "signature")
    monkeypatch.setattr(
        geminisign, "verify", lambda *a, **k: geminisign.Verified("k", "f", "software", False, None, None)
    )
    assert store.find_valid("model-a", "a" * 64, now) is None
    monkeypatch.setattr(geminisign, "verify", lambda *a, **k: geminisign.Verified("k", "f", "sk", True, True, False))
    assert store.find_valid("model-a", "a" * 64, now) is None
    monkeypatch.setattr(geminisign, "verify", lambda *a, **k: geminisign.Verified("k", "f", "sk", True, True, True))
    os.link(tmp_path / ident, tmp_path / "linked")
    assert store.find_valid("model-a", "a" * 64, now) is None


def test_store_expiry_corruption_revocation_and_race(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import datetime as dt
    from concurrent.futures import ThreadPoolExecutor

    now = dt.datetime(2026, 12, 6, 12, 1, tzinfo=dt.UTC)
    payload = geminisign.canonical(
        {
            "version": 1,
            "purpose": geminisign.MODEL_APPROVAL_NAMESPACE,
            "model": "model-a",
            "brief_digest": "a" * 64,
            "reason_sha256": "b" * 64,
            "created": "2026-12-06T12:00:00Z",
            "expires_at": "2026-12-06T12:15:00Z",
            "nonce": "e" * 32,
        }
    )
    store = keyapproval.Store(tmp_path, tmp_path / "signers", tmp_path / "revoked")
    ident = store.put(payload, "signature")
    (tmp_path / ("f" * 32)).write_text("broken")
    (tmp_path / ("a" * 32)).symlink_to(tmp_path / ident)

    def revoked(*args: object, **kwargs: object) -> None:
        raise RefusedError("revoked")

    monkeypatch.setattr(geminisign, "verify", revoked)
    assert store.find_valid("model-a", "a" * 64, now) is None
    monkeypatch.setattr(geminisign, "verify", lambda *a, **k: geminisign.Verified("k", "f", "sk", True, True, True))
    assert store.find_valid("model-a", "a" * 64, now + dt.timedelta(minutes=15)) is None
    approval = store.find_valid("model-a", "a" * 64, now)
    assert approval is not None
    assert approval.id == ident
    with ThreadPoolExecutor(max_workers=2) as executor:
        assert sorted(executor.map(store.consume, [ident, ident])) == [False, True]
    assert (tmp_path / keyapproval.USED_LOG).read_text().splitlines() == [ident]
    with pytest.raises(ValueError):
        store.put(payload, "signature")


def test_approve_terminal_guard_and_signed_record(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import datetime as dt
    import hashlib
    import io

    from safo import cli

    class Terminal(io.StringIO):
        def isatty(self) -> bool:
            return True

    signed: list[tuple[str, bytes, str]] = []

    def sign(key: str, payload: bytes, namespace: str, env: object) -> str:
        signed.append((key, payload, namespace))
        return "stand-in signature"

    monkeypatch.setattr(geminisign, "sign", sign)
    from safo.modes import approve

    monkeypatch.setattr("safo.askpass.askpass_path", lambda: "/trusted/helper")
    monkeypatch.setattr("safo.askpass.choose_backend", lambda *args: "zenity")
    monkeypatch.setattr(approve, "_clock", lambda: dt.datetime(2026, 12, 6, 12, tzinfo=dt.UTC))
    (tmp_path / "key").touch()
    (tmp_path / "key.pub").touch()
    env = {"HOME": str(tmp_path), "SAFO_APPROVAL_KEY": str(tmp_path / "key"), "DISPLAY": ":0"}
    now = dt.datetime(2026, 12, 6, 12, tzinfo=dt.UTC)
    out, err = Terminal(), io.StringIO()
    store = keyapproval.Store(
        tmp_path / ".local/state/safo/model-approvals", tmp_path / "signers", tmp_path / "revoked"
    )
    challenge = store.challenge("model-a", "issue: example\nhello\\nworld\x1b\r", now)
    assert "\\u001b" in challenge.excerpt
    assert cli.main(["approve", "--list"], env=env, out=out, err=err, now=now + dt.timedelta(minutes=2)) == 0
    assert out.getvalue().strip() == f"{challenge.id} model-a {challenge.brief_digest[:16]} 13 min left"
    out.seek(0)
    out.truncate()
    assert cli.main(["approve", challenge.id], env=env, out=out, err=err, stdin=io.StringIO(), now=now) != 0
    assert not signed
    assert cli.main(["approve", challenge.id], env=env, out=out, err=err, stdin=Terminal("y\nbrief\n"), now=now) == 0
    assert "issue: example\n    hello\n    world\\u001b\\r" in out.getvalue()
    assert challenge.issue in out.getvalue()
    record = keyapproval.parse(signed[0][1].decode("ascii"))
    assert record.reason_sha256 == hashlib.sha256(b"brief").hexdigest()
    assert record.brief_digest == challenge.brief_digest
    assert signed[0][2] == geminisign.MODEL_APPROVAL_NAMESPACE
    assert record.nonce in out.getvalue() and "stand-in signature" not in out.getvalue()
    assert (tmp_path / ".local/state/safo/model-approvals" / record.nonce).is_file()
    assert not store.challenges(now + dt.timedelta(minutes=15))


def test_replay_refused_after_marker_deleted_and_record_restored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import datetime as dt

    now = dt.datetime(2026, 12, 6, 12, 1, tzinfo=dt.UTC)
    payload = geminisign.canonical(
        {
            "version": 1,
            "purpose": geminisign.MODEL_APPROVAL_NAMESPACE,
            "model": "model-a",
            "brief_digest": "a" * 64,
            "reason_sha256": "b" * 64,
            "created": "2026-12-06T12:00:00Z",
            "expires_at": "2026-12-06T12:15:00Z",
            "nonce": "c" * 32,
        }
    )
    monkeypatch.setattr(geminisign, "verify", lambda *a, **k: geminisign.Verified("k", "f", "sk", True, True, True))
    store = keyapproval.Store(tmp_path, tmp_path / "signers", tmp_path / "revoked")
    ident = store.put(payload, "signature")
    saved = (tmp_path / ident).read_bytes()
    assert store.consume(ident)
    (tmp_path / "consumed" / ident).unlink()
    (tmp_path / ident).write_bytes(saved)
    (tmp_path / ident).chmod(0o600)
    assert store.find_valid("model-a", "a" * 64, now) is None


def test_used_log_safety_and_rotation(tmp_path: Path) -> None:
    import datetime as dt

    store = keyapproval.Store(tmp_path, tmp_path / "signers", tmp_path / "revoked")
    log = tmp_path / keyapproval.USED_LOG
    now = dt.datetime.now(dt.UTC)
    log.symlink_to(tmp_path / "missing")
    with pytest.raises(keyapproval.StoreUnavailable):
        store.find_valid("model-a", "a" * 64, now)
    log.unlink()
    log.mkdir()
    with pytest.raises(keyapproval.StoreUnavailable):
        store.find_valid("model-a", "a" * 64, now)
    log.rmdir()
    log.write_bytes(b"x" * keyapproval.USED_LOG_CAP)
    log.chmod(0o600)
    with store._directory() as fd:
        store._used_append(fd, "a" * 32)
        assert store._used_read(fd) == frozenset({"a" * 32})
    assert (tmp_path / (keyapproval.USED_LOG + ".1")).stat().st_size == keyapproval.USED_LOG_CAP
    log.chmod(0)
    with pytest.raises(keyapproval.StoreUnavailable):
        store.find_valid("model-a", "a" * 64, now)


def test_used_nonce_lengths(tmp_path: Path) -> None:
    store = keyapproval.Store(tmp_path, tmp_path / "signers", tmp_path / "revoked")
    with store._directory() as fd:
        for bad in ("a" * 31, "a" * 65, "A" * 32, "a" * 32 + "\n"):
            with pytest.raises(ValueError):
                store._used_append(fd, bad)
        nonces = {"a" * 32, "b" * 47, "c" * 64}
        for nonce in sorted(nonces, reverse=True):
            store._used_append(fd, nonce)
            assert nonce in store._used_read(fd)
        assert store._used_read(fd) == nonces


@pytest.mark.parametrize("operation", ["read", "append"])
def test_used_nonce_fifo(tmp_path: Path, operation: str) -> None:
    import errno
    import os
    import signal

    store = keyapproval.Store(tmp_path, tmp_path / "signers", tmp_path / "revoked")
    os.mkfifo(tmp_path / keyapproval.USED_LOG, 0o600)

    def timed_out(*_: object) -> None:
        pytest.fail("blocked opening used-nonces FIFO")

    with store._directory() as fd:
        previous = signal.signal(signal.SIGALRM, timed_out)
        try:
            signal.alarm(2)
            if operation == "read":
                with pytest.raises(keyapproval.StoreUnavailable):
                    store._used_read(fd)
            else:
                with pytest.raises(OSError) as exc:
                    store._used_append(fd, "a" * 32)
                assert exc.value.errno == errno.ENXIO
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, previous)


def test_damaged_nonce_log_fails_closed(tmp_path: Path) -> None:
    store = keyapproval.Store(tmp_path, tmp_path / "signers", tmp_path / "revoked")
    log = tmp_path / keyapproval.USED_LOG
    for data in (b"bad\n", b"a" * 32, b"a" * 65 + b"\n", b"A" * 32 + b"\n"):
        log.write_bytes(data)
        log.chmod(0o600)
        with store._directory() as fd, pytest.raises(keyapproval.StoreUnavailable):
            store._used_read(fd)


def test_nonce_rotation_before_overflow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(keyapproval, "USED_LOG_CAP", 65)
    store = keyapproval.Store(tmp_path, tmp_path / "signers", tmp_path / "revoked")
    with store._directory() as fd:
        store._used_append(fd, "a" * 32)
        store._used_append(fd, "b" * 32)
        assert store._used_read(fd) == frozenset({"b" * 32})


def test_challenge_digest_collisions_preserved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import datetime as dt

    store = keyapproval.Store(tmp_path, tmp_path / "signers", tmp_path / "revoked")
    monkeypatch.setattr(keyapproval, "digest", lambda model, prompt: "a" * 12 + prompt * 52)
    now = dt.datetime.now(dt.UTC)
    first = store.challenge("model-a", "b", now)
    second = store.challenge("model-a", "c", now)
    assert len(first.id) == 16
    assert {item.brief_digest for item in store.challenges(now)} == {first.brief_digest, second.brief_digest}


@pytest.mark.parametrize(
    "gui,no_gui,tty,helper,backend,display", list(__import__("itertools").product((False, True), repeat=6))
)
def test_signing_flag_truth_table(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    gui: bool,
    no_gui: bool,
    tty: bool,
    helper: bool,
    backend: bool,
    display: bool,
) -> None:
    from safo.errors import ConfigError
    from safo.modes import approve

    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr("safo.askpass.askpass_path", lambda: "/trusted/helper" if helper else None)
    monkeypatch.setattr("safo.askpass.choose_backend", lambda *args: "zenity" if backend else "none")
    env = {"HOME": "/home/test", "SECRET": "private", "SSH_ASKPASS": "/evil", "DISPLAY": ":1" if display else ""}
    # Both flags fail; no-gui needs tty; default uses tty first; dialog needs helper, backend and display.
    dialog = gui or (not no_gui and not tty)
    fails = (gui and no_gui) or (no_gui and not tty) or (dialog and not (helper and backend and display))
    if fails:
        with pytest.raises(ConfigError) as error:
            approve._signing_environment(env, "model", "a" * 64, "expiry", gui=gui, no_gui=no_gui, tty=tty)
        assert str(error.value) == (
            approve._FLAGS_ERROR
            if gui and no_gui
            else approve._TERMINAL_ERROR
            if no_gui and not tty
            else approve._HELPER_ERROR
            if not helper
            else approve._BACKEND_ERROR
            if not backend
            else approve._DISPLAY_ERROR
        )
        return
    result = approve._signing_environment(env, "model", "a" * 64, "expiry", gui=gui, no_gui=no_gui, tty=tty)
    expected = {"HOME": "/home/test"}
    if dialog:
        expected.update(
            {
                "SSH_ASKPASS": "/trusted/helper",
                "SSH_ASKPASS_REQUIRE": "force",
                "SAFO_ASKPASS_CONTEXT": "model | aaaaaaaaaaaa expiry",
                "DISPLAY": ":1",
            }
        )
    else:
        expected["SSH_ASKPASS_REQUIRE"] = "never"
    assert result == expected
    fake = tmp_path / "signer"
    fake.write_text("#!/bin/sh\nprintf '%s\n' '-----BEGIN SSH SIGNATURE-----'\n")
    fake.chmod(0o700)
    monkeypatch.setattr(geminisign, "ssh_keygen", lambda: str(fake))
    assert geminisign.sign("/key", b"payload", geminisign.MODEL_APPROVAL_NAMESPACE, result).startswith("-----BEGIN")


@pytest.mark.parametrize(
    "gui,no_gui,tty,helper,backend,display,message",
    [
        (True, False, False, False, True, True, "Dialog helper unavailable; run in a terminal with --no-gui."),
        (
            True,
            False,
            False,
            True,
            False,
            True,
            "Dialog backend unavailable; install zenity or kdialog, or run in a terminal with --no-gui.",
        ),
        (True, False, False, True, True, False, "Graphical display unavailable; run in a terminal with --no-gui."),
        (False, True, False, True, True, True, "Terminal unavailable; run in a terminal with --no-gui."),
        (True, True, True, True, True, True, "Choose --gui or --no-gui; run in a terminal with --no-gui."),
    ],
)
def test_signing_failure_messages_do_not_start_child(
    monkeypatch: pytest.MonkeyPatch,
    gui: bool,
    no_gui: bool,
    tty: bool,
    helper: bool,
    backend: bool,
    display: bool,
    message: str,
) -> None:
    import subprocess

    from safo.errors import ConfigError
    from safo.modes import approve

    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr("safo.askpass.askpass_path", lambda: "/trusted/helper" if helper else None)
    monkeypatch.setattr("safo.askpass.choose_backend", lambda *args: "zenity" if backend else "none")
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: pytest.fail("child started"))
    with pytest.raises(ConfigError, match="^" + __import__("re").escape(message) + "$"):
        env = {"DISPLAY": ":1"} if display else {}
        sign_env = approve._signing_environment(env, "model", "a" * 64, "expiry", gui=gui, no_gui=no_gui, tty=tty)
        geminisign.sign("/key", b"payload", geminisign.MODEL_APPROVAL_NAMESPACE, sign_env)


def test_approve_real_cli_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from safo import cli

    fake = tmp_path / "ssh-keygen"
    fake.write_text("#!/bin/sh\nexit 99\n")
    fake.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(SystemExit) as conflict:
        cli.main(["approve", "--gui", "--no-gui"])
    assert conflict.value.code != 0
    assert "Choose --gui or --no-gui; run in a terminal with --no-gui." in capsys.readouterr().err
    with pytest.raises(SystemExit) as help_exit:
        cli.main(["approve", "--help"])
    assert help_exit.value.code == 0
    help_text = capsys.readouterr().out
    assert "--gui" in help_text and "force the dialog" in help_text
    assert "--no-gui" in help_text and "require terminal prompts" in help_text


@pytest.mark.parametrize("dialog", [False, True])
def test_real_signing_prompt_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, dialog: bool) -> None:
    import os
    import select
    import subprocess
    import time

    pty = pytest.importorskip("pty")
    if not Path("/usr/bin/ssh-keygen").is_file():
        pytest.skip("system signing tool unavailable")
    from safo import askpass
    from safo.modes import approve

    key = tmp_path / "key"
    subprocess.run(  # noqa: S603 - fixed system tool and temporary key
        ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "test-passphrase", "-f", str(key)], check=True
    )
    called = tmp_path / "called"
    helper = tmp_path / "helper"
    helper.write_text(f"#!/bin/sh\nprintf called > '{called}'\nprintf 'test-passphrase\\n'\n")
    helper.chmod(0o700)
    monkeypatch.setattr(askpass, "askpass_path", lambda: str(helper))
    monkeypatch.setattr(askpass, "choose_backend", lambda *args: "zenity")
    env = {"HOME": str(tmp_path), "DISPLAY": ":1", "SSH_ASKPASS": str(helper), "TERM": "xterm"}
    sign_env = approve._signing_environment(env, "model", "a" * 64, "expiry", gui=dialog, no_gui=False, tty=True)
    pid, master = pty.fork()
    if pid == 0:
        try:
            geminisign.sign(str(key), b"payload", geminisign.MODEL_APPROVAL_NAMESPACE, sign_env)
        except Exception:
            os._exit(1)
        os._exit(0)
    output = b""
    deadline = time.monotonic() + 10
    status = None
    try:
        while time.monotonic() < deadline:
            ready, _, _ = select.select([master], [], [], 0.1)
            if ready:
                try:
                    data = os.read(master, 4096)
                except OSError:
                    data = b""
                output += data
                if b"Enter passphrase" in data:
                    os.write(master, b"test-passphrase\n")
            done, value = os.waitpid(pid, os.WNOHANG)
            if done:
                status = value
                break
        if status is None:
            os.kill(pid, 9)
            os.waitpid(pid, 0)
    finally:
        os.close(master)
    assert status == 0, output
    assert called.exists() is dialog
    assert (b"Enter passphrase" in output) is not dialog


def test_approve_missing_key_before_prompt(tmp_path: Path) -> None:
    import datetime as dt
    import io

    from safo import cli

    class Terminal(io.StringIO):
        def isatty(self) -> bool:
            return True

        def readline(self, *args: object, **kwargs: object) -> str:  # type: ignore[override]
            raise AssertionError("prompt called before key validation")

    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    store = keyapproval.Store(
        tmp_path / ".local/state/safo/model-approvals", tmp_path / "signers", tmp_path / "revoked"
    )
    challenge = store.challenge("model-a", "issue: example", now)
    out, err = Terminal(), io.StringIO()
    assert (
        cli.main(["approve", challenge.id], env={"HOME": str(tmp_path)}, out=out, err=err, stdin=Terminal(), now=now)
        != 0
    )
    assert "--key" in err.getvalue() and "SAFO_APPROVAL_KEY" in err.getvalue()
    assert "hooks.approval_key_file" in err.getvalue()
    assert "Approve this dispatch?" not in out.getvalue()


def test_approval_key_sources_and_invalid_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import argparse
    import datetime as dt
    import io
    from dataclasses import replace

    from agentsdata import agents_with
    from safo.context import LocalContext
    from safo.errors import ConfigError
    from safo.modes import approve
    from safo.modes.approve import _signing_key

    keys = [tmp_path / name for name in ("first", "second", "third")]
    for key in keys:
        key.touch()
        Path(str(key) + ".pub").touch()
    config = tmp_path / "agents.yaml"
    config.touch()
    doc = agents_with()
    doc = replace(doc, hooks=replace(doc.hooks, approval_key_file=str(keys[2])))
    monkeypatch.setattr(approve, "load_agents_for", lambda ctx, args: doc)
    args = argparse.Namespace(key=str(keys[0]), agents=str(config), agents_local="")
    ctx = LocalContext(
        io.StringIO(), {"HOME": str(tmp_path), "SAFO_APPROVAL_KEY": str(keys[1])}, dt.datetime.now(dt.UTC)
    )
    assert _signing_key(ctx, args) == str(keys[0])
    args.key = None  # absent; an empty --key is now explicit and invalid (see test_approve_scan.py)
    assert _signing_key(ctx, args) == str(keys[1])
    ctx = LocalContext(io.StringIO(), {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC))
    assert _signing_key(ctx, args) == str(keys[2])
    for invalid in ("relative", str(tmp_path / "missing"), str(tmp_path), str(tmp_path / "no-public")):
        (tmp_path / "no-public").touch()
        args.key = invalid
        with pytest.raises(ConfigError, match=r"--key.*SAFO_APPROVAL_KEY.*hooks\.approval_key_file"):
            _signing_key(ctx, args)


def test_approve_list_without_key(tmp_path: Path) -> None:
    import io

    from safo import cli

    assert cli.main(["approve", "--list"], env={"HOME": str(tmp_path)}, out=io.StringIO(), err=io.StringIO()) == 0


def test_public_signing_key_validation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import argparse
    import datetime as dt
    import io
    import os

    from safo.context import LocalContext
    from safo.errors import ConfigError
    from safo.modes import approve

    public = tmp_path / "key.pub"
    public.touch(mode=0o600)
    ctx = LocalContext(io.StringIO(), {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC))
    args = argparse.Namespace(key=str(public), agents="", agents_local="")
    assert approve._signing_key(ctx, args) == str(public)
    for invalid in ("relative.pub", str(tmp_path / "missing.pub"), str(tmp_path)):
        args.key = invalid
        with pytest.raises(ConfigError):
            approve._signing_key(ctx, args)
    args.key = str(public)
    monkeypatch.setattr(os, "getuid", lambda: public.stat().st_uid + 1)
    with pytest.raises(ConfigError):
        approve._signing_key(ctx, args)


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        (
            b"invalid format",
            "ssh-keygen reported an invalid-format error while signing; this is not a SAFO failure "
            "and not an expired challenge by itself; retry once, try the key in another USB port, "
            "and keep only one security key plugged in",
        ),
        (b"device not found", "no matching security key was found: plug it in"),
        (b"user presence", "the key was not touched in time"),
        (b"timed out", "the key was not touched in time"),
        (b"incorrect PIN", "the PIN was not accepted"),
        (b"invalid PIN", "the PIN was not accepted"),
        (b"PIN is blocked", "the key reports its PIN is blocked: see docs/key-approval-recovery.md"),
        (b"blocked", "the key reports its PIN is blocked: see docs/key-approval-recovery.md"),
        (b"unknown \xff", "ssh-keygen did not sign"),
    ],
)
def test_sign_failure_diagnostics(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsysbinary: pytest.CaptureFixture[bytes],
    message: bytes,
    expected: str,
) -> None:
    fake = tmp_path / "fake"
    fake.write_text(
        "#!/usr/bin/python3\nimport os, time\nos.write(2, b'Waiting for key\\n')\n"
        "time.sleep(0.05)\nos.write(2, " + repr(message) + ")\n"
    )
    fake.chmod(0o700)
    monkeypatch.setattr(geminisign, "ssh_keygen", lambda: str(fake))
    # The child must fail after writing the diagnostics.
    fake.write_text(fake.read_text() + "raise SystemExit(1)\n")
    with pytest.raises(RefusedError) as error:
        geminisign.sign("/key", b"private payload", "namespace", {})
    assert str(error.value) == "ssh-keygen did not sign; no approval was written; " + expected
    assert capsysbinary.readouterr().err.startswith(b"Waiting for key\n")
    assert "private payload" not in str(error.value)


def test_sign_stderr_tail_is_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = tmp_path / "fake"
    fake.write_text(
        "#!/usr/bin/python3\nimport os\nos.write(2, b'invalid format' + b'x' * 102400)\nraise SystemExit(1)\n"
    )
    fake.chmod(0o700)
    monkeypatch.setattr(geminisign, "ssh_keygen", lambda: str(fake))
    with pytest.raises(RefusedError) as error:
        geminisign.sign("/key", b"payload", "namespace", {})
    assert str(error.value).endswith("; ssh-keygen did not sign")
    assert len(capsys.readouterr().err) == 102414


@pytest.mark.parametrize(
    "elapsed,expected",
    [(2, "is still valid for 13 minutes: run the same command again to retry"), (15, "has expired: ask for a new one")],
)
def test_approve_failed_sign_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, elapsed: int, expected: str
) -> None:
    import datetime as dt
    import io

    from safo import cli
    from safo.modes import approve

    class Terminal(io.StringIO):
        def isatty(self) -> bool:
            return True

    now = dt.datetime(2026, 12, 6, 12, tzinfo=dt.UTC)
    times = iter([now, now + dt.timedelta(minutes=elapsed)])
    monkeypatch.setattr(approve, "_clock", lambda: next(times))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)

    def fail(*args: object, **kwargs: object) -> str:
        raise RefusedError("ssh-keygen did not sign; no approval was written")

    monkeypatch.setattr(geminisign, "sign", fail)
    (tmp_path / "key").touch()
    (tmp_path / "key.pub").touch()
    store = keyapproval.Store(
        tmp_path / ".local/state/safo/model-approvals", tmp_path / "signers", tmp_path / "revoked"
    )
    challenge = store.challenge("model-a", "issue: example", now)
    out, err = Terminal(), io.StringIO()
    result = cli.main(
        ["approve", challenge.id],
        env={"HOME": str(tmp_path), "SAFO_APPROVAL_KEY": str(tmp_path / "key")},
        out=out,
        err=err,
        stdin=Terminal("y\nsecret PIN 1234\n"),
        now=now,
    )
    assert result != 0
    assert f"challenge {challenge.id[:8]} {expected}" in out.getvalue() + err.getvalue()
    assert "secret PIN 1234" not in err.getvalue()


def test_sign_touch_is_copied_before_child_exit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import io
    import sys

    marker = tmp_path / "seen"
    fake = tmp_path / "fake"
    fake.write_text(
        "#!/usr/bin/python3\nimport os, time\nos.write(2, b'Confirm user presence for key\\n')\n"
        "for _ in range(100):\n if os.path.exists("
        + repr(str(marker))
        + "): break\n time.sleep(0.01)\nelse: os.write(2, b'not delivered promptly')\nraise SystemExit(1)\n"
    )
    fake.chmod(0o700)

    class Stream(io.StringIO):
        def flush(self) -> None:
            if "Confirm user presence" in self.getvalue():
                marker.touch()

    stream = Stream()
    monkeypatch.setattr(sys, "stderr", stream)
    monkeypatch.setattr(geminisign, "ssh_keygen", lambda: str(fake))
    with pytest.raises(RefusedError):
        geminisign.sign("/key", b"payload", "namespace", {})
    assert marker.exists()
    assert "not delivered promptly" not in stream.getvalue()


def test_pending_retention_and_read_only_listing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import datetime as dt

    now = dt.datetime(2026, 12, 6, tzinfo=dt.UTC)
    store = keyapproval.Store(tmp_path, tmp_path / "signers", tmp_path / "revoked")
    old = store.challenge("model-a", "old", now - dt.timedelta(days=2))
    recent = store.challenge("model-a", "recent", now - dt.timedelta(hours=1))
    pending = tmp_path / "pending"
    malformed = pending / ("f" * 64)
    malformed.write_text("bad", encoding="ascii")
    malformed.chmod(0o600)
    before = set(pending.iterdir())
    store.challenge_records()
    assert set(pending.iterdir()) == before
    store.challenge("model-a", "new", now)
    assert not (pending / old.brief_digest).exists()
    assert (pending / recent.brief_digest).exists()
    assert not malformed.exists()
    monkeypatch.setattr(keyapproval, "PENDING_CAP", 3)
    for i in range(5):
        store.challenge("model-a", str(i), now + dt.timedelta(seconds=i))
    assert len(list(pending.iterdir())) <= 3


def test_wrong_security_key_message_labels() -> None:
    assert "holds backup" in str(geminisign.WrongSecurityKey.for_label("backup"))
    assert "holds this key file" in str(geminisign.WrongSecurityKey.for_label(None))


def test_key_approval_docs_describe_pending_and_signing() -> None:
    root = Path(__file__).resolve().parents[1]
    paths = [
        root / "README.md",
        *(
            root / "docs" / name
            for name in ("usage.md", "key-approval.md", "key-approval-recovery.md", "key-approval-apply.md")
        ),
    ]
    for path in paths:
        text = path.read_text(encoding="utf-8")
        assert "digest prefix and age" not in text
        assert "cause of an invalid-format error is unverified" not in text
    assert "FIDO_ERR_NO_CREDENTIALS" in paths[3].read_text(encoding="utf-8")
