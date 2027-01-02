# SPDX-License-Identifier: Apache-2.0
"""Hardware setup delegates each nickname to the existing enrollment command."""

import argparse
import datetime as dt
import io
import os
import select
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from unittest.mock import Mock, call

import pytest

from geminidata import fake_sk_key
from safo import askgate, geminisign, hooks, key_enroll_ux, trust
from safo.context import LocalContext
from safo.errors import ConfigError
from safo.modes import approve
from test_merge_trusted_gh import elf_fixture

pytestmark = pytest.mark.usefixtures("no_fd_leak")

_PREFIX = "7" * 5
_SERIAL = _PREFIX + "842"
_DEVICE = f"YubiKey 5C NFC (5.7.1) [OTP+FIDO+CCID] Serial: {_SERIAL}\n".encode()


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


@pytest.fixture
def ctx(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> LocalContext:
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", tmp_path / "signers")
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", ())
    return LocalContext(Terminal(), {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC), stdin=Terminal(), err=Terminal())


@pytest.fixture
def enroll(monkeypatch: pytest.MonkeyPatch) -> Mock:
    mock = Mock(return_value=0)
    monkeypatch.setattr(approve, "_setup_add", mock)
    return mock


def setup(ctx: LocalContext, answers: str, *options: str) -> int:
    parser = argparse.ArgumentParser()
    approve.add_arguments(parser)
    ctx.stdin = Terminal(answers)
    return approve.run(ctx, parser.parse_args(["keys", "setup", *options]))


def output(ctx: LocalContext) -> str:
    assert isinstance(ctx.out, Terminal)
    return ctx.out.getvalue()


def test_path_only_tool_ignored(tmp_path: Path, enroll: Mock, monkeypatch: pytest.MonkeyPatch) -> None:
    tool = tmp_path / ".local/bin/ykman"
    tool.parent.mkdir(parents=True)
    tool.write_bytes(b"#!/usr/bin/python3\n")
    tool.chmod(0o755)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PATH", str(tool.parent))
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(tmp_path / "system"),))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", tmp_path / "signers")
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **kw: pytest.fail("ran PATH-only ykman"))
    ctx = LocalContext(Terminal(), {"HOME": str(tmp_path)}, dt.datetime.now(dt.UTC))
    assert setup(ctx, "1\nyes\n\n\n") == 0
    assert enroll.call_args.args[1].label == "key-1"


@pytest.fixture
def packaged(ctx: LocalContext, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path, set[int]]:
    """Use real file reads with a simulated system directory and root ownership."""
    system = ctx.home / "system"
    system.mkdir(mode=0o755)
    launcher = system / "ykman"
    launcher.write_bytes(b"#! /usr/bin/python3\n")
    launcher.chmod(0o755)
    interpreter = system / "python3.13"
    interpreter.write_bytes(elf_fixture(types=(trust.PT_INTERP, trust.PT_DYNAMIC)))
    interpreter.chmod(0o755)
    monkeypatch.setattr(trust, "SYSTEM_EXECUTABLE_DIRS", (str(system),))
    resolve, lstat, fstat = Path.resolve, os.lstat, os.fstat
    ancestors = {p.stat().st_ino for p in system.parents}
    user_owned: set[int] = set()

    def system_path(path: Path, strict: bool = False) -> Path:
        return interpreter if path == Path("/usr/bin/python3") else resolve(path, strict=strict)

    def metadata(info: os.stat_result) -> os.stat_result:
        fields = list(info)
        fields[4] = 1000 if info.st_ino in user_owned else 0
        if info.st_ino in ancestors:
            fields[0] = info.st_mode & ~0o022
        return os.stat_result(fields)

    monkeypatch.setattr(Path, "resolve", system_path)
    monkeypatch.setattr(os, "lstat", lambda path: metadata(lstat(path)))
    monkeypatch.setattr(os, "fstat", lambda fd: metadata(fstat(fd)))
    return launcher, interpreter, user_owned


def inventory(monkeypatch: pytest.MonkeyPatch, data: bytes, code: int = 0) -> Mock:
    popen = subprocess.Popen

    def launch(command: list[str], **kwargs: Any) -> subprocess.Popen[bytes]:
        script = f"import os; os.write(1, {data!r}); raise SystemExit({code})"
        return popen([sys.executable, "-I", "-c", script], **kwargs)

    run = Mock(side_effect=launch)
    monkeypatch.setattr(subprocess, "Popen", run)
    return run


def test_packaged_launcher(
    packaged: tuple[Path, Path, set[int]], ctx: LocalContext, enroll: Mock, monkeypatch: pytest.MonkeyPatch
) -> None:
    launcher, interpreter, _ = packaged
    device = _DEVICE.replace(b"5C NFC", b"Bio - Multi-protocol Edition")
    run = inventory(monkeypatch, device)
    assert setup(ctx, "1\ny\n\n\n") == 0
    run.assert_called_once_with(
        [str(interpreter), "-I", str(launcher), "list"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        shell=False,
        start_new_session=True,
    )
    assert enroll.call_args.args[1].label == "yubikey-bio-multi-protocol-edition-842"
    assert isinstance(ctx.err, Terminal)
    assert _PREFIX not in output(ctx) + ctx.err.getvalue() + str(enroll.call_args_list)


@pytest.mark.parametrize(
    "problem", ["owner", "writable", "parent", "symlink", "env", "flags", "long", "python", "non-elf"]
)
def test_packaged_manual_fallback(
    problem: str,
    packaged: tuple[Path, Path, set[int]],
    ctx: LocalContext,
    enroll: Mock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    launcher, interpreter, user_owned = packaged
    if problem == "owner":
        user_owned.add(launcher.stat().st_ino)
    elif problem == "writable":
        launcher.chmod(0o775)
    elif problem == "parent":
        launcher.parent.chmod(0o775)
    elif problem == "symlink":
        target = launcher.rename(ctx.home / "user-launcher")
        user_owned.add(target.stat().st_ino)
        launcher.symlink_to(target)
    elif problem == "env":
        launcher.write_bytes(b"#!/usr/bin/env python3\n")
    elif problem == "flags":
        launcher.write_bytes(b"#!/usr/bin/python3 -s\n")
    elif problem == "long":
        launcher.write_bytes(b"#!/usr/bin/python3" + b" " * 128 + b"-s\n")
    elif problem == "python":
        user_owned.add(interpreter.stat().st_ino)
    else:
        interpreter.write_bytes(b"#!/bin/sh\n")
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **kw: pytest.fail("ran untrusted launcher"))
    assert setup(ctx, "1\ny\n\nmanual\n") == 0
    assert "[key-1]" in output(ctx)
    assert enroll.call_args.args[1].label == "manual"


def test_insert_prompt_only_accepts_blank(ctx: LocalContext, enroll: Mock) -> None:
    assert setup(ctx, "1\ny\n \t \n\n") == 0
    with pytest.raises(ConfigError, match="expected Enter"):
        setup(ctx, "1\ny\n x \n\n")
    enroll.assert_called_once()


def test_defaults(ctx: LocalContext, enroll: Mock, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **kw: pytest.fail("ran untrusted tool"))
    assert setup(ctx, "\n" * 5) == 0
    assert "Setting up hardware keys: how many are we setting up? [2]" in output(ctx)
    assert "one active key and one backup" in output(ctx)
    assert "model and last 3 digits" in output(ctx)
    assert [(args.label, bootstrap) for (_, args, bootstrap), _ in enroll.call_args_list] == [
        ("key-1", True),
        ("backup-key-2", False),
    ]


@pytest.mark.usefixtures("packaged")
def test_static_preferred_edit_and_privacy(ctx: LocalContext, enroll: Mock, monkeypatch: pytest.MonkeyPatch) -> None:
    hooks.MODEL_SIGNERS.touch()
    find = Mock(return_value="/usr/bin/ykman")
    run = inventory(monkeypatch, _DEVICE)
    monkeypatch.setattr(trust, "trusted_executable", find)
    assert setup(ctx, "\n\n\n\nspare_2.a\n") == 0
    assert find.call_args_list == [call("ykman")] * 2
    assert (
        run.call_args_list
        == [
            call(
                ["/usr/bin/ykman", "list"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                shell=False,
                start_new_session=True,
            )
        ]
        * 2
    )
    assert [(args.label, bootstrap) for (_, args, bootstrap), _ in enroll.call_args_list] == [
        ("yubikey-5c-nfc-842", False),
        ("spare_2.a", False),
    ]
    assert "[yubikey-5c-nfc-842]" in output(ctx)
    assert isinstance(ctx.err, Terminal)
    assert _PREFIX not in output(ctx) + ctx.err.getvalue() + str(enroll.call_args_list)
    assert set(ctx.home.iterdir()) == {hooks.MODEL_SIGNERS, ctx.home / "system"}
    assert hooks.MODEL_SIGNERS.read_bytes() == b""


@pytest.mark.parametrize(
    "result",
    [
        subprocess.CompletedProcess([], 1, _DEVICE),
        subprocess.CompletedProcess([], 0, b""),
        subprocess.CompletedProcess([], 0, _DEVICE * 2),
        subprocess.CompletedProcess([], 0, _DEVICE + b"another device\n"),
        subprocess.CompletedProcess([], 0, _DEVICE.replace(b"5C", _SERIAL.encode())),
        subprocess.CompletedProcess([], 0, _DEVICE.replace(b"5C", b"\xff")),
        subprocess.CompletedProcess([], 0, _DEVICE.replace(_SERIAL.encode(), b"842")),
        subprocess.TimeoutExpired("ykman", 5, output=_DEVICE),
        OSError(_SERIAL),
    ],
)
def test_detection_failure(result: object, monkeypatch: pytest.MonkeyPatch, ctx: LocalContext, enroll: Mock) -> None:
    monkeypatch.setattr(trust, "trusted_executable", lambda name: "/usr/bin/ykman")
    if isinstance(result, subprocess.CompletedProcess):
        inventory(monkeypatch, result.stdout, result.returncode)
    else:
        monkeypatch.setattr(subprocess, "Popen", Mock(side_effect=[result]))
    assert setup(ctx, "1\ny\n\n\n") == 0
    assert "no backup" in output(ctx) and "lock you out" in output(ctx)
    assert _PREFIX not in output(ctx)
    assert enroll.call_args.args[1].label == "key-1"


@pytest.mark.parametrize("answers", ["", "0\n", "9\n", "-1\n", "two\n", "1\nn\n", "1\n\n", "\n", "\n\n"])
def test_cancel_or_invalid_count(answers: str, ctx: LocalContext, enroll: Mock) -> None:
    with pytest.raises(ConfigError):
        setup(ctx, answers)
    enroll.assert_not_called()


@pytest.mark.parametrize(
    "label",
    ["A", "../a", "a..b", ".a", "-a", "a/b", "a b", "a\t", "a" * 65, "key-" + _SERIAL, "x;echo", "x$(id)", "x|y"],
)
def test_invalid_nickname(label: str, ctx: LocalContext, enroll: Mock) -> None:
    with pytest.raises(ConfigError, match="1 to 64"):
        setup(ctx, "\n\n" + label + "\n")
    enroll.assert_not_called()


def test_duplicate_nickname(ctx: LocalContext, enroll: Mock) -> None:
    with pytest.raises(ConfigError, match="duplicate"):
        setup(ctx, "\n\nactive\n\nactive\n")
    enroll.assert_called_once()


def test_eight_and_stop_on_failure(ctx: LocalContext, enroll: Mock) -> None:
    enroll.side_effect = [0] * 7 + [9]
    assert setup(ctx, "8\n" + "\n" * 16) == 9
    assert enroll.call_args.args[1].label == "backup-key-8"
    enroll.side_effect = [4]
    assert setup(ctx, "\n\n\n") == 4


@pytest.mark.parametrize(
    "flag", ["--bootstrap", "--key=/tmp/key", "--label=test", "--print-script", "--check", "extra"]
)
def test_reject_flags(flag: str, ctx: LocalContext, enroll: Mock) -> None:
    with pytest.raises(ConfigError, match="without options"):
        setup(ctx, "", flag)
    enroll.assert_not_called()


def test_terminal_required(ctx: LocalContext, enroll: Mock, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(askgate.AskGateHandoffError):
        setup(ctx, "", "--non-interactive")
    monkeypatch.setattr(approve, "_terminal_available", lambda: False)
    with pytest.raises(askgate.AskGateHandoffError):
        setup(ctx, "")
    ctx.dry_run = True
    with pytest.raises(ConfigError, match="dry-run"):
        setup(ctx, "")
    enroll.assert_not_called()


def test_uses_pin_required_hardware_enrollment(ctx: LocalContext, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(approve, "bootstrap_problem", lambda *args: None)
    preflight = Mock()
    monkeypatch.setattr(approve, "_sudo_preflight", preflight)
    generate = Mock(return_value=subprocess.CompletedProcess([], 1))
    monkeypatch.setattr(subprocess, "run", generate)
    with pytest.raises(ConfigError, match="key enrollment failed"):
        setup(ctx, "1\nyes\n\nmain\n")
    preflight.assert_called_once()
    generate.assert_called_once()
    argv = generate.call_args.args[0]
    assert argv[:-1] == ["ssh-keygen", "-t", "ed25519-sk", "-O", "verify-required", "-N", "", "-C", "", "-f"]
    assert Path(argv[-1]).name.startswith("safo-model-approval-main-")


@pytest.mark.parametrize("noisy", [True, False])
def test_inventory_reaps_child(noisy: bool, monkeypatch: pytest.MonkeyPatch, ctx: LocalContext, enroll: Mock) -> None:
    script = "import os, time; os.write(1, b'x' * 513); time.sleep(10)" if noisy else "import time; time.sleep(10)"
    monkeypatch.setattr(key_enroll_ux, "_ykman_command", lambda: [sys.executable, "-I", "-c", script])
    if not noisy:
        monkeypatch.setattr(select, "select", lambda *args: ([], [], []))
    process = subprocess.Popen
    children: list[subprocess.Popen[bytes]] = []
    original_read = os.read
    reads: list[tuple[int, int]] = []

    def read(fd: int, size: int) -> bytes:
        data = original_read(fd, size)
        if children:
            stdout = children[0].stdout
            if stdout is not None and not stdout.closed and fd == stdout.fileno():
                reads.append((size, len(data)))
        return data

    monkeypatch.setattr(os, "read", read)
    kill = Mock(wraps=os.killpg)
    monkeypatch.setattr(os, "killpg", kill)

    def launch(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        child: subprocess.Popen[bytes] = process(*args, **kwargs)
        children.append(child)
        return child

    monkeypatch.setattr(subprocess, "Popen", launch)
    assert setup(ctx, "1\ny\n\n\n") == 0
    assert enroll.call_args.args[1].label == "key-1"
    (child,) = children
    total = 0
    for requested, received in reads:
        assert 0 < requested <= 513 - total
        total += received
    assert total == (513 if noisy else 0)
    kill.assert_called_once_with(child.pid, signal.SIGKILL)
    assert child.returncode == -signal.SIGKILL
    with pytest.raises(ChildProcessError):
        os.waitpid(child.pid, os.WNOHANG)


def test_suggest_label_reaps_child_alive_after_stdout_eof(monkeypatch: pytest.MonkeyPatch) -> None:
    script = f"import os, time; os.write(1, {_DEVICE!r}); os.close(1); time.sleep(10)"
    monkeypatch.setattr(key_enroll_ux, "_ykman_command", lambda: [sys.executable, "-I", "-c", script])
    process = subprocess.Popen
    children: list[subprocess.Popen[bytes]] = []
    original_read = os.read
    real_monotonic = time.monotonic
    base = real_monotonic()
    eof_at: float | None = None

    def read(fd: int, size: int) -> bytes:
        nonlocal eof_at
        data = original_read(fd, size)
        if children and data == b"":
            stdout = children[0].stdout
            if stdout is not None and not stdout.closed and fd == stdout.fileno():
                eof_at = real_monotonic()
        return data

    def fake_monotonic() -> float:
        if eof_at is None:
            return base
        return base + 4.95 + (real_monotonic() - eof_at)

    monkeypatch.setattr(os, "read", read)
    monkeypatch.setattr(time, "monotonic", fake_monotonic)
    kill = Mock(wraps=os.killpg)
    monkeypatch.setattr(os, "killpg", kill)

    def launch(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        child: subprocess.Popen[bytes] = process(*args, **kwargs)
        children.append(child)
        return child

    monkeypatch.setattr(subprocess, "Popen", launch)
    assert key_enroll_ux._suggest_label() is None
    assert eof_at is not None
    (child,) = children
    kill.assert_called_once_with(child.pid, signal.SIGKILL)
    assert child.returncode == -signal.SIGKILL
    with pytest.raises(ChildProcessError):
        os.waitpid(child.pid, os.WNOHANG)


def test_existing_labels(ctx: LocalContext, enroll: Mock, monkeypatch: pytest.MonkeyPatch) -> None:
    roster = "".join(
        f"# safo: {label} require-pin\n"
        f'{label} namespaces="{geminisign.MODEL_APPROVAL_NAMESPACE}" sk-ssh-ed25519@openssh.com {fake_sk_key(i)[1]}\n'
        for i, label in enumerate(("key-1", "backup-key-3"), 1)
    )
    hooks.MODEL_SIGNERS.write_text(roster)
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    assert setup(ctx, "\n" * 5) == 0
    assert [(args.label, bootstrap) for (_, args, bootstrap), _ in enroll.call_args_list] == [
        ("backup-key-2", False),
        ("backup-key-4", False),
    ]
    with pytest.raises(ConfigError, match="duplicate"):
        setup(ctx, "\n\nkey-1\n")
    assert enroll.call_count == 2
