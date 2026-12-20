# SPDX-License-Identifier: Apache-2.0
"""Tests for the askpass dialog boundary."""

import io
import stat
import subprocess
import sys
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest

from safo import askpass


def test_sanitizer_removes_controls_and_limits_parts() -> None:
    text = askpass.prompt_text('Enter PIN:\x1b[31m\n"`$(x)\x00', "x\n" + "y" * 400)
    assert "\x1b" not in text and "\x00" not in text and "\n" not in text
    assert '"`$(x)' in text
    assert len(text.split(" | ")[1]) == 300


@pytest.mark.parametrize(
    ("platform", "available", "tty", "expected"),
    [
        ("linux", {"zenity", "kdialog"}, True, "zenity"),
        ("linux", {"kdialog"}, False, "kdialog"),
        ("linux", set(), True, "tty"),
        ("linux", set(), False, "none"),
        ("darwin", {"osascript"}, True, "osascript"),
        ("darwin", set(), True, "tty"),
        ("win32", {"powershell"}, True, "powershell"),
        ("win32", set(), True, "none"),
        ("unknown", set(), True, "tty"),
        ("unknown", set(), False, "none"),
    ],
)
def test_backend_choice(platform: str, available: set[str], tty: bool, expected: str) -> None:
    assert askpass.choose_backend(platform, lambda name: name if name in available else None, tty) == expected


def test_success_and_failure() -> None:
    calls: list[tuple[list[str], dict[str, object]]] = []

    def runner(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append((args, kwargs))
        assert args == ["zenity", "--entry", "--hide-text", "--title", "SAFO PIN", "--text", "Enter PIN: | approval"]
        return subprocess.CompletedProcess(args, 0, "secret\n", "")

    out, err = io.StringIO(), io.StringIO()
    assert (
        askpass.main(
            ["askpass", "Enter PIN:"],
            {"SAFO_ASKPASS_CONTEXT": "approval"},
            "linux",
            lambda n: n if n == "zenity" else None,
            runner,
            out,
            err,
        )
        == 0
    )
    assert out.getvalue() == "secret\n" and err.getvalue() == ""
    assert "secret" not in repr(calls)


@pytest.mark.parametrize("failure", ["cancel", "timeout", "error"])
def test_failure_is_closed(failure: str) -> None:
    def runner(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        if failure == "timeout":
            raise subprocess.TimeoutExpired(args, 60)
        if failure == "error":
            raise OSError("secret")
        return subprocess.CompletedProcess(args, 1, "secret", "secret")

    out, err = io.StringIO(), io.StringIO()
    assert (
        askpass.main(["askpass", "Enter PIN:"], {}, "linux", lambda n: n if n == "zenity" else None, runner, out, err)
        == 1
    )
    assert out.getvalue() == "" and "secret" not in err.getvalue()


@pytest.mark.parametrize("backend", ["zenity", "kdialog", "osascript", "powershell", "tty"])
@pytest.mark.parametrize("failure", ["empty", "whitespace", "cancel"])
def test_blank_or_cancelled_dialog_fails_closed(backend: str, failure: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(askpass, "choose_backend", lambda *args: backend)

    def runner(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        answer = {"empty": "", "whitespace": " \t\n", "cancel": "secret"}[failure]
        return subprocess.CompletedProcess(args, 1 if failure == "cancel" else 0, answer, "secret")

    out, err = io.StringIO(), io.StringIO()
    assert askpass.main(["askpass", "Enter PIN:"], {}, "linux", lambda n: n, runner, out, err) == 1
    assert out.getvalue() == ""
    assert "secret" not in err.getvalue()


@pytest.mark.parametrize("backend", ["zenity", "kdialog", "osascript", "powershell", "tty"])
def test_dialog_arguments(backend: str) -> None:
    title, text = "Title", '" ` $(unsafe)'
    expected = {
        "zenity": ["zenity", "--entry", "--hide-text", "--title", title, "--text", text],
        "kdialog": ["kdialog", "--title", title, "--password", text],
        "osascript": ["osascript", "-e", askpass._APPLE, title, text],
        "powershell": ["powershell", "-NoProfile", "-Command", askpass._WINDOWS],
        "tty": [sys.executable, "-c", "import getpass; print(getpass.getpass())"],
    }

    def runner(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert args == expected[backend]
        assert kwargs["timeout"] == 60
        if backend == "powershell":
            env = kwargs["env"]
            assert isinstance(env, dict) and env["SAFO_DIALOG_TEXT"] == f"{title}: {text}"
            assert text not in repr(args)
        return subprocess.CompletedProcess(args, 0, "secret\n", "")

    assert askpass.run_dialog(backend, title, text, runner) == "secret"


def test_askpass_path_checks_location_and_permissions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    executable = tmp_path / "python"
    script = tmp_path / "safo-askpass"
    monkeypatch.setattr(sys, "executable", str(executable))
    assert askpass.askpass_path() is None
    script.write_text("safe", encoding="utf-8")
    script.chmod(0o700)
    assert askpass.askpass_path() == str(script)
    info = script.lstat()
    for bit in (stat.S_IWGRP, stat.S_IWOTH):
        with monkeypatch.context() as patch:
            patch.setattr(
                Path, "lstat", lambda self, bit=bit: SimpleNamespace(st_mode=info.st_mode | bit, st_uid=info.st_uid)
            )
            assert askpass.askpass_path() is None
    script.unlink()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_text("safe", encoding="utf-8")
    script.symlink_to(elsewhere)
    assert askpass.askpass_path() is None


def test_askpass_path_without_getuid(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    script = tmp_path / "safo-askpass"
    script.write_text("safe", encoding="utf-8")
    script.chmod(0o700)
    monkeypatch.setattr(sys, "executable", str(tmp_path / "python"))
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(askpass, "os", SimpleNamespace(access=lambda *_: True, X_OK=1))
    assert askpass.askpass_path() == str(script)
    info = script.lstat()
    monkeypatch.setattr(
        Path, "lstat", lambda self: SimpleNamespace(st_mode=info.st_mode | stat.S_IWGRP, st_uid=info.st_uid)
    )
    assert askpass.askpass_path() is None


def test_console_script_with_fake_backend(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parent.parent
    scripts = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]["scripts"]
    assert scripts["safo-askpass"] == "safo.askpass:run"
    script = tmp_path / "safo-askpass"
    script.write_text(f"#!{sys.executable}\nfrom safo.askpass import run\nraise SystemExit(run())\n", encoding="utf-8")
    script.chmod(0o700)
    backend = tmp_path / "zenity"
    backend.write_text("#!/bin/sh\nprintf 'fake-answer\\n'\n", encoding="utf-8")
    backend.chmod(0o700)
    env = {"PATH": str(tmp_path), "PYTHONPATH": str(root / "src")}
    result = subprocess.run([str(script), "Enter PIN:"], env=env, capture_output=True, text=True, check=False)  # noqa: S603
    assert result.returncode == 0 and result.stdout == "fake-answer\n" and result.stderr == ""


@pytest.mark.parametrize(("returncode", "expected", "status"), [(0, "ok\n", 0), (1, "cancelled\n", 1)])
def test_selftest_never_prints_dialog_answer(returncode: int, expected: str, status: int) -> None:
    def runner(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert "SAFO test" in args
        return subprocess.CompletedProcess(args, returncode, "private input\n", "")

    out, err = io.StringIO(), io.StringIO()
    assert askpass.main(["askpass", "--selftest"], {}, "linux", lambda n: n, runner, out, err) == status
    assert out.getvalue() == expected and err.getvalue() == ""


def test_a_title_from_the_caller_replaces_the_default_one() -> None:
    seen: list[list[str]] = []

    def runner(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        seen.append(args)
        return subprocess.CompletedProcess(args, 0, "ok\n", "")

    env = {"SAFO_ASKPASS_CONTEXT": "EXEMPTION USE", "SAFO_ASKPASS_TITLE": "SAFO exemption use"}
    out = io.StringIO()
    code = askpass.main(
        ["askpass", "Confirm user presence"],
        env,
        "linux",
        lambda n: n if n == "zenity" else None,
        runner,
        out,
        io.StringIO(),
    )
    assert code == 0 and seen[0][seen[0].index("--title") + 1] == "SAFO exemption use"
