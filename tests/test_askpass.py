# SPDX-License-Identifier: Apache-2.0
"""Tests for the askpass dialog boundary."""

import io
import subprocess
import sys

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
def test_dialog_arguments(backend: str) -> None:
    title, text = "Title", '" ` $(unsafe)'
    expected = {
        "zenity": ["zenity", "--entry", "--hide-text", "--title", title, "--text", text],
        "kdialog": ["kdialog", "--title", title, "--password", text],
        "osascript": ["osascript", "-e", askpass._APPLE, title, text],
        "powershell": ["powershell", "-NoProfile", "-NonInteractive", "-Command", askpass._WINDOWS],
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
