# SPDX-License-Identifier: Apache-2.0
"""Askpass dialog helper.

On 2026-12-08 the installed ssh manual for OpenSSH_10.6p2 Debian-1~bpo13+1,
OpenSSL 3.5.10 1 Dec 2026 documented SSH_ASKPASS and its REQUIRE values:
never disables it, prefer favors it over a terminal, and force uses it for
passphrases regardless of DISPLAY. The installed ssh-keygen manual describes
passphrases. Its binary contains "Enter PIN for" and "Enter passphrase";
using those substrings to classify prompts is an inference.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, TextIO

from safo import askgate

Runner = Callable[..., subprocess.CompletedProcess[str]]


def _clean(value: str, limit: int) -> str:
    return " ".join("".join(c if c.isprintable() else " " for c in value).split())[:limit]


def prompt_text(raw: str, context: str) -> str:
    """Return bounded plain text for the dialog."""
    return f"{_clean(raw, 200)} | {_clean(context, 300)}"


def _kind(raw: str) -> str:
    # Only prefixes classify: a later phrase in untrusted prompt text cannot override it.
    prompt = _clean(raw, 200).casefold()
    if prompt.startswith("enter pin for") or prompt.startswith("enter pin:"):
        return "PIN"
    if prompt.startswith("enter passphrase"):
        return "passphrase"
    return "approval"


def choose_backend(platform: str, which: Callable[[str], str | None], has_tty: bool) -> str:
    """Prefer native graphical helpers, then a terminal when supported."""
    if platform.startswith("linux"):
        for name in ("zenity", "kdialog"):
            if which(name):
                return name
    elif platform == "darwin":
        if which("osascript"):
            return "osascript"
    elif platform in ("win32", "cygwin"):
        return "powershell" if which("powershell") else "none"
    return "tty" if has_tty else "none"


_APPLE = (
    "on run argv\ndisplay dialog (item 2 of argv) with title (item 1 of argv) "
    'default answer "" with hidden answer\nreturn text returned of result\nend run'
)
# Windows console secure input is best effort: availability depends on the host.
_WINDOWS = (
    "$s = Read-Host -Prompt $env:SAFO_DIALOG_TEXT -AsSecureString; "
    "$p = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s); "
    "try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($p) } "
    "finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($p) }"
)


def run_dialog(backend: str, title: str, text: str, runner: Runner) -> str | None:
    """Run a hidden-input dialog without a shell, returning its answer."""
    env: dict[str, str] | None = None
    if backend == "zenity":
        args = ["zenity", "--entry", "--hide-text", "--title", title, "--text", text]
    elif backend == "kdialog":
        args = ["kdialog", "--title", title, "--password", text]
    elif backend == "osascript":
        args = ["osascript", "-e", _APPLE, title, text]
    elif backend == "powershell":
        args = ["powershell", "-NoProfile", "-Command", _WINDOWS]
        env = dict(os.environ)
        env["SAFO_DIALOG_TEXT"] = f"{title}: {text}"
    elif backend == "tty":
        args = [sys.executable, "-c", "import getpass; print(getpass.getpass())"]
    else:
        return None
    try:
        kwargs: dict[str, Any] = {"capture_output": True, "text": True, "timeout": 60, "check": False}
        if env is not None:
            kwargs["env"] = env
        result = runner(args, **kwargs)
        return result.stdout.removesuffix("\n").removesuffix("\r") if result.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def main(
    argv: Sequence[str],
    environ: Mapping[str, str],
    platform: str,
    which: Callable[[str], str | None],
    runner: Runner,
    stdout: TextIO,
    stderr: TextIO,
) -> int:
    """Implement the OpenSSH askpass output contract."""
    try:
        marker = askgate.env_unattended(environ)
        if marker is not None:
            var_name, reason = marker
            notice = askgate.HandoffNotice(
                action="safo-askpass",
                owner_command="run at an interactive terminal with a hardware key",
                reason=reason,
                source=f"env:{var_name}",
            )
            stderr.write(notice.format_text() + "\n")
            return 1
        raw = argv[1]
        if raw == "--selftest":
            backend = choose_backend(platform, which, sys.stdin.isatty())
            answer = run_dialog(backend, "SAFO test", "Test dialog; enter no secret.", runner)
            stdout.write("ok\n" if answer is not None else "cancelled\n")
            return 0 if answer is not None else 1
        backend = choose_backend(platform, which, sys.stdin.isatty())
        title = _clean(environ.get("SAFO_ASKPASS_TITLE", ""), 60) or f"SAFO {_kind(raw)}"
        answer = run_dialog(backend, title, prompt_text(raw, environ.get("SAFO_ASKPASS_CONTEXT", "")), runner)
        if answer is not None and answer.strip() and "\n" not in answer and "\r" not in answer:
            stdout.write(answer + "\n")
            return 0
    except (Exception, KeyboardInterrupt):
        stderr.write("SAFO askpass failed.\n")
        return 1
    stderr.write("SAFO askpass failed.\n")
    return 1


def askpass_path() -> str | None:
    """Find the trusted console script beside this interpreter, never on PATH."""
    path = Path(sys.executable).absolute().parent / "safo-askpass"
    try:
        info = path.lstat()
        getuid = getattr(os, "getuid", None)
        if (
            not stat.S_ISREG(info.st_mode)
            or (getuid is not None and info.st_uid not in (0, getuid()))
            or info.st_mode & 0o022
        ):
            return None
        if not os.access(path, os.X_OK):
            return None
    except OSError:
        return None
    return str(path)


def run() -> int:
    """Connect the console script to the actual process environment."""
    return main(sys.argv, os.environ, sys.platform, shutil.which, subprocess.run, sys.stdout, sys.stderr)
