# SPDX-License-Identifier: Apache-2.0
"""Create a short-lived signed model approval at a terminal."""

from __future__ import annotations

import argparse
import base64
import ctypes
import datetime as dt
import errno
import fcntl
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Mapping
from contextlib import ExitStack, suppress
from contextvars import ContextVar
from dataclasses import replace
from pathlib import Path

from safo import askgate, askpass, gemini, geminisign, hooks, key_enroll_ux, key_select, keyapproval
from safo.agentsfile import approval_method_source, load_with_base
from safo.broker.records import parse_stamp
from safo.context import LocalContext
from safo.errors import ConfigError
from safo.localfiles import add_agents_arguments, agents_path, load_agents_for, local_path
from safo.modes import LocalMode, register_local

TRUST_OWNER_UID = 0
TRUST_OWNER_GID = 0
TRUST_WALK_ROOT = Path("/")


def _path_problem(path: Path, owner_uid: int, walk_root: Path, *, directory: bool) -> str | None:
    """Check each lexical component without following links."""
    if not path.is_absolute() or not walk_root.is_absolute() or ".." in path.parts or ".." in walk_root.parts:
        return f"invalid trust path: {path}"
    try:
        relative = path.relative_to(walk_root)
    except ValueError:
        return f"trust path outside walk root: {path}"
    components = [walk_root]
    for part in relative.parts:
        components.append(components[-1] / part)
    for component in components:
        try:
            info = os.lstat(component)
        except OSError:
            return f"cannot inspect trust path component: {component}"
        if stat.S_ISLNK(info.st_mode):
            return f"symlink in trust path: {component}"
        if not (stat.S_ISREG(info.st_mode) if component == path and not directory else stat.S_ISDIR(info.st_mode)):
            return f"wrong type in trust path: {component}"
        if info.st_uid != owner_uid or info.st_mode & 0o022:
            return f"unsafe ownership or permissions in trust path: {component}"
    return None


def trust_path_problem(path: Path, owner_uid: int = TRUST_OWNER_UID, walk_root: Path = TRUST_WALK_ROOT) -> str | None:
    """Check a trust file and its ancestors without following links."""
    return _path_problem(path, owner_uid, walk_root, directory=False)


_ACL_CHECK = r"""
check_acl() {
  acl=$(getfacl -p -c -- "$1") || return 1
  printf "%s\n" "$acl" | LC_ALL=C awk '
    /^user::[rwx-][rwx-][rwx-]$/ { u++; next }
    /^group::[rwx-][rwx-][rwx-]$/ { g++; next }
    /^other::[rwx-][rwx-][rwx-]$/ { o++; next }
    { exit 1 }
    END { if (u != 1 || g != 1 || o != 1) exit 1 }'
}
"""
_ACL_ERROR = (
    "cannot verify basic ACLs; inspect and remove the partial revocation list by hand following "
    "docs/key-approval-recovery.md"
)


def _floor_problem(target: Path) -> str | None:
    """Check policy components before preparing a floor transaction."""
    problem = _path_problem(target.parent, TRUST_OWNER_UID, TRUST_WALK_ROOT, directory=True)
    if problem:
        return problem
    try:
        directory_info = target.parent.lstat()
        if stat.S_IMODE(directory_info.st_mode) != 0o755:
            return "unsafe policy directory metadata"
    except OSError:
        return "cannot inspect policy directory metadata"
    paths = [TRUST_WALK_ROOT]
    for part in target.parent.relative_to(TRUST_WALK_ROOT).parts:
        paths.append(paths[-1] / part)
    if os.path.lexists(target):
        problem = trust_path_problem(target, TRUST_OWNER_UID, TRUST_WALK_ROOT)
        if problem:
            return problem
        try:
            info = target.lstat()
            if info.st_nlink != 1:
                return "unsafe policy link count"
            if stat.S_IMODE(info.st_mode) != 0o644 or info.st_gid != TRUST_OWNER_GID:
                return "unsafe policy metadata"
        except OSError:
            return "cannot inspect policy link count"
        paths.append(target)
    try:
        check = subprocess.Popen(  # noqa: S603 -- fixed shell and positional paths
            ["/bin/sh", "-c", _ACL_CHECK + '\nfor path do check_acl "$path" || exit 1; done', "sh", *map(str, paths)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if check.wait() != 0:
            return _ACL_ERROR
    except OSError:
        return _ACL_ERROR
    return None


def bootstrap_problem(trust_dir: Path, roster: Path, revoked: Path, owner_uid: int, walk_root: Path) -> str | None:
    """Require an absent or empty safe trust directory and absent trust files."""
    if roster.parent != trust_dir or revoked.parent != trust_dir:
        return "trust files must share the trust directory"
    problem = _path_problem(trust_dir.parent, owner_uid, walk_root, directory=True)
    if problem:
        return problem
    if os.path.lexists(roster):
        return "trust files already exist"
    if os.path.lexists(revoked):
        try:
            check = subprocess.Popen(  # noqa: S603 -- fixed shell and positional path arguments
                [
                    "/bin/sh",
                    "-c",
                    _ACL_CHECK + '\ncheck_acl "$1" && check_acl "$2"',
                    "sh",
                    str(trust_dir),
                    str(revoked),
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if check.wait() != 0:
                return _ACL_ERROR
            info = revoked.lstat()
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != owner_uid
                or info.st_nlink != 1
                or info.st_mode & 0o022
                or any(
                    line.strip() and not line.lstrip().startswith(b"#") for line in revoked.read_bytes().splitlines()
                )
            ):
                return "unsafe or non-empty partial revocation list"
        except OSError:
            return "cannot inspect partial revocation list"
    if os.path.lexists(trust_dir):
        problem = _path_problem(trust_dir, owner_uid, walk_root, directory=True)
        if problem:
            return problem
        try:
            if any(path != revoked for path in trust_dir.iterdir()):
                return "trust directory is not empty"
        except OSError:
            return "cannot inspect trust directory"
    return None


def add_arguments(parser: argparse.ArgumentParser) -> None:
    from safo.approvalbroker import lease_cli

    lease_cli.add_arguments(parser)
    parser.add_argument("challenge", nargs="?")
    parser.add_argument(
        "key_command",
        nargs="?",
        type=lease_cli.key_command_or_id,
        help="keys setup | list | add | revoke | remove, approval method or lease ID",
    )
    parser.add_argument("key_label", nargs="?")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--latest", action="store_true")
    parser.add_argument("--label", default=None)
    parser.add_argument("--check", nargs="?", const="__method_check__", default="")
    parser.add_argument("--accept-weaker", action="store_true")
    parser.add_argument("--allow-unlocked-replace", action="store_true")
    parser.add_argument("--file", default="")
    parser.add_argument("--floor", choices=("key",))
    parser.add_argument("--print-script", action="store_true")
    parser.add_argument("--bootstrap", action="store_true")
    parser.add_argument(
        "--passphrase",
        action="store_true",
        help="prompt for a passphrase on the local key handle during keys add",
    )
    parser.add_argument("--accept-passwordless-sudo", action="store_true")
    parser.add_argument("--key", default=None)
    parser.add_argument("--i-understand-lockout", action="store_true")
    gui = parser.add_mutually_exclusive_group()
    gui.add_argument("--gui", action="store_true", help="force the dialog")
    gui.add_argument("--no-gui", action="store_true", help="require terminal prompts")
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="fail fast with a structured handoff instead of waiting on interactive prompts",
    )
    add_agents_arguments(parser)


_HELPER_ERROR = "Dialog helper unavailable; run in a terminal with --no-gui."
_BACKEND_ERROR = "Dialog backend unavailable; install zenity or kdialog, or run in a terminal with --no-gui."
_DISPLAY_ERROR = "Graphical display unavailable; run in a terminal with --no-gui."
_TERMINAL_ERROR = "Terminal unavailable; run in a terminal with --no-gui."
_FLAGS_ERROR = "Choose --gui or --no-gui; run in a terminal with --no-gui."
_DISPLAY_ENV = ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR")


def _terminal_available() -> bool:
    """Check the controlling terminal used by OpenSSH despite piped standard streams."""
    try:
        fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC)
        try:
            return os.isatty(fd)
        finally:
            os.close(fd)
    except OSError:
        return False


def _signing_environment(
    env: Mapping[str, str], model: str, digest: str, expiry: str, *, gui: bool, no_gui: bool, tty: bool
) -> dict[str, str]:
    # Truth table: both flags -> error; no-gui + tty -> terminal, otherwise error;
    # neither + tty -> terminal; --gui or neither without a controlling terminal
    # -> dialog when helper and backend exist and Linux has a display. Approval
    # separately requires terminal input and output for confirmation and reason.
    if gui and no_gui:
        raise ConfigError(_FLAGS_ERROR)
    dialog = gui or (not no_gui and not tty)
    if no_gui and not tty:
        raise ConfigError(_TERMINAL_ERROR)
    result = {name: env[name] for name in ("HOME", "SSH_AUTH_SOCK", "SSH_SK_PROVIDER", "TERM") if name in env}
    if not dialog:
        result["SSH_ASKPASS_REQUIRE"] = "never"
        return result
    path = askpass.askpass_path()
    if not path or not Path(path).is_absolute():
        raise ConfigError(_HELPER_ERROR)
    if askpass.choose_backend(sys.platform, shutil.which, False) == "none":
        raise ConfigError(_BACKEND_ERROR)
    if sys.platform.startswith("linux"):
        if not (env.get("DISPLAY") or env.get("WAYLAND_DISPLAY")):
            raise ConfigError(_DISPLAY_ERROR)
        result.update({name: env[name] for name in _DISPLAY_ENV if name in env})
    result.update(
        {
            "SSH_ASKPASS": path,
            "SSH_ASKPASS_REQUIRE": "force",
            "SAFO_ASKPASS_CONTEXT": askpass.prompt_text(model, f"{digest[:12]} {expiry}"),
        }
    )
    return result


def _clock() -> dt.datetime:
    return dt.datetime.now(dt.UTC).replace(microsecond=0)


def _enrollment_date(comment: str) -> str:
    match = re.fullmatch(r"enrolled ([0-9]{4}-[0-9]{2}-[0-9]{2})", comment)
    if match:
        try:
            dt.date.fromisoformat(match.group(1))
            return match.group(1)
        except ValueError:
            pass
    return "unknown"


def _usable_signing_path(key: str) -> bool:
    """Apply the signing path rules, including agent-backed public paths."""
    try:
        path = Path(key)
        info = path.lstat()
        return bool(
            key
            and path.is_absolute()
            and stat.S_ISREG(info.st_mode)
            and info.st_uid == os.getuid()
            and info.st_mode & stat.S_IRUSR
            and (key.endswith(".pub") or Path(key + ".pub").is_file())
        )
    except OSError:
        return False


def _signing_key(ctx: LocalContext, args: argparse.Namespace) -> str:
    message = "Set a valid signing key with --key, SAFO_APPROVAL_KEY, or hooks.approval_key_file"
    # A source that is present counts, even when empty: an empty value fails below and never reaches the scan.
    if args.key is not None:
        key = args.key
    elif "SAFO_APPROVAL_KEY" in ctx.env:
        key = ctx.env["SAFO_APPROVAL_KEY"]
    else:
        key = ""
        if agents_path(ctx, args).is_file():
            key = load_agents_for(ctx, args).hooks.approval_key_file
    if not _usable_signing_path(key):
        raise ConfigError(message)
    return str(key)


def _explicit_key(ctx: LocalContext, args: argparse.Namespace) -> bool:
    """Whether --key, SAFO_APPROVAL_KEY or hooks.approval_key_file is present (even if empty or unusable).

    An unset hooks.approval_key_file and an explicitly empty one read the same, so it counts only if nonempty."""
    if args.key is not None or "SAFO_APPROVAL_KEY" in ctx.env:
        return True
    return bool(agents_path(ctx, args).is_file() and load_agents_for(ctx, args).hooks.approval_key_file)


_PUB_MAX_BYTES = 4096
# The guard's use-time scan of ~/.ssh (an agent can write there): at most this many handles, and this many directory
# entries of any kind, and it stops at its deadline. Past any of them the scan is REFUSED, never cut short.
GUARD_SCAN_MAX_HANDLES = 16
GUARD_SCAN_MAX_ENTRIES = 2048


def _read_pub_blob(dir_fd: int, name: str) -> bytes | str:
    """Return the key blob of a public handle, read relative to the open ~/.ssh descriptor, or the reason it was
    skipped. Never follows a symlink, never blocks on a FIFO, never reads more than _PUB_MAX_BYTES."""
    try:
        before = os.lstat(name, dir_fd=dir_fd)
        if not stat.S_ISREG(before.st_mode):
            return "public handle is not a regular file"
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        fd = os.open(name, flags, dir_fd=dir_fd)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != (before.st_dev, before.st_ino):
                return "public handle is not a regular file"
            if info.st_uid != os.getuid() or info.st_mode & 0o022:
                return "public handle is not owned by you or is group/other-writable"
            if info.st_size > _PUB_MAX_BYTES:
                return "public handle is too large"
            data = os.read(fd, _PUB_MAX_BYTES + 1)
        finally:
            os.close(fd)
        if len(data) > _PUB_MAX_BYTES:
            return "public handle is too large"
        parts = data.decode("ascii").split()
        if len(parts) < 2:
            return "public handle is malformed"
        return base64.b64decode(parts[1], validate=True)
    except (OSError, ValueError, UnicodeError):
        return "public handle is unreadable or malformed"


def _handle_path_problem(handle: str) -> str | None:
    """Re-check a private handle right before use: it must still be a plain file whose real path is itself."""
    if os.path.realpath(handle) != handle or not _usable_signing_path(handle):
        return "handle unreadable or on an untrusted path"
    return None


def _scan_candidates(
    ctx: LocalContext,
    args: argparse.Namespace | None,
    *,
    deadline: float | None = None,
    max_handles: int | None = None,
) -> tuple[list[tuple[str, str, geminisign.Enrolled]], list[str]]:
    """With no key named, list enrolled keys that have a local handle, in roster order.

    Returns (candidates as (handle path, label, roster key), skipped as "label: reason"). A revoked, expired,
    unreadable or untrusted-path key is only named in the skipped list and is never signed with. ~/.ssh is opened
    once (no symlink) and every public handle is read relative to that descriptor."""
    message = "Set a valid signing key with --key, SAFO_APPROVAL_KEY, or hooks.approval_key_file"

    def out_of_time() -> bool:
        return deadline is not None and time.monotonic() >= deadline

    for path in (hooks.MODEL_SIGNERS, hooks.MODEL_REVOKED):
        if trust_path_problem(path, TRUST_OWNER_UID, TRUST_WALK_ROOT):
            raise ConfigError(message)
    if out_of_time():
        raise ConfigError(message + "; ran out of time before the key scan")
    try:
        roster = geminisign.load_roster(
            geminisign.Trust(hooks.MODEL_SIGNERS, hooks.MODEL_REVOKED),
            enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE,
        )
    except (OSError, ValueError, gemini.RefusedError):
        raise ConfigError(message) from None
    ssh = ctx.home / ".ssh"
    skipped: list[str] = []
    handles: dict[bytes, list[str]] = {}
    try:
        dir_fd = os.open(ssh, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise ConfigError(message + "; no usable ~/.ssh directory (missing or a symlink)") from None
    try:
        info = os.fstat(dir_fd)
        if info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ConfigError(message + "; ~/.ssh is not owned by you or is group/other-writable")
        names: list[str] = []
        seen = 0
        try:
            with os.scandir(dir_fd) as entries:
                for entry in entries:
                    seen += 1
                    if max_handles is not None and seen > GUARD_SCAN_MAX_ENTRIES:
                        raise ConfigError(message + "; too many entries in ~/.ssh to scan safely")
                    if seen % 64 == 0 and out_of_time():
                        raise ConfigError(message + "; ran out of time scanning ~/.ssh")
                    if entry.name.startswith("safo-model-approval") and entry.name.endswith(".pub"):
                        names.append(entry.name)
                        if max_handles is not None and len(names) > max_handles:
                            raise ConfigError(message + "; too many key handles in ~/.ssh to scan safely")
        except OSError:
            raise ConfigError(message) from None
        names.sort()
        blobs = []
        for name in names:
            if out_of_time():
                raise ConfigError(message + "; ran out of time reading key handles")
            blobs.append((name, _read_pub_blob(dir_fd, name)))
        real_ssh = os.path.realpath(ssh)
        try:
            now_stat = os.stat(real_ssh)
        except OSError:
            now_stat = None
        if now_stat is None or not os.path.samestat(now_stat, info):
            raise ConfigError(message + "; ~/.ssh changed while it was being read")
    finally:
        os.close(dir_fd)
    for name, blob in blobs:
        if isinstance(blob, str):
            skipped.append(f"{name}: {blob}")
        else:
            private = os.path.join(real_ssh, name[:-4])
            # No private file beside the public one: the key is held by ssh-agent, so the public path is the handle
            # (the same rule explicit --key follows).
            handles.setdefault(blob, []).append(private if os.path.lexists(private) else os.path.join(real_ssh, name))
    now = _clock()
    candidates: list[tuple[str, str, geminisign.Enrolled]] = []
    for key in roster.keys:
        if out_of_time():
            raise ConfigError(message + "; ran out of time checking key handles")
        key_handles = handles.get(key.blob)
        if key_handles is None:
            continue
        if roster.is_revoked(key):
            skipped.append(f"{key.label}: revoked")
        elif (window := geminisign._window_problem(key, now)) is not None:
            skipped.append(f"{key.label}: {window}")
        else:
            for handle in key_handles:  # every matching handle, in name order, each with its own reason
                if (problem := _handle_path_problem(handle)) is not None:
                    skipped.append(f"{key.label} ({os.path.basename(handle)}): {problem}")
                else:
                    candidates.append((handle, key.label, key))
    if not candidates:
        raise ConfigError(message + ("; skipped: " + "; ".join(skipped) if skipped else ""))
    return candidates, skipped


_PASSWORDLESS = (
    "sudo runs the key update shell without a password here; "
    "any program running as you can then change the key files as root, "
    "so the key gate protects nothing. Require a password for sudo (see docs/key-approval.md) or pass "
    "--accept-passwordless-sudo and type: passwordless sudo accepted"
)


def _sign_first(
    ctx: LocalContext,
    candidates: list[tuple[str, str, geminisign.Enrolled]],
    skipped: list[str],
    payload: bytes,
    sign_env: Mapping[str, str],
    expiry: dt.datetime,
) -> str:
    """Try each candidate in order and return the first signature that verifies as that candidate's enrolled key.
    The token asks for PIN and touch on every attempt; no PIN is read, kept or passed here. A sign failure, or a
    signature that does not verify against the roster key it was selected for, moves on; if none signs, one error
    names every key tried."""
    tried = list(skipped)
    candidates = key_select.choose_candidate_order(ctx, candidates)
    trust = geminisign.Trust(hooks.MODEL_SIGNERS, hooks.MODEL_REVOKED)
    for handle, label, enrolled in candidates:
        if _clock() >= expiry:
            tried.append(f"{label}: not tried, challenge expired")
            continue
        problem = _handle_path_problem(handle)
        if problem is not None:
            tried.append(f"{label}: {problem}")
            continue
        ctx.say(f"trying key {label}")
        try:
            signature = geminisign.sign(handle, payload, geminisign.MODEL_APPROVAL_NAMESPACE, sign_env)
        except gemini.RefusedError as failure:
            reason = (
                "the attached token does not hold it"
                if isinstance(failure, geminisign.WrongSecurityKey)
                else str(failure).split(";")[0]
            )
            tried.append(f"{label}: {reason}")
            continue
        # Never write an approval the verifier would reject: check the signature against the roster key it was for,
        # at the current time (this also rechecks the signer's validity window after signing).
        try:
            verified = geminisign.verify(
                trust, payload, signature, namespace=geminisign.MODEL_APPROVAL_NAMESPACE, now=_clock()
            )
        except gemini.RefusedError as failure:
            window = geminisign._window_problem(enrolled, _clock())
            tried.append(
                f"{label}: signer expired while signing: {window}"
                if window
                else f"{label}: does not match its enrolled key ({str(failure).split(';')[0]})"
            )
            continue
        if verified.fingerprint != enrolled.fingerprint:
            tried.append(f"{label}: does not match its enrolled key")
            continue
        key_select.write_last_key_label(ctx.home, label, ctx.env)
        return signature
    raise ConfigError("no enrolled key signed; no approval was written; tried: " + "; ".join(tried))


def _sudo_preflight(ctx: LocalContext, args: argparse.Namespace) -> None:
    if args.print_script:
        return
    try:
        result = subprocess.run(
            ["sudo", "-k", "-n", "--", "/bin/sh", "-s", "--"],  # noqa: S607
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise ConfigError("sudo preflight timed out") from None
    except (OSError, UnicodeError, subprocess.SubprocessError):
        raise ConfigError("sudo preflight could not run") from None
    if result.returncode != 0:
        if result.returncode > 0 and "a password is required" in (result.stderr or ""):
            return
        raise ConfigError("sudo preflight failed")
    if not args.accept_passwordless_sudo:
        raise ConfigError(_PASSWORDLESS)
    askgate.require_interactive(
        ctx.env,
        action="approve sudo preflight",
        owner_command="safo approve",
        non_interactive=bool(getattr(args, "non_interactive", False)),
        check_streams=False,
    )
    try:
        with open("/dev/tty", "r+", encoding="utf-8") as terminal:
            terminal.write("Type passwordless sudo accepted to confirm: ")
            terminal.flush()
            answer = askgate.read_line_bounded(
                terminal,
                env=ctx.env,
                action="approve sudo preflight",
                owner_command="safo approve",
            )
            if answer.rstrip("\n") == "passwordless sudo accepted":
                return
    except OSError:
        raise askgate.AskGateHandoffError(
            askgate.HandoffNotice(
                action="approve sudo preflight",
                owner_command="safo approve",
                reason="no real terminal (/dev/tty) available",
                source="no-controlling-tty",
            )
        ) from None
    raise ConfigError(_PASSWORDLESS)


def _apply_script(
    ctx: LocalContext,
    args: argparse.Namespace,
    content: str,
    target: Path,
    backup: str,
    label: str,
    fingerprint: str,
    expected: str,
    action: str = "update trust file",
) -> int:
    if args.print_script:
        ctx.out.write(content)
        return 0
    if ctx.dry_run:
        raise ConfigError("key changes require terminal input and output")
    stream = ctx.stdin if ctx.stdin is not None else sys.stdin
    askgate.require_interactive(
        ctx.env,
        action=f"approve key change ({label})",
        owner_command="safo approve keys",
        non_interactive=bool(getattr(args, "non_interactive", False)),
        stdin=stream,
        stdout=ctx.out,
        require_controlling_tty=True,
        terminal_check=_terminal_available,
    )
    ctx.out.write(
        key_enroll_ux.format_apply_summary(
            action=action,
            target=target,
            expected_sha256=expected,
            backup=backup,
            label=label,
            fingerprint=fingerprint,
        )
    )
    ctx.out.flush()
    ctx.say("Type yes to apply:")
    ctx.out.flush()
    answer = askgate.read_line_bounded(
        stream,
        env=ctx.env,
        action=f"approve key change ({label})",
        owner_command="safo approve keys",
    )
    if answer.rstrip("\n") != "yes":
        raise ConfigError("key change declined")
    try:
        result = subprocess.run(["sudo", "--", "/bin/sh", "-s", "--"], input=content, text=True, check=False)  # noqa: S607
        if result.returncode:
            raise ConfigError("key change failed")
        actual = geminisign.read_trust_file(target, 0, "trust file")
        if hashlib.sha256(actual).hexdigest() != expected:
            raise ConfigError("key change read-back failed")
    except (OSError, gemini.RefusedError):
        raise ConfigError("key change read-back failed") from None
    ctx.say(f"{label} {fingerprint} read-back verified")
    return 0


def _trust_update_script(target: Path, before: str, encoded: str, after: str, backup_dir: Path, lock_path: Path) -> str:
    """Build a locked, atomic trust-file replacement with verified rollback."""
    root = TRUST_WALK_ROOT
    paths = (hooks.MODEL_SIGNERS, hooks.MODEL_REVOKED, target)
    components: list[tuple[Path, bool]] = [(root, True)]
    for path in paths:
        if not path.is_absolute() or not root.is_absolute() or ".." in path.parts or ".." in root.parts:
            raise ValueError("invalid trust path")
        relative = path.relative_to(root)
        current = root
        for part in relative.parts:
            current = current / part
            item = (current, current != path)
            if item not in components:
                components.append(item)
    checks = "\n".join(
        f"check_path {shlex.quote(str(path))} {'d' if directory else 'f'}" for path, directory in components
    )
    return f"""#!/bin/sh
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
IFS=' \t\n'
unset ENV BASH_ENV CDPATH LD_PRELOAD LD_LIBRARY_PATH
umask 077
unalias -a 2>/dev/null || :
set -eu
owner={TRUST_OWNER_UID}
check_path() {{
    [ ! -L "$1" ] && [ "-$2" = -d ] && [ -d "$1" ] ||
        {{ [ ! -L "$1" ] && [ "-$2" = -f ] && [ -f "$1" ]; }} ||
        {{ echo 'unsafe trust path' >&2; exit 1; }}
    info=$(stat -c '%u %a' "$1") || {{ echo 'unsafe trust path' >&2; exit 1; }}
    set -- $info
    [ "$1" = "$owner" ] && [ $((0$2 & 022)) -eq 0 ] || {{ echo 'unsafe trust path' >&2; exit 1; }}
}}
{checks}
roster={shlex.quote(str(target))}
trust_dir={shlex.quote(str(target.parent))}
# Bootstrap and every trust update serialize on the trust directory.
exec 8<"$trust_dir"
flock -x -w 10 8 || {{ echo 'directory lock failed' >&2; exit 1; }}
backup_dir={shlex.quote(str(backup_dir))}
lock={shlex.quote(str(lock_path))}
command -v flock >/dev/null 2>&1 || {{ echo 'flock unavailable' >&2; exit 1; }}
if [ -e "$backup_dir" ] || [ -L "$backup_dir" ]; then
    [ ! -L "$backup_dir" ] && [ -d "$backup_dir" ] &&
        [ "$(stat -c '%u %a' "$backup_dir")" = "$owner 700" ] ||
        {{ echo 'unsafe backup directory' >&2; exit 1; }}
fi
if [ -e "$lock" ] || [ -L "$lock" ]; then
    [ ! -L "$lock" ] && [ -f "$lock" ] && [ "$(stat -c '%u' "$lock")" = "$owner" ] ||
        {{ echo 'unsafe lock' >&2; exit 1; }}
else
    (set -C; : > "$lock") || {{ echo 'lock creation failed' >&2; exit 1; }}
fi
exec 9<"$lock"
flock -x -w 10 9 || {{ echo 'lock failed' >&2; exit 1; }}
orig_mode=$(stat -c %a "$roster") || {{ echo 'original mode read failed' >&2; exit 1; }}
orig_own=$(stat -c %u:%g "$roster") || {{ echo 'original owner read failed' >&2; exit 1; }}
[ "$(sha256sum "$roster" | cut -d' ' -f1)" = {before} ] || {{ echo 'trust file changed; stop' >&2; exit 1; }}
if [ ! -e "$backup_dir" ]; then
    mkdir -m 0700 "$backup_dir" || {{ echo 'backup directory creation failed' >&2; exit 1; }}
fi
backup=$(mktemp "$backup_dir/model-allowed-signers.XXXXXX") || {{ echo 'backup creation failed' >&2; exit 1; }}
cat "$roster" > "$backup"
[ "$(sha256sum "$backup" | cut -d' ' -f1)" = {before} ] || {{ echo 'backup failed' >&2; exit 1; }}
temp=''
replaced=0
cleanup() {{
    status=$?
    trap - EXIT
    if [ "$status" -ne 0 ] && [ "$replaced" -eq 1 ]; then
        restore=$(mktemp "${{roster}}.restore.XXXXXX") || exit 1
        if cat "$backup" > "$restore" && chmod "$orig_mode" "$restore" &&
            {{ [ "$(id -u)" != 0 ] || chown "$orig_own" "$restore"; }} && mv -f -- "$restore" "$roster"; then
            [ "$(sha256sum "$roster" | cut -d' ' -f1)" = {before} ] || echo 'restore digest mismatch' >&2
            [ "$(stat -c %a "$roster")" = "$orig_mode" ] || echo 'restore mode mismatch' >&2
            [ "$(stat -c %u:%g "$roster")" = "$orig_own" ] || echo 'restore owner mismatch' >&2
        else
            echo 'restore failed' >&2
            rm -f -- "$restore"
        fi
    fi
    [ -z "$temp" ] || rm -f -- "$temp"
    exit "$status"
}}
trap cleanup EXIT
temp=$(mktemp "${{roster}}.new.XXXXXX")
printf %s {shlex.quote(encoded)} | base64 -d > "$temp"
chmod "$orig_mode" "$temp"
if [ "$(id -u)" = 0 ]; then chown "$orig_own" "$temp"; fi
[ "$(sha256sum "$temp" | cut -d' ' -f1)" = {after} ] || {{ echo 'new digest failed' >&2; exit 1; }}
sync
mv -f -- "$temp" "$roster"
replaced=1
[ "$(stat -c %a "$roster")" = "$orig_mode" ] || {{ echo 'read-back mode mismatch' >&2; exit 1; }}
[ "$(stat -c %u:%g "$roster")" = "$orig_own" ] || {{ echo 'read-back owner mismatch' >&2; exit 1; }}
[ "$(sha256sum "$roster" | cut -d' ' -f1)" = {after} ] || {{ echo 'read-back failed' >&2; exit 1; }}
echo 'read-back verified'
"""


def _floor_policy_payload(models: frozenset[str]) -> tuple[bytes, str]:
    """Return canonical policy JSON bytes and their SHA-256 hex digest."""
    content = (json.dumps({"version": 1, "method_floor": "key", "gated_models": sorted(models)}) + "\n").encode()
    return content, hashlib.sha256(content).hexdigest()


def _floor_script(
    target: Path,
    before: str | None,
    models: frozenset[str],
    roster_digest: str | None = None,
    revoked_digest: str | None = None,
) -> str:
    """Build a reviewable policy replacement transaction."""
    content, after = _floor_policy_payload(models)
    encoded = base64.b64encode(content).decode()
    expected = before or "absent"
    trust_check = ""
    if roster_digest is not None and revoked_digest is not None:
        trust_check = f"""trust_digest() {{{{
    if [ ! -e "$1" ] && [ ! -L "$1" ]; then printf '%s' absent; else
        [ ! -L "$1" ] && [ -f "$1" ] || return 1
        sum=$(sha256sum "$1") || return 1
        printf '%s' "${{sum%% *}}"
    fi
}}}}
[ "$(trust_digest {shlex.quote(str(hooks.MODEL_SIGNERS))})" = {shlex.quote(roster_digest)} ] &&
    [ "$(trust_digest {shlex.quote(str(hooks.MODEL_REVOKED))})" = {shlex.quote(revoked_digest)} ] ||
    {{{{ echo 'trust roster changed since the readiness proof; stop and rerun' >&2; exit 1; }}}}
""".replace("{{", "{").replace("}}", "}")
    else:
        trust_check = (
            f"# Trust digests for {hooks.MODEL_SIGNERS} and {hooks.MODEL_REVOKED} are unbound; "
            "readiness proof required before applying.\n"
        )
    return f"""#!/bin/sh
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
unset ENV BASH_ENV CDPATH LD_PRELOAD LD_LIBRARY_PATH
umask 077
set -eu
target={shlex.quote(str(target))}
directory={shlex.quote(str(target.parent))}
walk={shlex.quote(str(TRUST_WALK_ROOT))}
{_ACL_CHECK}
acl_failure() {{ echo {shlex.quote(_ACL_ERROR)} >&2; exit 1; }}
current=$walk
relative=${{directory#"$walk"}}
if [ "$walk" = / ]; then relative=${{directory#/}}; else
    [ "$directory" = "$walk" ] || [ "$relative" != "$directory" ] || {{ echo 'unsafe directory' >&2; exit 1; }}
    relative=${{relative#/}}
fi
while :; do
    [ ! -L "$current" ] && [ -d "$current" ] && [ "$(stat -c %u "$current")" = 0 ] &&
        [ $(( 0$(stat -c %a "$current") & 022 )) -eq 0 ] || {{ echo 'unsafe directory' >&2; exit 1; }}
    check_acl "$current" || acl_failure
    [ -n "$relative" ] || break
    part=${{relative%%/*}}
    if [ "$relative" = "$part" ]; then relative=''; else relative=${{relative#*/}}; fi
    current=${{current%/}}/$part
done
[ ! -L "$directory" ] && [ -d "$directory" ] &&
    [ "$(stat -c '%u %a' "$directory")" = '0 755' ] || {{ echo 'unsafe directory' >&2; exit 1; }}
exec 9<"$directory"
flock -x -w 10 9 || {{ echo 'lock failed' >&2; exit 1; }}
{trust_check}expected={expected}
backup=''
if [ "$expected" = absent ]; then
    [ ! -e "$target" ] && [ ! -L "$target" ] || {{ echo 'policy changed; stop' >&2; exit 1; }}
else
    [ ! -L "$target" ] && [ -f "$target" ] || {{ echo 'unsafe policy' >&2; exit 1; }}
    check_acl "$target" || acl_failure
    [ "$(stat -c %h "$target")" = 1 ] || {{ echo 'unsafe policy link count' >&2; exit 1; }}
    orig_mode=$(stat -c %a "$target")
    orig_owner=$(stat -c %u:%g "$target")
    [ "$orig_mode" = 644 ] && [ "$orig_owner" = 0:0 ] || {{ echo 'unsafe policy metadata' >&2; exit 1; }}
    [ "$(sha256sum "$target" | cut -d' ' -f1)" = "$expected" ] || {{ echo 'policy changed; stop' >&2; exit 1; }}
    backup=$(mktemp "$directory/policy-backup.XXXXXX")
    cat "$target" > "$backup"
    [ "$(sha256sum "$backup" | cut -d' ' -f1)" = "$expected" ] || {{ echo 'backup failed' >&2; exit 1; }}
fi
temp=''
replaced=0
cleanup() {{
    status=$?
    trap - EXIT
    if [ "$status" -ne 0 ] && [ "$replaced" -eq 1 ]; then
        restore=''
        rollback_failed() {{
            echo "rollback failed; target: $target; backup: $backup; restore: $restore" >&2
            exit 2
        }}
        if [ "$expected" = absent ]; then
            unlink "$target" && sync -f "$directory" &&
                [ ! -e "$target" ] && [ ! -L "$target" ] || rollback_failed
        else
            restore=$(mktemp "$directory/policy-restore.XXXXXX") || rollback_failed
            cat "$backup" > "$restore" && chmod "$orig_mode" "$restore" &&
                chown "$orig_owner" "$restore" && mv -f -- "$restore" "$target" &&
                sync -f "$target" && sync -f "$directory" &&
                [ ! -L "$target" ] && [ -f "$target" ] &&
                [ "$(sha256sum "$target" | cut -d' ' -f1)" = "$expected" ] || rollback_failed
        fi
    fi
    [ -z "$temp" ] || [ ! -e "$temp" ] || unlink "$temp"
    exit "$status"
}}
trap cleanup EXIT
temp=$(mktemp "$directory/policy-new.XXXXXX")
printf %s {shlex.quote(encoded)} | base64 -d > "$temp"
chmod 644 "$temp"
chown 0:0 "$temp"
[ "$(stat -c %h "$temp")" = 1 ] || {{ echo 'unsafe temporary link count' >&2; exit 1; }}
check_acl "$temp" || acl_failure
[ "$(sha256sum "$temp" | cut -d' ' -f1)" = {after} ] || {{ echo 'new digest failed' >&2; exit 1; }}
sync -f "$temp" || {{ echo 'temporary policy sync failed' >&2; exit 1; }}
mv -f -- "$temp" "$target"
replaced=1
sync -f "$directory" || {{ echo 'policy directory sync failed' >&2; exit 1; }}
[ ! -L "$target" ] && [ -f "$target" ] && check_acl "$target" &&
    [ "$(stat -c %h "$target")" = 1 ] && [ "$(stat -c '%u:%g %a' "$target")" = '0:0 644' ] &&
    [ "$(sha256sum "$target" | cut -d' ' -f1)" = {after} ] || {{ echo 'read-back failed' >&2; exit 1; }}
echo 'read-back verified'
"""


def _bootstrap_script(trust_dir: Path, roster_b64: str, roster_digest: str, owner_uid: int, walk_root: Path) -> str:
    """Build the privileged initial trust-store transaction."""
    return f"""PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
unset ENV BASH_ENV CDPATH LD_PRELOAD LD_LIBRARY_PATH 2>/dev/null || :
unalias -a 2>/dev/null || :
umask 077
set -eu
dir={shlex.quote(str(trust_dir))}
parent=$(dirname -- "$dir")
roster="$dir/model-allowed-signers"
revoked="$dir/model-revoked-signers"
owner={owner_uid}
walk={shlex.quote(str(walk_root))}
{_ACL_CHECK}
check_dir() {{
  [ ! -L "$1" ] && [ -d "$1" ] && [ "$(stat -c %u "$1")" = "$owner" ] &&
    [ $(( 0$(stat -c %a "$1") & 022 )) -eq 0 ]
}}
check_dir "$walk"
relative=${{parent#"$walk"}}
if [ "$walk" = / ]; then relative=${{parent#/}}
else
  [ "$parent" = "$walk" ] || [ "$relative" != "$parent" ]
  relative=${{relative#/}}
fi
current=$walk
while [ -n "$relative" ]; do
  part=${{relative%%/*}}
  if [ "$relative" = "$part" ]; then relative=''; else relative=${{relative#*/}}; fi
  current=${{current%/}}/$part
  check_dir "$current"
done
[ ! -e "$roster" ] && [ ! -L "$roster" ]
created_dir=0; made_roster=0; made_rev=0; tmp_r=''; tmp_v=''; orig_mode=''; rev_digest=''
cleanup() {{
  status=$?
  trap - EXIT
  rm -f -- "$tmp_r" "$tmp_v" 2>/dev/null || :
  if [ "$status" -ne 0 ]; then
    if [ "$made_roster" = 1 ] || [ "$made_rev" = 1 ]; then
      echo "warning: left $roster and $revoked as present; see key approval recovery: bootstrap partial states" >&2
    fi
    if [ "$created_dir" = 1 ]; then rmdir -- "$dir" 2>/dev/null || :
    elif [ -n "$orig_mode" ]; then chmod "$orig_mode" "$dir" || :; fi
  fi
  exit "$status"
}}
trap cleanup EXIT
if [ -e "$dir" ] || [ -L "$dir" ]; then
  check_dir "$dir"
  orig_mode=$(stat -c %a "$dir")
  chmod 0755 "$dir"
else
  mkdir -m 0755 -- "$dir"; created_dir=1
  if [ "$(id -u)" = 0 ]; then chown "$owner:0" "$dir"; fi
fi
command -v flock >/dev/null 2>&1
exec 8<"$dir"
flock -x -w 10 8
cd /proc/self/fd/8
[ ! -e "$roster" ] && [ ! -L "$roster" ]
if [ -e "$revoked" ] || [ -L "$revoked" ]; then
  [ ! -L "$revoked" ] && [ -f "$revoked" ] &&
    [ "$(stat -c %u "$revoked")" = "$owner" ] && [ "$(stat -c %h "$revoked")" = 1 ] &&
    [ $(( 0$(stat -c %a "$revoked") & 022 )) -eq 0 ] &&
    ! LC_ALL=C grep -q -v '^[[:space:]]*\\(#.*\\)\\?$' "$revoked" ||
    {{ echo 'unsafe or non-empty partial revocation list' >&2; exit 1; }}
  check_acl "$dir" && check_acl "$revoked" ||
    {{ echo {shlex.quote(_ACL_ERROR)} >&2; exit 1; }}
  rev_identity=$(stat -c '%d %i %h' "$revoked")
  rev_digest=$(sha256sum "$revoked" | cut -d' ' -f1)
fi
[ "$(ls -A -- "$dir")" = "${{rev_digest:+model-revoked-signers}}" ] ||
  {{ echo 'trust directory is not empty' >&2; exit 1; }}
tmp_r=$(mktemp "./.roster.new.XXXXXX"); printf %s {shlex.quote(roster_b64)} | base64 -d > "$tmp_r"
chmod 0644 "$tmp_r"; if [ "$(id -u)" = 0 ]; then chown "$owner:0" "$tmp_r"; fi
[ "$(sha256sum "$tmp_r" | cut -d' ' -f1)" = "{roster_digest}" ]
tmp_v=$(mktemp "./.revoked.new.XXXXXX"); : > "$tmp_v"; chmod 0644 "$tmp_v"
if [ "$(id -u)" = 0 ]; then chown "$owner:0" "$tmp_v"; fi
if [ -n "$rev_digest" ]; then
  [ "$(sha256sum "$revoked" | cut -d' ' -f1)" = "$rev_digest" ] ||
    {{ echo 'partial revocation list changed' >&2; exit 1; }}
else
  [ ! -e "$revoked" ] && [ ! -L "$revoked" ]
fi
# All trust writers must take the lock; shell cannot exclude a root writer that ignores it.
if [ -n "$rev_digest" ]; then
  [ "$(stat -c '%d %i %h' "$revoked")" = "$rev_identity" ] ||
    {{ echo 'warning: partial revocation list changed; leaving trust files' >&2; exit 1; }}
fi
mv -T -f -- "$tmp_v" "$revoked"; tmp_v=''; made_rev=1
mv -f -- "$tmp_r" "$roster"; tmp_r=''; made_roster=1
[ "$(sha256sum "$roster" | cut -d' ' -f1)" = "{roster_digest}" ]
[ "$(sha256sum "$revoked" | cut -d' ' -f1)" = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" ]
[ "$(stat -c '%u %a' "$roster")" = "$owner 644" ]
[ "$(stat -c '%u %a' "$revoked")" = "$owner 644" ]
[ "$(stat -c '%u %a' "$dir")" = "$owner 755" ]
echo 'bootstrap read-back verified'
"""


def _add_key(ctx: LocalContext, args: argparse.Namespace, roster: geminisign.Roster) -> int:
    label = args.label if args.label is not None else "key-" + secrets.token_hex(4)
    if not geminisign.LABEL.fullmatch(label):
        raise ConfigError("invalid key label")
    if any(key.label == label for key in roster.keys):
        raise ConfigError("duplicate label")
    if ctx.dry_run:
        raise ConfigError("key enrollment requires a real terminal")
    if not args.print_script:
        stream = ctx.stdin if ctx.stdin is not None else sys.stdin
        askgate.require_interactive(
            ctx.env,
            action="approve keys add",
            owner_command="safo approve keys add",
            non_interactive=bool(getattr(args, "non_interactive", False)),
            stdin=stream,
            stdout=ctx.out,
            require_controlling_tty=True,
            terminal_check=_terminal_available,
        )
    path = (
        Path(args.key)
        if args.key
        else ctx.home / ".ssh" / ("safo-model-approval-" + label + "-" + secrets.token_hex(4))
    )
    if not path.is_absolute():
        raise ConfigError("key handle path must be absolute")
    existing = path.is_file() and Path(str(path) + ".pub").is_file()
    if args.print_script and (not args.key or not existing):
        raise ConfigError("print-script needs an existing handle (create one first with keys add)")
    if not existing and (os.path.lexists(path) or os.path.lexists(str(path) + ".pub")):
        raise ConfigError("key handle path must be absolute and unused")
    env = _signing_environment(ctx.env, "", "", "", gui=False, no_gui=True, tty=True)
    try:
        if not existing:
            keygen_cmd = ["ssh-keygen", "-t", "ed25519-sk", "-O", "verify-required"]
            if not getattr(args, "passphrase", False):
                keygen_cmd.extend(["-N", ""])
            keygen_cmd.extend(["-C", "", "-f", str(path)])
            result = subprocess.run(  # noqa: S603
                keygen_cmd,
                env=env,
                check=False,
            )
            if result.returncode:
                raise ConfigError("key enrollment failed")
        public = Path(str(path) + ".pub").read_text(encoding="ascii")
        parts = public.split()
        if len(public.splitlines()) != 1 or len(parts) < 2 or parts[0] != "sk-ssh-ed25519@openssh.com":
            raise ConfigError("enrollment did not produce an ed25519 security key")
        date = _clock().date().isoformat()
        addition = (
            f'# safo: {label} require-pin\n{label} namespaces="{geminisign.MODEL_APPROVAL_NAMESPACE}" '
            f"{parts[0]} {parts[1]} enrolled {date}\n"
        )
        parsed = geminisign.parse_signers(addition, enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE)[0]
        if any(key.blob == parsed.blob for key in roster.keys):
            raise ConfigError("duplicate fingerprint")
        original = b"" if args.bootstrap else geminisign.read_trust_file(hooks.MODEL_SIGNERS, 0, "allowed-signers file")
        if original and not original.endswith(b"\n"):
            raise ConfigError("roster must end with a newline")
        updated = original + addition.encode("ascii")
        geminisign.parse_signers(
            updated.decode("utf-8", "replace"), enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE
        )
        before = hashlib.sha256(original).hexdigest()
        after = hashlib.sha256(updated).hexdigest()
        backup_path = str(hooks.MODEL_SIGNERS.parent / "backups")
        content = (
            _bootstrap_script(
                hooks.MODEL_SIGNERS.parent,
                base64.b64encode(updated).decode("ascii"),
                after,
                TRUST_OWNER_UID,
                TRUST_WALK_ROOT,
            )
            if args.bootstrap
            else _trust_update_script(
                hooks.MODEL_SIGNERS,
                before,
                base64.b64encode(updated).decode("ascii"),
                after,
                Path(backup_path),
                hooks.MODEL_SIGNERS.parent / ".keys.lock",
            )
        )
    except (OSError, UnicodeError, ValueError, gemini.RefusedError):
        raise ConfigError("key enrollment could not be prepared") from None
    if existing and not args.print_script:
        ctx.say(f"enrolling an existing key handle: its creation was not observed; {parsed.fingerprint}")
    apply_result = _apply_script(
        ctx, args, content, hooks.MODEL_SIGNERS, backup_path, label, parsed.fingerprint, after, "enroll key"
    )
    if args.bootstrap and not args.print_script:
        try:
            roster_bytes = geminisign.read_trust_file(hooks.MODEL_SIGNERS, 0, "allowed-signers file")
            revoked_bytes = geminisign.read_trust_file(hooks.MODEL_REVOKED, 0, "revocation list")
            geminisign.parse_signers(roster_bytes.decode("utf-8"), enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE)
            if revoked_bytes:
                raise ValueError("revocation list not empty")
        except (OSError, UnicodeError, ValueError, gemini.RefusedError):
            raise ConfigError("bootstrap read-back failed") from None
        ctx.say("bootstrap roster and empty revocation list verified")
    return apply_result


def lockout_blocks(roster: geminisign.Roster, key: geminisign.Enrolled | None) -> bool:
    """Whether removing or revoking this key leaves no usable approval key."""
    now = _clock()
    for candidate in roster.keys:
        if (
            candidate == key
            or roster.is_revoked(candidate)
            or candidate.key_type != "sk-ssh-ed25519@openssh.com"
            or not candidate.require_pin
            or geminisign._window_problem(candidate, now) is not None
        ):
            continue
        try:
            geminisign._check_options(candidate.options, 0, enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE)
        except gemini.RefusedError:
            continue
        return False
    return True


def _guard_lockout(
    ctx: LocalContext, args: argparse.Namespace, roster: geminisign.Roster, key: geminisign.Enrolled
) -> None:
    if not lockout_blocks(roster, key):
        return
    try:
        env = {k: v for k, v in ctx.env.items() if k not in ("SAFO_AGENTS", "SAFO_AGENTS_LOCAL")}
        authoritative = replace(ctx, env=env)
        defaults = argparse.Namespace(agents="", agents_local="")
        method = load_agents_for(authoritative, defaults).hooks.approval_method
        floor, _ = hooks.approval_policy()
        if method == "token" and floor == "none":
            return
    except (OSError, ValueError, ConfigError):
        pass
    if args.i_understand_lockout:
        stream = ctx.stdin if ctx.stdin is not None else sys.stdin
        askgate.require_interactive(
            ctx.env,
            action="approve key lockout confirmation",
            owner_command="safo approve keys",
            non_interactive=bool(getattr(args, "non_interactive", False)),
            stdin=stream,
            stdout=ctx.out,
        )
        ctx.say("Type lock out all keys to confirm:")
        answer = askgate.read_line_bounded(
            stream,
            env=ctx.env,
            action="approve key lockout confirmation",
            owner_command="safo approve keys",
        )
        if answer.rstrip("\n") == "lock out all keys":
            return
    raise ConfigError(
        "no key can approve gated models until another key is added or the token method is enabled; "
        "see docs/key-approval.md for recovery"
    )


def _revoke_key(ctx: LocalContext, key: geminisign.Enrolled, args: argparse.Namespace) -> int:
    try:
        original = geminisign.read_trust_file(hooks.MODEL_REVOKED, 0, "revocation list")
        if original and not original.endswith(b"\n"):
            raise ValueError
        addition = f"{key.key_type} {key.b64}\n"
        updated = original + addition.encode("ascii")
        geminisign.parse_revoked(updated.decode("utf-8", "replace"))
        before = hashlib.sha256(original).hexdigest()
        after = hashlib.sha256(updated).hexdigest()
        backup_path = str(hooks.MODEL_REVOKED.parent / "backups")
        content = _trust_update_script(
            hooks.MODEL_REVOKED,
            before,
            base64.b64encode(updated).decode("ascii"),
            after,
            Path(backup_path),
            hooks.MODEL_REVOKED.parent / ".keys.lock",
        )
    except (OSError, UnicodeError, ValueError, gemini.RefusedError):
        raise ConfigError("key revocation could not be prepared") from None
    return _apply_script(
        ctx, args, content, hooks.MODEL_REVOKED, backup_path, key.label, key.fingerprint, after, "revoke key"
    )


def _remove_key(ctx: LocalContext, key: geminisign.Enrolled, args: argparse.Namespace) -> int:
    try:
        original = geminisign.read_trust_file(hooks.MODEL_SIGNERS, 0, "allowed-signers file")
        lines = original.splitlines(keepends=True)
        original_keys = geminisign.parse_signers(
            original.decode("utf-8", "replace"), enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE
        )
        matches = [i for i, line in enumerate(lines) if line.split()[:1] == [key.label.encode("ascii")]]
        if len(matches) != 1:
            raise ValueError
        index = matches[0]
        removed = {index}
        for i, line in enumerate(lines):
            directive = geminisign._DIRECTIVE.fullmatch(line.decode("utf-8", "replace").strip())
            if directive and directive.group(1) == key.label and directive.group(2) == "require-pin":
                removed.add(i)
        updated = b"".join(line for i, line in enumerate(lines) if i not in removed)
        remaining = geminisign.parse_signers(
            updated.decode("utf-8", "replace"), enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE
        )
        if remaining != [item for item in original_keys if item.label != key.label]:
            raise ValueError
        before = hashlib.sha256(original).hexdigest()
        after = hashlib.sha256(updated).hexdigest()
        backup_path = str(hooks.MODEL_SIGNERS.parent / "backups")
        content = _trust_update_script(
            hooks.MODEL_SIGNERS,
            before,
            base64.b64encode(updated).decode("ascii"),
            after,
            Path(backup_path),
            hooks.MODEL_SIGNERS.parent / ".keys.lock",
        )
    except (OSError, UnicodeError, ValueError, gemini.RefusedError):
        raise ConfigError("key removal could not be prepared") from None
    return _apply_script(
        ctx, args, content, hooks.MODEL_SIGNERS, backup_path, key.label, key.fingerprint, after, "remove key"
    )


NO_FLOOR_NOTE = (
    "note: no root policy floor is set; a program running as you can still edit this file; see docs/key-approval.md"
)


def _local_key_paths(ctx: LocalContext, args: argparse.Namespace) -> list[str]:
    paths = [str(path)[:-4] for path in (ctx.home / ".ssh").glob("safo-model-approval*.pub")]
    try:
        configured_key = (
            getattr(args, "key", "")
            or ctx.env.get("SAFO_APPROVAL_KEY", "")
            or load_agents_for(ctx, args).hooks.approval_key_file
        )
        if configured_key:
            paths.append(configured_key)
    except (OSError, ValueError, ConfigError):
        pass
    return list(dict.fromkeys(paths))


def usable_local_keys(
    ctx: LocalContext, args: argparse.Namespace, roster: geminisign.Roster
) -> tuple[list[geminisign.Enrolled], set[bytes]]:
    blobs: set[bytes] = set()
    for key_path in _local_key_paths(ctx, args):
        if not _usable_signing_path(key_path):
            continue
        path = Path(key_path if key_path.endswith(".pub") else key_path + ".pub")
        try:
            if not path.is_file():
                continue
            parts = path.read_text(encoding="ascii").split()
            if len(parts) >= 2:
                blobs.add(base64.b64decode(parts[1], validate=True))
        except (OSError, ValueError, UnicodeError):
            continue
    usable = [
        key
        for key in roster.keys
        if not lockout_blocks(geminisign.Roster((key,), roster.revoked_prints, True), None) and key.blob in blobs
    ]
    return usable, blobs


def _floor_readiness_proof(ctx: LocalContext, args: argparse.Namespace) -> None:
    trust = geminisign.Trust(hooks.MODEL_SIGNERS, hooks.MODEL_REVOKED)
    try:
        roster = geminisign.load_roster(trust, enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE)
        usable, _ = usable_local_keys(ctx, args, roster)
        allowed = {key.blob for key in usable}
        path = ""
        for candidate in _local_key_paths(ctx, args):
            if not _usable_signing_path(candidate):
                continue
            public = Path(candidate if candidate.endswith(".pub") else candidate + ".pub")
            try:
                parts = public.read_text(encoding="ascii").split()
                if len(parts) >= 2 and base64.b64decode(parts[1], validate=True) in allowed:
                    path = candidate
                    break
            except (OSError, ValueError, UnicodeError):
                continue
        if not path:
            raise ConfigError("no enrolled key has a usable local private handle")
        stamp = _clock().isoformat(timespec="seconds")
        payload = f"safo policy floor readiness check {secrets.token_hex(16)} {stamp}".encode("ascii")
        env = _signing_environment(ctx.env, "policy", "readiness", stamp, gui=args.gui, no_gui=args.no_gui, tty=True)
        ctx.say("Prove key readiness: enter the PIN and touch the enrolled key when prompted.")
        signature = geminisign.sign(path, payload, geminisign.MODEL_APPROVAL_NAMESPACE, env)
        geminisign.verify(trust, payload, signature, namespace=geminisign.MODEL_APPROVAL_NAMESPACE)
    except (OSError, ValueError, UnicodeError, gemini.RefusedError, ConfigError) as exc:
        raise ConfigError(
            f"key readiness proof failed: {exc}; check that the enrolled security key is connected and selected; "
            "to proceed despite lockout use --i-understand-lockout"
        ) from None


def _doctor(ctx: LocalContext, args: argparse.Namespace) -> int:
    failed = False

    def report(level: str, message: str) -> None:
        nonlocal failed
        failed |= level == "FAIL"
        ctx.say(f"{level} {message}")

    roster = None
    safe = True
    for name, path in (("roster", hooks.MODEL_SIGNERS), ("revocation list", hooks.MODEL_REVOKED)):
        problem = trust_path_problem(path, TRUST_OWNER_UID, TRUST_WALK_ROOT)
        if problem:
            report("FAIL", f"{name} trust path: {problem.replace(str(ctx.home), chr(126))}")
            safe = False
        else:
            report("OK", f"{name} trust path")
    for name, path, parser in (
        (
            "roster",
            hooks.MODEL_SIGNERS,
            lambda text: geminisign.parse_signers(text, enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE),
        ),
        ("revocation list", hooks.MODEL_REVOKED, geminisign.parse_revoked),
    ):
        try:
            if not path.is_file():
                raise ValueError
            parser(path.read_text(encoding="utf-8"))
            report("OK", f"{name} readable")
        except (OSError, ValueError, UnicodeError, gemini.RefusedError):
            report("FAIL", f"{name} missing or malformed")
    if safe:
        try:
            roster = geminisign.load_roster(
                geminisign.Trust(hooks.MODEL_SIGNERS, hooks.MODEL_REVOKED),
                enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE,
            )
        except (OSError, ValueError, gemini.RefusedError):
            report("FAIL", "roster unavailable")
    if roster is not None:
        usable, blobs = usable_local_keys(ctx, args, roster)
        if not usable:
            report("FAIL", "no usable key has a local handle on this machine: nothing can sign here")
        elif len(usable) == 1:
            report(
                "WARN",
                "only one usable key: usable and present on this machine; "
                "a lost, reset or blocked key locks approvals; "
                "enroll a second key on a DIFFERENT physical device; see docs/key-approval-recovery.md",
            )
        else:
            report("OK", "multiple usable keys")
        report(
            "OK", "doctor cannot see which physical token holds which key; sign test per key with one token attached"
        )
        for key in roster.keys:
            if not roster.is_revoked(key):
                report(
                    "OK" if key.blob in blobs else "WARN",
                    f"local public handle found: {key.label}"
                    if key.blob in blobs
                    else (
                        "local handle missing or unusable; possible cause: public key found but "
                        f"the private handle file is missing: {key.label}"
                    ),
                )
    count = None
    try:
        config = load_agents_for(ctx, args).hooks
        count = hooks.enrolled_key_count()
        method = hooks.effective_method(config, count)
        source = approval_method_source(agents_path(ctx, args), local_path(ctx, args))
        if source is None:
            source_name = "default"
        else:
            try:
                source_name = "~/" + str(source.relative_to(ctx.home))
            except ValueError:
                source_name = f"external file ({source.name})"
        report(
            "WARN" if method == "token" and count and count > 0 else "OK",
            f"configured method: {config.approval_method or 'automatic'}; source: {source_name}; "
            f"effective method: {method}"
            + ("; weaker_than_enrolled" if method == "token" and count and count > 0 else ""),
        )
    except (OSError, ValueError, ConfigError):
        report("FAIL", "configured method unavailable")
    floor, _ = hooks.approval_policy()
    report(
        "FAIL" if floor == "invalid" else "OK",
        f"policy: {'absent' if floor == 'none' else 'valid' if floor in ('key', 'broker') else 'invalid'}",
    )
    if floor == "none" and count and count > 0:
        report("WARN", NO_FLOOR_NOTE + "; run safo approve policy --floor key")
    elif floor == "key":
        report("OK", "key policy floor is set and honored")
    elif floor == "broker":
        report("OK", "broker policy floor is set and honored")
    guide = Path(__file__).resolve().parents[3] / "docs" / "key-approval-recovery.md"
    report(
        "OK" if guide.is_file() else "WARN",
        "recovery guide found"
        if guide.is_file()
        else "recovery guide not found locally: docs/key-approval-recovery.md",
    )
    if not shutil.which("ssh-keygen", path=ctx.env.get("PATH")):
        report("FAIL", "ssh-keygen unavailable")
    else:
        version = "unknown"
        for command in (["ssh-keygen", "-V"], ["ssh", "-V"]):
            try:
                result = subprocess.run(command, capture_output=True, text=True, timeout=5, check=False)  # noqa: S603
                match = re.search(r"OpenSSH_([0-9][0-9.p]*)", (result.stdout or "") + (result.stderr or ""))
                if match:
                    version = match.group(1)
                    break
            except (OSError, UnicodeError, subprocess.SubprocessError):
                pass
        report("OK", f"ssh-keygen available; version {version}")
    try:
        _sudo_preflight(ctx, argparse.Namespace(print_script=False, accept_passwordless_sudo=False))
        report("OK", "sudo requires a password")
    except ConfigError as exc:
        report(
            "WARN",
            "key changes are refused until sudo asks for a password"
            if str(exc) == _PASSWORDLESS
            else "sudo probe failed",
        )
    return int(failed)


def _method_text(original: bytes, value: str) -> bytes:
    text = original.decode("utf-8")
    lines = text.splitlines(keepends=True)
    newline = "\r\n" if "\r\n" in text else "\n"
    for i, line in enumerate(lines):
        if re.fullmatch(r"hooks:\s*\{\s*\}\s*(?:#[^\r\n]*)?(?:\r?\n)?", line):
            lines[i] = re.sub(r"\{\s*\}", "{approval_method: " + value + "}", line, count=1)
            return "".join(lines).encode("utf-8")
    sections = [i for i, line in enumerate(lines) if re.fullmatch(r"hooks:\s*(?:#[^\r\n]*)?(?:\r?\n)?", line)]
    if len(sections) > 1:
        raise ConfigError("ambiguous hooks mapping")
    if sections:
        start = sections[0]
        end = next((i for i in range(start + 1, len(lines)) if re.match(r"^[^\s#]", lines[i])), len(lines))
        matches = [i for i in range(start + 1, end) if re.match(r"^  approval_method\s*:", lines[i])]
        if len(matches) > 1:
            raise ConfigError("ambiguous approval method")
        if matches:
            i = matches[0]
            match = re.fullmatch(r"(  approval_method\s*:\s*)([^#\r\n]*?)(\s*(?:#[^\r\n]*)?)(\r?\n)?", lines[i])
            if not match:
                raise ConfigError("unsupported approval method format")
            lines[i] = match.group(1) + value + match.group(3) + (match.group(4) or "")
        else:
            if not lines[start].endswith("\n"):
                lines[start] += newline
            lines.insert(start + 1, f"  approval_method: {value}{newline}")
    else:
        if text and not text.endswith("\n"):
            text += newline
        return (text + f"hooks:{newline}  approval_method: {value}{newline}").encode("utf-8")
    return "".join(lines).encode("utf-8")


_METHOD_IDENTITY: ContextVar[tuple[tuple[int, int], tuple[int, int] | None] | None] = ContextVar(
    "method_identity", default=None
)


def _method_identity(path: Path) -> tuple[tuple[int, int], tuple[int, int] | None]:
    try:
        parent = path.parent.lstat()
        if not stat.S_ISDIR(parent.st_mode):
            raise OSError
        try:
            target = path.lstat()
        except FileNotFoundError:
            return (parent.st_dev, parent.st_ino), None
        if not stat.S_ISREG(target.st_mode):
            raise OSError
        return (parent.st_dev, parent.st_ino), (target.st_dev, target.st_ino)
    except OSError:
        raise ConfigError("configuration path changed while editing; nothing was written") from None


_METHOD_DIRFDS: ContextVar[dict[Path, int] | None] = ContextVar("method_dirfds", default=None)


_METHOD_ALLOW_UNLOCKED: ContextVar[bool] = ContextVar("method_allow_unlocked", default=False)


_METHOD_WARNING: ContextVar[Callable[[str], None]] = ContextVar("method_warning", default=lambda message: None)


def _before_method_exchange() -> None:
    """Test seam immediately before the exchange."""


def _method_rename(dirfd: int, source: str, target: str, flag: int) -> None:
    if sys.platform != "linux":
        raise OSError(errno.ENOSYS, "exchange unavailable")
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        rename = libc.renameat2
    except AttributeError:
        raise OSError(errno.ENOSYS, "exchange unavailable") from None
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(dirfd, os.fsencode(source), dirfd, os.fsencode(target), flag) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def _method_exchange(dirfd: int, source: str, target: str) -> None:
    _method_rename(dirfd, source, target, 2)


def _method_noreplace(dirfd: int, source: str, target: str) -> None:
    _method_rename(dirfd, source, target, 1)


def _sync_method_directory(fd: int) -> None:
    try:
        os.fsync(fd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.ENOTSUP):
            raise


def _atomic_method_write(path: Path, content: bytes, mode: int, expected: bytes | None = None) -> None:
    fd, name = tempfile.mkstemp(prefix=".safo-method-", dir=path.parent)
    dirfd = (_METHOD_DIRFDS.get() or {}).get(path.parent)
    own_dirfd = dirfd is None
    preserve_temp = False
    known_digests = {hashlib.sha256(content).digest()}
    if expected is not None:
        known_digests.add(expected)

    def temp_digest() -> bytes:
        temp_fd = os.open(Path(name).name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dirfd)
        with os.fdopen(temp_fd, "rb") as temp:
            return hashlib.sha256(temp.read()).digest()

    def is_own_file(filename: str) -> bool:
        try:
            opened = os.fstat(fd)
            named = os.stat(filename, dir_fd=dirfd, follow_symlinks=False)
            return (
                stat.S_ISREG(named.st_mode)
                and (named.st_dev, named.st_ino) == (opened.st_dev, opened.st_ino)
                and named.st_nlink == 1
            )
        except OSError:
            return False

    def check_temp() -> None:
        nonlocal preserve_temp
        if not is_own_file(Path(name).name):
            preserve_temp = True
            raise ConfigError("temporary file changed while editing; nothing was written")

    def sync_written() -> None:
        if dirfd is None:
            raise ConfigError("configuration directory unavailable")
        try:
            _sync_method_directory(dirfd)
        except OSError as exc:
            shown = str(path).replace(str(Path.home()) + "/", "~/")
            raise ConfigError(
                f"{shown}: written, but syncing the directory failed "
                f"({errno.errorcode.get(exc.errno or 0, str(exc.errno))}); the file is in place, check it"
            ) from None

    def kept_message() -> str:
        shown = str(name)
        home = str(Path.home())
        if shown.startswith(home + "/"):
            shown = "~" + shown[len(home) :]
        return f"concurrent edits could not be reconciled; the other copy was kept at {shown}"

    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            if dirfd is None:
                dirfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            _sync_method_directory(dirfd)
            os.fchmod(stream.fileno(), mode)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        identity = _METHOD_IDENTITY.get()
        if identity is not None and _method_identity(path) != identity:
            raise ConfigError("configuration path changed while editing; nothing was written")
        if expected is not None:
            try:
                current_fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
                with os.fdopen(current_fd, "rb") as current:
                    actual = hashlib.sha256(current.read()).digest()
            except FileNotFoundError:
                actual = b""
            except OSError:
                raise ConfigError("configuration changed while editing; nothing was written") from None
            if actual != expected:
                raise ConfigError("configuration changed while editing; nothing was written")
        identity = _METHOD_IDENTITY.get()
        if identity is not None and _method_identity(path) != identity:
            raise ConfigError("configuration path changed while editing; nothing was written")
        if identity is not None and identity[1] is None:
            _before_method_exchange()
            _check_method_directory(path.parent, dirfd)
            check_temp()
            try:
                try:
                    _method_noreplace(dirfd, Path(name).name, path.name)
                except OSError as exc:
                    if exc.errno not in (errno.ENOSYS, errno.EINVAL, errno.ENOTSUP):
                        raise
                    os.link(Path(name).name, path.name, src_dir_fd=dirfd, dst_dir_fd=dirfd)
                    os.unlink(Path(name).name, dir_fd=dirfd)
            except FileExistsError:
                raise ConfigError("configuration changed while editing; nothing was written") from None
            sync_written()
        elif identity is None or expected is None:
            raise ConfigError("internal error: unguarded replace refused")
        else:
            dirfd = (_METHOD_DIRFDS.get() or {})[path.parent]
            parent = os.fstat(dirfd)
            if (parent.st_dev, parent.st_ino) != identity[0]:
                raise ConfigError("configuration path changed while editing; nothing was written")
            _before_method_exchange()
            _check_method_directory(path.parent, dirfd)
            check_temp()
            try:
                _method_exchange(dirfd, Path(name).name, path.name)
            except OSError as exc:
                if exc.errno not in (errno.ENOSYS, errno.EINVAL, errno.ENOTSUP):
                    raise
                if not _METHOD_ALLOW_UNLOCKED.get():
                    raise ConfigError(
                        "atomic exchange is not available here; edit the file by hand: see docs/key-approval.md"
                    ) from None
                _METHOD_WARNING.get()("a concurrent edit in the last instant could be lost")
                os.replace(Path(name).name, path.name, src_dir_fd=dirfd, dst_dir_fd=dirfd)
                sync_written()
            else:
                try:
                    live_fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dirfd)
                    with os.fdopen(live_fd, "rb") as live:
                        live_digest = hashlib.sha256(live.read()).digest()
                    matches = (
                        temp_digest() == expected
                        and is_own_file(path.name)
                        and live_digest == hashlib.sha256(content).digest()
                    )
                except OSError:
                    matches = False
                if not matches:
                    for _ in range(3):
                        try:
                            temp_stat = os.stat(Path(name).name, dir_fd=dirfd, follow_symlinks=False)
                            opened = os.fstat(fd)
                            if (temp_stat.st_dev, temp_stat.st_ino) == (opened.st_dev, opened.st_ino):
                                check_temp()
                            _method_exchange(dirfd, Path(name).name, path.name)
                            _sync_method_directory(dirfd)
                            if temp_digest() in known_digests:
                                break
                        except OSError:
                            preserve_temp = True
                            raise ConfigError("configuration rollback failed; " + kept_message()) from None
                    else:
                        preserve_temp = True
                        raise ConfigError(kept_message())
                    raise ConfigError("configuration changed while editing; nothing was written")
                sync_written()

    finally:
        # The owner controls this directory: a writer able to rename entries here
        # can already delete or overwrite the configuration. After an exchange,
        # the temporary name holds the displaced original; an identity check
        # would both reject normal edits and leave a rename race before unlink.
        # This digest check is a best-effort guard against clobbering an unrelated
        # file, not a security boundary. The root-owned policy floor set by
        # safo approve policy --floor key protects the approval method; the typed
        # phrase is an accident rail.
        try:
            if not preserve_temp:
                try:
                    digest = temp_digest()
                except FileNotFoundError:
                    pass
                except OSError:
                    raise ConfigError(kept_message()) from None
                else:
                    if digest not in known_digests:
                        raise ConfigError(kept_message())
                    os.unlink(Path(name).name, dir_fd=dirfd)
                    if dirfd is not None:
                        if sys.exc_info()[0] is not None:
                            with suppress(OSError):
                                _sync_method_directory(dirfd)
                        else:
                            sync_written()
        finally:
            os.close(fd)
            if own_dirfd and dirfd is not None:
                os.close(dirfd)


def _check_method_directory(directory: Path, fd: int) -> None:
    try:
        opened = os.fstat(fd)
        current = directory.lstat()
        if not stat.S_ISDIR(current.st_mode) or (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino):
            raise OSError
    except OSError:
        raise ConfigError("configuration path changed while editing; nothing was written") from None


METHOD_LOCK_TIMEOUT = 10.0


def _method(ctx: LocalContext, args: argparse.Namespace) -> int:
    if (
        args.key_command is None
        or args.check
        or (not args.file and (ctx.env.get("SAFO_AGENTS") or ctx.env.get("SAFO_AGENTS_LOCAL")))
        or (args.file and not Path(args.file).is_absolute())
    ):
        return _method_locked(ctx, args)
    if args.file:
        directories = {Path(args.file).parent}
    else:
        base, local = agents_path(ctx, args), local_path(ctx, args)
        directories = {base.parent, local.parent}
    try:
        with ExitStack() as stack:
            deadline = time.monotonic() + METHOD_LOCK_TIMEOUT
            dirfds: dict[Path, int] = {}
            stack.callback(dirfds.clear)
            for directory in sorted(directories):
                fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                stack.callback(os.close, fd)
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        if time.monotonic() >= deadline:
                            raise ConfigError("another edit is in progress") from None
                        time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
                _check_method_directory(directory, fd)
                dirfds[directory] = fd
            token = _METHOD_DIRFDS.set(dirfds)
            try:
                return _method_locked(ctx, args)
            finally:
                _METHOD_DIRFDS.reset(token)
    except OSError:
        raise ConfigError("cannot lock method configuration") from None


def _method_locked(ctx: LocalContext, args: argparse.Namespace) -> int:
    value = args.key_command
    overridden = bool(ctx.env.get("SAFO_AGENTS") or ctx.env.get("SAFO_AGENTS_LOCAL"))
    if value is not None and overridden and not args.file:
        raise ConfigError(
            "SAFO_AGENTS or SAFO_AGENTS_LOCAL is set; the guard reads its own configuration, "
            "so edit it explicitly: pass --file PATH or unset the variable"
        )
    if args.file:
        target_file = Path(args.file)
        try:
            valid = target_file.is_absolute() and stat.S_ISREG(target_file.lstat().st_mode)
        except OSError:
            valid = False
        if not valid:
            raise ConfigError("--file must name an absolute path to an existing regular file")
        if target_file.name == "agents.local.yaml":
            base, local = target_file.with_name("agents.yaml"), target_file
        else:
            base, local = target_file, target_file.with_name("agents.local.yaml")
    else:
        base, local = agents_path(ctx, args), local_path(ctx, args)
    identities = {path: _method_identity(path) for path in (base, local)} if value is not None else {}
    config = load_with_base(base, local)[0].hooks
    source = approval_method_source(base, local)
    count = hooks.enrolled_key_count()
    current = hooks.effective_method(config, count)
    if args.key_label or args.check not in ("", "__method_check__"):
        raise ConfigError("use approve method [key|token] [--check]")
    if value is None:
        shown_source = str(source).replace(str(ctx.home) + "/", "~/") if source else "default"
        ctx.say(f"effective method: {current}; source: {shown_source}")
        if overridden:
            ctx.say("note: SAFO_AGENTS or SAFO_AGENTS_LOCAL is set")
        if count is None or count < 2:
            ctx.say(
                "With ONE key a lost, reset or blocked key locks approvals. "
                "A spare must be on a DIFFERENT physical device stored apart; see docs/key-approval-recovery.md."
            )
        if hooks.approval_policy()[0] == "none":
            ctx.say(NO_FLOOR_NOTE)
        return 0
    if value not in ("key", "token"):
        raise ConfigError("use approve method [key|token] [--check]")
    target = target_file if args.file else source or local
    identity = identities[target]
    if _method_identity(target) != identity:
        raise ConfigError("configuration path changed while editing; nothing was written")
    originally_exists = identity[1] is not None
    original = target.read_bytes() if originally_exists else b""
    original_digest = hashlib.sha256(original).digest() if originally_exists else b""
    updated = _method_text(original, value)
    result, _ = load_with_base(base, local, candidate=(target, updated))
    if result.hooks.approval_method != value:
        raise ConfigError("requested method is not effective")
    floor, _ = hooks.approval_policy()
    if floor == "invalid":
        raise ConfigError("policy unavailable; see docs/key-approval-recovery.md")
    if value == "token" and floor in ("key", "broker"):
        raise ConfigError(f"{floor} policy floor cannot be overridden; see docs/key-approval-recovery.md")
    if value == "key" and floor == "broker":
        raise ConfigError("broker policy floor cannot be overridden; see docs/key-approval-recovery.md")
    shown_target = str(target).replace(str(ctx.home) + "/", "~/")
    ctx.say(f"file: {shown_target}; old value: {config.approval_method or 'default'}; new value: {value}")
    if args.check:
        return 0
    if value == "token" and current == "key" and (count is None or count > 0):
        if not args.accept_weaker:
            raise ConfigError("use --accept-weaker and confirm on the controlling terminal")
        askgate.require_interactive(
            ctx.env,
            action="approve method token",
            owner_command="safo approve method token --accept-weaker",
            non_interactive=bool(getattr(args, "non_interactive", False)),
            check_streams=False,
        )
        try:
            with open("/dev/tty", "r+", encoding="utf-8") as terminal:
                terminal.write("Type use the weaker token method: ")
                terminal.flush()
                answer = askgate.read_line_bounded(
                    terminal,
                    env=ctx.env,
                    action="approve method token",
                    owner_command="safo approve method token --accept-weaker",
                )
                if answer.rstrip("\n") != "use the weaker token method":
                    raise ConfigError("weaker method declined")
        except OSError:
            raise askgate.AskGateHandoffError(
                askgate.HandoffNotice(
                    action="approve method token",
                    owner_command="safo approve method token --accept-weaker",
                    reason="no real terminal (/dev/tty) available",
                    source="no-controlling-tty",
                )
            ) from None
    if floor == "none":
        ctx.say(NO_FLOOR_NOTE)
    if value == "key" and not count:
        ctx.say("no usable key is enrolled yet: approvals will be denied until you enroll one; run safo approve setup")
    existed = target.exists()
    mode = stat.S_IMODE(target.stat().st_mode) if existed else 0o600
    backup_dir = ctx.home / "safo-config-backup"
    try:
        with suppress(FileExistsError):
            os.mkdir(backup_dir, 0o700)
        backup_info = backup_dir.lstat()
        if (
            not stat.S_ISDIR(backup_info.st_mode)
            or backup_info.st_uid != os.getuid()
            or stat.S_IMODE(backup_info.st_mode) != 0o700
        ):
            raise ConfigError("unsafe backup directory")
        stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%S%fZ")
        backup = backup_dir / f"{target.name}.{stamp}"
        fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(original)
            stream.flush()
            os.fsync(stream.fileno())
        backup_fd = os.open(backup_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            _sync_method_directory(backup_fd)
        finally:
            os.close(backup_fd)
        if hashlib.sha256(backup.read_bytes()).digest() != hashlib.sha256(original).digest():
            raise ConfigError("backup verification failed; nothing was written")
        shown_backup = str(backup).replace(str(ctx.home) + "/", "~/")
        ctx.say(f"backup: {shown_backup}; SHA-256: {hashlib.sha256(original).hexdigest()}")
        try:
            token = _METHOD_IDENTITY.set(identity)
            warning_token = _METHOD_WARNING.set(ctx.say)
            unlocked_token = _METHOD_ALLOW_UNLOCKED.set(args.allow_unlocked_replace)
            try:
                _atomic_method_write(target, updated, mode, original_digest)
            finally:
                _METHOD_IDENTITY.reset(token)
                _METHOD_WARNING.reset(warning_token)
                _METHOD_ALLOW_UNLOCKED.reset(unlocked_token)
            if hashlib.sha256(target.read_bytes()).digest() != hashlib.sha256(updated).digest():
                raise OSError("read-back mismatch")
        except OSError:
            written_digest = hashlib.sha256(updated).digest()
            try:
                fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
                with os.fdopen(fd, "rb") as stream:
                    live_digest = hashlib.sha256(stream.read()).digest()
            except OSError:
                live_digest = None
            if live_digest != written_digest:
                raise ConfigError(f"method update failed; live file left alone; backup: {shown_backup}") from None
            if existed:
                restore_identity = _METHOD_IDENTITY.set(_method_identity(target))
                try:
                    _atomic_method_write(target, original, mode, written_digest)
                finally:
                    _METHOD_IDENTITY.reset(restore_identity)
                if target.read_bytes() != original:
                    raise ConfigError("method update and restoration failed") from None
            else:
                raise ConfigError(f"method update failed; live file left alone; backup: {shown_backup}") from None
            raise ConfigError("method update failed; original restored") from None
    except OSError:
        raise ConfigError("method update or backup failed") from None
    return 0


def _setup_add(ctx: LocalContext, args: argparse.Namespace, bootstrap: bool) -> int:
    options = argparse.Namespace(**vars(args))
    options.challenge = "keys"
    options.key_command = "add"
    options.bootstrap = bootstrap
    return run(ctx, options)


SETUP_TERMINAL_GUIDE = (
    ("safo approve keys add --bootstrap", "Enroll the first key in a new roster."),
    ("safo approve method key", "Select hardware-key approval."),
    ("safo approve keys add", "Enroll a spare on a different physical device."),
    ("safo approve doctor", "Check readiness."),
)


def _setup_state(ctx: LocalContext, args: argparse.Namespace) -> tuple[str | None, int | None]:
    method = load_agents_for(ctx, args).hooks.approval_method
    if not os.path.lexists(hooks.MODEL_SIGNERS):
        return method, 0
    trust = geminisign.Trust(hooks.MODEL_SIGNERS, hooks.MODEL_REVOKED)
    try:
        roster = geminisign.load_roster(trust, enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE)
        return method, len(usable_local_keys(ctx, args, roster)[0])
    except (OSError, ValueError, gemini.RefusedError):
        return method, None


FLOOR_GUIDANCE = (
    "Without a policy floor, a program running as you can still weaken the method by editing the configuration; "
    "run safo approve policy --floor key"
)


def _setup(ctx: LocalContext, args: argparse.Namespace) -> int:
    askgate.require_interactive(
        ctx.env,
        action="approve setup",
        owner_command="safo approve setup",
        non_interactive=bool(getattr(args, "non_interactive", False)),
        check_streams=False,
    )
    stream = ctx.stdin if ctx.stdin is not None else sys.stdin
    try:
        terminal = stream.isatty() and ctx.out.isatty() and _terminal_available()
    except (AttributeError, OSError, ValueError):
        terminal = False
    if not terminal:
        for command, explanation in SETUP_TERMINAL_GUIDE:
            ctx.say(command)
            ctx.say(explanation)
        ctx.say(FLOOR_GUIDANCE)
        return 0
    if ctx.dry_run:
        raise ConfigError("setup cannot run in dry-run mode")
    parser = argparse.ArgumentParser(add_help=False)
    add_arguments(parser)
    options = parser.parse_args([])
    for name in ("agents", "agents_local"):
        setattr(options, name, getattr(args, name, ""))
    ctx.say("Current approval readiness:")
    initial_result = _doctor(ctx, options)
    if initial_result:
        ctx.say("Readiness failures remain; setup will offer available corrective steps.")
    method, count = _setup_state(ctx, options)
    if count is None:
        raise ConfigError("roster unavailable; resolve doctor failures before setup")
    if method == "key":
        options.key_command = "key"
    else:
        ctx.say("Choose an approval method:")
        ctx.say("token: a typed word; the weakest method, a forged token can pass when it is enabled")
        ctx.say("key: a hardware security key needs your PIN and a touch; recommended")
        ctx.say("Method [key/token] (enter for key):")
        choice = (
            askgate.read_line_bounded(
                stream,
                env=ctx.env,
                action="approve setup",
                owner_command="safo approve setup",
            )
            .strip()
            .lower()
        )
        if choice not in ("", "key", "token"):
            raise ConfigError("choose key or token")
        options.key_command = choice or "key"
        options.accept_weaker = True
        if options.key_command == "token":
            result = _method(ctx, options)
            if result:
                return result
    if options.key_command == "token":
        ctx.say("A typed word an agent could also type if it learns it; it proves nothing about who typed it.")
        ctx.say("To switch later, run safo approve setup.")
    else:
        if not count:
            ctx.say(
                "Next step: safo approve keys add"
                + (" --bootstrap" if not os.path.lexists(hooks.MODEL_SIGNERS) else "")
            )
            result = _setup_add(ctx, options, not os.path.lexists(hooks.MODEL_SIGNERS))
            if result:
                return result
        _, count = _setup_state(ctx, options)
        if count is None:
            raise ConfigError("roster unavailable; resolve doctor failures before setup")
        if not count:
            raise ConfigError(
                "no usable key has a local handle on this machine: nothing can sign here; "
                "enroll one with safo approve keys add"
            )
        if method != "key":
            result = _method(ctx, options)
            if result:
                return result
        if count < 2:
            ctx.say(
                "With ONE key a lost, reset or blocked key locks approvals. "
                "A spare must be on a DIFFERENT physical device stored apart; see docs/key-approval-recovery.md."
            )
        if hooks.approval_policy()[0] == "none":
            ctx.say(
                "Apply the key policy floor now? With one enrolled key a lost or broken key locks approvals. "
                "[yes/no] (enter for no):"
            )
            answer = (
                askgate.read_line_bounded(
                    stream,
                    env=ctx.env,
                    action="approve setup policy floor",
                    owner_command="safo approve setup",
                )
                .strip()
                .lower()
            )
            if answer in ("yes", "y"):
                policy_options = argparse.Namespace(**vars(options))
                policy_options.challenge = "policy"
                policy_options.key_command = None
                policy_options.floor = "key"
                result = run(ctx, policy_options)
                if result:
                    return result
            elif answer in ("", "no", "n"):
                ctx.say(FLOOR_GUIDANCE)
            else:
                raise ConfigError("choose yes or no")
        while count < 2:
            ctx.say("Enroll another key now? [yes/no] (enter for no):")
            answer = (
                askgate.read_line_bounded(
                    stream,
                    env=ctx.env,
                    action="approve setup spare key",
                    owner_command="safo approve setup",
                )
                .strip()
                .lower()
            )
            if answer in ("", "no", "n"):
                break
            if answer not in ("yes", "y"):
                raise ConfigError("choose yes or no")
            result = _setup_add(ctx, options, False)
            if result:
                return result
            count += 1
    result = _doctor(ctx, options)
    if result:
        ctx.say("Readiness checks still fail; resolve the FAIL messages above.")
    return result


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    from safo.approvalbroker import lease_cli

    if (status := lease_cli.dispatch(ctx, args)) is not None:
        return status
    # Subcommand words cannot be challenge IDs: challenge IDs are hexadecimal.
    if args.challenge == "policy":
        if args.floor != "key" or args.key_command or args.key_label:
            raise ConfigError("use approve policy --floor key")
        if not args.print_script and (ctx.env.get("SAFO_AGENTS") or ctx.env.get("SAFO_AGENTS_LOCAL")):
            raise ConfigError("agents cannot apply approval policy")
        target = Path(hooks.APPROVAL_POLICY_PATH)
        problem = _floor_problem(target)
        if problem:
            raise ConfigError(problem)
        floor, models = hooks.approval_policy()
        if floor == "invalid":
            raise ConfigError("invalid approval policy")
        if floor == "broker" and not args.print_script:
            raise ConfigError("broker policy floor cannot be downgraded via --floor key")
        if floor == "key" and not args.print_script:
            ctx.say("key policy floor is already set; no change")
            return 0
        before = hashlib.sha256(target.read_bytes()).hexdigest() if floor == "key" else None
        content = _floor_script(target, before, models)
        if args.print_script:
            ctx.out.write(content)
            return 0
        if args.check:
            ctx.say("Key policy floor can be reviewed for installation.")
            return 0
        if not args.i_understand_lockout:
            _, ready = _setup_state(ctx, args)
            if ready is None:
                raise ConfigError("approval roster is unreadable")
            if not ready:
                raise ConfigError("no enrolled key has a usable local private handle")
        if ctx.dry_run:
            raise ConfigError(
                "policy changes require terminal input and output; the lockout override is --i-understand-lockout"
            )
        stream = ctx.stdin if ctx.stdin is not None else sys.stdin
        askgate.require_interactive(
            ctx.env,
            action="approve policy --floor key",
            owner_command="safo approve policy --floor key",
            non_interactive=bool(getattr(args, "non_interactive", False)),
            stdin=stream,
            stdout=ctx.out,
            require_controlling_tty=True,
            terminal_check=_terminal_available,
        )
        if not args.i_understand_lockout:

            def trust_digests() -> tuple[str, str]:
                def digest(path: Path) -> str:
                    try:
                        return hashlib.sha256(path.read_bytes()).hexdigest()
                    except FileNotFoundError:
                        if os.path.lexists(path):
                            raise
                        return "absent"

                return digest(hooks.MODEL_SIGNERS), digest(hooks.MODEL_REVOKED)

            try:
                trust_before = trust_digests()
                _floor_readiness_proof(ctx, args)
                if trust_digests() != trust_before:
                    raise ConfigError("trust roster changed since the readiness proof; stop and rerun")
            except OSError as exc:
                raise ConfigError(f"cannot read trust roster: {exc}") from None
            content = _floor_script(target, before, models, *trust_before)
        _, expected_policy_sha256 = _floor_policy_payload(models)
        ctx.say(f"Create key policy floor in {target}")
        ctx.out.write(
            key_enroll_ux.format_apply_summary(
                action="set approval policy floor",
                target=target,
                expected_sha256=expected_policy_sha256,
                backup=str(target.parent),
            )
        )
        ctx.out.flush()
        ctx.say("Type yes to apply:")
        ctx.out.flush()
        if (
            askgate.read_line_bounded(
                stream,
                env=ctx.env,
                action="approve policy --floor key",
                owner_command="safo approve policy --floor key",
            ).rstrip("\n")
            != "yes"
        ):
            raise ConfigError("policy change declined")
        if args.i_understand_lockout:
            phrase = "every gated dispatch will be denied until root removes the policy"
            ctx.say(f"Type {phrase} to continue:")
            ctx.out.flush()
            if (
                askgate.read_line_bounded(
                    stream,
                    env=ctx.env,
                    action="approve policy --floor key",
                    owner_command="safo approve policy --floor key",
                ).rstrip("\n")
                != phrase
            ):
                raise ConfigError("policy change declined")
        _sudo_preflight(ctx, args)
        try:
            result = subprocess.run(["sudo", "--", "/bin/sh", "-s", "--"], input=content, text=True, check=False)  # noqa: S607
        except OSError:
            raise ConfigError("policy change failed") from None
        if result.returncode:
            raise ConfigError("policy change failed")
        if hooks.approval_policy() != ("key", models):
            raise ConfigError("policy read-back failed")
        ctx.say("key policy floor read-back verified")
        return 0
    if args.challenge == "setup":
        if (
            args.key_command
            or args.key_label
            or args.list
            or args.label
            or args.check
            or args.accept_weaker
            or args.file
            or args.allow_unlocked_replace
            or args.print_script
            or args.bootstrap
            or getattr(args, "passphrase", False)
            or args.accept_passwordless_sudo
            or args.key
            or args.i_understand_lockout
            or args.gui
            or args.no_gui
        ):
            raise ConfigError("use approve setup without options")
        return _setup(ctx, args)
    if args.challenge == "method":
        return _method(ctx, args)
    if args.challenge == "doctor":
        return _doctor(ctx, args)
    if args.challenge == "keys":
        if args.key_command == "setup":
            from safo.key_enroll_ux import setup_keys

            return setup_keys(ctx, args)
        if args.key_command not in ("list", "add", "revoke", "remove") or args.list or args.gui or args.no_gui:
            raise ConfigError("use approve keys list")
        if args.bootstrap and args.key_command != "add":
            raise ConfigError("bootstrap is only for keys add")
        if getattr(args, "passphrase", False) and args.key_command != "add":
            raise ConfigError("passphrase is only for keys add")
        if args.bootstrap:
            problem = bootstrap_problem(
                hooks.MODEL_SIGNERS.parent, hooks.MODEL_SIGNERS, hooks.MODEL_REVOKED, TRUST_OWNER_UID, TRUST_WALK_ROOT
            )
            if problem:
                raise ConfigError(problem)
            roster = geminisign.Roster((), frozenset(), True)
        else:
            if args.key_command == "add" and not os.path.lexists(hooks.MODEL_SIGNERS):
                raise ConfigError("model key roster unavailable; use --bootstrap for initial enrollment")
            if args.key_command in ("add", "revoke", "remove"):
                for path in (hooks.MODEL_SIGNERS, hooks.MODEL_REVOKED):
                    problem = trust_path_problem(path, TRUST_OWNER_UID, TRUST_WALK_ROOT)
                    if problem:
                        raise ConfigError(problem)
            try:
                roster = geminisign.load_roster(
                    geminisign.Trust(hooks.MODEL_SIGNERS, hooks.MODEL_REVOKED),
                    enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE,
                )
            except (gemini.RefusedError, OSError, ValueError):
                raise ConfigError("model key roster unavailable") from None
        if args.key_command == "remove":
            if args.label or args.key or (args.check and args.key_label):
                raise ConfigError("use approve keys remove LABEL or --check LABEL")
            label = args.check or args.key_label or ""
            if not geminisign.LABEL.fullmatch(label):
                raise ConfigError("invalid key label")
            found = next((k for k in roster.keys if k.label == label), None)
            if args.check:
                if found is not None:
                    raise ConfigError("key still present")
                ctx.say(f"{label} removed")
                return 0
            if found is None:
                raise ConfigError("key not found")
            if not roster.is_revoked(found):
                raise ConfigError("revoke first")
            _sudo_preflight(ctx, args)
            _guard_lockout(ctx, args, roster, found)
            return _remove_key(ctx, found, args)
        if args.key_command == "revoke":
            if args.label or args.key or (args.check and args.key_label):
                raise ConfigError("use approve keys revoke LABEL or --check LABEL")
            label = args.check or args.key_label
            found = next((k for k in roster.keys if k.label == label), None)
            if args.check:
                if found is None or not roster.is_revoked(found):
                    raise ConfigError("revocation not found")
                ctx.say(f"{found.label} {found.fingerprint} revoked")
                return 0
            if found is None or roster.is_revoked(found):
                raise ConfigError("active key not found")
            _sudo_preflight(ctx, args)
            _guard_lockout(ctx, args, roster, found)
            return _revoke_key(ctx, found, args)
        if args.key_label:
            raise ConfigError("use approve keys list")
        if args.key_command == "add":
            if args.check:
                if args.label or args.key:
                    raise ConfigError("check cannot be combined with label or key")
                found = next((k for k in roster.keys if k.label == args.check), None)
                if found is None or not found.require_pin:
                    raise ConfigError("enrollment not found")
                date = _enrollment_date(found.comment)
                if date == "unknown":
                    raise ConfigError("enrollment date missing")
                ctx.say(f"{found.label} {found.fingerprint} enrolled {date}")
                return 0
            _sudo_preflight(ctx, args)
            return _add_key(ctx, args, roster)
        if args.label or args.key or args.check:
            raise ConfigError("use approve keys list")
        ctx.say("LABEL FINGERPRINT STATE ENROLLED")
        for enrolled in roster.keys:
            comment = _enrollment_date(enrolled.comment)
            ctx.say(
                f"{enrolled.label} {enrolled.fingerprint} "
                f"{'revoked' if roster.is_revoked(enrolled) else 'active'} {comment}"
            )
        return 0
    if (
        args.key_command
        or args.key_label
        or args.label
        or args.check
        or args.print_script
        or getattr(args, "passphrase", False)
    ):
        raise ConfigError("use approve keys list")
    base = ctx.env.get("XDG_STATE_HOME", "")
    if not base or not Path(base).is_absolute():
        base = str(ctx.home / ".local" / "state")
    store = keyapproval.Store(
        Path(base) / "safo" / "model-approvals",
        hooks.MODEL_SIGNERS,
        hooks.MODEL_REVOKED,
    )
    now = ctx.now.astimezone(dt.UTC).replace(microsecond=0)
    records = store.challenge_records()
    lifetime = dt.timedelta(minutes=keyapproval.CHALLENGE_LIFE_MINUTES)
    challenges = [
        item
        for item in records
        if (created := parse_stamp(item.created)) is not None and created <= now < created + lifetime
    ]
    expired = [item for item in records if (created := parse_stamp(item.created)) is None or now >= created + lifetime]
    if args.latest and (args.challenge or args.list):
        raise ConfigError("--latest cannot be combined with an id or --list")
    if args.list:
        for item in challenges:
            created = parse_stamp(item.created)
            if created is None:
                continue
            left = int((created + lifetime - now).total_seconds() // 60)
            ctx.say(f"{item.id} {item.model} {item.brief_digest[:16]} {left} min left")
        for item in sorted(
            expired, key=lambda x: parse_stamp(x.created) or dt.datetime.min.replace(tzinfo=dt.UTC), reverse=True
        )[:3]:
            created = parse_stamp(item.created)
            age = f" {int((now - created - lifetime).total_seconds() // 60)} minutes ago" if created else ""
            ctx.say(f"{item.id} {item.model} expired{age}")
        return 0
    stream = ctx.stdin if ctx.stdin is not None else sys.stdin
    safe_challenge = (
        args.challenge if isinstance(args.challenge, str) and re.fullmatch(r"[0-9a-fA-F]{1,64}", args.challenge) else ""
    )
    owner_cmd = f"safo approve {shlex.quote(safe_challenge)}" if safe_challenge else "safo approve --latest"
    askgate.require_interactive(
        ctx.env,
        action="model approval",
        owner_command=owner_cmd,
        non_interactive=bool(getattr(args, "non_interactive", False)),
        stdin=stream,
        stdout=ctx.out,
    )
    if ctx.dry_run:
        raise ConfigError("model approval cannot run in dry-run mode")
    if args.latest:
        if not challenges:
            raise ConfigError("no pending challenge; use --list")
        challenges.sort(key=lambda item: item.created, reverse=True)
        if len(challenges) > 1 and parse_stamp(challenges[0].created) == parse_stamp(challenges[1].created):
            raise ConfigError("newest challenge is ambiguous; use --list and a longer prefix")
        challenge = challenges[0]
    else:
        matches = [
            item
            for item in records
            if args.challenge and len(args.challenge) >= 12 and item.brief_digest.startswith(args.challenge)
        ]
        if len(matches) > 1:
            raise ConfigError("ambiguous challenge prefix; use --list and a longer prefix")
        if not matches:
            raise ConfigError("no challenge matches that prefix; use --list")
        challenge = matches[0]
        created = parse_stamp(challenge.created)
        if created is None or now >= created + lifetime:
            age = f" {int((now - created - lifetime).total_seconds() // 60)} minutes ago" if created else ""
            raise ConfigError(f"challenge {challenge.id[:8]} expired{age}: ask for a new one")
        if created > now:
            raise ConfigError("no challenge matches that prefix; use --list")
    scan = not _explicit_key(ctx, args)
    candidates: list[tuple[str, str, geminisign.Enrolled]] = []
    skipped: list[str] = []
    if scan:
        try:
            candidates, skipped = _scan_candidates(ctx, args)
            key = candidates[0][0]
        except ConfigError as scan_failure:
            # Nothing to scan: fall back to the plain lookup, and keep the scan's message (it names skipped keys).
            scan = False
            try:
                key = _signing_key(ctx, args)
            except ConfigError:
                raise scan_failure from None
    else:
        key = _signing_key(ctx, args)
    excerpt = challenge.excerpt.replace("\\\\n", "\\n").replace("\\n", "\n")
    lines = excerpt.split("\n")
    created = parse_stamp(challenge.created)
    if created is None:
        raise ConfigError("challenge expired: ask for a new one")
    age_minutes = int((now - created).total_seconds() // 60)
    ctx.say(f"{challenge.model} {challenge.brief_digest[:16]} {age_minutes} minutes old {lines[0]}")
    for line in lines[1:]:
        ctx.say(f"    {line}")
    ctx.say(challenge.issue)
    ctx.say("Approve this dispatch? [y/N]")
    if (
        askgate.read_line_bounded(
            stream,
            env=ctx.env,
            action="model approval",
            owner_command=owner_cmd,
        )
        .strip()
        .lower()
        != "y"
    ):
        raise ConfigError("model approval declined")
    ctx.say("Reason:")
    reason = askgate.read_line_bounded(
        stream,
        env=ctx.env,
        action="model approval reason",
        owner_command=owner_cmd,
    ).strip()
    if not reason:
        raise ConfigError("a nonempty reason is required")
    now = _clock()
    created = parse_stamp(challenge.created)
    if created is None or not created <= now < created + dt.timedelta(minutes=keyapproval.CHALLENGE_LIFE_MINUTES):
        raise ConfigError("challenge expired")
    lifetime = dt.timedelta(minutes=keyapproval.CHALLENGE_LIFE_MINUTES)
    expiry = min(now + lifetime, created + lifetime)

    def stamp(value: dt.datetime) -> str:
        return value.isoformat(timespec="seconds").replace("+00:00", "Z")

    payload = geminisign.canonical(
        {
            "version": 1,
            "purpose": geminisign.MODEL_APPROVAL_NAMESPACE,
            "model": challenge.model,
            "brief_digest": challenge.brief_digest,
            "reason_sha256": hashlib.sha256(reason.encode("utf-8")).hexdigest(),
            "created": stamp(now),
            "expires_at": stamp(expiry),
            "nonce": secrets.token_hex(16),
        }
    )
    sign_env = _signing_environment(
        ctx.env,
        challenge.model,
        challenge.brief_digest,
        stamp(expiry),
        gui=args.gui,
        no_gui=args.no_gui,
        tty=_terminal_available(),
    )
    try:
        try:
            if scan:
                signature = _sign_first(ctx, candidates, skipped, payload.encode("ascii"), sign_env, expiry)
            else:
                signature = geminisign.sign(key, payload.encode("ascii"), geminisign.MODEL_APPROVAL_NAMESPACE, sign_env)
        except gemini.RefusedError as failure:
            if isinstance(failure, geminisign.WrongSecurityKey):
                try:
                    public = Path(key if key.endswith(".pub") else key + ".pub").read_text(encoding="ascii").split()
                    blob = base64.b64decode(public[1], validate=True)
                    roster = geminisign.load_roster(
                        geminisign.Trust(hooks.MODEL_SIGNERS, hooks.MODEL_REVOKED),
                        enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE,
                    )
                    labels = [item.label for item in roster.keys if item.blob == blob]
                    label = labels[0] if len(labels) == 1 else None
                except (OSError, UnicodeError, ValueError, IndexError, gemini.RefusedError):
                    label = None
                failure.args = geminisign.WrongSecurityKey.for_label(label).args
            after_failure = _clock()
            if challenge in store.challenges(after_failure):
                minutes = max(1, int((created + lifetime - after_failure).total_seconds() // 60))
                ctx.say(
                    f"challenge {challenge.id[:8]} is still valid for {minutes} minutes: "
                    "run the same command again to retry"
                )
            else:
                ctx.say(f"challenge {challenge.id[:8]} has expired: ask for a new one")
            raise
        after = _clock()
        if not now <= after < expiry:
            raise ConfigError("challenge expired during signing")
        ident = store.put(payload, signature)
    except (OSError, ValueError, UnicodeError):
        raise ConfigError("model approval could not be written") from None
    ctx.say(f"{ident} {challenge.model} {stamp(expiry)}")
    return 0


register_local(LocalMode("approve", "sign a model approval at a terminal", add_arguments, run))
