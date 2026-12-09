# SPDX-License-Identifier: Apache-2.0
"""Create a short-lived signed model approval at a terminal."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import os
import secrets
import shutil
import stat
import sys
from collections.abc import Mapping
from pathlib import Path

from safo import askpass, gemini, geminisign, hooks, keyapproval
from safo.broker.records import parse_stamp
from safo.context import LocalContext
from safo.errors import ConfigError
from safo.localfiles import add_agents_arguments, agents_path, load_agents_for
from safo.modes import LocalMode, register_local


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("challenge", nargs="?")
    parser.add_argument("key_command", nargs="?", choices=("list",))
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--key", default="")
    gui = parser.add_mutually_exclusive_group()
    gui.add_argument("--gui", action="store_true", help="force the dialog")
    gui.add_argument("--no-gui", action="store_true", help="require terminal prompts")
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


def _signing_key(ctx: LocalContext, args: argparse.Namespace) -> str:
    message = "Set a valid signing key with --key, SAFO_APPROVAL_KEY, or hooks.approval_key_file"
    key = args.key or ctx.env.get("SAFO_APPROVAL_KEY", "")
    if not key and agents_path(ctx, args).is_file():
        key = load_agents_for(ctx, args).hooks.approval_key_file
    try:
        path = Path(key)
        info = path.stat()
        if (
            not key
            or not path.is_absolute()
            or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or not info.st_mode & stat.S_IRUSR
            or (not key.endswith(".pub") and not Path(key + ".pub").is_file())
        ):
            raise ValueError
    except (OSError, ValueError):
        raise ConfigError(message) from None
    return key


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    if args.challenge == "keys":
        if args.key_command != "list" or args.list or args.key or args.gui or args.no_gui:
            raise ConfigError("use approve keys list")
        try:
            roster = geminisign.load_roster(
                geminisign.Trust(hooks.MODEL_SIGNERS, hooks.MODEL_REVOKED),
                enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE,
            )
        except (gemini.RefusedError, OSError, ValueError):
            raise ConfigError("model key roster unavailable") from None
        for enrolled in roster.keys:
            comment = enrolled.comment
            if not comment or not comment.isprintable() or "/" in comment or "\\" in comment:
                comment = "unknown"
            ctx.say(
                f"{enrolled.label} {enrolled.fingerprint} "
                f"{'revoked' if roster.is_revoked(enrolled) else 'active'} {comment}"
            )
        return 0
    if args.key_command:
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
    challenges = store.challenges(now)
    if args.list:
        for item in challenges:
            created = parse_stamp(item.created)
            if created is None:
                continue
            age = int((now - created).total_seconds() // 60)
            ctx.say(f"{item.id} {item.model} {item.brief_digest[:16]} {age} minutes")
        return 0
    try:
        stream = ctx.stdin if ctx.stdin is not None else sys.stdin
        terminal = stream.isatty() and ctx.out.isatty()
    except (AttributeError, OSError, ValueError):
        terminal = False
    if not terminal:
        raise ConfigError("model approval requires terminal input and output")
    if ctx.dry_run:
        raise ConfigError("model approval cannot run in dry-run mode")
    matches = [
        item
        for item in challenges
        if args.challenge and len(args.challenge) >= 12 and item.brief_digest.startswith(args.challenge)
    ]
    if len(matches) != 1:
        raise ConfigError("challenge not unique or not found; use --list and a longer prefix")
    challenge = matches[0]
    key = _signing_key(ctx, args)
    excerpt = challenge.excerpt.replace("\\\\n", "\\n").replace("\\n", "\n")
    lines = excerpt.split("\n")
    ctx.say(f"{challenge.model} {challenge.brief_digest[:16]} {lines[0]}")
    for line in lines[1:]:
        ctx.say(f"    {line}")
    ctx.say(challenge.issue)
    ctx.say("Approve this dispatch? [y/N]")
    if stream.readline().strip().lower() != "y":
        raise ConfigError("model approval declined")
    ctx.say("Reason:")
    reason = stream.readline().strip()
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
        signature = geminisign.sign(key, payload.encode("ascii"), geminisign.MODEL_APPROVAL_NAMESPACE, sign_env)
        after = _clock()
        if not now <= after < expiry:
            raise ConfigError("challenge expired during signing")
        ident = store.put(payload, signature)
    except (OSError, ValueError, UnicodeError):
        raise ConfigError("model approval could not be written") from None
    ctx.say(f"{ident} {challenge.model} {stamp(expiry)}")
    return 0


register_local(LocalMode("approve", "sign a model approval at a terminal", add_arguments, run))
