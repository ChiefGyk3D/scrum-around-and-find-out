# SPDX-License-Identifier: Apache-2.0
"""Interactive enrollment and selection of hardware approval keys."""

from __future__ import annotations

import argparse
import os
import re
import select
import signal
import stat
import subprocess
import sys
import time
from contextlib import suppress
from pathlib import Path

from safo import askgate, gemini, geminisign, hooks, trust
from safo.context import LocalContext
from safo.errors import ConfigError

Candidate = tuple[str, str, geminisign.Enrolled]

PRINT_SCRIPT_HINT = "Pass --print-script to inspect the full sudo update script before applying."


def format_apply_summary(
    *,
    action: str,
    target: Path,
    expected_sha256: str,
    backup: str,
    label: str | None = None,
    fingerprint: str | None = None,
) -> str:
    """Format a concise human-readable summary for interactive trust updates."""
    lines = [f"Action: {action}", f"Target: {target}"]
    key_parts = [part for part in (label, fingerprint) if part]
    if key_parts:
        lines.append(f"Key: {' '.join(key_parts)}")
    lines.append(f"Backup dir: {backup}")
    lines.append(f"Expected SHA-256: {expected_sha256}")
    lines.append(PRINT_SCRIPT_HINT)
    return "\n".join(lines) + "\n"


def _root_executable(info: os.stat_result) -> bool:
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == 0
        and not info.st_mode & (trust.GROUP_OR_OTHER_WRITE | stat.S_ISUID | stat.S_ISGID)
        and bool(info.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
    )


def _ykman_header(path: Path) -> bytes:
    """Inspect only resolved system files whose entire path is controlled by root."""
    if str(path.parent) not in trust.SYSTEM_EXECUTABLE_DIRS:
        return b""
    for parent in reversed(path.parents):
        info = os.lstat(parent)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & trust.GROUP_OR_OTHER_WRITE:
            return b""
    before = os.lstat(path)
    if not _root_executable(before):
        return b""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        opened = os.fstat(fd)
        if not _root_executable(opened) or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            return b""
        return os.read(fd, 128)
    finally:
        os.close(fd)


def _ykman_command() -> list[str] | None:
    """Keep the system Python launcher exception local to the optional inventory query."""
    binary = trust.trusted_executable("ykman")
    if binary:
        return [binary, "list"]
    for directory in trust.SYSTEM_EXECUTABLE_DIRS:
        try:
            script = Path(directory, "ykman").resolve(strict=True)
            line, newline, _ = _ykman_header(script).partition(b"\n")
            match = re.fullmatch(rb"#!\s*(/(?:usr/local/bin|usr/bin|bin)/python3(?:\.[0-9]{1,2})?)\s*", line)
            if not newline or not match:
                continue
            interpreter = Path(match[1].decode("ascii")).resolve(strict=True)
            if _ykman_header(interpreter).startswith(trust.ELF_MAGIC):
                return [str(interpreter), "-I", str(script), "list"]
        except (OSError, RuntimeError):
            continue
    return None


def _inventory(command: list[str]) -> bytes | None:
    """Bound both pipe reads and child exit by one deadline."""
    deadline = time.monotonic() + 5
    with subprocess.Popen(  # noqa: S603 - fixed arguments, trusted system executable
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        shell=False,
        start_new_session=True,
    ) as child:
        try:
            if child.stdout is None:
                return None
            fd = child.stdout.fileno()
            data = bytearray()
            while len(data) <= 512:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
                    return None
                chunk = os.read(fd, 513 - len(data))
                if not chunk:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or child.wait(timeout=remaining):
                        return None
                    return bytes(data)
                data.extend(chunk)
            return None
        finally:
            if child.returncode is None:
                # Kill the whole session's process group before the context manager reaps the leader.
                with suppress(ProcessLookupError):
                    os.killpg(child.pid, signal.SIGKILL)


def _suggest_label() -> str | None:
    """Treat device inventory as a hint only. Never forward tool output or errors."""
    command = _ykman_command()
    if not command:
        return None
    try:
        output = _inventory(command)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    if output is None:
        return None
    # Match a single device line. Discard firmware, interfaces and all but the serial suffix.
    match = re.fullmatch(
        rb"(YubiKey(?: [A-Za-z0-9-]+)*) (?:\([^()\r\n]*\) )?(?:\[[^\]\r\n]*\] )?Serial: ([0-9]{4,})\r?\n?",
        output,
    )
    if not match or re.search(rb"[0-9]{4}", match[1]):
        return None
    model = match[1].decode("ascii").lower().replace(" ", "-")
    model = re.sub(r"-+", "-", model).strip("-")
    label = model + "-" + match[2][-3:].decode("ascii")
    return label if geminisign.LABEL.fullmatch(label) else None


def _existing_labels() -> set[str]:
    """Only a hint for prompts. Enrollment still validates the live trust files."""
    try:
        data = geminisign.read_trust_file(hooks.MODEL_SIGNERS, 0, "allowed-signers file")
        keys = geminisign.parse_signers(data.decode("utf-8"), enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE)
        return {key.label for key in keys}
    except (OSError, ValueError, gemini.RefusedError):
        return set()


def _free_label(used: set[str]) -> str:
    if "key-1" not in used:
        return "key-1"
    for index in range(2, 1000):
        if f"backup-key-{index}" not in used:
            return f"backup-key-{index}"
    raise ConfigError("no free default key nickname")


def setup_keys(ctx: LocalContext, args: argparse.Namespace) -> int:
    """Collect one nickname at a time and delegate every enrollment to keys add."""
    from safo.modes import approve

    incompatible = (
        "list latest check accept_weaker allow_unlocked_replace file floor print_script bootstrap passphrase "
        "accept_passwordless_sudo i_understand_lockout gui no_gui"
    )
    if any(getattr(args, name) for name in incompatible.split()) or any(
        value is not None for value in (args.key_label, args.label, args.key)
    ):
        raise ConfigError("use approve keys setup without options")
    if ctx.dry_run:
        raise ConfigError("key setup cannot run in dry-run mode")
    stream = ctx.stdin if ctx.stdin is not None else sys.stdin
    action = "approve keys setup"
    askgate.require_interactive(
        ctx.env,
        action=action,
        owner_command="safo " + action,
        non_interactive=args.non_interactive,
        stdin=stream,
        stdout=ctx.out,
        require_controlling_tty=True,
        terminal_check=approve._terminal_available,
    )

    def prompt(message: str) -> str:
        ctx.say(message)
        ctx.out.flush()
        line = askgate.read_line_bounded(stream, env=ctx.env, action=action, owner_command="safo " + action)
        if not line.endswith("\n"):
            raise ConfigError("key setup canceled")
        return line.removesuffix("\n")

    ctx.say("We recommend two separate devices, one active key and one backup stored apart.")
    count = prompt("Setting up hardware keys: how many are we setting up? [2]") or "2"
    if not re.fullmatch("[1-8]", count):
        raise ConfigError("choose a number from 1 to 8")
    if count == "1":
        ctx.say("Warning! With no backup, losing your only key can lock you out of approvals.")
        if prompt("Continue with one key? [y/N]").lower() not in ("y", "yes"):
            raise ConfigError("key setup canceled")
    bootstrap = not os.path.lexists(hooks.MODEL_SIGNERS)
    used = set() if bootstrap else _existing_labels()
    for index in range(1, int(count) + 1):
        if prompt(f"Insert only key {index} of {count} and press Enter.").strip():
            raise ConfigError("expected Enter")
        suggestion = _suggest_label()
        if suggestion is None:
            ctx.say("No unique model detected. Try the model and last 3 digits of the serial.")
        if suggestion is None or suggestion in used:
            suggestion = _free_label(used)
        label = prompt(f"Nickname (press Enter to accept or type a replacement) [{suggestion}]") or suggestion
        if not geminisign.LABEL.fullmatch(label) or ".." in label or re.search("[0-9]{4}", label):
            raise ConfigError(
                "Use 1 to 64 lowercase letters, digits, dots, underscores or hyphens. "
                "Start with a letter or digit and avoid double dots or more than 3 consecutive digits."
            )
        if label in used:
            raise ConfigError("duplicate label")
        options = argparse.Namespace(**vars(args))
        options.label = label
        result = approve._setup_add(ctx, options, bootstrap and index == 1)
        if result:
            return result
        used.add(label)
    return 0


def pick_key(ctx: LocalContext, candidates: list[Candidate]) -> list[Candidate]:
    """Select exactly one key at a terminal. Keep roster order for unattended retries."""
    stream = ctx.stdin if ctx.stdin is not None else sys.stdin
    groups: dict[bytes, list[Candidate]] = {}
    for candidate in candidates:
        groups.setdefault(candidate[2].blob, []).append(candidate)
    if len(groups) < 2 or not stream.isatty():
        return candidates
    for index, group in enumerate(groups.values(), 1):
        handle, label, _ = group[0]
        ctx.say(f"{index}. {label} ({Path(handle).name})")
    ctx.say("Choose a key by number [1]")
    ctx.out.flush()
    answer = askgate.read_line_bounded(
        stream, env=ctx.env, max_bytes=16, action="choose key", owner_command="safo approve grant"
    )
    if not answer.endswith("\n"):
        raise ConfigError("key selection canceled or too long")
    choice = answer.removesuffix("\n") or "1"
    for index, group in enumerate(groups.values(), 1):
        if choice == str(index):
            return group
    raise ConfigError("invalid key selection")


def handle_blob(handle: str) -> bytes | None:
    """Check the directory, private handle metadata and public key again before each touch."""
    from safo.modes import approve

    path = Path(handle)
    try:
        if (
            not trust.trusted_directory_chain(path.parent)
            or path.parent.lstat().st_mode & 0o022
            or approve._handle_path_problem(handle)
            or path.lstat().st_mode & 0o022
        ):
            return None
        public = path if handle.endswith(".pub") else Path(handle + ".pub")
        directory = os.open(public.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            blob = approve._read_pub_blob(directory, public.name)
        finally:
            os.close(directory)
        return blob if isinstance(blob, bytes) else None
    except (OSError, ValueError):
        return None


def signing_candidates(
    ctx: LocalContext, policy: geminisign.Trust, deadline: float, key: str | None
) -> list[Candidate]:
    """Resolve an explicit selection, a configured preference, or the trusted local inventory."""
    from safo.modes import approve

    roster = geminisign.load_roster(policy, enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE)
    enrolled = {
        item.blob: item
        for item in roster.keys
        if item.hardware and not geminisign.unusable_reason(item, policy, roster)
    }
    ctx.say(f"1 hardware key signature required ({len(enrolled)} enrolled)")
    ctx.out.flush()
    args = argparse.Namespace(key=key, agents=None, agents_local=None)
    label = key if key is not None and geminisign.LABEL.fullmatch(key) else None
    if label is None and approve._explicit_key(ctx, args):
        if key is not None:
            path = ctx.home / key[2:] if key.startswith("~/") else Path(key)
            if path.parent != ctx.home / ".ssh" or ".." in path.parts:
                raise ConfigError("choose an enrolled label or a trusted key path in ~/.ssh")
            args.key = str(path)
        handle = approve._signing_key(ctx, args)
        blob = handle_blob(handle)
        if blob is None or blob not in enrolled:
            if key is None:
                raise ValueError("configured signing key is unavailable or not enrolled")
            raise ConfigError("selected signing key is unavailable or not enrolled")
        item = enrolled[blob]
        return [(handle, item.label, item)]

    try:
        scanned, _ = approve._scan_candidates(ctx, args, deadline=deadline, max_handles=approve.GUARD_SCAN_MAX_HANDLES)
    except ConfigError:
        if label is None:
            raise ConfigError("no usable enrolled hardware key in ~/.ssh") from None
        scanned = []
    available: list[Candidate] = []
    for handle, name, item in scanned:
        if Path(handle).parent != ctx.home / ".ssh":
            continue
        if item.blob in enrolled and enrolled[item.blob].label == name and handle_blob(handle) == item.blob:
            available.append((handle, name, item))
    if label is not None:
        matches = [candidate for candidate in available if candidate[1] == label]
        # The configured handle can have a custom filename outside the default scan pattern.
        args.key = None
        if approve._explicit_key(ctx, args):
            with suppress(ConfigError):
                handle = approve._signing_key(ctx, args)
                if Path(handle).parent == ctx.home / ".ssh":
                    blob = handle_blob(handle)
                    if blob is not None and blob in enrolled and enrolled[blob].label == label:
                        matches.append((handle, label, enrolled[blob]))
        if not matches:
            raise ConfigError("unknown or unavailable enrolled key label")
        deduped = list({str(Path(candidate[0])): candidate for candidate in matches}.values())
        return sorted(deduped, key=lambda candidate: candidate[0].endswith(".pub"))
    return pick_key(ctx, available)
