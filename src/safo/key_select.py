# SPDX-License-Identifier: Apache-2.0
"""Hardware key ordering hints, last-used preference, and interactive quick-pick.

All ordering helpers in this module are non-authoritative UI hints. Full
cryptographic verification against the root-owned allowed-signers roster,
hardware user presence, and verify-required still applies on every signature.
"""

from __future__ import annotations

import os
import re
import secrets
import select
import shutil
import signal
import stat
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from collections.abc import Set as AbstractSet
from contextlib import suppress
from pathlib import Path

from safo import askgate, geminisign
from safo.context import LocalContext
from safo.errors import ConfigError

Candidate = tuple[str, str, geminisign.Enrolled]

YKMAN_TIMEOUT_SECONDS = 1.0
_MAX_YKMAN_OUTPUT_BYTES = 4096
_MAX_YKMAN_LINES = 32
_MAX_HINT_BYTES = 256
_SERIAL_LINE = re.compile(r"^[0-9]{3,20}$")
_LABEL_SUFFIX_TOKEN = re.compile(r"(?<=-)[0-9]{3}(?=-|$)")
_STATE_SUBDIR = "safo"
_LAST_KEY_FILENAME = "last-approval-key"


def _read_bounded_stdout(cmd: list[str], *, timeout: float) -> str | None:
    """Run cmd with no shell and bound both pipe reads and exit by one monotonic deadline."""
    deadline = time.monotonic() + timeout
    with subprocess.Popen(  # noqa: S603 - resolved absolute binary, fixed args, no shell
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        shell=False,
        start_new_session=True,
    ) as child:
        try:
            if child.stdout is None:
                return None
            fd = child.stdout.fileno()
            data = bytearray()
            while len(data) <= _MAX_YKMAN_OUTPUT_BYTES:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
                    return None
                chunk = os.read(fd, (_MAX_YKMAN_OUTPUT_BYTES + 1) - len(data))
                if not chunk:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or child.wait(timeout=remaining) != 0:
                        return None
                    return data.decode("utf-8", errors="ignore")
                data.extend(chunk)
            return None
        finally:
            if child.returncode is None:
                with suppress(ProcessLookupError):
                    os.killpg(child.pid, signal.SIGKILL)


def attached_serials(
    env: Mapping[str, str] | None = None,
    *,
    timeout: float = YKMAN_TIMEOUT_SECONDS,
) -> frozenset[str]:
    """Return last-3-digit serial suffixes of attached YubiKeys, or empty on any error.

    Runs ``ykman list --serials`` with a strict bounded timeout and bounded
    pipe read. Full serial numbers are never stored, returned, or logged.
    """
    raw_path = env.get("PATH") if env is not None else os.environ.get("PATH")
    if not raw_path:
        return frozenset()
    binary = shutil.which("ykman", path=raw_path)
    if not binary or not os.path.isabs(binary):
        return frozenset()
    try:
        stdout = _read_bounded_stdout([binary, "list", "--serials"], timeout=timeout)
    except (OSError, UnicodeError, subprocess.SubprocessError, ValueError):
        return frozenset()
    if not stdout:
        return frozenset()
    suffixes: set[str] = set()
    for line in stdout.splitlines()[:_MAX_YKMAN_LINES]:
        raw = line.strip()
        if _SERIAL_LINE.fullmatch(raw):
            suffixes.add(raw[-3:])
    return frozenset(suffixes)


def label_matches_suffix(label: str, suffixes: AbstractSet[str]) -> bool:
    """Return True if label contains a -NNN- or trailing -NNN token in suffixes."""
    if not suffixes:
        return False
    return any(token in suffixes for token in _LABEL_SUFFIX_TOKEN.findall(label))


def order_candidates(
    candidates: Sequence[Candidate],
    *,
    attached_suffixes: AbstractSet[str] = frozenset(),
    last_label: str | None = None,
) -> list[Candidate]:
    """Return candidates ordered by attached serial suffix hint, then last-used label."""

    def _priority(candidate: Candidate) -> tuple[int, int]:
        label = candidate[1]
        is_attached = 0 if (attached_suffixes and label_matches_suffix(label, attached_suffixes)) else 1
        is_last = 0 if (last_label is not None and label == last_label) else 1
        return (is_attached, is_last)

    return sorted(candidates, key=_priority)


def state_hint_path(home: Path, env: Mapping[str, str] | None = None) -> Path:
    """Return the path for the non-authoritative last-used approval key hint."""
    base = (env or {}).get("XDG_STATE_HOME", "")
    state_root = Path(base) if base and Path(base).is_absolute() else home / ".local" / "state"
    return state_root / _STATE_SUBDIR / _LAST_KEY_FILENAME


def _open_state_dir(directory: Path, *, create: bool) -> int | None:
    """Walk every component from root with O_NOFOLLOW and verify ownership on the final dir."""
    if not directory.is_absolute() or ".." in directory.parts:
        return None
    parts = [part for part in directory.parts if part not in ("", "/", ".")]
    if not parts:
        return None
    try:
        cur_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        for part in parts:
            try:
                next_fd = os.open(
                    part,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                    dir_fd=cur_fd,
                )
            except FileNotFoundError:
                if not create:
                    os.close(cur_fd)
                    return None
                with suppress(FileExistsError):
                    os.mkdir(part, stat.S_IRWXU, dir_fd=cur_fd)
                next_fd = os.open(
                    part,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                    dir_fd=cur_fd,
                )
            os.close(cur_fd)
            cur_fd = next_fd
        info = os.fstat(cur_fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
            os.close(cur_fd)
            return None
        if create:
            # Owner-only directory (0700): stricter than 0644, execute bit required for traversal.
            os.fchmod(cur_fd, stat.S_IRWXU)
        return cur_fd
    except OSError:
        os.close(cur_fd)
        return None


def read_last_key_label(home: Path, env: Mapping[str, str] | None = None) -> str | None:
    """Read the last-used enrolled key label hint, failing silent on any error."""
    path = state_hint_path(home, env)
    dir_fd = _open_state_dir(path.parent, create=False)
    if dir_fd is None:
        return None
    try:
        fd = os.open(
            path.name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=dir_fd,
        )
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_size > _MAX_HINT_BYTES:
                return None
            raw = os.read(fd, _MAX_HINT_BYTES + 1)
        finally:
            os.close(fd)
    except OSError:
        return None
    finally:
        os.close(dir_fd)
    if len(raw) > _MAX_HINT_BYTES:
        return None
    try:
        label = raw.decode("ascii").strip()
    except UnicodeDecodeError:
        return None
    return label if geminisign.LABEL.fullmatch(label) else None


def write_last_key_label(home: Path, label: str, env: Mapping[str, str] | None = None) -> bool:
    """Atomically store the last-used enrolled key label (0600 in 0700 dir), failing silent."""
    if not geminisign.LABEL.fullmatch(label):
        return False
    path = state_hint_path(home, env)
    dir_fd = _open_state_dir(path.parent, create=True)
    if dir_fd is None:
        return False
    tmp_name = f".{_LAST_KEY_FILENAME}.{secrets.token_hex(6)}.tmp"
    created_tmp = False
    try:
        with suppress(FileNotFoundError):
            existing = os.lstat(path.name, dir_fd=dir_fd)
            if not stat.S_ISREG(existing.st_mode) or existing.st_uid != os.getuid():
                return False
        fd = os.open(
            tmp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            0o600,
            dir_fd=dir_fd,
        )
        created_tmp = True
        try:
            os.fchmod(fd, 0o600)
            payload = (label + "\n").encode("ascii")
            written = 0
            while written < len(payload):
                count = os.write(fd, payload[written:])
                if count <= 0:
                    return False
                written += count
        finally:
            os.close(fd)
        os.replace(tmp_name, path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        created_tmp = False
        return True
    except OSError:
        return False
    finally:
        if created_tmp:
            with suppress(OSError):
                os.unlink(tmp_name, dir_fd=dir_fd)
        os.close(dir_fd)


def choose_candidate_order(
    ctx: LocalContext,
    candidates: Sequence[Candidate],
    *,
    attached_suffixes: AbstractSet[str] | None = None,
    last_label: str | None = None,
    interactive: bool | None = None,
    owner_command: str = "safo approve",
) -> list[Candidate]:
    """Order signing candidates using attached-key auto-detect and interactive quick-pick.

    - If auto-detect narrows attached keys to exactly 1 matching enrolled key,
      that key is moved to index 0 and no menu is shown.
    - Otherwise, when 2+ distinct enrolled keys exist and an interactive owner
      TTY is available, show a compact numbered menu (number + Enter, or Enter
      for default) with the last-used key first when present, and move the
      chosen key to index 0 with remaining candidates as fallback.
    - Never hangs or prompts when non-interactive / no TTY.
    """
    if len(candidates) <= 1:
        return list(candidates)

    suffixes = attached_serials(ctx.env) if attached_suffixes is None else attached_suffixes
    hint = read_last_key_label(ctx.home, ctx.env) if last_label is None else last_label
    ordered = order_candidates(candidates, attached_suffixes=suffixes, last_label=hint)

    matched_labels = {
        candidate[1] for candidate in ordered if suffixes and label_matches_suffix(candidate[1], suffixes)
    }
    if len(matched_labels) == 1:
        return ordered

    unique_labels = list(dict.fromkeys(candidate[1] for candidate in ordered))
    if len(unique_labels) < 2:
        return ordered

    stream = ctx.stdin if ctx.stdin is not None else sys.stdin
    if interactive is None:
        is_tty = bool(getattr(stream, "isatty", lambda: False)()) and bool(getattr(ctx.out, "isatty", lambda: False)())
        interactive = is_tty and askgate.env_unattended(ctx.env) is None
    if not interactive:
        return ordered

    if hint is not None and hint in unique_labels and unique_labels[0] != hint:
        unique_labels = [hint, *[label for label in unique_labels if label != hint]]
        ordered = [c for c in ordered if c[1] == hint] + [c for c in ordered if c[1] != hint]

    default_label = unique_labels[0]
    default_note = "last used" if hint is not None and default_label == hint else "default"
    ctx.say(f"Select signing key (Enter = 1, {default_note}):")
    for idx, label in enumerate(unique_labels, 1):
        tag = " (last used)" if hint is not None and label == hint else ""
        ctx.say(f"  [{idx}] {label}{tag}")
    ctx.out.flush()

    answer = askgate.read_line_bounded(
        stream,
        env=ctx.env,
        max_bytes=16,
        action="select signing key",
        owner_command=owner_command,
    )
    choice_text = answer.strip()
    if not choice_text:
        return ordered
    if not (choice_text.isascii() and choice_text.isdigit()):
        raise ConfigError(f"invalid key selection; choose 1..{len(unique_labels)}")
    choice = int(choice_text)
    if choice < 1 or choice > len(unique_labels):
        raise ConfigError(f"invalid key selection; choose 1..{len(unique_labels)}")
    chosen_label = unique_labels[choice - 1]
    selected = [candidate for candidate in ordered if candidate[1] == chosen_label]
    rest = [candidate for candidate in ordered if candidate[1] != chosen_label]
    return selected + rest
