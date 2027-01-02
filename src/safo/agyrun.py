# SPDX-License-Identifier: Apache-2.0
"""`safo-agy-run`: one safe way to run one headless Antigravity (`agy -p`) worker per task class (#1073, #1102, #1100).

Client-neutral: any lead (Claude, Codex or Antigravity itself) hands over a prompt FILE, a class and, for five
classes, a worktree. It spreads worker load over Antigravity's two quota pools. The Gemini models share
`gemini-weekly`; the third-party Claude models share `3p-weekly`. Everything else is fixed here, in code:

| class              | model                      | provider  | mode         | role     | working root       |
|--------------------|----------------------------|-----------|--------------|----------|--------------------|
| implementer-sonnet | claude-sonnet-5-5-medium   | anthropic | accept-edits | worker   | the named worktree |
| review-sonnet      | claude-sonnet-5-5-medium   | anthropic | plan         | reviewer | the named worktree |
| implementer-gemini | gemini-4-neon-high         | google    | accept-edits | worker   | the named worktree |
| review-gemini      | gemini-4-neon-high         | google    | plan         | reviewer | the named worktree |
| fast-gemini        | gemini-4-hydrogen-medium   | google    | accept-edits | worker   | the named worktree |
| research           | gemini-4-carbon-medium     | google    | plan         | worker   | an EMPTY temp dir  |

The client is always `antigravity-cli`; `SAFO_PROVIDER` is the model vendor and is never conflated with it. No flag
chooses a model, a mode or a sandbox: `--model`, `--mode` and `--dangerously-skip-permissions` are not accepted, and
any unknown option is a refusal that runs nothing. `--sandbox` is always passed (agy's print mode defaults it off).
Opus, Fable and the cyber tier are never reachable from here.

What it does, in order, and stops at the first refusal with NO agy call (exit 2):

1. Reads the prompt file through one descriptor opened `O_NOFOLLOW | O_NONBLOCK`: a regular file, ours, not writable
   by group or other, one link, 1 byte to 512 KiB, valid UTF-8, inside `~/.local/share/<name>-dev/`,
   `/tmp/claude-<uid>/` or `~/.gemini/antigravity-cli/brain/`. Scans it for secret shapes and for the private deny list
   `~/.config/safo/agy-deny.txt` (opened `O_NOFOLLOW | O_NONBLOCK`, regular private single-link file, strict UTF-8; a
   hit names the entry number only). The text must also fit one argument of the kernel (agy takes the prompt as the
   value of `-p`): over 120000 bytes is refused.
2. Brief discipline: a valid `issue:` line (checked with `safo.tracking`) and a `local-llm:` line naming `safo local
   run`, `llm-local` or `n/a - <reason>`.
3. For classes that need a worktree: `codexrun.check_worktree` (linked git worktree below a dev folder, hardened git,
   repository config allowlist). `implementer-*` and `fast-gemini` also need a clean tree except for `--allow-dirty`
   paths; review classes may be dirty. The worktree is re-checked by device and inode just before the start.
   `research` runs in an empty private folder and refuses `--worktree`.
4. Finds agy ONLY through the private config `~/.config/safo/agy-run.json` (`{"agy": "/abs/path/to/agy"}`, opened
   `O_NOFOLLOW | O_NONBLOCK`, regular private single-link file); the caller's PATH is never searched. The config, the
   binary, its real path and every folder above both must be ours or root's. Only directories can allow writes by
   the user's private group or use the root-owned sticky directory exception.
5. Starts agy with an allow-list environment: a fixed PATH plus agy's folder, HOME from the account database, locale,
   a private TMPDIR and the SAFO envelope (`SAFO_ENVELOPE_VERSION`, `SAFO_ROLE`, `SAFO_PROVIDER`, `SAFO_MODEL`,
   `SAFO_RUN_ID`, and the validated optional `SAFO_PARENT_RUN_ID`, `SAFO_TASK_ID`, `SAFO_ATTEMPT`). Nothing of the
   caller's environment is forwarded: no `GH_*`, no `*_API_KEY`, no tokens.
6. Runs it with an argument list (no shell), its own process group, stdin from /dev/null and a hard timeout (default
   1800 s, at most 3600 s); on a timeout (exit 124) or `SIGTERM` (exit 143) the whole process group is killed and
   reaped, the closing ledger row is written, and scratch folders are cleaned up.
7. Writes a `started` row to `~/.local/state/safo/agy-runs.jsonl` (opened `O_NOFOLLOW | O_NONBLOCK`, regular private
   single-link file, bounded non-blocking `flock` with 5 s timeout, `fsync` with partial-write rollback) BEFORE agy
   starts (no row, no run), then a `finished` row with the same `run`. Counts, names and a hash only; never the prompt,
   never the output. Standard output of agy goes to `~/.local/state/safo/agy-runs/<run>.txt` (0600). One summary line
   is printed (line count capped at 8 MiB to avoid scanning huge sparse files).

Exit codes: 0 done; 2 refused or could not start; 30 agy failed; 50 ran but the closing ledger row failed; 60
incomplete (exit 0 but empty, unreadable or a short did-not-start notice); 124 timed out; 143 terminated by SIGTERM.

What it does NOT do: agy's own `--sandbox` is only as strong as agy; the worker is not read-confined (it can read what
the account can); a same-user process can race the worktree between the checks and the start (the re-check narrows it).
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import fcntl
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import NoReturn

from safo import clauderun, codexrun, dispatchcheck, envelope, output, poolguard, report_cap, router_activity, tracking
from safo.agentsfile import DATA_CLASSES
from safo.bounded import loads
from safo.context import LocalContext
from safo.cyber_tier import names_cyber_tier, refuse_env_override
from safo.errors import EXIT_OK, EXIT_UNKNOWN, SafoError

SAFE_PATH = codexrun.SAFE_PATH
LOCALE = codexrun.LOCALE
CLIENT = "antigravity-cli"
ENVELOPE_VERSION = "1"

EXIT_REFUSED = EXIT_UNKNOWN  # 2: nothing ran
EXIT_AGY_FAILED = 30
EXIT_UNRECORDED = 50
EXIT_INCOMPLETE = 60
EXIT_TIMEOUT = 124
EXIT_TERMINATED = 128 + int(signal.SIGTERM)  # 143: terminated by SIGTERM

DEFAULT_TIMEOUT = 1800
MAX_TIMEOUT = 3600
MAX_PROMPT_BYTES = 512 * 1024
MAX_ARG_BYTES = 120_000  # one argv string is capped by the kernel at 128 KiB; the prompt is the value of `-p`
MAX_ATTEMPT = 1000
LEDGER_LOCK_TIMEOUT = 5.0
LEDGER_LOCK_POLL = 0.05
MAX_LINE_SCAN_BYTES = 8 * 1024 * 1024  # 8 MiB: never scan huge or sparse result files

STATE_PARTS = codexrun.STATE_PARTS
LEDGER_NAME = "agy-runs.jsonl"
RESULTS_NAME = "agy-runs"
SCRATCH_NAME = "agy-run-scratch"
SETTINGS_NAME = "worker-settings.json"
DENY_LIST = (".config", "safo", "agy-deny.txt")
CONFIG_FILE = (".config", "safo", "agy-run.json")

_READONLY_ALLOW: tuple[str, ...] = (
    "command(ls)",
    "command(cat)",
    "command(head)",
    "command(tail)",
    "command(wc)",
    "command(grep)",
    "command(rg)",
    "command(ps)",
)
_IMPLEMENTER_ALLOW: tuple[str, ...] = (
    "command(git)",
    "command(python3)",
    "command(pytest)",
    "command(ruff)",
    "command(bash)",
    "command(shellcheck)",
    "command(shfmt)",
    "command(bats)",
    "command(safo-suite)",
    "command(safo-review-gate)",
    "command(safo-threads)",
    "command(safo-codex-run)",
    "command(chmod)",
    "command(ls)",
    "command(grep)",
    "command(rg)",
    "command(head)",
    "command(tail)",
    "command(wc)",
    "command(cat)",
    "command(diff)",
)
_PERM_DENIED_RE = re.compile(
    r"(?i)(permission\s+(?:denied|check\s+failed|auto-?denied|required)"
    r"|auto-?den(?:ied|y)"
    r"|permissions\.allow"
    r"|requires\s+permission"
    r"|denied\s+tool)"
)
_KNOWN_PERMISSIONS: frozenset[str] = frozenset({"command", "read_file", "write_file", "edit_file", "network"})
_KNOWN_PERM_RE = re.compile(r"(?i)\b(command|read_file|write_file|edit_file|network)\b")

LOCAL_LLM_LINE = re.compile(r"(?im)^[ \t]*local-llm:[ \t]*(\S[^\r\n]*?)[ \t]*\r?$")
LOCAL_LLM_NA = re.compile(r"(?i)n/a[ \t]*-[ \t]*\S")
LOCAL_LLM_USED = re.compile(r"(?i)safo[ \t]+local[ \t]+run|llm-local")


class AgyRunError(SafoError):
    """A refusal or a failure to start; nothing was sent to agy."""

    exit_code = EXIT_REFUSED


@dataclass(frozen=True)
class ClassSpec:
    model: str
    provider: str  # the model vendor, never the client
    mode: str  # agy --mode: "plan" or "accept-edits"
    role: str  # SAFO_ROLE: "worker" or "reviewer"
    needs_worktree: bool
    clean_tree: bool


# Antigravity CLI identifiers only. The router never calls a vendor API.
HYDROGEN_MEDIUM = "gemini-4-hydrogen-medium"
NEON_MEDIUM = "gemini-4-neon-medium"
ORCHESTRATOR = "gemini-pro-orchestrator-neon"
HELIUM_MEDIUM = "gemini-helium-medium"
TIER_MODELS = ("gemini-helium-low", "gemini-helium-high", HYDROGEN_MEDIUM, ORCHESTRATOR)
LEAD_MODELS = (NEON_MEDIUM, ORCHESTRATOR)
GEMINI_MODELS = frozenset((*TIER_MODELS, *LEAD_MODELS, HELIUM_MEDIUM)) | {
    f"gemini-4-{family}-{level}"
    for family in ("neon", "carbon", "helium", "hydrogen")
    for level in ("low", "medium", "high", "xhigh")
}


SPECS: Mapping[str, ClassSpec] = {
    "implementer-sonnet": ClassSpec("claude-sonnet-5-5-medium", "anthropic", "accept-edits", "worker", True, True),
    "review-sonnet": ClassSpec("claude-sonnet-5-5-medium", "anthropic", "plan", "reviewer", True, False),
    "implementer-gemini": ClassSpec("gemini-4-neon-high", "google", "accept-edits", "worker", True, True),
    "review-gemini": ClassSpec("gemini-4-neon-high", "google", "plan", "reviewer", True, False),
    "fast-gemini": ClassSpec(HYDROGEN_MEDIUM, "google", "accept-edits", "worker", True, True),
    "research": ClassSpec("gemini-4-carbon-medium", "google", "plan", "worker", False, False),
}
_VENDOR_PREFIX = {"anthropic": "claude-sonnet-", "google": "gemini-"}
_FORBIDDEN_NAMES = ("opus", "fable")


def _check_table(specs: Mapping[str, ClassSpec] | None = None) -> None:
    """A row that names Opus, Fable or the cyber tier, or pairs a model with the wrong vendor, cannot be imported."""
    for name, spec in (SPECS if specs is None else specs).items():
        low = spec.model.lower()
        bad = (
            names_cyber_tier(spec.model)
            or any(word in low for word in _FORBIDDEN_NAMES)
            or not spec.model.startswith(_VENDOR_PREFIX.get(spec.provider, "\0"))
            or spec.mode not in ("plan", "accept-edits")
            or spec.role not in ("worker", "reviewer")
            or (spec.clean_tree and not spec.needs_worktree)
        )
        if bad:
            raise RuntimeError(f"agyrun.SPECS[{name!r}] is not an allowed class row")


_check_table()


# -- the command line ------------------------------------------------------------------------------------------------


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:  # never print the offending text; usage errors are refusals
        raise AgyRunError(f"bad command line: {message.split(':')[0]}; nothing was run")


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="safo-agy-run", allow_abbrev=False, add_help=True)
    parser.add_argument("--class", dest="cls", required=True, choices=sorted(SPECS))
    parser.add_argument("--prompt-file", required=True)
    parser.add_argument("--worktree", default=None)
    parser.add_argument("--allow-dirty", action="append", default=[], metavar="PATH")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    parser.add_argument("--parent-run-id", default=None)
    parser.add_argument("--task-id", default=None)
    parser.add_argument("--attempt", default=None)
    parser.add_argument("--data-class", choices=DATA_CLASSES, default=None)
    return parser


def parse(argv: Sequence[str]) -> argparse.Namespace:
    args, extra = build_parser().parse_known_args(list(argv))
    if extra:
        names = sorted({word.split("=", 1)[0][:40] for word in extra if word.startswith("-")})
        shown = ", ".join(names) if names else "a stray argument"
        raise AgyRunError(
            f"not accepted: {shown}; the model, mode and sandbox are fixed by --class and the prompt by "
            "--prompt-file; nothing was run"
        )
    spec = SPECS[args.cls]
    if not 1 <= args.timeout <= MAX_TIMEOUT:
        raise AgyRunError(f"--timeout must be 1 to {MAX_TIMEOUT} seconds; nothing was run")
    if spec.needs_worktree and not args.worktree:
        raise AgyRunError(f"class {args.cls} needs --worktree; nothing was run")
    if not spec.needs_worktree and args.worktree:
        raise AgyRunError(
            f"class {args.cls} runs from an empty temporary folder and takes no --worktree; put the material "
            "in the prompt file; nothing was run"
        )
    if args.allow_dirty and not spec.clean_tree:
        raise AgyRunError(
            f"--allow-dirty applies to the implementer and fast classes only, not {args.cls}; nothing was run"
        )
    if args.parent_run_id is not None and envelope.validated(args.parent_run_id, envelope.RUN_ID) is None:
        raise AgyRunError("--parent-run-id must be 32 lowercase hex characters; nothing was run")
    if args.task_id is not None and envelope.validated(args.task_id, envelope.TASK_ID) is None:
        raise AgyRunError("--task-id must be a lowercase slug of at most 64 characters; nothing was run")
    if args.attempt is not None:
        number = envelope.positive_int(args.attempt)
        if number is None or number > MAX_ATTEMPT:
            raise AgyRunError(f"--attempt must be a whole number from 1 to {MAX_ATTEMPT}; nothing was run")
    return args


# -- the prompt ------------------------------------------------------------------------------------------------------


def allowed_prompt_folder(real: str, home: str) -> bool:
    """A dev folder, the harness scratchpad, or below the Antigravity brain folder."""
    if codexrun.allowed_prompt_folder(real, home):
        return True
    brain = os.path.realpath(os.path.join(home, ".gemini", "antigravity-cli", "brain"))
    return codexrun._under(real, brain) and real != brain


def read_prompt(path: str, home: str) -> codexrun.Prompt:
    """The prompt file's bytes, after every check, from the one descriptor that was checked."""
    if not path or "\0" in path:
        raise AgyRunError("the prompt file path is empty or not a path; nothing was run")
    if not allowed_prompt_folder(os.path.realpath(path), home):
        raise AgyRunError(
            "the prompt file is outside the allowed folders (a folder named *-dev under ~/.local/share, the harness "
            "scratchpad, or the Antigravity brain folder); nothing was run"
        )
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as err:
        raise AgyRunError(
            f"the prompt file cannot be opened without following a link ({err.strerror}); nothing was run"
        ) from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AgyRunError("the prompt file is not a regular file (a FIFO, a device or a folder); nothing was run")
        if st.st_uid != os.geteuid() or st.st_mode & 0o022:
            raise AgyRunError("the prompt file is not ours or is writable by others; nothing was run")
        if st.st_nlink != 1:
            raise AgyRunError("the prompt file has more than one hard link; nothing was run")
        try:
            opened = os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            raise AgyRunError("the prompt file's location cannot be verified; nothing was run") from None
        if not allowed_prompt_folder(os.path.realpath(opened), home):
            raise AgyRunError("the opened prompt file is outside the allowed folders; nothing was run")
        if st.st_size < 1 or st.st_size > MAX_PROMPT_BYTES:
            raise AgyRunError(f"the prompt file must be 1 to {MAX_PROMPT_BYTES} bytes; nothing was run")
        with os.fdopen(os.dup(fd), "rb") as handle:
            data = handle.read(MAX_PROMPT_BYTES + 1)
    except OSError as err:
        raise AgyRunError(f"the prompt file cannot be read ({err.strerror or err}); nothing was run") from None
    finally:
        os.close(fd)
    if not data or len(data) > MAX_PROMPT_BYTES:
        raise AgyRunError(f"the prompt file must be 1 to {MAX_PROMPT_BYTES} bytes; nothing was run")
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        raise AgyRunError("the prompt file is not valid UTF-8; nothing was run") from None
    if b"\0" in data:
        raise AgyRunError("the prompt file holds a NUL byte; nothing was run")
    if len(data) > MAX_ARG_BYTES:
        raise AgyRunError(
            f"the prompt is {len(data)} bytes; agy takes it as one argument and the limit is {MAX_ARG_BYTES}; "
            "shorten it or point it at files in the worktree; nothing was run"
        )
    return codexrun.Prompt(data, hashlib.sha256(data).hexdigest())


def _check_private_regular(
    fd: int, what: str, *, max_bytes: int | None = None, forbidden_mode: int = 0o022
) -> os.stat_result:
    st = os.fstat(fd)
    if (
        not stat.S_ISREG(st.st_mode)
        or st.st_uid != os.geteuid()
        or st.st_mode & forbidden_mode
        or st.st_nlink != 1
        or (max_bytes is not None and st.st_size > max_bytes)
    ):
        raise AgyRunError(f"{what} is not a plain private file; nothing was run")
    return st


def deny_entries(home: str) -> list[str]:
    path = os.path.join(home, *DENY_LIST)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return []
    except OSError:
        raise AgyRunError("the private deny list exists but cannot be opened; nothing was run") from None
    try:
        _check_private_regular(fd, "the private deny list", max_bytes=65536)
        with os.fdopen(os.dup(fd), "rb") as handle:
            raw = handle.read(65537)
    except OSError:
        raise AgyRunError("the private deny list exists but cannot be opened; nothing was run") from None
    finally:
        os.close(fd)
    if len(raw) > 65536:
        raise AgyRunError("the private deny list is not a plain private file; nothing was run")
    if b"\0" in raw:
        raise AgyRunError("the private deny list holds a NUL byte; nothing was run")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise AgyRunError("the private deny list is not valid UTF-8; nothing was run") from None
    return [
        stripped.lower() for line in text.splitlines() if (stripped := line.strip()) and not stripped.startswith("#")
    ]


def scan_prompt(prompt: codexrun.Prompt, home: str) -> None:
    from safo.gemini import has_secret_shape  # lazily: the shapes live with the Gemini wrapper

    text = prompt.data.decode("utf-8")
    if has_secret_shape(text):
        raise AgyRunError("the prompt holds a secret-shaped string; it is not sent; nothing was run")
    lowered = text.lower()
    for number, entry in enumerate(deny_entries(home), start=1):
        if entry in lowered:
            raise AgyRunError(
                f"the prompt holds an entry of the private deny list (entry {number}); it is not sent; nothing was run"
            )


def check_brief(prompt: codexrun.Prompt) -> None:
    """Brief discipline: a valid `issue:` reference line and a `local-llm:` marker."""
    text = prompt.data.decode("utf-8")
    if tracking.parse(text) is None:
        raise AgyRunError(f"the prompt has no valid `issue:` line; {tracking.HOW_TO_FILE}; nothing was run")
    values = [m.group(1) for m in LOCAL_LLM_LINE.finditer(text)]
    if not any(LOCAL_LLM_NA.match(v) or LOCAL_LLM_USED.search(v) for v in values):
        raise AgyRunError(
            "the prompt has no `local-llm:` line naming `safo local run`, `llm-local` or `n/a - <reason>`; "
            "nothing was run"
        )


def require_dispatch_ok(prompt: codexrun.Prompt, cls: str, home: str, *, data_class: str | None = None) -> None:
    """Run the shared Antigravity-aware dispatch rules (trusted data-class/local-only gate, issue, model, local step)
    before starting agy, using only the trusted account HOME and fixed SAFE_PATH. Any denial or error refuses with
    exit 2 and runs nothing."""
    ctx = LocalContext(io.StringIO(), codexrun.dispatch_env(home), dt.datetime.now(dt.UTC))
    args = argparse.Namespace(agents="", agents_local="", data_class=data_class)
    try:
        text = prompt.data.decode("utf-8")
    except UnicodeDecodeError:
        raise AgyRunError("the dispatch check refused this brief: it is not valid UTF-8; nothing was run") from None
    try:
        with clauderun._isolated_dispatch_os_env(home):
            result = dispatchcheck.check_brief(ctx, args, "agy", SPECS[cls].model, text)
    except Exception as err:
        raise AgyRunError(f"the dispatch check could not run ({type(err).__name__}); nothing was run") from None
    if not result.allowed:
        detail = "; ".join(result.reasons) or "denied"
        raise AgyRunError(f"the dispatch check refused this brief: {detail}; nothing was run")


# -- agy, its environment, and its argument list ----------------------------------------------------------------------


def configured_agy(home: str) -> str:
    """The owner's `~/.config/safo/agy-run.json`: agy, never looked up on the caller's PATH."""
    path = os.path.join(home, *CONFIG_FILE)
    expected = f'expected {path} holding a JSON object with the key "agy" (an absolute path)'
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        raise AgyRunError(f"agy is not configured: {expected}; nothing was run") from None
    try:
        _check_private_regular(fd, "the agy-run config", max_bytes=4096)
        try:
            opened = os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            raise AgyRunError("the agy-run config's location cannot be verified; nothing was run") from None
        try:
            for item in dict.fromkeys((path, os.path.realpath(path), os.path.realpath(opened))):
                codexrun._trusted_chain(item, "agy-run config")
        except codexrun.CodexRunError as err:
            raise AgyRunError(str(err)) from None
        with os.fdopen(os.dup(fd), "rb") as handle:
            raw = handle.read(4097)
    except OSError:
        raise AgyRunError(f"agy is not configured: {expected}; nothing was run") from None
    finally:
        os.close(fd)
    if len(raw) > 4096:
        raise AgyRunError("the agy-run config is not a plain private file; nothing was run")
    try:
        config = loads(raw)
    except ValueError:
        raise AgyRunError(f"the agy-run config is not valid JSON: {expected}; nothing was run") from None
    agy = config.get("agy") if isinstance(config, dict) else None
    if not isinstance(agy, str):
        raise AgyRunError(f"the agy-run config lacks a usable key: {expected}; nothing was run")
    try:
        return codexrun.trusted_binary(agy, "agy")
    except codexrun.CodexRunError as err:
        raise AgyRunError(str(err)) from None


def child_env(
    home: str, agy: str, spec: ClassSpec, run_id: str, scratch: str, args: argparse.Namespace
) -> dict[str, str]:
    """Built from nothing: nothing of the caller's environment is forwarded."""
    env = {
        "PATH": f"{os.path.dirname(agy)}:{SAFE_PATH}",
        "HOME": home,
        "LANG": LOCALE,
        "LC_ALL": LOCALE,
        "TMPDIR": scratch,
        "SAFO_ENVELOPE_VERSION": ENVELOPE_VERSION,
        "SAFO_ROLE": spec.role,
        "SAFO_PROVIDER": spec.provider,
        "SAFO_MODEL": spec.model,
        "SAFO_RUN_ID": run_id,
    }
    if args.parent_run_id is not None:
        env["SAFO_PARENT_RUN_ID"] = args.parent_run_id
    if args.task_id is not None:
        env["SAFO_TASK_ID"] = args.task_id
    if args.attempt is not None:
        env["SAFO_ATTEMPT"] = str(int(args.attempt))
    return env


def worker_settings_doc(spec: ClassSpec) -> dict[str, object]:
    """Least-privilege session-only permissions.allow scoped by class mode and role."""
    allow = _IMPLEMENTER_ALLOW if (spec.mode == "accept-edits" and spec.role == "worker") else _READONLY_ALLOW
    return {"permissions": {"allow": list(allow)}}


def _write_worker_settings(scratch: str, spec: ClassSpec) -> str:
    """Write a private 0600 session-only --settings file inside the run's scratch directory."""
    path = os.path.join(scratch, SETTINGS_NAME)
    payload = (json.dumps(worker_settings_doc(spec), sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    try:
        fd = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            stat.S_IRUSR | stat.S_IWUSR,
        )
    except OSError as err:
        raise AgyRunError(f"the worker settings file cannot be created ({err.strerror}); nothing was run") from None
    try:
        view = memoryview(payload)
        written = 0
        while written < len(payload):
            chunk = os.write(fd, view[written:])
            if chunk <= 0:
                raise OSError("short write to worker settings")
            written += chunk
    except OSError as err:
        raise AgyRunError(
            f"the worker settings file cannot be written ({err.strerror or err}); nothing was run"
        ) from None
    finally:
        os.close(fd)
    return path


def build_argv(
    agy: str, spec: ClassSpec, prompt: codexrun.Prompt, timeout: int, *, settings_path: str | None = None
) -> list[str]:
    argv = [
        agy,
        "--model",
        spec.model,
        "--mode",
        spec.mode,
        "--sandbox",
    ]
    if settings_path is not None:
        argv.extend(["--settings", settings_path])
    argv.extend(
        [
            "--output-format",
            "text",
            "--print-timeout",
            f"{timeout}s",
            "-p",
            prompt.data.decode("utf-8"),
        ]
    )
    return argv


# -- the ledger and the run ------------------------------------------------------------------------------------------


def open_ledger(home: str) -> int:
    folder = codexrun.private_chain(home, STATE_PARTS)
    try:
        fd = os.open(
            os.path.join(folder, LEDGER_NAME),
            os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            stat.S_IRUSR | stat.S_IWUSR,
        )
    except OSError as err:
        raise AgyRunError(f"the ledger cannot be opened ({err.strerror}); nothing was run") from None
    try:
        _check_private_regular(fd, "the ledger", forbidden_mode=0o077)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _acquire_lock(fd: int, timeout: float | None = None) -> None:
    limit = LEDGER_LOCK_TIMEOUT if timeout is None else timeout
    deadline = time.monotonic() + limit
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("timed out waiting for the ledger lock") from None
            time.sleep(min(LEDGER_LOCK_POLL, remaining))


def append_row(fd: int, row: Mapping[str, object], *, lock_timeout: float | None = None) -> None:
    line = (json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    _acquire_lock(fd, lock_timeout)
    try:
        start_size = os.fstat(fd).st_size
        view = memoryview(line)
        written = 0
        try:
            while written < len(line):
                chunk = os.write(fd, view[written:])
                if chunk <= 0:
                    raise OSError("short write to ledger")
                written += chunk
            os.fsync(fd)
        except BaseException:
            with contextlib.suppress(OSError):
                os.ftruncate(fd, start_size)
                os.fsync(fd)
            raise
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)


_UNSET: object = object()


def ledger_row(
    cls: str,
    prompt: codexrun.Prompt,
    exit_code: int | None,
    agy_exit: int | None,
    seconds: float,
    now: dt.datetime,
    *,
    run: str,
    status: str,
    args: argparse.Namespace,
    wrote_empty_cwd: bool = False,
    empty_cwd_unreadable: bool = False,
    permission_denied: bool = False,
    output_bytes: int | object | None = _UNSET,
) -> dict[str, object]:
    """Counts, names and a hash. Never the prompt, never the output."""
    spec = SPECS[cls]
    row: dict[str, object] = {
        "run": run,
        "status": status,
        "ts": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "class": cls,
        "model": spec.model,
        "client": CLIENT,
        "provider": spec.provider,
        "role": spec.role,
        "mode": spec.mode,
        "exit": exit_code,
        "agy_exit": agy_exit,
        "seconds": round(seconds, 1),
        "prompt_bytes": len(prompt.data),
        "prompt_sha256": prompt.sha256,
    }
    if args.parent_run_id is not None:
        row["parent_run_id"] = args.parent_run_id
    if args.task_id is not None:
        row["task_id"] = args.task_id
    if args.attempt is not None:
        row["attempt"] = int(args.attempt)
    if wrote_empty_cwd:
        row["wrote_empty_cwd"] = True
    if empty_cwd_unreadable:
        row["empty_cwd_unreadable"] = True
    if permission_denied:
        row["permission_denied"] = True
        row["reason"] = "permission-denied"
    if output_bytes is not _UNSET:
        row["output_bytes"] = output_bytes
    return row


def _kill_group(pgid: int) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pgid, signal.SIGKILL)


class _AgyStartError(Exception):
    """Pre-start OSError before a child process exists."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def run_agy(
    argv: Sequence[str],
    env: Mapping[str, str],
    cwd: str,
    stdout_fd: int,
    stderr_path: str,
    timeout: int,
    is_terminated: Callable[[], bool] = lambda: False,
) -> tuple[int, bool, bool]:
    """(agy exit code, timed out, terminated). Own process group; group is killed and reaped on every exit."""
    try:
        err_fd = os.open(
            stderr_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            stat.S_IRUSR | stat.S_IWUSR,
        )
    except OSError as err:
        raise _AgyStartError(err.strerror or str(err)) from None
    proc: subprocess.Popen[bytes] | None = None
    try:
        with os.fdopen(err_fd, "wb") as errors:
            try:
                proc = subprocess.Popen(  # noqa: S603 - absolute agy, fixed argv, no shell, allow-list env, own group
                    list(argv),
                    stdin=subprocess.DEVNULL,
                    stdout=stdout_fd,
                    stderr=errors,
                    cwd=cwd,
                    env=dict(env),
                    close_fds=True,
                    start_new_session=True,
                )
            except OSError as err:
                raise _AgyStartError(err.strerror or str(err)) from None
            deadline = time.monotonic() + timeout
            while True:
                if is_terminated():
                    return -signal.SIGTERM, False, True
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return -signal.SIGKILL, True, False
                try:
                    code = proc.wait(timeout=min(0.2, remaining))
                    return code, False, False
                except subprocess.TimeoutExpired:
                    continue
    finally:
        if proc is not None:
            # The group can still contain children after wait() reaps agy.
            _kill_group(proc.pid)
            proc.wait()


def _check_empty_cwd(empty: str) -> tuple[bool, bool]:
    """Bounded existence check on the empty working folder: stops at the first entry, never raises on OSError."""
    try:
        with os.scandir(empty) as entries:
            return any(True for _ in entries), False
    except OSError:
        return False, True


def _cleanup_dir(folder: str) -> None:
    """Best-effort recursive cleanup even if the worker stripped permissions on its temp folder."""
    try:
        st = os.lstat(folder)
    except OSError:
        return
    if stat.S_ISLNK(st.st_mode):
        return
    if stat.S_ISDIR(st.st_mode):
        with contextlib.suppress(OSError):
            os.chmod(folder, stat.S_IRWXU)
    try:
        shutil.rmtree(folder)
        return
    except OSError:
        pass
    if stat.S_ISDIR(st.st_mode):
        fixed = 0
        for root, dirs, _files in os.walk(folder, topdown=True, followlinks=False):
            for name in dirs:
                if fixed >= 10_000:
                    break
                sub = os.path.join(root, name)
                with contextlib.suppress(OSError):
                    if not os.path.islink(sub):
                        os.chmod(sub, stat.S_IRWXU)
                        fixed += 1
            if fixed >= 10_000:
                break
    shutil.rmtree(folder, ignore_errors=True)


def _permission_denied_hint(path: str) -> tuple[bool, str]:
    """Inspect bounded stderr for a headless permission auto-deny; return only closed-vocabulary text."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            _check_private_regular(fd, "stderr")
            raw = os.read(fd, 4096)
        finally:
            os.close(fd)
    except (OSError, AgyRunError):
        return False, ""
    text = raw.decode("utf-8", errors="replace")
    if not _PERM_DENIED_RE.search(text):
        return False, ""
    match = _KNOWN_PERM_RE.search(text)
    if match is not None:
        perm = match.group(1).lower()
        if perm in _KNOWN_PERMISSIONS:
            return True, f"headless permission auto-denied (permission={perm})"
    return True, "headless permission auto-denied"


def _report_stderr(path: str) -> None:
    from safo.agyhook import sanitize_reason
    from safo.gemini import has_secret_shape

    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = _check_private_regular(fd, "stderr")
            raw = os.read(fd, 4096)
        finally:
            os.close(fd)
    except (OSError, AgyRunError):
        return
    text = raw.decode("utf-8", errors="replace")
    cleaned = sanitize_reason(text, limit=4096)
    if has_secret_shape(text) or has_secret_shape(cleaned):
        output.write(sys.stderr, "safo-agy-run: stderr suppressed (possible secret)")
    elif cleaned:
        # Avoid printing a partial credential when the scan could not cover the full line.
        if info.st_size > len(raw):
            cleaned = sanitize_reason(text.rpartition("\n")[0]) or "[truncated]"
        output.write(sys.stderr, f"safo-agy-run: stderr: {sanitize_reason(cleaned)}")


def _incomplete_reason(path: str) -> str:
    """Why a clean agy exit still left no usable result, without following symlinks or blocking on a FIFO."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return "the result file cannot be read"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return "the result file is not a regular file"
        with os.fdopen(os.dup(fd), "rb") as handle:
            data = handle.read(codexrun.DID_NOT_START_MAX + 1)
    except OSError:
        return "the result file cannot be read"
    finally:
        os.close(fd)
    text = data.decode("utf-8", "replace").strip()
    if not text:
        return "the result is empty"
    if len(data) <= codexrun.DID_NOT_START_MAX and any(p in text.lower() for p in codexrun.DID_NOT_START):
        return "the result says the run did not start"
    return ""


def _lines(path: str) -> int | None:
    """Line count of a small regular result file, or None when over MAX_LINE_SCAN_BYTES (0 if unreadable)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return 0
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return 0
        if st.st_size > MAX_LINE_SCAN_BYTES:
            return None
        count = 0
        total = 0
        last_ended_nl = True
        with os.fdopen(os.dup(fd), "rb") as handle:
            while chunk := handle.read(65536):
                total += len(chunk)
                if total > MAX_LINE_SCAN_BYTES:
                    return None
                count += chunk.count(b"\n")
                last_ended_nl = chunk.endswith(b"\n")
        if total > 0 and not last_ended_nl:
            count += 1
        return count
    except OSError:
        return 0
    finally:
        os.close(fd)


def _new_result(home: str, run_id: str) -> tuple[str, int]:
    folder = codexrun.private_chain(home, (*STATE_PARTS, RESULTS_NAME))
    path = os.path.join(folder, f"{run_id}.txt")
    try:
        fd = os.open(
            path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, stat.S_IRUSR | stat.S_IWUSR
        )
    except OSError as err:
        raise AgyRunError(f"the result file cannot be created ({err.strerror}); nothing was run") from None
    return path, fd


_UNBORN_HEAD_MSG = (
    "the folder is an empty git repository with 0 commits (unborn HEAD); "
    "git worktrees require at least one commit: create an initial commit on main first "
    "(e.g., git commit --allow-empty -m 'Initial commit'), then create a 0700 worktree with "
    "`safo worktree add`; nothing was run"
)


def _check_worktree(args: argparse.Namespace, spec: ClassSpec, home: str) -> str:
    # codexrun's check wants the clean tree for the class named "implementer" only
    try:
        real = codexrun.check_worktree(
            args.worktree, home, "implementer" if spec.clean_tree else "review", args.allow_dirty
        )
    except codexrun.CodexRunError as err:
        msg = str(err)
        if (
            "not a linked git worktree" in msg or "standalone .git/index file is missing" in msg
        ) and poolguard.is_unborn_head(args.worktree):
            raise AgyRunError(_UNBORN_HEAD_MSG) from None
        raise AgyRunError(msg) from None
    if poolguard.is_unborn_head(real):
        raise AgyRunError(_UNBORN_HEAD_MSG)
    return real


def execute(args: argparse.Namespace, caller_env: Mapping[str, str], home: str) -> int:
    cls: str = args.cls
    spec = SPECS[cls]
    prompt = read_prompt(args.prompt_file, home)
    scan_prompt(prompt, home)
    check_brief(prompt)
    if getattr(args, "data_class", None) is not None:
        require_dispatch_ok(prompt, cls, home, data_class=args.data_class)
    else:
        require_dispatch_ok(prompt, cls, home)
    try:
        refuse_env_override(cls, caller_env)  # a cyber-tier override from the caller is refused, not ignored
    except SafoError as err:
        raise AgyRunError(str(err)) from None
    is_research = cls == "research"
    sonnet = spec.provider == "anthropic"
    verdict = poolguard.enforce_runner(
        poolguard.POOL_SONNET if sonnet else poolguard.POOL_GEMINI, research=is_research, home=home
    )
    if verdict.kind == "deny":
        raise AgyRunError(verdict.message)
    if verdict.kind == "notice":
        output.write(sys.stderr, verdict.message)
    allow_standalone = not spec.clean_tree
    worktree = _check_worktree(args, spec, home) if spec.needs_worktree else ""
    try:
        identity = codexrun.worktree_identity(worktree, home, allow_standalone=allow_standalone) if worktree else ()
    except codexrun.CodexRunError as err:
        raise AgyRunError(str(err)) from None
    agy = configured_agy(home)
    ledger = open_ledger(home)
    meta = empty = result = ""
    result_fd = -1
    agy_started = False
    stop_flag = [False]
    prev_sigterm = None
    sigterm_installed = False

    def _on_sigterm(_signum: int, _frame: object) -> None:
        stop_flag[0] = True

    now = dt.datetime.now(dt.UTC)
    run_id = secrets.token_hex(16)
    started = time.monotonic()
    try:
        if threading.current_thread() is threading.main_thread():
            prev_sigterm = signal.signal(signal.SIGTERM, _on_sigterm)
            sigterm_installed = True
        if stop_flag[0]:
            output.write(sys.stderr, "safo-agy-run: terminated by SIGTERM before starting agy")
            return EXIT_TERMINATED
        scratch_parent = codexrun.private_chain(home, (*STATE_PARTS, SCRATCH_NAME))
        meta = tempfile.mkdtemp(prefix="run-", dir=scratch_parent)
        empty = "" if spec.needs_worktree else tempfile.mkdtemp(prefix="empty-", dir=scratch_parent)
        settings_path = _write_worker_settings(meta, spec)
        result, result_fd = _new_result(home, run_id)
        root = worktree or empty
        argv = build_argv(agy, spec, prompt, args.timeout, settings_path=settings_path)
        env = child_env(home, agy, spec, run_id, meta, args)
        if worktree:
            try:
                current_identity = codexrun.worktree_identity(worktree, home, allow_standalone=allow_standalone)
            except codexrun.CodexRunError as err:
                raise AgyRunError(str(err)) from None
            if current_identity != identity:
                raise AgyRunError("the worktree was replaced after it was checked; nothing was run")
        if stop_flag[0]:
            output.write(sys.stderr, "safo-agy-run: terminated by SIGTERM before starting agy")
            return EXIT_TERMINATED
        try:  # no row, no run: the audit trail is written BEFORE agy starts
            start_row = ledger_row(cls, prompt, None, None, 0.0, now, run=run_id, status="started", args=args)
            if sonnet:
                denial = router_activity.launch_3p(home, lambda: append_row(ledger, start_row))
                if denial:
                    raise AgyRunError(f"{denial} Nothing was run.")
            else:
                append_row(ledger, start_row)
        except OSError:
            raise AgyRunError("the ledger row could not be written; nothing was run") from None
        if stop_flag[0]:
            agy_started = True
            code, timed_out, terminated = -signal.SIGTERM, False, True
        else:
            try:
                code, timed_out, terminated = run_agy(
                    argv, env, root, result_fd, os.path.join(meta, "stderr"), args.timeout, lambda: stop_flag[0]
                )
                agy_started = True
            except _AgyStartError as err:
                os.close(result_fd)
                result_fd = -1
                with contextlib.suppress(OSError):
                    os.unlink(result)
                result = ""
                seconds = time.monotonic() - started
                final = EXIT_REFUSED
                row = ledger_row(cls, prompt, final, None, seconds, now, run=run_id, status="finished", args=args)
                try:
                    append_row(ledger, row)
                except OSError:
                    final = EXIT_UNRECORDED
                    output.write(
                        sys.stderr,
                        f"safo-agy-run: agy could not be started (run {run_id}) and the closing ledger row could not "
                        "be written; the started row is the only record",
                    )
                output.write(sys.stderr, f"safo-agy-run: agy could not be started ({err.reason})")
                return final
            except OSError as err:
                agy_started = True
                code, timed_out, terminated = -1, False, False
                output.write(sys.stderr, f"safo-agy-run: error waiting for agy ({err.strerror or err})")
        os.close(result_fd)
        result_fd = -1
        seconds = time.monotonic() - started
        reason = ""
        if terminated:
            final = EXIT_TERMINATED
        elif timed_out:
            final = EXIT_TIMEOUT
        elif code != 0:
            final = EXIT_AGY_FAILED
        else:
            reason = _incomplete_reason(result)
            final = EXIT_INCOMPLETE if reason else EXIT_OK
        stderr_path = os.path.join(meta, "stderr")
        permission_denied = False
        perm_hint = ""
        if final == EXIT_INCOMPLETE:
            permission_denied, perm_hint = _permission_denied_hint(stderr_path)
        if final in (EXIT_AGY_FAILED, EXIT_INCOMPLETE, EXIT_TIMEOUT, EXIT_TERMINATED) and not permission_denied:
            _report_stderr(stderr_path)
        wrote_empty, empty_unreadable = _check_empty_cwd(empty) if empty else (False, False)
        if wrote_empty:
            output.write(sys.stderr, "safo-agy-run: warning: the empty working folder was written to during the run")
        elif empty_unreadable:
            output.write(
                sys.stderr, "safo-agy-run: warning: the empty working folder could not be inspected after the run"
            )
        metrics = report_cap.measure_report_file(result)
        output_bytes = None if metrics is None else metrics.bytes
        digest_path = report_cap.write_capped_digest(result, metrics)
        row = ledger_row(
            cls,
            prompt,
            final,
            None if (timed_out or terminated) else code,
            seconds,
            now,
            run=run_id,
            status="finished",
            args=args,
            wrote_empty_cwd=wrote_empty,
            empty_cwd_unreadable=empty_unreadable,
            permission_denied=permission_denied,
            output_bytes=output_bytes,
        )
        try:
            append_row(ledger, row)
        except OSError:
            final = EXIT_UNRECORDED
            output.write(
                sys.stderr,
                f"safo-agy-run: agy ran (run {run_id}) but the closing ledger row could not be written; "
                "the started row is the only record",
            )
        if final == EXIT_INCOMPLETE:
            if permission_denied:
                output.write(
                    sys.stderr,
                    f"INCOMPLETE: agy exited 0 but {reason}; {perm_hint}. "
                    "Check permissions.allow for this class; treat this as not done.",
                )
            else:
                output.write(
                    sys.stderr,
                    f"INCOMPLETE: agy exited 0 but {reason}. "
                    "Treat this as not done; rerun, and never trust exit 0 alone.",
                )
        elif terminated:
            output.write(sys.stderr, "safo-agy-run: terminated by SIGTERM; the process group was killed")
        elif timed_out:
            output.write(sys.stderr, f"safo-agy-run: timed out after {args.timeout} s; the process group was killed")
        line_count = _lines(result)
        lines_label = "capped" if line_count is None else str(line_count)
        bytes_label = "unavailable" if metrics is None else str(metrics.bytes)
        size_flag = "" if metrics is None or metrics.status == "ok" else f" report_size={metrics.status}"
        digest_flag = f" digest={digest_path}" if digest_path else ""
        output.write(
            sys.stdout,
            f"safo-agy-run: class={cls} run={run_id} provider={spec.provider} exit={final} seconds={seconds:.0f} "
            f"out={result} bytes={bytes_label} lines={lines_label}{size_flag}{digest_flag}",
        )
        return final
    finally:
        if result_fd >= 0:
            os.close(result_fd)
        if result and not agy_started:
            with contextlib.suppress(OSError):
                os.unlink(result)
        os.close(ledger)
        for folder in (meta, empty):
            if folder:
                _cleanup_dir(folder)
        if sigterm_installed and prev_sigterm is not None:
            signal.signal(signal.SIGTERM, prev_sigterm)


def main(argv: Sequence[str] | None = None, env: Mapping[str, str] | None = None, home: str | None = None) -> int:
    words = sys.argv[1:] if argv is None else list(argv)
    try:
        args = parse(words)
        return execute(args, os.environ if env is None else env, home or codexrun.account_home())
    except AgyRunError as err:
        output.write(sys.stderr, f"safo-agy-run: {err}")
        return err.exit_code
    except codexrun.CodexRunError as err:  # a shared helper refused
        output.write(sys.stderr, f"safo-agy-run: {err}")
        return err.exit_code
    except SystemExit as err:  # --help
        return int(err.code) if isinstance(err.code, int) else EXIT_OK


def run() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    run()
