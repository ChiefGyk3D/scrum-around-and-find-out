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
   `~/.config/safo/agy-deny.txt` (a hit names the entry number only). The text must also fit one argument of the
   kernel (agy takes the prompt as the value of `-p`): over 120000 bytes is refused.
2. Brief discipline: a valid `issue:` line (checked with `safo.tracking`) and a `local-llm:` line naming `safo local
   run`, `llm-local` or `n/a - <reason>`.
3. For classes that need a worktree: `codexrun.check_worktree` (linked git worktree below a dev folder, hardened git,
   repository config allowlist). `implementer-*` and `fast-gemini` also need a clean tree except for `--allow-dirty`
   paths; review classes may be dirty. The worktree is re-checked by device and inode just before the start.
   `research` runs in an empty private folder and refuses `--worktree`.
4. Finds agy ONLY through the private config `~/.config/safo/agy-run.json` (`{"agy": "/abs/path/to/agy"}`); the
   caller's PATH is never searched. The config, the binary, its real path and every folder above both must be ours or
   root's and not writable by group or other.
5. Starts agy with an allow-list environment: a fixed PATH plus agy's folder, HOME from the account database, locale,
   a private TMPDIR and the SAFO envelope (`SAFO_ENVELOPE_VERSION`, `SAFO_ROLE`, `SAFO_PROVIDER`, `SAFO_MODEL`,
   `SAFO_RUN_ID`, and the validated optional `SAFO_PARENT_RUN_ID`, `SAFO_TASK_ID`, `SAFO_ATTEMPT`). Nothing of the
   caller's environment is forwarded: no `GH_*`, no `*_API_KEY`, no tokens.
6. Runs it with an argument list (no shell), its own process group, stdin from /dev/null and a hard timeout (default
   1800 s, at most 3600 s); on a timeout the whole group is killed (exit 124).
7. Writes a `started` row to `~/.local/state/safo/agy-runs.jsonl` BEFORE agy starts (no row, no run), then a `finished`
   row with the same `run`. Counts, names and a hash only; never the prompt, never the output. Standard output of agy
   goes to `~/.local/state/safo/agy-runs/<run>.txt` (0600). One summary line is printed.

Exit codes: 0 done; 2 refused or could not start; 30 agy failed; 50 ran but the closing ledger row failed; 60
incomplete (exit 0 but empty, unreadable or a short did-not-start notice); 124 timed out.

What it does NOT do: agy's own `--sandbox` is only as strong as agy; the worker is not read-confined (it can read what
the account can); a same-user process can race the worktree between the checks and the start (the re-check narrows it).
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import hashlib
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import NoReturn

from safo import codexrun, envelope, output, tracking
from safo.bounded import loads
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

DEFAULT_TIMEOUT = 1800
MAX_TIMEOUT = 3600
MAX_PROMPT_BYTES = 512 * 1024
MAX_ARG_BYTES = 120_000  # one argv string is capped by the kernel at 128 KiB; the prompt is the value of `-p`
MAX_ATTEMPT = 1000

STATE_PARTS = codexrun.STATE_PARTS
LEDGER_NAME = "agy-runs.jsonl"
RESULTS_NAME = "agy-runs"
SCRATCH_NAME = "agy-run-scratch"
DENY_LIST = (".config", "safo", "agy-deny.txt")
CONFIG_FILE = (".config", "safo", "agy-run.json")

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


SPECS: Mapping[str, ClassSpec] = {
    "implementer-sonnet": ClassSpec("claude-sonnet-5-5-medium", "anthropic", "accept-edits", "worker", True, True),
    "review-sonnet": ClassSpec("claude-sonnet-5-5-medium", "anthropic", "plan", "reviewer", True, False),
    "implementer-gemini": ClassSpec("gemini-4-neon-high", "google", "accept-edits", "worker", True, True),
    "review-gemini": ClassSpec("gemini-4-neon-high", "google", "plan", "reviewer", True, False),
    "fast-gemini": ClassSpec("gemini-4-hydrogen-medium", "google", "accept-edits", "worker", True, True),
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


def deny_entries(home: str) -> list[str]:
    path = os.path.join(home, *DENY_LIST)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return []
    except OSError:
        raise AgyRunError("the private deny list exists but cannot be opened; nothing was run") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022 or st.st_size > 65536:
            raise AgyRunError("the private deny list is not a plain private file; nothing was run")
        with os.fdopen(os.dup(fd), "rb") as handle:
            text = handle.read(65537).decode("utf-8", "replace")
    finally:
        os.close(fd)
    return [line.strip().lower() for line in text.splitlines() if line.strip() and not line.startswith("#")]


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


# -- agy, its environment, and its argument list ----------------------------------------------------------------------


def configured_agy(home: str) -> str:
    """The owner's `~/.config/safo/agy-run.json`: agy, never looked up on the caller's PATH."""
    path = os.path.join(home, *CONFIG_FILE)
    expected = f'expected {path} holding a JSON object with the key "agy" (an absolute path)'
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise AgyRunError(f"agy is not configured: {expected}; nothing was run") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022 or st.st_size > 4096:
            raise AgyRunError("the agy-run config is not a plain private file; nothing was run")
        with os.fdopen(os.dup(fd), "rb") as handle:
            raw = handle.read(4097)
    finally:
        os.close(fd)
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


def build_argv(agy: str, spec: ClassSpec, prompt: codexrun.Prompt, timeout: int) -> list[str]:
    return [
        agy,
        "--model",
        spec.model,
        "--mode",
        spec.mode,
        "--sandbox",
        "--output-format",
        "text",
        "--print-timeout",
        f"{timeout}s",
        "-p",
        prompt.data.decode("utf-8"),
    ]


# -- the ledger and the run ------------------------------------------------------------------------------------------


def open_ledger(home: str) -> int:
    folder = codexrun.private_chain(home, STATE_PARTS)
    try:
        fd = os.open(
            os.path.join(folder, LEDGER_NAME),
            os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
            stat.S_IRUSR | stat.S_IWUSR,
        )
    except OSError as err:
        raise AgyRunError(f"the ledger cannot be opened ({err.strerror}); nothing was run") from None
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022:
        os.close(fd)
        raise AgyRunError("the ledger is not a plain private file; nothing was run")
    return fd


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
    return row


def _kill_group(pgid: int) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pgid, signal.SIGKILL)


def run_agy(
    argv: Sequence[str], env: Mapping[str, str], cwd: str, stdout_fd: int, stderr_path: str, timeout: int
) -> tuple[int, bool]:
    """(agy exit code, timed out). Its own process group; the group is killed on a timeout and when it ends."""
    with open(stderr_path, "wb") as errors:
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
        try:
            code = proc.wait(timeout=timeout)
            _kill_group(proc.pid)
            return code, False
        except subprocess.TimeoutExpired:
            _kill_group(proc.pid)
            proc.wait()
            return -signal.SIGKILL, True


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


def _check_worktree(args: argparse.Namespace, spec: ClassSpec, home: str) -> str:
    # codexrun's check wants the clean tree for the class named "implementer" only
    try:
        return codexrun.check_worktree(
            args.worktree, home, "implementer" if spec.clean_tree else "review", args.allow_dirty
        )
    except codexrun.CodexRunError as err:
        raise AgyRunError(str(err)) from None


def execute(args: argparse.Namespace, caller_env: Mapping[str, str], home: str) -> int:
    cls: str = args.cls
    spec = SPECS[cls]
    prompt = read_prompt(args.prompt_file, home)
    scan_prompt(prompt, home)
    check_brief(prompt)
    try:
        refuse_env_override(cls, caller_env)  # a cyber-tier override from the caller is refused, not ignored
    except SafoError as err:
        raise AgyRunError(str(err)) from None
    worktree = _check_worktree(args, spec, home) if spec.needs_worktree else ""
    identity = codexrun.worktree_identity(worktree, home) if worktree else ()
    agy = configured_agy(home)
    ledger = open_ledger(home)
    meta = empty = ""
    result_fd = -1
    now = dt.datetime.now(dt.UTC)
    run_id = secrets.token_hex(16)
    started = time.monotonic()
    try:
        scratch_parent = codexrun.private_chain(home, (*STATE_PARTS, SCRATCH_NAME))
        meta = tempfile.mkdtemp(prefix="run-", dir=scratch_parent)
        empty = "" if spec.needs_worktree else tempfile.mkdtemp(prefix="empty-", dir=scratch_parent)
        result, result_fd = _new_result(home, run_id)
        root = worktree or empty
        argv = build_argv(agy, spec, prompt, args.timeout)
        env = child_env(home, agy, spec, run_id, meta, args)
        if worktree and codexrun.worktree_identity(worktree, home) != identity:
            raise AgyRunError("the worktree was replaced after it was checked; nothing was run")
        try:  # no row, no run: the audit trail is written BEFORE agy starts
            codexrun.append_row(
                ledger, ledger_row(cls, prompt, None, None, 0.0, now, run=run_id, status="started", args=args)
            )
        except OSError:
            raise AgyRunError("the ledger row could not be written; nothing was run") from None
        try:
            code, timed_out = run_agy(argv, env, root, result_fd, os.path.join(meta, "stderr"), args.timeout)
        except OSError as err:
            code, timed_out = 127, False
            output.write(sys.stderr, f"safo-agy-run: agy could not be started ({err.strerror})")
        os.close(result_fd)
        result_fd = -1
        seconds = time.monotonic() - started
        reason = ""
        if timed_out:
            final = EXIT_TIMEOUT
        elif code != 0:
            final = EXIT_AGY_FAILED
        else:
            reason = codexrun.incomplete_reason(result)
            final = EXIT_INCOMPLETE if reason else EXIT_OK
        if empty and os.listdir(empty):
            output.write(sys.stderr, "safo-agy-run: warning: the empty working folder was written to during the run")
        row = ledger_row(
            cls, prompt, final, None if timed_out else code, seconds, now, run=run_id, status="finished", args=args
        )
        try:
            codexrun.append_row(ledger, row)
        except OSError:
            final = EXIT_UNRECORDED
            output.write(
                sys.stderr,
                f"safo-agy-run: agy ran (run {run_id}) but the closing ledger row could not be written; "
                "the started row is the only record",
            )
        if final == EXIT_INCOMPLETE:
            output.write(
                sys.stderr,
                f"INCOMPLETE: agy exited 0 but {reason}. Treat this as not done; rerun, and never trust exit 0 alone.",
            )
        elif timed_out:
            output.write(sys.stderr, f"safo-agy-run: timed out after {args.timeout} s; the process group was killed")
        output.write(
            sys.stdout,
            f"safo-agy-run: class={cls} run={run_id} provider={spec.provider} exit={final} seconds={seconds:.0f} "
            f"out={result} lines={codexrun._lines(result)}",
        )
        return final
    finally:
        if result_fd >= 0:
            os.close(result_fd)
        os.close(ledger)
        for folder in (meta, empty):
            if folder:
                shutil.rmtree(folder, ignore_errors=True)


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
