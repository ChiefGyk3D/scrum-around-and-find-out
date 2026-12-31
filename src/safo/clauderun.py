# SPDX-License-Identifier: Apache-2.0
"""`safo-claude-run`: one safe, client-neutral runner for headless Claude Code (`claude -p`) workers (#1102).

An Antigravity or Codex lead hands over a prompt FILE (never a prompt argument), a task class and, for classes that
work on a repository, a linked git worktree. Model, permission mode, role and prompt-denial flags are fixed in code:

| class       | model             | permission mode | role     | working root       | clean tree |
|-------------|-------------------|-----------------|----------|--------------------|------------|
| implementer | claude-sonnet-5-5 | acceptEdits     | worker   | the named worktree | required   |
| transcriber | claude-haiku-5-5  | acceptEdits     | worker   | the named worktree | required   |
| review      | claude-sonnet-5-5 | plan            | reviewer | the named worktree | optional   |
| research    | claude-sonnet-5-5 | plan            | worker   | an EMPTY temp dir  | n/a        |

No CLI option selects a model or permission mode, and `--dangerously-skip-permissions`,
`--allow-dangerously-skip-permissions` and `--permission-mode bypassPermissions` are never passed. Opus, Fable and
cyber-tier classes or models are never allowed here.

Pre-flight checks (stop at first refusal with exit 2 and NO claude call):

1. Prompt file: opened through one descriptor with `O_NOFOLLOW | O_NONBLOCK`, regular file, owned by current uid,
   not group/world writable, single hard link, 1 byte to MAX_PROMPT_BYTES (512 KiB), verified via `/proc/self/fd` to
   lie inside `~/.local/share/<name>-dev/...`, `/tmp/claude-<uid>/...`, or `~/.gemini/antigravity-cli/brain/...`.
   Must be valid UTF-8 with no NUL bytes. Scanned for secret shapes and entries of `~/.config/safo/claude-deny.txt`.
2. Brief discipline, dispatch check, and weekly pace: requires a valid `issue:` line (`owner/repo#N` or `KEY-N`), a
   local-LLM step (`safo local run` or `llm-local`) or a `local-llm: n/a - <reason>` line with a real reason, passes
   `safo.dispatchcheck.check_brief` fail-closed (client `"claude"`, the class's pinned model, account `HOME` and fixed
   `SAFE_PATH` so caller `PATH`, `SAFO_AGENTS`, and `GH_*` variables cannot affect the check), refuses cyber-tier env
   overrides, and requires local Claude weekly pace not in `lockdown` (fails closed on any reader exception or corrupt,
   unreadable, untrusted, oversize, invalid, stale, or rolled-over cache; an absent cache `no-cache` records
   `pace_mode="unknown"` and proceeds).
3. Worktree (for `implementer`, `transcriber`, `review`): reuses `safo.codexrun`'s linked git worktree, `.git` file,
   path-chain, repository/submodule gitconfig allowlist, and (for `implementer` and `transcriber`) sealed clean-tree
   checks, re-checked by device/inode right before launch.
4. Binary config: read ONLY from private `~/.config/safo/claude-run.json` (`{"claude": "/abs/path"}` and optional
   `"claude_config_dir"`). Unknown keys are refused; ambient `PATH` is never searched; binary and every parent
   component of both path and realpath must be owned by this user or root. Only directories can allow writes by
   the user's private group or use the root-owned sticky directory exception.
5. Execution: allowlisted child environment with `SAFO_ENVELOPE_VERSION=1`, `SAFO_ROLE`, `SAFO_PROVIDER=anthropic`,
   `SAFO_MODEL`, `SAFO_RUN_ID` (32-hex) and optional validated `SAFO_PARENT_RUN_ID`, `SAFO_TASK_ID`, `SAFO_ATTEMPT`,
   and no `GH_*` or `*_API_KEY` variables. Runs `claude -p ... --` with stdin from a private copy of the exact
   scanned bytes, in its own session, under a hard timeout (default 1800 s, max 3600 s) and `SIGTERM` handler that
   kill the whole process group (exit 124 on timeout, exit 143 on `SIGTERM`).
6. Ledger and result: opens `~/.local/state/safo/claude-runs.jsonl` with `O_NOFOLLOW | O_NONBLOCK`, verifies regular
   private file with single hard link, acquires a bounded non-blocking `flock` (5 s), rolls back any partial write via
   `ftruncate`, writes a `started` row BEFORE launching Claude (no row, no run), saves stdout to
   `~/.local/state/safo/claude-runs/<run>.txt` (0600), detects empty/missing/short did-not-start output (exit 60),
   writes a `finished` row (exit 50 if closing write fails), and prints one summary line to stdout with bounded line
   counting (capped at 8 MiB).

Exit codes: 0 done; 2 refused or could not start (nothing ran); 30 claude failed; 50 ran but closing ledger row
failed; 60 incomplete (claude exited 0 with empty/missing/unreadable/did-not-start result); 124 timed out;
143 terminated by SIGTERM.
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
import time
import unicodedata
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn

from safo import codexrun, dispatchcheck, envelope, output, pace, poolguard, tracking, trust
from safo.agentsfile import DATA_CLASSES
from safo.bounded import loads
from safo.context import LocalContext
from safo.cyber_tier import CyberTierError, may_use_cyber_tier, names_cyber_tier, refuse_env_override
from safo.errors import EXIT_OK, EXIT_UNKNOWN, SafoError

SAFE_PATH = codexrun.SAFE_PATH
LOCALE = codexrun.LOCALE

EXIT_REFUSED = EXIT_UNKNOWN  # 2: nothing ran
EXIT_CLAUDE_FAILED = 30
EXIT_UNRECORDED = 50
EXIT_INCOMPLETE = 60
EXIT_TIMEOUT = 124
EXIT_TERMINATED = 128 + int(signal.SIGTERM)  # 143

SONNET_MODEL = "claude-sonnet-5-5"
HAIKU_MODEL = "claude-haiku-5-5"
ALLOWED_MODELS = frozenset({SONNET_MODEL, HAIKU_MODEL})
ALLOWED_PERMISSION_MODES = frozenset({"acceptEdits", "plan"})
ALLOWED_ROLES = frozenset({"worker", "reviewer"})
FORBIDDEN_TOKENS = frozenset(
    {
        "--dangerously-skip-permissions",
        "--allow-dangerously-skip-permissions",
        "bypassPermissions",
    }
)
FORBIDDEN_MODEL_MARKERS = ("opus", "fable")

DEFAULT_TIMEOUT = 1800
MAX_TIMEOUT = 3600
MAX_PROMPT_BYTES = 512 * 1024
MAX_RESULT_SCAN_BYTES = 8 * 1024 * 1024
LEDGER_LOCK_TIMEOUT = 5.0
LEDGER_LOCK_POLL = 0.02
SIGTERM_POLL = 0.2
DID_NOT_START_MAX = codexrun.DID_NOT_START_MAX
DID_NOT_START = codexrun.DID_NOT_START

STATE_PARTS = (".local", "state", "safo")
LEDGER_NAME = "claude-runs.jsonl"
RESULTS_NAME = "claude-runs"
SCRATCH_NAME = "claude-run-scratch"
DENY_LIST = (".config", "safo", "claude-deny.txt")
CONFIG_FILE = (".config", "safo", "claude-run.json")
ALLOWED_CONFIG_KEYS = frozenset({"claude", "claude_config_dir"})
ALLOWED_PACE_MODES = frozenset({"normal", "shift", "lean", "hard"})

LOCAL_STEP_MARKERS = ("safo local run", "llm-local")
LOCAL_NA_LINE = re.compile(r"(?im)^[ \t]*local-llm:[ \t]*n/a[ \t]*-[ \t]*(?=[^\r\n]*[A-Za-z0-9])\S[^\r\n]*$")


class ClaudeRunError(SafoError):
    """A refusal or a failure to start; nothing was sent to claude."""

    exit_code = EXIT_REFUSED


class _ClaudeStartError(Exception):
    """Pre-start failure before any child PID was created."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


@dataclass
class _TermFlag:
    """Async-signal-safe flag set by the SIGTERM handler; never raises inside the handler."""

    fired: bool = False


@dataclass(frozen=True)
class ClassSpec:
    model: str
    permission_mode: str
    role: str
    needs_worktree: bool
    clean_tree_required: bool


SPECS: Mapping[str, ClassSpec] = {
    "implementer": ClassSpec(SONNET_MODEL, "acceptEdits", "worker", True, True),
    "transcriber": ClassSpec(HAIKU_MODEL, "acceptEdits", "worker", True, True),
    "review": ClassSpec(SONNET_MODEL, "plan", "reviewer", True, False),
    "research": ClassSpec(SONNET_MODEL, "plan", "worker", False, False),
}


def _check_table(specs: Mapping[str, ClassSpec] | None = None) -> None:
    """Refuse to import if SPECS ever drifts toward Opus, Fable, cyber tier, bypassPermissions, or lead role."""
    for name, spec in (SPECS if specs is None else specs).items():
        lowered = spec.model.lower()
        if (
            may_use_cyber_tier(name)
            or names_cyber_tier([name, spec.model])
            or any(marker in lowered for marker in FORBIDDEN_MODEL_MARKERS)
            or spec.model not in ALLOWED_MODELS
            or spec.permission_mode not in ALLOWED_PERMISSION_MODES
            or spec.role not in ALLOWED_ROLES
            or (spec.clean_tree_required and not spec.needs_worktree)
        ):
            raise RuntimeError(f"clauderun.SPECS[{name!r}] violates pinned class invariants")


_check_table()


def account_home() -> str:
    try:
        return codexrun.account_home()
    except codexrun.CodexRunError as err:
        raise ClaudeRunError(str(err)) from None


# -- command line ----------------------------------------------------------------------------------------------------


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:  # never print offending values; usage errors are refusals
        raise ClaudeRunError(f"bad command line: {message.split(':')[0]}; nothing was run")


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="safo-claude-run", allow_abbrev=False, add_help=True)
    parser.add_argument("--class", dest="cls", required=True, choices=sorted(SPECS))
    parser.add_argument("--prompt-file", required=True)
    parser.add_argument("--worktree", default=None)
    parser.add_argument("--allow-dirty", action="append", default=[], metavar="PATH")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    parser.add_argument("--parent-run-id", default=None, metavar="HEX32")
    parser.add_argument("--task-id", default=None, metavar="SLUG")
    parser.add_argument("--attempt", default=None, metavar="N")
    parser.add_argument("--data-class", choices=DATA_CLASSES, default=None)
    return parser


def parse(argv: Sequence[str]) -> argparse.Namespace:
    args, extra = build_parser().parse_known_args(list(argv))
    if extra:
        names = sorted({word.split("=", 1)[0][:40] for word in extra if word.startswith("-")})
        shown = ", ".join(names) if names else "a stray argument"
        raise ClaudeRunError(
            f"not accepted: {shown}; model, permission mode and prompt are fixed by --class and --prompt-file; "
            "nothing was run"
        )
    if not 1 <= args.timeout <= MAX_TIMEOUT:
        raise ClaudeRunError(f"--timeout must be 1 to {MAX_TIMEOUT} seconds; nothing was run")
    spec = SPECS[args.cls]
    if spec.needs_worktree and not args.worktree:
        raise ClaudeRunError(f"class {args.cls} needs --worktree; nothing was run")
    if not spec.needs_worktree and args.worktree:
        raise ClaudeRunError(
            f"class {args.cls} runs from an empty temporary folder and takes no --worktree; put the material "
            "in the prompt file; nothing was run"
        )
    if args.allow_dirty and not spec.clean_tree_required:
        raise ClaudeRunError("--allow-dirty applies to implementer and transcriber classes only; nothing was run")
    if args.parent_run_id is not None and envelope.validated(args.parent_run_id, envelope.RUN_ID) is None:
        raise ClaudeRunError("--parent-run-id must be 32 lowercase hex characters; nothing was run")
    if args.task_id is not None and envelope.validated(args.task_id, envelope.TASK_ID) is None:
        raise ClaudeRunError("--task-id must be a lowercase slug (1-64 chars, [a-z0-9-]); nothing was run")
    if args.attempt is not None:
        parsed_attempt = envelope.positive_int(args.attempt)
        if parsed_attempt is None:
            raise ClaudeRunError("--attempt must be a positive integer; nothing was run")
        args.attempt = parsed_attempt
    return args


# -- prompt confinement, secret scan, brief discipline, pace ---------------------------------------------------------


def allowed_prompt_folder(real: str, home: str) -> bool:
    """`~/.local/share/<name>-dev/...`, `/tmp/claude-<uid>/...`, or `~/.gemini/antigravity-cli/brain/...`."""
    if codexrun.allowed_prompt_folder(real, home):
        return True
    brain = os.path.realpath(os.path.join(home, ".gemini", "antigravity-cli", "brain"))
    return codexrun._under(real, brain) and real != brain


@dataclass(frozen=True)
class Prompt:
    data: bytes
    text: str
    sha256: str


def read_prompt(path: str, home: str) -> Prompt:
    """The prompt file's verified UTF-8 bytes from the one descriptor that was checked."""
    if not path or "\0" in path:
        raise ClaudeRunError("the prompt file path is empty or not a path; nothing was run")
    real = os.path.realpath(path)
    if not allowed_prompt_folder(real, home):
        raise ClaudeRunError(
            "the prompt file is outside the allowed folders (~/.local/share/*-dev, /tmp/claude-<uid>, or "
            "~/.gemini/antigravity-cli/brain); nothing was run"
        )
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as err:
        raise ClaudeRunError(
            f"the prompt file cannot be opened without following a link ({err.strerror}); nothing was run"
        ) from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ClaudeRunError(
                "the prompt file is not a regular file (a FIFO, a device or a folder); nothing was run"
            )
        if st.st_uid != os.geteuid() or st.st_mode & 0o022:
            raise ClaudeRunError("the prompt file is not ours or is writable by others; nothing was run")
        if st.st_nlink != 1:
            raise ClaudeRunError("the prompt file has more than one hard link; nothing was run")
        try:
            opened = os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            raise ClaudeRunError("the prompt file's location cannot be verified; nothing was run") from None
        if not allowed_prompt_folder(os.path.realpath(opened), home):
            raise ClaudeRunError("the opened prompt file is outside the allowed folders; nothing was run")
        if st.st_size < 1 or st.st_size > MAX_PROMPT_BYTES:
            raise ClaudeRunError(f"the prompt file must be 1 to {MAX_PROMPT_BYTES} bytes; nothing was run")
        with os.fdopen(os.dup(fd), "rb") as handle:
            data = handle.read(MAX_PROMPT_BYTES + 1)
    finally:
        os.close(fd)
    if not data or len(data) > MAX_PROMPT_BYTES:
        raise ClaudeRunError(f"the prompt file must be 1 to {MAX_PROMPT_BYTES} bytes; nothing was run")
    if b"\0" in data:
        raise ClaudeRunError("the prompt file contains NUL bytes; nothing was run")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ClaudeRunError("the prompt file is not valid UTF-8; nothing was run") from None
    return Prompt(data, text, hashlib.sha256(data).hexdigest())


def deny_entries(home: str) -> list[str]:
    path = os.path.join(home, *DENY_LIST)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return []
    except OSError:
        raise ClaudeRunError("the private deny list exists but cannot be opened; nothing was run") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022 or st.st_size > 65536:
            raise ClaudeRunError("the private deny list is not a plain private file; nothing was run")
        with os.fdopen(os.dup(fd), "rb") as handle:
            raw = handle.read(65537)
    finally:
        os.close(fd)
    if len(raw) > 65536:
        raise ClaudeRunError("the private deny list is not a plain private file; nothing was run")
    text = raw.decode("utf-8", "replace")
    return [
        stripped.lower() for line in text.splitlines() if (stripped := line.strip()) and not stripped.startswith("#")
    ]


def scan_prompt(prompt: Prompt, home: str) -> None:
    from safo.gemini import has_secret_shape

    folded = unicodedata.normalize("NFKC", prompt.text)
    if has_secret_shape(prompt.text) or (folded != prompt.text and has_secret_shape(folded)):
        raise ClaudeRunError("the prompt holds a secret-shaped string; it is not sent; nothing was run")
    lowered = prompt.text.lower()
    lowered_folded = folded.lower()
    for number, entry in enumerate(deny_entries(home), start=1):
        if entry in lowered or entry in lowered_folded:
            raise ClaudeRunError(
                f"the prompt holds an entry of the private deny list (entry {number}); it is not sent; nothing was run"
            )


def check_brief(prompt: Prompt) -> None:
    """Offline brief discipline check: valid `issue:` reference line and a `local-llm` step or n/a reason."""
    ref = tracking.parse(prompt.text)
    if ref is None:
        invalid = tracking.has_issue_line(prompt.text)
        near_miss = not invalid and tracking.NEAR_ISSUE_LINE.search(prompt.text) is not None
        detail = (
            "the prompt's `issue:` line is not owner/repo#N or KEY-N"
            if invalid
            else "the prompt has an `issue:` line but it must hold only owner/repo#N or KEY-N on a line of its own"
            if near_miss
            else "the prompt names no tracking item (`issue: owner/repo#N` or `issue: KEY-N`)"
        )
        raise ClaudeRunError(f"brief discipline: {detail}; nothing was run")
    lowered = prompt.text.lower()
    has_local_step = any(marker in lowered for marker in LOCAL_STEP_MARKERS)
    has_na = LOCAL_NA_LINE.search(prompt.text) is not None
    if not has_local_step and not has_na:
        raise ClaudeRunError(
            "brief discipline: the prompt names no local-llm step (safo local run / llm-local) and has no "
            "`local-llm: n/a - <reason>` line with a real reason; nothing was run"
        )


_DISPATCH_STRIPPED_ENV = (
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    "XDG_CONFIG_HOME",
    "SAFO_EXEMPTIONS",
    "SAFO_AGENTS",
    "SAFO_AGENTS_LOCAL",
    "SAFO_HOME",
)


@contextlib.contextmanager
def _isolated_dispatch_os_env(home: str) -> Iterator[None]:
    """Bind process os.environ to the trusted account home during synchronous dispatchcheck.check_brief.

    hooks.py pace and approval helpers read os.environ; isolating os.environ for the synchronous check_brief call
    binds both to the trusted account home, then restores every modified key cleanly in finally.
    """
    saved: dict[str, str | None] = {key: os.environ.get(key) for key in (*_DISPATCH_STRIPPED_ENV, "HOME")}
    try:
        for key in _DISPATCH_STRIPPED_ENV:
            os.environ.pop(key, None)
        os.environ["HOME"] = home
        yield
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def require_dispatch_ok(prompt: Prompt, cls: str, home: str, *, data_class: str | None = None) -> None:
    """#1102: run the Agent-tool dispatch rules (issue lookup, model, local step, approval, paid service) before
    starting claude, judged on this class's pinned model and using only the account HOME and fixed SAFE_PATH (never
    caller environment variables such as SAFO_AGENTS, PATH, or GH_*). Any denial or error refuses with exit 2 and
    runs nothing."""
    ctx = LocalContext(io.StringIO(), codexrun.dispatch_env(home), dt.datetime.now(dt.UTC))
    args = argparse.Namespace(agents="", agents_local="", data_class=data_class)
    try:
        with _isolated_dispatch_os_env(home):
            result = dispatchcheck.check_brief(ctx, args, "claude", SPECS[cls].model, prompt.text)
    except Exception as err:
        raise ClaudeRunError(f"the dispatch check could not run ({type(err).__name__}); nothing was run") from None
    if not result.allowed:
        detail = "; ".join(result.reasons) or "denied"
        raise ClaudeRunError(f"the dispatch check refused this brief: {detail}; nothing was run")


def read_pace_mode(home: str) -> str:
    """Read local Claude weekly pace cache under `home` without touching the network or mutating hysteresis state.

    Fails closed on `lockdown`, any reader exception, and any unusable cache (`unreadable`, `untrusted-path`,
    `too-large`, invalid fields, `stale`, `rolled-over`). Only a valid non-lockdown mode (`normal`..`hard`) or a
    genuinely absent cache file (`no-cache`, on hosts where Claude weekly pace is not tracked) is allowed to proceed.
    """
    env = {"HOME": home}
    cache_path = pace.default_cache_path(env)
    state_path = pace.default_state_path(env)
    try:
        decision = pace.read_decision(cache=cache_path, state=state_path, persist=False)
    except Exception as err:
        raise ClaudeRunError(
            f"Claude weekly pace could not be checked ({type(err).__name__}); nothing was run"
        ) from None
    if decision.mode == "lockdown":
        raise ClaudeRunError("Claude weekly pace is lockdown; nothing was run")
    if decision.mode in ALLOWED_PACE_MODES and decision.reason == "ok":
        return decision.mode
    if decision.mode == "unknown" and decision.reason == "no-cache" and not os.path.lexists(cache_path):
        return "unknown"
    raise ClaudeRunError(
        f"Claude weekly pace cache is unusable (mode={decision.mode}, reason={decision.reason}); nothing was run"
    )


# -- binary config, argv, environment --------------------------------------------------------------------------------


@dataclass(frozen=True)
class RunConfig:
    claude: str
    claude_config_dir: str | None


def _checked_config_dir(path: str) -> str:
    if not path or "\0" in path or not os.path.isabs(path) or os.path.normpath(path) != path:
        raise ClaudeRunError("claude_config_dir is not a normalized absolute path; nothing was run")
    try:
        st = os.lstat(path)
    except OSError:
        raise ClaudeRunError("claude_config_dir folder does not exist; nothing was run") from None
    if (
        not stat.S_ISDIR(st.st_mode)
        or os.path.realpath(path) != path
        or st.st_uid != os.geteuid()
        or st.st_mode & 0o022
    ):
        raise ClaudeRunError("claude_config_dir is not a real private folder of ours; nothing was run")
    try:
        codexrun._trusted_chain(path, "claude_config_dir")
    except codexrun.CodexRunError as err:
        raise ClaudeRunError(str(err)) from None
    return path


def configured_claude(home: str) -> RunConfig:
    """Read `~/.config/safo/claude-run.json`. Never searches ambient PATH and refuses unknown keys."""
    path = os.path.join(home, *CONFIG_FILE)
    expected = (
        f'expected {path} holding a JSON object with the key "claude" (an absolute path) '
        'and optionally "claude_config_dir"'
    )
    if not trust.trusted_directory_chain(Path(path).parent):
        raise ClaudeRunError(f"claude is not configured: {expected} in a trusted directory; nothing was run")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        raise ClaudeRunError(f"claude is not configured: {expected}; nothing was run") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022 or st.st_size > 4096:
            raise ClaudeRunError("the claude-run config is not a plain private file; nothing was run")
        with os.fdopen(os.dup(fd), "rb") as handle:
            raw = handle.read(4097)
    finally:
        os.close(fd)
    if len(raw) > 4096:
        raise ClaudeRunError("the claude-run config is not a plain private file; nothing was run")
    try:
        config = loads(raw)
    except ValueError:
        raise ClaudeRunError(f"the claude-run config is not valid JSON: {expected}; nothing was run") from None
    if not isinstance(config, dict):
        raise ClaudeRunError(f"the claude-run config lacks a usable key: {expected}; nothing was run")
    extra_keys = sorted(set(config) - ALLOWED_CONFIG_KEYS)
    if extra_keys:
        raise ClaudeRunError(
            'the claude-run config holds unknown key(s); only "claude" and "claude_config_dir" are accepted; '
            "nothing was run"
        )
    claude = config.get("claude")
    if not isinstance(claude, str):
        raise ClaudeRunError(f"the claude-run config lacks a usable key: {expected}; nothing was run")
    config_dir: str | None = None
    if "claude_config_dir" in config:
        raw_dir = config["claude_config_dir"]
        if not isinstance(raw_dir, str):
            raise ClaudeRunError('the claude-run config key "claude_config_dir" must be a path; nothing was run')
        config_dir = _checked_config_dir(raw_dir)
    try:
        trusted = codexrun.trusted_binary(claude, "claude")
    except codexrun.CodexRunError as err:
        raise ClaudeRunError(str(err)) from None
    return RunConfig(claude=trusted, claude_config_dir=config_dir)


def _check_argv(cls: str, argv: Sequence[str]) -> None:
    spec = SPECS[cls]
    if (
        any(tok in FORBIDDEN_TOKENS for tok in argv)
        or any("dangerously" in tok.lower() or "bypasspermissions" in tok.lower() for tok in argv)
        or names_cyber_tier(list(argv))
        or argv.count("--model") != 1
        or argv[argv.index("--model") + 1 : argv.index("--model") + 2] != [spec.model]
        or argv.count("--permission-mode") != 1
        or argv[argv.index("--permission-mode") + 1 : argv.index("--permission-mode") + 2] != [spec.permission_mode]
        or argv.count("--permission-prompts") != 1
        or argv[argv.index("--permission-prompts") + 1 : argv.index("--permission-prompts") + 2] != ["none"]
        or argv[-1] != "--"
    ):
        raise ClaudeRunError(f"class {cls!r}: constructed claude argv violated class invariants; nothing was run")


def build_argv(claude: str, cls: str) -> list[str]:
    spec = SPECS[cls]
    argv = [
        claude,
        "-p",
        "--model",
        spec.model,
        "--permission-mode",
        spec.permission_mode,
        "--permission-prompts",
        "none",
        "--output-format",
        "text",
        "--no-session-persistence",
        "--",
    ]
    _check_argv(cls, argv)
    return argv


def child_path(claude: str) -> str:
    dirs: list[str] = []
    for item in (claude, os.path.realpath(claude)):
        folder = os.path.dirname(item)
        if folder and folder not in dirs and folder not in SAFE_PATH.split(":"):
            dirs.append(folder)
    return ":".join([*dirs, SAFE_PATH])


def child_env(
    home: str,
    cfg: RunConfig,
    scratch: str,
    spec: ClassSpec,
    run_id: str,
    *,
    parent_run_id: str | None = None,
    task_id: str | None = None,
    attempt: int | None = None,
) -> dict[str, str]:
    """Allowlisted child environment built from scratch; never copies caller env or forwards credentials."""
    env: dict[str, str] = {
        "PATH": child_path(cfg.claude),
        "HOME": home,
        "LANG": LOCALE,
        "LC_ALL": LOCALE,
        "TMPDIR": scratch,
        "SAFO_ENVELOPE_VERSION": "1",
        "SAFO_ROLE": spec.role,
        "SAFO_PROVIDER": "anthropic",
        "SAFO_MODEL": spec.model,
        "SAFO_RUN_ID": run_id,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_PAGER": "cat",
        "GIT_EDITOR": "/bin/false",
        "GIT_SEQUENCE_EDITOR": "/bin/false",
        "GIT_ASKPASS": "/bin/false",
    }
    if cfg.claude_config_dir is not None:
        env["CLAUDE_CONFIG_DIR"] = cfg.claude_config_dir
    if parent_run_id is not None:
        env["SAFO_PARENT_RUN_ID"] = parent_run_id
    if task_id is not None:
        env["SAFO_TASK_ID"] = task_id
    if attempt is not None:
        env["SAFO_ATTEMPT"] = str(attempt)
    forced = (
        ("core.fsmonitor", "false"),
        ("core.hooksPath", os.devnull),
        ("protocol.allow", "never"),
        ("protocol.ext.allow", "never"),
        ("core.attributesFile", os.devnull),
        ("commit.gpgsign", "false"),
        ("tag.gpgsign", "false"),
        ("push.gpgsign", "false"),
        ("gpg.program", "/bin/false"),
        ("gpg.ssh.program", "/bin/false"),
        ("gpg.x509.program", "/bin/false"),
        ("gpg.openpgp.program", "/bin/false"),
        ("core.alternateRefsCommand", "/bin/false"),
        ("core.pager", "cat"),
        ("core.sshCommand", "/bin/false"),
        ("core.editor", "/bin/false"),
        ("sequence.editor", "/bin/false"),
        ("core.askPass", "/bin/false"),
        ("core.gitProxy", "/bin/false"),
        ("interactive.diffFilter", "/bin/false"),
        ("credential.helper", ""),
    )
    env["GIT_CONFIG_COUNT"] = str(len(forced))
    for number, (key, value) in enumerate(forced):
        env[f"GIT_CONFIG_KEY_{number}"] = key
        env[f"GIT_CONFIG_VALUE_{number}"] = value
    return env


# -- private folders, ledger, and result handling --------------------------------------------------------------------


def _private_chain(home: str, parts: Sequence[str]) -> str:
    try:
        return codexrun.private_chain(home, parts)
    except codexrun.CodexRunError as err:
        raise ClaudeRunError(str(err)) from None


def open_ledger(home: str) -> int:
    folder = _private_chain(home, STATE_PARTS)
    try:
        fd = os.open(
            os.path.join(folder, LEDGER_NAME),
            os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            stat.S_IRUSR | stat.S_IWUSR,
        )
    except OSError as err:
        raise ClaudeRunError(f"the ledger cannot be opened ({err.strerror}); nothing was run") from None
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_nlink != 1:
        os.close(fd)
        raise ClaudeRunError("the ledger is not a plain private file; nothing was run")
    return fd


def ledger_row(
    cls: str,
    prompt: Prompt,
    pace_mode: str,
    exit_code: int | None,
    claude_exit: int | None,
    seconds: float,
    now: dt.datetime,
    *,
    run: str,
    event: str,
    parent_run_id: str | None = None,
    task_id: str | None = None,
    attempt: int | None = None,
    wrote_empty_cwd: bool | None = None,
) -> dict[str, object]:
    """Counts, names and a hash. Never the prompt, never the output."""
    spec = SPECS[cls]
    row: dict[str, object] = {
        "ts": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "run": run,
        "event": event,
        "class": cls,
        "model": spec.model,
        "client": "claude-code",
        "provider": "anthropic",
        "role": spec.role,
        "permission_mode": spec.permission_mode,
        "pace_mode": pace_mode,
        "exit": exit_code,
        "claude_exit": claude_exit,
        "seconds": round(seconds, 1),
        "prompt_bytes": len(prompt.data),
        "prompt_sha256": prompt.sha256,
    }
    if parent_run_id is not None:
        row["parent_run_id"] = parent_run_id
    if task_id is not None:
        row["task_id"] = task_id
    if attempt is not None:
        row["attempt"] = attempt
    if wrote_empty_cwd is not None:
        row["wrote_empty_cwd"] = wrote_empty_cwd
    return row


def _acquire_lock(fd: int, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise OSError("timed out waiting for ledger lock") from None
            time.sleep(min(LEDGER_LOCK_POLL, remaining))


def append_row(fd: int, row: Mapping[str, object], *, lock_timeout: float | None = None) -> None:
    line = (json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    _acquire_lock(fd, LEDGER_LOCK_TIMEOUT if lock_timeout is None else lock_timeout)
    try:
        start_size = os.fstat(fd).st_size
        try:
            offset = 0
            while offset < len(line):
                written = os.write(fd, line[offset:])
                if written <= 0:
                    raise OSError("short write to ledger")
                offset += written
            os.fsync(fd)
        except OSError:
            with contextlib.suppress(OSError):
                os.ftruncate(fd, start_size)
                os.fsync(fd)
            raise
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)


def _open_result(home: str, run_id: str) -> tuple[str, int]:
    folder = _private_chain(home, (*STATE_PARTS, RESULTS_NAME))
    path = os.path.join(folder, f"{run_id}.txt")
    try:
        fd = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            stat.S_IRUSR | stat.S_IWUSR,
        )
    except OSError as err:
        raise ClaudeRunError(f"the result file cannot be created ({err.strerror}); nothing was run") from None
    return path, fd


def incomplete_reason(path: str) -> str:
    """Why a clean claude exit still left no real result ("" when the result looks real)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return "the result file cannot be read"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            return "the result file cannot be read"
        with os.fdopen(os.dup(fd), "rb") as handle:
            data = handle.read(DID_NOT_START_MAX + 1)
    except OSError:
        return "the result file cannot be read"
    finally:
        os.close(fd)
    text = data.decode("utf-8", "replace").strip()
    if not text:
        return "the result is empty"
    if len(data) <= DID_NOT_START_MAX and any(phrase in text.lower() for phrase in DID_NOT_START):
        return "the result says the run did not start"
    return ""


def _lines(path: str, *, max_bytes: int | None = None) -> int | None:
    """Count lines up to `max_bytes`; returns None if the file exceeds the scan cap (guards huge/sparse files)."""
    cap = MAX_RESULT_SCAN_BYTES if max_bytes is None else max_bytes
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return 0
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            return 0
        if st.st_size > cap:
            return None
        total = 0
        lines = 0
        last = b""
        while total <= cap:
            chunk = os.read(fd, min(65536, cap - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > cap:
                return None
            lines += chunk.count(b"\n")
            last = chunk[-1:]
        if total > 0 and last != b"\n":
            lines += 1
        return lines
    except OSError:
        return 0
    finally:
        os.close(fd)


# -- execution -------------------------------------------------------------------------------------------------------


def _kill_group(pgid: int) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pgid, signal.SIGKILL)


def _dir_has_entries(path: str) -> bool:
    """Bounded existence check via os.scandir; treats unreadable/deleted/chmod-000 dirs as modified (True)."""
    try:
        with os.scandir(path) as entries:
            return any(True for _ in entries)
    except OSError:
        return True


def _remove_scratch_dir(path: str) -> None:
    if not path:
        return
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except PermissionError:
        with contextlib.suppress(OSError, NotImplementedError):
            st = os.lstat(path)
            if stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid():
                os.chmod(path, stat.S_IRWXU, follow_symlinks=False)
    except OSError:
        pass
    else:
        try:
            st = os.fstat(fd)
            if stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid():
                os.fchmod(fd, stat.S_IRWXU)
        except OSError:
            pass
        finally:
            os.close(fd)
    shutil.rmtree(path, ignore_errors=True)


def run_claude(
    argv: Sequence[str],
    env: Mapping[str, str],
    cwd: str,
    stdin_path: str,
    result_fd: int,
    stderr_path: str,
    timeout: int,
    term: _TermFlag | None = None,
) -> tuple[int, bool, bool]:
    """(claude exit code, timed out, terminated by SIGTERM). Kills the whole process group on exit/timeout/SIGTERM."""
    flag = _TermFlag() if term is None else term
    with contextlib.ExitStack() as stack:
        try:
            stdout = stack.enter_context(os.fdopen(result_fd, "wb"))
        except OSError as err:
            with contextlib.suppress(OSError):
                os.close(result_fd)
            raise _ClaudeStartError(err.strerror or str(err)) from None
        try:
            stdin = stack.enter_context(open(stdin_path, "rb"))
            stderr = stack.enter_context(open(stderr_path, "wb"))
        except OSError as err:
            raise _ClaudeStartError(err.strerror or str(err)) from None
        if flag.fired:
            return -signal.SIGTERM, False, True
        try:
            proc = subprocess.Popen(  # noqa: S603 - absolute claude, fixed argv, no shell, allow-list env
                list(argv),
                stdin=stdin,
                stdout=stdout,
                stderr=stderr,
                cwd=cwd,
                env=dict(env),
                close_fds=True,
                start_new_session=True,
            )
        except OSError as err:
            raise _ClaudeStartError(err.strerror or str(err)) from None
        deadline = time.monotonic() + timeout
        try:
            while True:
                if flag.fired:
                    _kill_group(proc.pid)
                    proc.wait()
                    return -signal.SIGTERM, False, True
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    _kill_group(proc.pid)
                    proc.wait()
                    return -signal.SIGKILL, True, False
                try:
                    code = proc.wait(timeout=min(SIGTERM_POLL, remaining))
                except subprocess.TimeoutExpired:
                    continue
                if flag.fired:
                    return -signal.SIGTERM, False, True
                return code, False, False
        except BaseException:
            if proc.poll() is None:
                _kill_group(proc.pid)
                with contextlib.suppress(OSError):
                    proc.wait()
            raise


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
        refuse_env_override(cls, caller_env)
    except CyberTierError as err:
        raise ClaudeRunError(str(err)) from None
    pace_mode = read_pace_mode(home)
    verdict = poolguard.enforce_runner(poolguard.POOL_CLAUDE, home=home)
    if verdict.kind == "deny":
        raise ClaudeRunError(verdict.message)
    if verdict.kind == "notice":
        output.write(sys.stderr, verdict.message)
    worktree = ""
    identity: tuple[tuple[int, int], ...] = ()
    if spec.needs_worktree:
        check_cls = "implementer" if spec.clean_tree_required else "review"
        try:
            worktree = codexrun.check_worktree(args.worktree, home, check_cls, args.allow_dirty)
            identity = codexrun.worktree_identity(worktree, home, allow_standalone=check_cls == "review")
        except codexrun.CodexRunError as err:
            raise ClaudeRunError(str(err)) from None
    cfg = configured_claude(home)
    ledger = open_ledger(home)
    meta = empty = result = ""
    result_fd: int | None = None
    term = _TermFlag()
    previous_sigterm: object = None
    installed_sigterm = False

    def _on_sigterm(_signum: int, _frame: object) -> None:
        term.fired = True

    now = dt.datetime.now(dt.UTC)
    run_id = secrets.token_hex(16)
    started = time.monotonic()
    try:
        scratch_parent = _private_chain(home, (*STATE_PARTS, SCRATCH_NAME))
        meta = tempfile.mkdtemp(prefix="run-", dir=scratch_parent)
        empty = tempfile.mkdtemp(prefix="empty-", dir=scratch_parent) if not spec.needs_worktree else ""
        result, result_fd = _open_result(home, run_id)
        copy_path = os.path.join(meta, "prompt")
        pfd = os.open(copy_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(pfd, "wb") as handle:
            handle.write(prompt.data)
        root = empty or worktree
        if empty and _dir_has_entries(empty):
            raise ClaudeRunError("the empty working folder is not empty; nothing was run")
        argv = build_argv(cfg.claude, cls)
        env = child_env(
            home,
            cfg,
            meta,
            spec,
            run_id,
            parent_run_id=args.parent_run_id,
            task_id=args.task_id,
            attempt=args.attempt,
        )
        if worktree:
            try:
                current_identity = codexrun.worktree_identity(
                    worktree, home, allow_standalone=not spec.clean_tree_required
                )
            except codexrun.CodexRunError as err:
                raise ClaudeRunError(str(err)) from None
            if current_identity != identity:
                raise ClaudeRunError("the worktree was replaced after it was checked; nothing was run")
        with contextlib.suppress(ValueError):
            previous_sigterm = signal.signal(signal.SIGTERM, _on_sigterm)
            installed_sigterm = True
        if term.fired:
            output.write(sys.stderr, "safo-claude-run: terminated by SIGTERM before launch; nothing was run")
            return EXIT_TERMINATED
        try:  # no row, no run: audit trail is written BEFORE claude starts
            append_row(
                ledger,
                ledger_row(
                    cls,
                    prompt,
                    pace_mode,
                    None,
                    None,
                    0.0,
                    now,
                    run=run_id,
                    event="started",
                    parent_run_id=args.parent_run_id,
                    task_id=args.task_id,
                    attempt=args.attempt,
                ),
            )
        except OSError:
            raise ClaudeRunError("the ledger row could not be written; nothing was run") from None
        fd_to_pass = result_fd
        result_fd = None  # ownership transfers to run_claude's os.fdopen
        post_start_error = ""
        try:
            code, timed_out, terminated = run_claude(
                argv,
                env,
                root,
                copy_path,
                fd_to_pass,
                os.path.join(meta, "stderr"),
                args.timeout,
                term=term,
            )
        except _ClaudeStartError as err:
            if result:
                with contextlib.suppress(OSError):
                    os.unlink(result)
            seconds = time.monotonic() - started
            with contextlib.suppress(OSError):
                append_row(
                    ledger,
                    ledger_row(
                        cls,
                        prompt,
                        pace_mode,
                        EXIT_REFUSED,
                        None,
                        seconds,
                        dt.datetime.now(dt.UTC),
                        run=run_id,
                        event="finished",
                        parent_run_id=args.parent_run_id,
                        task_id=args.task_id,
                        attempt=args.attempt,
                    ),
                )
            raise ClaudeRunError(f"claude could not be started ({err.detail}); nothing was run") from None
        except OSError as err:
            # Child already started: preserve the result file and record a finished row.
            code, timed_out, terminated = -1, False, term.fired
            post_start_error = err.strerror or type(err).__name__
        seconds = time.monotonic() - started
        reason = ""
        if terminated or term.fired:
            terminated = True
            final = EXIT_TERMINATED
        elif timed_out:
            final = EXIT_TIMEOUT
        elif post_start_error or code != 0:
            final = EXIT_CLAUDE_FAILED
        else:
            reason = incomplete_reason(result)
            final = EXIT_INCOMPLETE if reason else EXIT_OK
        wrote_empty: bool | None = None
        if empty:
            wrote_empty = _dir_has_entries(empty)
            if wrote_empty:
                output.write(
                    sys.stderr,
                    "safo-claude-run: warning: the empty working folder was written to or modified during the run",
                )
        finished_row = ledger_row(
            cls,
            prompt,
            pace_mode,
            final,
            None if (timed_out or terminated or post_start_error) else code,
            seconds,
            dt.datetime.now(dt.UTC),
            run=run_id,
            event="finished",
            parent_run_id=args.parent_run_id,
            task_id=args.task_id,
            attempt=args.attempt,
            wrote_empty_cwd=wrote_empty,
        )
        try:
            append_row(ledger, finished_row)
        except OSError:
            final = EXIT_UNRECORDED
            output.write(
                sys.stderr,
                f"safo-claude-run: claude ran (run {run_id}) but the closing ledger row could not be written; "
                "the started row is the only record",
            )
        if final == EXIT_INCOMPLETE:
            output.write(
                sys.stderr,
                f"INCOMPLETE: claude exited 0 but {reason}. Treat this as not done; rerun, and never trust an "
                "exit=0 line alone.",
            )
        elif post_start_error:
            output.write(
                sys.stderr,
                f"safo-claude-run: post-start I/O error after claude started ({post_start_error}); result preserved",
            )
        elif timed_out:
            output.write(sys.stderr, f"safo-claude-run: timed out after {args.timeout} s; the process group was killed")
        elif terminated:
            output.write(sys.stderr, "safo-claude-run: terminated by SIGTERM; the process group was killed")
        line_count = _lines(result)
        lines_label = str(line_count) if line_count is not None else "capped"
        output.write(
            sys.stdout,
            f"safo-claude-run: run={run_id} class={cls} model={spec.model} exit={final} seconds={seconds:.0f} "
            f"result={result} lines={lines_label}",
        )
        return final
    finally:
        if installed_sigterm:
            signal.signal(signal.SIGTERM, previous_sigterm)  # type: ignore[arg-type]
        if result_fd is not None:
            os.close(result_fd)
            if result:
                with contextlib.suppress(OSError):
                    os.unlink(result)
        os.close(ledger)
        for folder in (meta, empty):
            _remove_scratch_dir(folder)


def main(argv: Sequence[str] | None = None, env: Mapping[str, str] | None = None, home: str | None = None) -> int:
    words = sys.argv[1:] if argv is None else list(argv)
    try:
        args = parse(words)
        return execute(args, os.environ if env is None else env, home or account_home())
    except ClaudeRunError as err:
        output.write(sys.stderr, f"safo-claude-run: {err}")
        return err.exit_code
    except SystemExit as err:  # --help
        return int(err.code) if isinstance(err.code, int) else EXIT_OK


def run() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    run()
