# SPDX-License-Identifier: Apache-2.0
"""Automated revert-proof verification (`safo revert-proof`, Gap 25, #1304).

Creates an isolated temporary git worktree at the target commit, optionally runs a baseline test pass with the fix
intact, reverts ONLY the production code changes inside the throwaway worktree while keeping tests intact, runs the
targeted test command proving it fails without the fix, and unconditionally cleans up the throwaway worktree.

Never mutates the caller's working tree. Every git invocation goes through `safo.safegit` so untrusted repository
configuration cannot execute hooks, filters, or monitors. Every subprocess call uses a fixed argv list (no shell),
allowlisted child environment (no ambient credentials), bounded wall-clock timeout, and process-group cleanup.

Exit codes:
    0   VERIFIED (baseline passed or skipped, reverted run failed with a valid test failure, worktree cleaned up)
    1   FAILED (tests still passed after reverting the production code; tautological test caught)
    2   USAGE / CONFIG / GIT error (bad ref, no production files changed, unsafe worktree root, etc.)
   11   BASELINE-FAILED (tests already failed with the fix intact)
   12   TIMEOUT (baseline or reverted test run exceeded --timeout)
   13   REVERT-ERROR (revert failed, produced an empty diff, or reverted run ended with invalid exit code 3/4/5)
   14   CLEANUP-FAILED (throwaway worktree cleanup failed; never silent)
"""

from __future__ import annotations

import contextlib
import datetime as dt
import os
import re
import secrets
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safo import safegit
from safo.errors import ConfigError, SafoError

EXIT_VERIFIED = 0
EXIT_STILL_PASSED = 1
EXIT_ERROR = 2
EXIT_BASELINE_FAILED = 11
EXIT_TIMEOUT = 12
EXIT_REVERT_ERROR = 13
EXIT_CLEANUP_FAILED = 14

DEFAULT_TIMEOUT = 120
MIN_TIMEOUT = 5
MAX_TIMEOUT = 1800
MAX_TARGETS = 50
MAX_PATH_LEN = 500
MAX_OUTPUT_BYTES = 256 * 1024
EXCERPT_CHARS = 2000
REAP_SECONDS = 5.0
KILL_ROUNDS = 3
KILL_GAP = 0.02

SHA40 = re.compile(r"[0-9a-f]{40}")
GIT_REF_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/~^@-]{0,200}")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
SAFE_LC_RE = re.compile(r"LC_[A-Z_]{1,30}")
TEST_RUNNERS = ("pytest", "unittest")
ALLOWED_CHILD_ENV = frozenset(
    {
        "PATH",
        "TMPDIR",
        "LANG",
        "TERM",
        "TZ",
        "USER",
        "LOGNAME",
        "VIRTUAL_ENV",
    }
)


class RevertProofError(SafoError):
    """Fail-closed operational or validation error during revert-proof setup."""


@dataclass(frozen=True)
class CommandRun:
    rc: int | None
    stdout: str
    stderr: str
    timed_out: bool
    duration_s: float
    capped: bool = False


@dataclass(frozen=True)
class RevertProofReport:
    code: int
    result: str  # "verified" | "failed" | "error"
    reason: str
    detail: str
    repo: str
    base_ref: str
    base_sha: str
    head_ref: str
    head_sha: str
    commit_sha: str
    reverted_files: tuple[str, ...]
    kept_test_files: tuple[str, ...]
    test_targets: tuple[str, ...]
    runner: str
    baseline_skipped: bool
    baseline_exit: int | None
    baseline_timed_out: bool
    baseline_duration_s: float
    baseline_excerpt: str
    reverted_exit: int | None
    reverted_timed_out: bool
    reverted_duration_s: float
    reverted_excerpt: str
    cleaned_up: bool
    timestamp: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "result": self.result,
            "reason": self.reason,
            "detail": self.detail,
            "exit": self.code,
            "repo": self.repo,
            "base_ref": self.base_ref,
            "base_sha": self.base_sha,
            "head_ref": self.head_ref,
            "head_sha": self.head_sha,
            "commit_sha": self.commit_sha,
            "reverted_files": list(self.reverted_files),
            "kept_test_files": list(self.kept_test_files),
            "test_targets": list(self.test_targets),
            "runner": self.runner,
            "baseline": {
                "skipped": self.baseline_skipped,
                "exit": self.baseline_exit,
                "timed_out": self.baseline_timed_out,
                "duration_s": round(self.baseline_duration_s, 3),
                "excerpt": self.baseline_excerpt,
            },
            "reverted": {
                "exit": self.reverted_exit,
                "timed_out": self.reverted_timed_out,
                "duration_s": round(self.reverted_duration_s, 3),
                "excerpt": self.reverted_excerpt,
            },
            "cleaned_up": self.cleaned_up,
            "timestamp": self.timestamp,
        }

    def lines(self) -> list[str]:
        status = self.result.upper()
        head_tag = self.head_sha[:12] if self.head_sha else "?"
        base_tag = self.base_sha[:12] if self.base_sha else "?"
        out = [f"REVERT-PROOF {status} ({self.reason or 'ok'}): {self.detail}"]
        out.append(f"  head={head_tag} base={base_tag} reverted={len(self.reverted_files)} cleaned={self.cleaned_up}")
        if self.reverted_files:
            out.append(f"  reverted_files: {', '.join(self.reverted_files)}")
        if self.kept_test_files:
            out.append(f"  kept_test_files: {', '.join(self.kept_test_files)}")
        base_txt = "skipped" if self.baseline_skipped else f"exit={self.baseline_exit}"
        out.append(f"  baseline: {base_txt} ({self.baseline_duration_s:.2f}s)")
        out.append(f"  reverted: exit={self.reverted_exit} ({self.reverted_duration_s:.2f}s)")
        return out


TestRunner = Callable[[Sequence[str], Path, Mapping[str, str], float], CommandRun]


def validate_git_ref(ref: str, label: str) -> str:
    """Validate a git revision/ref strictly: no leading dash, no traversal, no reflog syntax, no control chars."""
    if not isinstance(ref, str) or not ref or CONTROL_RE.search(ref):
        raise ConfigError(f"{label} must be a non-empty printable git ref")
    if not GIT_REF_RE.fullmatch(ref):
        raise ConfigError(f"{label} has an invalid git ref format")
    if ".." in ref or "//" in ref or "@{" in ref or ref.endswith(("/", ".")):
        raise ConfigError(f"{label} contains forbidden ref syntax")
    if any(part.startswith(".") or part.endswith(".lock") for part in ref.split("/")):
        raise ConfigError(f"{label} contains a forbidden ref path segment")
    return ref


def validate_repo_relpath(path: str, label: str = "--target") -> str:
    """Validate a relative repository file path: POSIX separators, no traversal, no .git, no leading dash."""
    if not isinstance(path, str) or not path or len(path) > MAX_PATH_LEN or CONTROL_RE.search(path):
        raise ConfigError(f"{label} must be a non-empty relative repository path")
    if path.startswith(("/", "-")) or "\\" in path:
        raise ConfigError(f"{label} must be a relative POSIX path without leading '-' or '/'")
    parts = path.split("/")
    if any(part in ("", ".", "..", ".git") for part in parts):
        raise ConfigError(f"{label} contains forbidden path segment")
    return path


def validate_test_target(target: str) -> str:
    """Validate a pytest/unittest target (relative path or nodeid): no leading dash, no traversal, no controls."""
    if not isinstance(target, str) or not target or len(target) > MAX_PATH_LEN or CONTROL_RE.search(target):
        raise ConfigError("test target must be a non-empty printable string")
    if target.startswith("-") or "\\" in target:
        raise ConfigError("test target must not start with '-' or contain backslashes")
    file_part = target.split("::", 1)[0]
    if file_part.startswith("/"):
        raise ConfigError("test target path must be relative to the repository root")
    if any(part in ("..", ".git") for part in file_part.split("/")):
        raise ConfigError("test target path must not contain '..' or '.git'")
    return target


def is_test_path(path: str) -> bool:
    """Classify whether a repository-relative path is a test file (kept intact while production files are reverted)."""
    parts = path.split("/")
    if not parts:
        return False
    if any(part in ("tests", "test", "__tests__") for part in parts[:-1]):
        return True
    name = parts[-1]
    return (
        name == "conftest.py"
        or name.startswith(("test_", "test-"))
        or name.endswith(
            (
                "_test.py",
                ".test.py",
                "_spec.py",
                ".spec.py",
                ".test.ts",
                ".test.tsx",
                ".test.js",
                ".test.jsx",
                ".spec.ts",
                ".spec.tsx",
                ".spec.js",
                ".spec.jsx",
                "_test.go",
                "_test.sh",
                ".bats",
            )
        )
    )


def _clean_excerpt(stdout: str, stderr: str) -> str:
    combined = (stdout + ("\n" + stderr if stderr else "")).strip()
    if not combined:
        return ""
    lines = []
    for raw in combined.splitlines():
        cleaned = CONTROL_RE.sub(" ", raw).strip()
        if cleaned:
            lines.append(cleaned)
    joined = " | ".join(lines)
    if len(joined) > EXCERPT_CHARS:
        return joined[-EXCERPT_CHARS:]
    return joined


def _safe_child_env(base_env: Mapping[str, str], worktree: Path, synthetic_home: Path) -> dict[str, str]:
    """Allowlisted child environment for running tests inside `worktree` with a synthetic HOME and zero tokens."""
    env = {k: v for k, v in base_env.items() if k in ALLOWED_CHILD_ENV or SAFE_LC_RE.fullmatch(k)}
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    env["HOME"] = str(synthetic_home)
    env["XDG_CONFIG_HOME"] = str(synthetic_home / ".config")
    env["XDG_STATE_HOME"] = str(synthetic_home / ".local" / "state")
    env["XDG_CACHE_HOME"] = str(synthetic_home / ".cache")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    # Prepend throwaway worktree paths so local/editable installs in site-packages never shadow reverted source files.
    py_entries: list[str] = []
    src_dir = worktree / "src"
    if src_dir.is_dir():
        py_entries.append(str(src_dir))
    py_entries.append(str(worktree))
    tests_dir = worktree / "tests"
    if tests_dir.is_dir():
        py_entries.append(str(tests_dir))
    env["PYTHONPATH"] = os.pathsep.join(py_entries)
    return env


def run_test_command(
    argv: Sequence[str],
    cwd: Path,
    env: Mapping[str, str],
    timeout: float,
) -> CommandRun:
    """Run one bounded test subprocess in its own process group with capped stdout/stderr and hard kill on timeout."""
    if not argv or not os.path.isabs(argv[0]):
        raise RevertProofError("test runner executable must be an absolute path")
    started = time.monotonic()
    try:
        proc = subprocess.Popen(  # noqa: S603 - fixed argv list, absolute python executable, no shell, bounded time
            list(argv),
            cwd=str(cwd),
            env=dict(env),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as exc:
        raise RevertProofError(f"could not start test runner ({type(exc).__name__})") from None

    sel = selectors.DefaultSelector()
    bufs = {"out": b"", "err": b""}
    capped = False
    timed_out = False
    deadline = started + timeout
    need_kill = True
    try:
        if proc.stdout is not None:
            sel.register(proc.stdout, selectors.EVENT_READ, "out")
        if proc.stderr is not None:
            sel.register(proc.stderr, selectors.EVENT_READ, "err")
        while sel.get_map():
            left = deadline - time.monotonic()
            if left <= 0:
                timed_out = True
                break
            for key, _ in sel.select(left):
                name = str(key.data)
                stream = proc.stdout if name == "out" else proc.stderr
                if stream is None:
                    continue
                chunk = os.read(stream.fileno(), 65_536)
                if not chunk:
                    sel.unregister(stream)
                    continue
                if len(bufs[name]) < MAX_OUTPUT_BYTES:
                    remaining = MAX_OUTPUT_BYTES - len(bufs[name])
                    bufs[name] += chunk[:remaining]
                    if len(chunk) > remaining:
                        capped = True
                else:
                    capped = True
        if not timed_out:
            try:
                proc.wait(timeout=max(0.1, min(REAP_SECONDS, deadline - time.monotonic())))
            except subprocess.TimeoutExpired:
                timed_out = True
            else:
                need_kill = False
    finally:
        sel.close()
        if need_kill:
            for attempt in range(KILL_ROUNDS):
                if attempt:
                    time.sleep(KILL_GAP)
                with contextlib.suppress(OSError):
                    os.killpg(proc.pid, signal.SIGKILL)
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                with contextlib.suppress(OSError):
                    stream.close()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=REAP_SECONDS)
    duration = time.monotonic() - started
    return CommandRun(
        rc=None if timed_out else proc.returncode,
        stdout=bufs["out"].decode("utf-8", "replace"),
        stderr=bufs["err"].decode("utf-8", "replace"),
        timed_out=timed_out,
        duration_s=duration,
        capped=capped,
    )


def _ensure_private_root(root: Path, repo_real: Path) -> Path:
    """Ensure `root` exists as an exact 0o700 caller-owned directory outside `repo_real`, without following links."""
    abs_root = Path(os.path.abspath(root))
    if not abs_root.is_absolute() or ".." in abs_root.parts:
        raise ConfigError("worktree root must be an absolute path without '..'")
    parts = abs_root.parts
    if len(parts) < 2:
        raise ConfigError("worktree root must not be the filesystem root '/'")
    uid = os.geteuid()
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(parts[0], flags)
    try:
        for idx, part in enumerate(parts[1:], start=1):
            try:
                nxt = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError:
                os.mkdir(part, stat.S_IRWXU, dir_fd=fd)
                nxt = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = nxt
            info = os.fstat(fd)
            if not stat.S_ISDIR(info.st_mode):
                raise ConfigError("worktree root contains a non-directory component")
            is_last = idx == len(parts) - 1
            sticky_root = bool(info.st_mode & stat.S_ISVTX) and info.st_uid == 0
            if info.st_uid not in (0, uid):
                raise ConfigError("worktree root has a parent owned by another user")
            if is_last:
                if info.st_uid != uid:
                    raise ConfigError("worktree root must be owned by the current user")
                if stat.S_IMODE(info.st_mode) != stat.S_IRWXU:
                    raise ConfigError("worktree root must have exact 0o700 permissions")
            elif info.st_mode & (stat.S_IWGRP | stat.S_IWOTH) and not sticky_root:
                raise ConfigError("worktree root has a parent directory writable by group or others")
    except OSError as exc:
        raise ConfigError(f"cannot prepare worktree root ({type(exc).__name__})") from None
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)
    real_root = Path(os.path.realpath(abs_root))
    if real_root == repo_real or real_root.is_relative_to(repo_real) or repo_real.is_relative_to(real_root):
        raise ConfigError("worktree root must be outside the target repository")
    return real_root


def _git_checked(repo: Path, *args: str, input_bytes: bytes | None = None) -> bytes:
    """Run git through `safegit.run` and fail closed on any non-zero exit."""
    done = safegit.run(repo, *args, timeout=60.0, text=False, input=input_bytes)
    if done.returncode != 0:
        err_bytes = done.stderr if isinstance(done.stderr, bytes) else str(done.stderr).encode("utf-8", "replace")
        snippet = CONTROL_RE.sub(" ", err_bytes.decode("utf-8", "replace").strip())[:200]
        raise RevertProofError(f"git {args[0]} failed (exit {done.returncode}): {snippet}")
    return done.stdout if isinstance(done.stdout, bytes) else str(done.stdout).encode("utf-8", "replace")


def _rev_parse_commit(repo: Path, ref: str, label: str) -> str:
    raw = _git_checked(repo, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}")
    sha = raw.decode("ascii", "replace").strip()
    if not SHA40.fullmatch(sha):
        raise RevertProofError(f"{label} did not resolve to a 40-char commit SHA")
    return sha


def _diff_name_status(repo: Path, old_sha: str, new_sha: str) -> dict[str, str]:
    """Return {repo_relative_path: status_code} for files changed between old_sha and new_sha."""
    raw = _git_checked(
        repo,
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "--name-status",
        "-z",
        old_sha,
        new_sha,
        "--",
    )
    if not raw:
        return {}
    tokens = raw.split(b"\0")
    if tokens[-1] != b"":
        raise RevertProofError("malformed git diff output")
    tokens.pop()
    if len(tokens) % 2 != 0:
        raise RevertProofError("malformed git diff name-status output")
    changes: dict[str, str] = {}
    for status_b, path_b in zip(tokens[0::2], tokens[1::2], strict=True):
        status = status_b.decode("ascii", "replace").strip()
        path = path_b.decode("utf-8", "strict")
        if status and path:
            changes[path] = status[0]
    return changes


def _build_test_argv(python_exe: str, runner: str, targets: Sequence[str], worktree: Path) -> list[str]:
    if runner == "pytest":
        cache_dir = str(worktree / ".pytest_revert_proof_cache")
        return [
            python_exe,
            "-m",
            "pytest",
            "--rootdir",
            str(worktree),
            "-o",
            f"cache_dir={cache_dir}",
            "-q",
            "--",
            *targets,
        ]
    if runner == "unittest":
        return [python_exe, "-m", "unittest", "--", *targets]
    raise ConfigError(f"unsupported test runner: {runner!r}")


def _reverted_exit_is_valid_failure(
    reverted_run: CommandRun,
    *,
    runner: str,
    baseline_passed: bool,
) -> tuple[bool, str]:
    """Judge whether `reverted_run` is a genuine test failure (not a usage/no-tests/internal error)."""
    if reverted_run.timed_out:
        return False, "timeout"
    rc = reverted_run.rc
    if rc is None:
        return False, "invalid-reverted-exit"
    if rc == 0:
        return False, "still-passed"
    if runner == "pytest":
        if rc == 1:
            return True, "tests-failed"
        if rc == 2 and baseline_passed:
            combined = (reverted_run.stdout + "\n" + reverted_run.stderr).lower()
            if "keyboardinterrupt" not in combined and (
                "error collecting" in combined
                or "importerror" in combined
                or "modulenotfounderror" in combined
                or "attributeerror" in combined
                or "syntaxerror" in combined
            ):
                return True, "collection-error-after-green-baseline"
        return False, "invalid-reverted-exit"
    # unittest exits 1 on test failure or error; other codes indicate bad invocation or signals.
    if rc == 1:
        return True, "tests-failed"
    return False, "invalid-reverted-exit"


def _revert_files_in_worktree(
    wt_dir: Path,
    *,
    restore_sha: str,
    commit_sha: str,
    head_sha: str,
    selected: dict[str, str],
) -> None:
    """Revert ONLY `selected` files inside the throwaway worktree `wt_dir`."""
    if commit_sha and commit_sha != head_sha:
        # Reverse-apply the exact diff of the selected files from commit_sha back to its parent.
        patch = _git_checked(
            wt_dir,
            "diff",
            "--binary",
            "--no-ext-diff",
            "--no-textconv",
            commit_sha,
            restore_sha,
            "--",
            *sorted(selected),
        )
        if not patch:
            raise RevertProofError("no diff bytes produced when reverting selected files from commit")
        _git_checked(wt_dir, "apply", "--check", "--index", "-", input_bytes=patch)
        _git_checked(wt_dir, "apply", "--index", "-", input_bytes=patch)
        return

    added = sorted(p for p, status in selected.items() if status == "A")
    existing = sorted(p for p, status in selected.items() if status != "A")
    if added:
        _git_checked(wt_dir, "rm", "-f", "--", *added)
    if existing:
        _git_checked(wt_dir, "checkout", restore_sha, "--", *existing)


def _create_synthetic_home(root_real: Path) -> Path:
    """Create a private 0o700 synthetic HOME and XDG directories under `root_real`."""
    home_dir = root_real / f"rp-home-{secrets.token_hex(12)}"
    os.mkdir(home_dir, stat.S_IRWXU)
    try:
        for rel in (Path(".config"), Path(".local"), Path(".local/state"), Path(".cache")):
            os.mkdir(home_dir / rel, stat.S_IRWXU)
    except BaseException:
        shutil.rmtree(home_dir, ignore_errors=True)
        raise
    return home_dir


def _cleanup_synthetic_home(root_real: Path, home_dir: Path | None) -> bool:
    if home_dir is None:
        return True
    if not home_dir.exists() and not home_dir.is_symlink():
        return True
    if home_dir.parent != root_real or not home_dir.name.startswith("rp-home-") or home_dir.is_symlink():
        return False
    try:
        shutil.rmtree(home_dir)
    except OSError:
        return False
    return not home_dir.exists() and not home_dir.is_symlink()


def _cleanup_worktree(repo_real: Path, root_real: Path, wt_dir: Path) -> bool:
    """Unconditionally remove `wt_dir` via git worktree remove + bounded fallback + prune."""
    ok = True
    try:
        safegit.run(repo_real, "worktree", "remove", "--force", str(wt_dir), timeout=60.0)
    except safegit.GitUnavailable:
        ok = False
    if wt_dir.exists() or wt_dir.is_symlink():
        # Confine fallback removal strictly to the unique directory we created directly under root_real.
        if wt_dir.parent == root_real and wt_dir.name.startswith("rp-") and not wt_dir.is_symlink():
            try:
                shutil.rmtree(wt_dir)
            except OSError:
                ok = False
        else:
            ok = False
    with contextlib.suppress(safegit.GitUnavailable):
        safegit.run(repo_real, "worktree", "prune", timeout=30.0)
    return ok and not wt_dir.exists() and not wt_dir.is_symlink()


def run_revert_proof(
    repo: Path,
    *,
    base_ref: str = "origin/main",
    head_ref: str = "HEAD",
    commit_ref: str = "",
    targets: Sequence[str] = (),
    test_targets: Sequence[str],
    runner: str = "pytest",
    skip_baseline: bool = False,
    timeout: int = DEFAULT_TIMEOUT,
    worktree_root: Path,
    env: Mapping[str, str],
    python_exe: str | None = None,
    test_runner: TestRunner = run_test_command,
    now: dt.datetime | None = None,
) -> RevertProofReport:
    """Execute a full revert proof inside a throwaway worktree without mutating `repo`."""
    stamp = (now or dt.datetime.now(dt.UTC)).isoformat()
    if runner not in TEST_RUNNERS:
        raise ConfigError(f"--runner must be one of {', '.join(TEST_RUNNERS)}")
    if not MIN_TIMEOUT <= timeout <= MAX_TIMEOUT:
        raise ConfigError(f"--timeout must be between {MIN_TIMEOUT} and {MAX_TIMEOUT} seconds")
    if not test_targets or len(test_targets) > MAX_TARGETS:
        raise ConfigError(f"provide 1 to {MAX_TARGETS} --pytest test target(s)")
    clean_test_targets = tuple(validate_test_target(t) for t in test_targets)
    clean_targets = tuple(dict.fromkeys(validate_repo_relpath(p) for p in targets))
    if len(clean_targets) > MAX_TARGETS:
        raise ConfigError(f"at most {MAX_TARGETS} --target paths are supported")
    for target_path in clean_targets:
        if is_test_path(target_path):
            raise ConfigError(f"--target must name a production file, not a test file: {target_path}")

    validate_git_ref(base_ref, "--base")
    validate_git_ref(head_ref, "--head")
    if commit_ref:
        validate_git_ref(commit_ref, "--commit")

    if not repo.exists() or not repo.is_dir():
        raise ConfigError("repository path does not exist or is not a directory")
    repo_real = Path(os.path.realpath(repo))
    top_raw = _git_checked(repo_real, "rev-parse", "--show-toplevel")
    repo_root = Path(os.path.realpath(top_raw.decode("utf-8", "strict").strip()))
    root_real = _ensure_private_root(worktree_root, repo_root)

    py = python_exe or sys.executable
    if not os.path.isabs(py) or not os.access(py, os.X_OK):
        raise ConfigError("python executable must be an absolute executable path")

    head_sha = _rev_parse_commit(repo_root, head_ref, "--head")
    commit_sha = ""
    if commit_ref:
        commit_sha = _rev_parse_commit(repo_root, commit_ref, "--commit")
        base_sha = _rev_parse_commit(repo_root, f"{commit_sha}^", "--commit parent")
        changes = _diff_name_status(repo_root, base_sha, commit_sha)
    else:
        resolved_base = _rev_parse_commit(repo_root, base_ref, "--base")
        mb_raw = _git_checked(repo_root, "merge-base", resolved_base, head_sha)
        base_sha = mb_raw.decode("ascii", "replace").strip()
        if not SHA40.fullmatch(base_sha):
            raise RevertProofError("could not resolve merge-base commit SHA")
        changes = _diff_name_status(repo_root, base_sha, head_sha)

    if not changes:
        raise RevertProofError("no changed files found in the selected diff range")

    if clean_targets:
        missing = [p for p in clean_targets if p not in changes]
        if missing:
            raise RevertProofError(f"target path(s) have no diff in the selected range: {', '.join(missing[:5])}")
        selected = {p: changes[p] for p in clean_targets}
        kept_tests = tuple(sorted(p for p in changes if p not in selected and is_test_path(p)))
    else:
        selected = {p: s for p, s in changes.items() if not is_test_path(p)}
        kept_tests = tuple(sorted(p for p in changes if is_test_path(p)))
        if not selected:
            raise RevertProofError("no non-test production files changed in range; pass --target explicitly")

    reverted_files = tuple(sorted(selected))
    wt_dir = root_real / f"rp-{secrets.token_hex(12)}"
    home_dir: Path | None = None

    baseline_run: CommandRun | None = None
    reverted_run: CommandRun | None = None
    code = EXIT_ERROR
    result = "error"
    reason = "revert-failed"
    detail = ""
    cleaned_up = False

    try:
        home_dir = _create_synthetic_home(root_real)
        _git_checked(repo_root, "worktree", "add", "--detach", str(wt_dir), head_sha)
        child_env = _safe_child_env(env, wt_dir, home_dir)
        argv = _build_test_argv(py, runner, clean_test_targets, wt_dir)

        baseline_passed = False
        if not skip_baseline:
            baseline_run = test_runner(argv, wt_dir, child_env, float(timeout))
            if baseline_run.timed_out:
                code = EXIT_TIMEOUT
                result = "error"
                reason = "baseline-timeout"
                detail = f"baseline test run timed out after {timeout}s"
            elif baseline_run.rc != 0:
                code = EXIT_BASELINE_FAILED
                result = "failed"
                reason = "baseline-failed"
                detail = f"baseline tests failed with exit {baseline_run.rc} before reverting the fix"
            else:
                baseline_passed = True

        if skip_baseline or baseline_passed:
            try:
                _revert_files_in_worktree(
                    wt_dir,
                    restore_sha=base_sha,
                    commit_sha=commit_sha,
                    head_sha=head_sha,
                    selected=selected,
                )
            except RevertProofError as exc:
                code = EXIT_REVERT_ERROR
                result = "error"
                reason = "revert-failed"
                detail = str(exc)
            else:
                # Confirm the throwaway worktree actually differs from head_sha before running tests.
                diff_check = safegit.run(wt_dir, "diff", "--quiet", head_sha, "--", timeout=30.0)
                if diff_check.returncode == 0:
                    code = EXIT_REVERT_ERROR
                    result = "error"
                    reason = "no-revert-diff"
                    detail = "reverting selected files produced no difference from HEAD"
                elif diff_check.returncode != 1:
                    code = EXIT_REVERT_ERROR
                    result = "error"
                    reason = "revert-diff-check-failed"
                    detail = f"could not verify revert diff (git diff exit {diff_check.returncode})"
                else:
                    reverted_run = test_runner(argv, wt_dir, child_env, float(timeout))
                    valid_fail, why = _reverted_exit_is_valid_failure(
                        reverted_run,
                        runner=runner,
                        baseline_passed=baseline_passed,
                    )
                    if valid_fail:
                        code = EXIT_VERIFIED
                        result = "verified"
                        reason = why
                        detail = (
                            f"tests failed as expected after reverting {len(reverted_files)} file(s) "
                            f"(exit {reverted_run.rc})"
                        )
                    elif why == "still-passed":
                        code = EXIT_STILL_PASSED
                        result = "failed"
                        reason = "still-passed"
                        detail = "tests still passed (exit 0) after reverting the production fix"
                    elif why == "timeout":
                        code = EXIT_TIMEOUT
                        result = "error"
                        reason = "reverted-timeout"
                        detail = f"reverted test run timed out after {timeout}s"
                    else:
                        code = EXIT_REVERT_ERROR
                        result = "error"
                        reason = "invalid-reverted-exit"
                        detail = (
                            f"reverted test run exited with {reverted_run.rc}, which is not a valid test failure proof"
                        )
    finally:
        wt_cleaned = _cleanup_worktree(repo_root, root_real, wt_dir)
        home_cleaned = _cleanup_synthetic_home(root_real, home_dir)
        cleaned_up = wt_cleaned and home_cleaned

    if not cleaned_up:
        code = EXIT_CLEANUP_FAILED
        result = "error"
        reason = "cleanup-failed"
        detail = f"throwaway worktree cleanup failed for {wt_dir.name}"

    return RevertProofReport(
        code=code,
        result=result,
        reason=reason,
        detail=detail,
        repo=repo_root.name,
        base_ref=base_ref,
        base_sha=base_sha,
        head_ref=head_ref,
        head_sha=head_sha,
        commit_sha=commit_sha,
        reverted_files=reverted_files,
        kept_test_files=kept_tests,
        test_targets=clean_test_targets,
        runner=runner,
        baseline_skipped=skip_baseline,
        baseline_exit=None if baseline_run is None else baseline_run.rc,
        baseline_timed_out=False if baseline_run is None else baseline_run.timed_out,
        baseline_duration_s=0.0 if baseline_run is None else baseline_run.duration_s,
        baseline_excerpt="" if baseline_run is None else _clean_excerpt(baseline_run.stdout, baseline_run.stderr),
        reverted_exit=None if reverted_run is None else reverted_run.rc,
        reverted_timed_out=False if reverted_run is None else reverted_run.timed_out,
        reverted_duration_s=0.0 if reverted_run is None else reverted_run.duration_s,
        reverted_excerpt="" if reverted_run is None else _clean_excerpt(reverted_run.stdout, reverted_run.stderr),
        cleaned_up=cleaned_up,
        timestamp=stamp,
    )
