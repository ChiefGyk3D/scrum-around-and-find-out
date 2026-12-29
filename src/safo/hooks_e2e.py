# SPDX-License-Identifier: Apache-2.0
"""Live synthetic end-to-end self-test for installed SAFO hook binaries (`safo doctor --hooks-e2e`).

Runs completely offline inside an isolated `0700` temporary directory with synthetic `HOME`, `XDG_CONFIG_HOME`,
`XDG_STATE_HOME`, `TMPDIR`, `agents.yaml`, and local git repository fixtures. Never mutates the user's live
`~/.config/safo`, `~/.local/state/safo`, or `~/.gemini` configuration (fixed account-home policy/terms files remain
read-only per SAFO's trust model).
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import pwd
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

import yaml

from safo import agyhook, agyrun, bounded, prereqs, trust
from safo.errors import ConfigError

CaseStatus = Literal["PASS", "FAIL", "SKIP"]

CASE_TIMEOUT_SECONDS = 15.0
HOOK_INNER_TIMEOUT = 10
GIT_TIMEOUT_SECONDS = 10.0
MAX_EXCERPT_CHARS = 300
MAX_CAPTURE_BYTES = 262_144

PUBLIC_REPO = "example-org/public-fixture"
PRIVATE_REPO = "example-org/private-fixture"
UNMAPPED_REPO = "example-org/unmapped-fixture"
DOCS_ONLY_REPO = "example-org/docs-only-fixture"

CONV_PUBLIC = "e2e-pub-0000000000000001"
CONV_PRIVATE = "e2e-priv-0000000000000002"
CONV_UNMAPPED = "e2e-unmap-0000000000000003"
CONV_UNBOUND = "e2e-unbound-0000000000000004"
CONV_SUBAGENT = "e2e-sub-0000000000000005"

E2E_MODEL = agyrun.SPECS["implementer-gemini"].model

CORE_BINARIES = ("safo-agy-hook", "safo", "safo-guard", "safo-pool-guard", "safo-rmguard", "safo-review-gate")
OPTIONAL_PARITY_BINARY = "lead-role-guard"

_SAFE_PASSTHROUGH_ENV = ("SYSTEMROOT",)
_SHIM_FALLBACK_PREFIXES = ("safo-agy-hook fail-closed:", "safo-agy-hook:")


@dataclass(frozen=True)
class CaseResult:
    name: str
    stage: str
    binary: str
    status: CaseStatus
    detail: str = ""
    returncode: int | None = None
    stdout_excerpt: str = ""
    stderr_excerpt: str = ""


@dataclass(frozen=True)
class E2EReport:
    cases: tuple[CaseResult, ...]
    passed: int
    failed: int
    skipped: int
    ok: bool


@dataclass(frozen=True)
class _Fixtures:
    root: Path
    home: Path
    tmp_sub: Path
    xdg_config: Path
    xdg_state: Path
    xdg_cache: Path
    safo_config: Path
    hooks_state: Path
    review_receipts: Path
    public_repo: Path
    private_repo: Path
    unmapped_repo: Path
    docs_only_repo: Path
    env: dict[str, str]


@dataclass(frozen=True)
class _RunOutput:
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool = False
    exec_error: str = ""


Runner = Callable[..., subprocess.CompletedProcess[Any]]


def _sanitize_excerpt(text: str, limit: int = MAX_EXCERPT_CHARS) -> str:
    """Single-line, control-character-free, bounded excerpt safe for terminal and JSON reports."""
    if not text:
        return ""
    chars: list[str] = []
    for ch in text:
        if ch in ("\r", "\n", "\t", "\u2028", "\u2029"):
            chars.append(" ")
        elif unicodedata.category(ch).startswith("C"):
            continue
        else:
            chars.append(ch)
    cleaned = " ".join("".join(chars).split())
    if len(cleaned) > limit:
        cleaned = cleaned[: limit - 3].rstrip() + "..."
    return cleaned


def _trusted_dir_with_ancestors(directory: Path) -> bool:
    try:
        resolved = directory.resolve(strict=True)
        if not prereqs._trusted_directory(resolved):
            return False
        return all(prereqs._trusted_directory(parent) for parent in set(directory.parents).union(resolved.parents))
    except (OSError, RuntimeError, ValueError):
        return False


def _trusted_executable(path: Path) -> bool:
    try:
        resolved = path.resolve(strict=True)
        info = resolved.lstat()
        if not stat.S_ISREG(info.st_mode) or not prereqs._trusted_component(info) or not os.access(resolved, os.X_OK):
            return False
        return all(prereqs._trusted_directory(parent) for parent in set(path.parents).union(resolved.parents))
    except (OSError, RuntimeError, ValueError):
        return False


def _validate_explicit_dir(directory: str, label: str) -> Path:
    path = Path(directory)
    if not path.is_absolute() or any(unicodedata.category(ch).startswith("C") for ch in directory):
        raise ConfigError(f"{label} must be an absolute path without control characters")
    try:
        resolved = path.resolve(strict=True)
        if not prereqs._trusted_directory(resolved):
            raise ConfigError(f"{label} is not a trusted directory")
        for parent in set(path.parents).union(resolved.parents):
            if not prereqs._trusted_directory(parent):
                raise ConfigError(f"{label} has an untrusted parent directory")
    except ConfigError:
        raise
    except (OSError, RuntimeError, ValueError) as exc:
        raise ConfigError(f"{label} is missing or unreadable") from exc
    return resolved


def _forbidden_live_roots(env: Mapping[str, str]) -> tuple[Path, ...]:
    """Paths inside live user config/state/Antigravity dirs where throwaway fixtures must never live."""
    homes: list[Path] = []
    with contextlib.suppress(KeyError, OSError):
        pw_dir = pwd.getpwuid(trust.effective_uid()).pw_dir
        if pw_dir and Path(pw_dir).is_absolute():
            homes.append(Path(pw_dir))
    env_home = env.get("HOME", "")
    if env_home and Path(env_home).is_absolute():
        homes.append(Path(env_home))

    roots: list[Path] = []
    for home in homes:
        for rel in ((".config",), (".local", "state"), (".gemini",)):
            candidate = home.joinpath(*rel)
            roots.append(candidate)
            with contextlib.suppress(OSError, RuntimeError):
                roots.append(candidate.resolve())
    for key in ("XDG_CONFIG_HOME", "XDG_STATE_HOME"):
        val = env.get(key, "")
        if val and Path(val).is_absolute():
            candidate = Path(val)
            roots.append(candidate)
            with contextlib.suppress(OSError, RuntimeError):
                roots.append(candidate.resolve())
    return tuple(dict.fromkeys(roots))


def _is_under_any(path: Path, roots: Iterable[Path]) -> bool:
    return any(path == root or path.is_relative_to(root) for root in roots)


def _is_safe_temp_dir_stat(info: os.stat_result) -> bool:
    if not stat.S_ISDIR(info.st_mode):
        return False
    sticky_root = bool(info.st_mode & stat.S_ISVTX) and info.st_uid == 0
    return sticky_root or prereqs._trusted_component(info)


def _safe_temp_base(env: Mapping[str, str]) -> Path:
    """Resolve a safe base directory for the isolated fixture root, failing closed on unsafe TMPDIR."""
    forbidden = _forbidden_live_roots(env)
    raw_tmpdir = env.get("TMPDIR")
    if raw_tmpdir is not None and raw_tmpdir != "":
        if not os.path.isabs(raw_tmpdir) or any(unicodedata.category(ch).startswith("C") for ch in raw_tmpdir):
            raise ConfigError("TMPDIR must be an absolute path without control characters")
        candidate = Path(raw_tmpdir)
    else:
        candidate = Path(tempfile.gettempdir())
    try:
        linfo = candidate.lstat()
        if not stat.S_ISDIR(linfo.st_mode) or not _is_safe_temp_dir_stat(linfo):
            raise ConfigError("temporary base directory is not a trusted directory")
        resolved = candidate.resolve(strict=True)
        rinfo = resolved.lstat()
        if not _is_safe_temp_dir_stat(rinfo):
            raise ConfigError("resolved temporary base directory is not trusted")
        for parent in set(candidate.parents).union(resolved.parents):
            if not _is_safe_temp_dir_stat(parent.stat()):
                raise ConfigError("temporary base directory has an untrusted parent")
    except ConfigError:
        raise
    except (OSError, RuntimeError, ValueError) as exc:
        raise ConfigError("temporary base directory is missing or unreadable") from exc
    if _is_under_any(candidate, forbidden) or _is_under_any(resolved, forbidden):
        raise ConfigError("temporary base directory points inside live user configuration or state")
    return resolved


def _trusted_path_env(env: Mapping[str, str], *, extra_dirs: Iterable[Path | None] = ()) -> str:
    """Filter PATH to trusted absolute directories outside cwd so child scripts cannot pick untrusted tools."""
    cwd = Path.cwd()
    trusted: list[str] = []
    seen: set[str] = set()

    def consider(raw_dir: Path, *, allow_cwd: bool = False) -> None:
        if not raw_dir.is_absolute():
            return
        try:
            resolved = raw_dir.resolve(strict=True)
        except (OSError, RuntimeError, ValueError):
            return
        if not allow_cwd and cwd != Path("/") and (raw_dir.is_relative_to(cwd) or resolved.is_relative_to(cwd)):
            return
        if not _trusted_dir_with_ancestors(raw_dir):
            return
        text = str(resolved)
        if text not in seen:
            seen.add(text)
            trusted.append(text)

    for extra in extra_dirs:
        if extra is not None:
            consider(extra, allow_cwd=True)
    for entry in env.get("PATH", "").split(os.pathsep):
        if entry and os.path.isabs(entry):
            consider(Path(entry))
    for default_entry in os.defpath.split(os.pathsep):
        if default_entry and os.path.isabs(default_entry):
            consider(Path(default_entry))
    if not trusted:
        raise ConfigError("no trusted directories available for subprocess PATH")
    return os.pathsep.join(trusted)


def resolve_safo_binary(name: str, env: Mapping[str, str], *, command_dir: Path | None = None) -> str | None:
    """Find an installed SAFO executable with strict ownership and permission checks."""
    if not name or Path(name).name != name:
        return None
    if command_dir is not None:
        candidate = command_dir / name
        return str(candidate.resolve(strict=True)) if _trusted_executable(candidate) else None
    found = prereqs.find_tool(name, env)
    if found is not None:
        return found
    install_candidate = Path(sys.executable).parent / name
    if _trusted_executable(install_candidate):
        return str(install_candidate.resolve(strict=True))
    return None


def resolve_parity_binary(name: str, env: Mapping[str, str], *, tools_dir: Path | None = None) -> str | None:
    """Find an optional external parity executable (such as `lead-role-guard`)."""
    if not name or Path(name).name != name:
        return None
    if tools_dir is not None:
        candidate = tools_dir / name
        return str(candidate.resolve(strict=True)) if _trusted_executable(candidate) else None
    found = prereqs.find_tool(name, env)
    if found is not None:
        return found
    home_raw = env.get("HOME", "")
    if home_raw and Path(home_raw).is_absolute():
        candidate = Path(home_raw) / "dotfiles" / "claude" / "tools" / name
        if _trusted_executable(candidate):
            return str(candidate.resolve(strict=True))
    return None


def _unmeasured_profile() -> dict[str, Any]:
    """Fresh dict per agent so `yaml.safe_dump` never emits YAML aliases (forbidden by `agentsfile.py`)."""
    return {"status": "unmeasured", "brief": {"inline": "Follow the synthetic E2E brief."}}


def _synthetic_agents_document() -> dict[str, Any]:
    """Minimal valid, offline-only `agents.yaml` fixture with zero network endpoints."""
    return {
        "version": 1,
        "agents": {
            "antigravity": {
                "name": "Antigravity Synthetic",
                "kind": "gemini",
                "model": E2E_MODEL,
                "role": "Synthetic public dispatch target.",
                "profile": _unmeasured_profile(),
            },
            "claude-sonnet": {
                "name": "Claude Sonnet Synthetic",
                "kind": "claude",
                "model": "sonnet",
                "role": "Synthetic reviewer target.",
                "profile": _unmeasured_profile(),
            },
            "claude-opus": {
                "name": "Claude Opus Synthetic",
                "kind": "claude",
                "model": "opus",
                "approval_required": True,
                "role": "Synthetic gated model target.",
                "profile": _unmeasured_profile(),
            },
        },
        "shapes": {
            "synthetic-e2e": {
                "description": "Synthetic offline E2E hook verification shape.",
                "prefer": ["antigravity"],
                "fallback": [],
                "reviewer": ["claude-sonnet"],
            }
        },
        "hooks": {
            "approval_token": "e2e-test-ok",
            "max_state_age_seconds": 300,
            "local_step_markers": ["safo local run", "llm-local"],
            "na_marker": "local-llm: n/a -",
            "tracking_repos": [PUBLIC_REPO, PRIVATE_REPO, DOCS_ONLY_REPO],
        },
        "repos": {
            PUBLIC_REPO: {"data_class": "public", "stage": "development"},
            PRIVATE_REPO: {"data_class": "private", "stage": "production"},
            DOCS_ONLY_REPO: {"data_class": "public", "stage": "development"},
        },
    }


def _mkdir_private(path: Path) -> Path:
    path.mkdir(parents=True, mode=stat.S_IRWXU, exist_ok=True)
    os.chmod(path, stat.S_IRWXU)
    return path


def _write_private(path: Path, text: str) -> None:
    _mkdir_private(path.parent)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)


def _chmod_owned_dir(path: Path) -> None:
    try:
        info = os.lstat(path)
    except OSError:
        return
    if stat.S_ISDIR(info.st_mode) and info.st_uid == trust.effective_uid():
        with contextlib.suppress(OSError):
            os.chmod(path, stat.S_IRWXU)


def _cleanup_tempdir(root: Path) -> None:
    """Unconditionally remove `root`, restoring owner permissions on directories only (never chmod files)."""
    if not os.path.lexists(root):
        return
    _chmod_owned_dir(root)
    for current, dirs, _files in os.walk(root, topdown=True, followlinks=False):
        cur_path = Path(current)
        _chmod_owned_dir(cur_path)
        for dname in dirs:
            _chmod_owned_dir(cur_path / dname)
    shutil.rmtree(root, ignore_errors=True)


def _git_env(trusted_path: str, tmp_sub: Path) -> dict[str, str]:
    return {
        "PATH": trusted_path or os.defpath,
        "TMPDIR": str(tmp_sub),
        "LC_ALL": "C",
        "LANG": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ALLOW_PROTOCOL": "none",
        "GIT_AUTHOR_NAME": "SAFO E2E",
        "GIT_AUTHOR_EMAIL": "e2e@example.invalid",
        "GIT_COMMITTER_NAME": "SAFO E2E",
        "GIT_COMMITTER_EMAIL": "e2e@example.invalid",
    }


def _init_git_repo(
    git_bin: str,
    repo_dir: Path,
    slug: str,
    trusted_path: str,
    tmp_sub: Path,
    run: Runner,
    *,
    feature_mode: Literal["none", "code", "docs"] = "none",
) -> None:
    _mkdir_private(repo_dir)
    env = _git_env(trusted_path, tmp_sub)

    def git(*args: str) -> None:
        argv = [
            git_bin,
            "-C",
            str(repo_dir),
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=" + os.devnull,
            "-c",
            "protocol.allow=never",
            *args,
        ]
        out = _run_child(argv, "", env, repo_dir, run, timeout=GIT_TIMEOUT_SECONDS)
        if out.timed_out:
            raise OSError(f"git {' '.join(args[:2])} timed out")
        if out.exec_error:
            raise OSError(f"git {' '.join(args[:2])} failed ({out.exec_error})")
        if out.returncode != 0:
            raise OSError(f"git {' '.join(args[:2])} failed (rc={out.returncode}): {_sanitize_excerpt(out.stderr)}")

    git("-c", "init.defaultBranch=main", "init")
    git("remote", "add", "origin", f"https://github.com/{slug}.git")
    (repo_dir / "README.md").write_text(f"# {slug}\n", encoding="utf-8")
    git("add", "README.md")
    git("commit", "-m", "init synthetic fixture")
    if feature_mode == "code":
        git("update-ref", "refs/remotes/origin/main", "HEAD")
        git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
        git("checkout", "-b", "feat/e2e-synthetic")
        (repo_dir / "sample.py").write_text('"""Synthetic E2E module."""\n\nVALUE = 1\n', encoding="utf-8")
        git("add", "sample.py")
        git("commit", "-m", "add synthetic python change")
    elif feature_mode == "docs":
        git("update-ref", "refs/remotes/origin/main", "HEAD")
        git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
        git("checkout", "-b", "docs/e2e-synthetic")
        docs_dir = repo_dir / "docs"
        docs_dir.mkdir(exist_ok=True)
        (docs_dir / "notes.md").write_text("# Synthetic docs note\n", encoding="utf-8")
        git("add", "docs/notes.md")
        git("commit", "-m", "add synthetic docs note")


def _build_fixtures(
    root: Path,
    caller_env: Mapping[str, str],
    git_bin: str,
    run: Runner,
    *,
    extra_path_dirs: Iterable[Path | None] = (),
) -> _Fixtures:
    os.chmod(root, stat.S_IRWXU)
    home = _mkdir_private(root / "home")
    tmp_sub = _mkdir_private(root / "tmp")
    xdg_config = _mkdir_private(home / ".config")
    safo_config = _mkdir_private(xdg_config / "safo")
    local_dir = _mkdir_private(home / ".local")
    xdg_state = _mkdir_private(local_dir / "state")
    safo_state = _mkdir_private(xdg_state / "safo")
    hooks_state = _mkdir_private(safo_state / "hooks")
    review_receipts = _mkdir_private(safo_state / "review-receipts")
    xdg_cache = _mkdir_private(home / ".cache")
    repos_root = _mkdir_private(root / "repos")

    agents_path = safo_config / "agents.yaml"
    _write_private(agents_path, yaml.safe_dump(_synthetic_agents_document(), sort_keys=False))
    _write_private(safo_config / "mode", "block\n")

    trusted_path = _trusted_path_env(caller_env, extra_dirs=extra_path_dirs)
    pub_repo = repos_root / "public-fixture"
    priv_repo = repos_root / "private-fixture"
    unmapped_repo = repos_root / "unmapped-fixture"
    docs_only_repo = repos_root / "docs-only-fixture"

    _init_git_repo(git_bin, pub_repo, PUBLIC_REPO, trusted_path, tmp_sub, run, feature_mode="code")
    _init_git_repo(git_bin, priv_repo, PRIVATE_REPO, trusted_path, tmp_sub, run)
    _init_git_repo(git_bin, unmapped_repo, UNMAPPED_REPO, trusted_path, tmp_sub, run)
    _init_git_repo(git_bin, docs_only_repo, DOCS_ONLY_REPO, trusted_path, tmp_sub, run, feature_mode="docs")

    isolated_env: dict[str, str] = {k: caller_env[k] for k in _SAFE_PASSTHROUGH_ENV if k in caller_env}
    isolated_env.update(
        {
            "PATH": trusted_path,
            "TMPDIR": str(tmp_sub),
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(xdg_config),
            "XDG_STATE_HOME": str(xdg_state),
            "XDG_CACHE_HOME": str(xdg_cache),
            "SAFO_AGENTS": str(agents_path),
            "SAFO_REVIEW_RECEIPTS_DIR": str(review_receipts),
            "LC_ALL": "C",
            "LANG": "C",
            "GIT_TERMINAL_PROMPT": "0",
        }
    )
    return _Fixtures(
        root=root,
        home=home,
        tmp_sub=tmp_sub,
        xdg_config=xdg_config,
        xdg_state=xdg_state,
        xdg_cache=xdg_cache,
        safo_config=safo_config,
        hooks_state=hooks_state,
        review_receipts=review_receipts,
        public_repo=pub_repo,
        private_repo=priv_repo,
        unmapped_repo=unmapped_repo,
        docs_only_repo=docs_only_repo,
        env=isolated_env,
    )


def _decode_bounded(raw: object) -> str:
    if raw is None:
        return ""
    if isinstance(raw, bytes | bytearray):
        return bytes(raw[:MAX_CAPTURE_BYTES]).decode("utf-8", errors="replace")
    return str(raw)[:MAX_CAPTURE_BYTES]


def _run_bounded_live(
    argv: list[str],
    stdin_bytes: bytes,
    env: Mapping[str, str],
    cwd: Path,
    timeout: float,
    cap: int = MAX_CAPTURE_BYTES,
) -> _RunOutput:
    """Run one child with incrementally bounded stdout/stderr pipes and process-group kill on timeout or cap."""
    try:
        proc = subprocess.Popen(  # noqa: S603 - explicit trusted argv list, no shell
            argv,
            stdin=subprocess.PIPE if stdin_bytes else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            close_fds=True,
            env=dict(env),
            cwd=str(cwd),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return _RunOutput(returncode=None, stdout="", stderr="", exec_error=type(exc).__name__)

    deadline = time.monotonic() + timeout
    timed_out = False
    oversize = False
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    out_len = 0
    err_len = 0
    in_view = memoryview(stdin_bytes)
    in_off = 0
    sel = selectors.DefaultSelector()

    def _close_stream(stream: Any) -> None:
        if stream is not None:
            with contextlib.suppress(KeyError, ValueError):
                sel.unregister(stream)
            with contextlib.suppress(OSError):
                stream.close()

    try:
        if proc.stdin is not None:
            os.set_blocking(proc.stdin.fileno(), False)
            sel.register(proc.stdin, selectors.EVENT_WRITE, data="stdin")
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, data="stdout")
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            sel.register(proc.stderr, selectors.EVENT_READ, data="stderr")

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = sel.select(timeout=remaining)
            if not events:
                if time.monotonic() >= deadline:
                    timed_out = True
                    break
                continue
            for key, _ in events:
                tag = key.data
                if tag == "stdin":
                    try:
                        written = os.write(key.fd, in_view[in_off:])
                    except BlockingIOError:
                        continue
                    except OSError:
                        _close_stream(proc.stdin)
                        continue
                    in_off += written
                    if in_off >= len(stdin_bytes):
                        _close_stream(proc.stdin)
                elif tag in ("stdout", "stderr"):
                    try:
                        chunk = os.read(key.fd, 65_536)
                    except BlockingIOError:
                        continue
                    except OSError:
                        _close_stream(proc.stdout if tag == "stdout" else proc.stderr)
                        continue
                    if not chunk:
                        _close_stream(proc.stdout if tag == "stdout" else proc.stderr)
                        continue
                    if tag == "stdout":
                        if out_len + len(chunk) > cap:
                            out_chunks.append(chunk[: max(0, cap - out_len)])
                            oversize = True
                            break
                        out_chunks.append(chunk)
                        out_len += len(chunk)
                    else:
                        if err_len + len(chunk) > cap:
                            err_chunks.append(chunk[: max(0, cap - err_len)])
                            oversize = True
                            break
                        err_chunks.append(chunk)
                        err_len += len(chunk)
            if oversize:
                break

        rc: int | None = None
        if not timed_out and not oversize:
            remaining = max(0.0, deadline - time.monotonic())
            try:
                rc = proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                timed_out = True
    finally:
        sel.close()
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                with contextlib.suppress(OSError):
                    stream.close()
        if timed_out or oversize or proc.poll() is None:
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(proc.pid, signal.SIGKILL)
            with contextlib.suppress(subprocess.TimeoutExpired, OSError):
                proc.wait(timeout=2.0)

    out_text = b"".join(out_chunks).decode("utf-8", errors="replace")
    err_text = b"".join(err_chunks).decode("utf-8", errors="replace")
    if timed_out:
        return _RunOutput(returncode=None, stdout=out_text, stderr=err_text, timed_out=True)
    if oversize:
        return _RunOutput(returncode=None, stdout=out_text, stderr=err_text, exec_error="output exceeded size limit")
    return _RunOutput(returncode=rc, stdout=out_text, stderr=err_text)


def _run_child(
    argv: list[str],
    payload_text: str,
    env: Mapping[str, str],
    cwd: Path,
    run: Runner,
    *,
    timeout: float = CASE_TIMEOUT_SECONDS,
) -> _RunOutput:
    if run is subprocess.run:
        return _run_bounded_live(argv, payload_text.encode("utf-8"), env, cwd, timeout)
    try:
        done = run(
            argv,
            input=payload_text.encode("utf-8"),
            capture_output=True,
            text=False,
            check=False,
            timeout=timeout,
            env=dict(env),
            cwd=str(cwd),
        )
    except subprocess.TimeoutExpired:
        return _RunOutput(returncode=None, stdout="", stderr="", timed_out=True)
    except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
        return _RunOutput(returncode=None, stdout="", stderr="", exec_error=type(exc).__name__)
    return _RunOutput(
        returncode=done.returncode,
        stdout=_decode_bounded(done.stdout),
        stderr=_decode_bounded(done.stderr),
    )


def _parse_json_stdout(out: _RunOutput) -> tuple[dict[str, Any] | None, str]:
    if out.timed_out:
        return None, "timed out"
    if out.exec_error:
        return None, f"execution failed ({out.exec_error})"
    if out.returncode != 0:
        return None, f"expected exit 0 from safo-agy-hook, got {out.returncode}"
    text = out.stdout.strip()
    if not text:
        return None, "empty stdout from safo-agy-hook"
    try:
        parsed = bounded.loads(text.encode("utf-8"))
    except (ValueError, RecursionError, UnicodeError):
        return None, "invalid JSON on stdout"
    if not isinstance(parsed, dict):
        return None, "stdout JSON is not an object"
    return parsed, ""


def _repo_binding_file(hooks_state: Path, session: str) -> Path:
    return hooks_state / ("session-" + hashlib.sha256(session.encode("utf-8")).hexdigest() + ".repo")


def _extract_injected_text(parsed: Mapping[str, Any]) -> str:
    steps = parsed.get("injectSteps")
    if not isinstance(steps, list):
        return ""
    texts: list[str] = []
    for step in steps:
        if not isinstance(step, dict):
            continue
        sm = step.get("systemMessage")
        if isinstance(sm, dict) and isinstance(sm.get("systemMessage"), str):
            texts.append(sm["systemMessage"])
    return "\n".join(texts)


def _check_session_start(
    *,
    name: str,
    shim: str,
    safo_bin: str,
    session: str,
    repo_dir: Path,
    expected_repo: str,
    expected_data_class: str,
    fixtures: _Fixtures,
    run: Runner,
) -> CaseResult:
    binary_label = "safo-agy-hook -> safo hooks probe"
    payload = {
        "hookEventName": "SessionStart",
        "rootConversationId": session,
        "conversationId": session,
        "cwd": str(repo_dir),
    }
    argv = [shim, "--event", "session-start", "--timeout", str(HOOK_INNER_TIMEOUT), "--", safo_bin, "hooks", "probe"]
    out = _run_child(argv, json.dumps(payload), fixtures.env, repo_dir, run)
    parsed, err = _parse_json_stdout(out)
    if err or parsed is None:
        return CaseResult(
            name=name,
            stage="SessionStart",
            binary=binary_label,
            status="FAIL",
            detail=err,
            returncode=out.returncode,
            stdout_excerpt=_sanitize_excerpt(out.stdout),
            stderr_excerpt=_sanitize_excerpt(out.stderr),
        )
    injected = _extract_injected_text(parsed)
    if "safo-agy-hook degraded:" in injected or "SAFO routing guard degraded:" in injected:
        return CaseResult(
            name=name,
            stage="SessionStart",
            binary=binary_label,
            status="FAIL",
            detail="session probe reported degraded status",
            returncode=out.returncode,
            stdout_excerpt=_sanitize_excerpt(injected),
            stderr_excerpt=_sanitize_excerpt(out.stderr),
        )
    expected_policy = f"Repo policy: {expected_repo} (data_class={expected_data_class})"
    if expected_policy not in injected:
        return CaseResult(
            name=name,
            stage="SessionStart",
            binary=binary_label,
            status="FAIL",
            detail=f"missing expected policy line: {expected_policy}",
            returncode=out.returncode,
            stdout_excerpt=_sanitize_excerpt(injected),
            stderr_excerpt=_sanitize_excerpt(out.stderr),
        )
    binding = _repo_binding_file(fixtures.hooks_state, session)
    try:
        raw_binding = bounded.read_bounded(binding, bounded.MAX_BYTES + 1)
        bound_doc = bounded.loads(raw_binding, limit=bounded.MAX_BYTES)
    except (OSError, ValueError, RecursionError, UnicodeError):
        return CaseResult(
            name=name,
            stage="SessionStart",
            binary=binary_label,
            status="FAIL",
            detail=f"missing or unreadable .repo binding file ({binding.name})",
            returncode=out.returncode,
            stdout_excerpt=_sanitize_excerpt(injected),
            stderr_excerpt=_sanitize_excerpt(out.stderr),
        )
    if not isinstance(bound_doc, dict) or bound_doc.get("repo") != expected_repo:
        return CaseResult(
            name=name,
            stage="SessionStart",
            binary=binary_label,
            status="FAIL",
            detail=f".repo binding mismatch: expected {expected_repo}",
            returncode=out.returncode,
            stdout_excerpt=_sanitize_excerpt(json.dumps(bound_doc)),
            stderr_excerpt=_sanitize_excerpt(out.stderr),
        )
    return CaseResult(
        name=name,
        stage="SessionStart",
        binary=binary_label,
        status="PASS",
        detail=f"bound {expected_repo} (data_class={expected_data_class})",
        returncode=out.returncode,
    )


def _check_pre_tool(
    *,
    name: str,
    shim: str,
    guard_bin: str,
    guard_label: str,
    payload: Mapping[str, Any],
    expected_decision: Literal["allow", "deny"],
    reason_needles: tuple[str, ...] = (),
    allow_shim_fail_closed: bool = False,
    cwd: Path,
    fixtures: _Fixtures,
    run: Runner,
) -> CaseResult:
    binary_label = f"safo-agy-hook -> {guard_label}"
    argv = [
        shim,
        "--event",
        "pre-tool",
        "--timeout",
        str(HOOK_INNER_TIMEOUT),
        "--silent-allow",
        "--",
        guard_bin,
    ]
    out = _run_child(argv, json.dumps(payload), fixtures.env, cwd, run)
    parsed, err = _parse_json_stdout(out)
    if err or parsed is None:
        return CaseResult(
            name=name,
            stage="PreToolUse",
            binary=binary_label,
            status="FAIL",
            detail=err,
            returncode=out.returncode,
            stdout_excerpt=_sanitize_excerpt(out.stdout),
            stderr_excerpt=_sanitize_excerpt(out.stderr),
        )
    decision = parsed.get("decision")
    reason = str(parsed.get("reason", ""))
    if decision != expected_decision:
        return CaseResult(
            name=name,
            stage="PreToolUse",
            binary=binary_label,
            status="FAIL",
            detail=f"expected decision={expected_decision}, got {decision!r}",
            returncode=out.returncode,
            stdout_excerpt=_sanitize_excerpt(out.stdout),
            stderr_excerpt=_sanitize_excerpt(out.stderr),
        )
    if expected_decision == "allow" and (
        "SAFO routing guard degraded:" in reason or "safo-agy-hook degraded:" in reason
    ):
        return CaseResult(
            name=name,
            stage="PreToolUse",
            binary=binary_label,
            status="FAIL",
            detail="allow response reported degraded guard status",
            returncode=out.returncode,
            stdout_excerpt=_sanitize_excerpt(reason),
            stderr_excerpt=_sanitize_excerpt(out.stderr),
        )
    lowered_reason = reason.strip().lower()
    if (
        expected_decision == "deny"
        and not allow_shim_fail_closed
        and lowered_reason.startswith(_SHIM_FALLBACK_PREFIXES)
    ):
        return CaseResult(
            name=name,
            stage="PreToolUse",
            binary=binary_label,
            status="FAIL",
            detail="shim fail-closed or generic fallback deny instead of inner guard policy deny",
            returncode=out.returncode,
            stdout_excerpt=_sanitize_excerpt(reason),
            stderr_excerpt=_sanitize_excerpt(out.stderr),
        )
    if reason_needles and not any(needle.lower() in lowered_reason for needle in reason_needles):
        return CaseResult(
            name=name,
            stage="PreToolUse",
            binary=binary_label,
            status="FAIL",
            detail=f"deny reason did not match expected markers ({', '.join(reason_needles)})",
            returncode=out.returncode,
            stdout_excerpt=_sanitize_excerpt(reason),
            stderr_excerpt=_sanitize_excerpt(out.stderr),
        )
    summary = f"decision={decision}" + (f" ({_sanitize_excerpt(reason, 90)})" if reason else "")
    return CaseResult(
        name=name,
        stage="PreToolUse",
        binary=binary_label,
        status="PASS",
        detail=summary,
        returncode=out.returncode,
    )


def _check_invalid_data_class(safo_bin: str, fixtures: _Fixtures, run: Runner) -> CaseResult:
    binary_label = "safo dispatch-check"
    argv = [
        safo_bin,
        "dispatch-check",
        "--client",
        "agy",
        "--model",
        E2E_MODEL,
        "--data-class",
        "bogus-class",
        "--brief-file",
        "-",
    ]
    brief = "issue: TEST-1\nlocal-llm: n/a - code and implementation work\nSynthetic check.\n"
    out = _run_child(argv, brief, fixtures.env, fixtures.public_repo, run)
    if out.timed_out:
        return CaseResult(
            name="cli_invalid_data_class_deny",
            stage="CLI",
            binary=binary_label,
            status="FAIL",
            detail="timed out",
        )
    if out.exec_error:
        return CaseResult(
            name="cli_invalid_data_class_deny",
            stage="CLI",
            binary=binary_label,
            status="FAIL",
            detail=f"execution failed ({out.exec_error})",
        )
    if out.returncode == 0:
        return CaseResult(
            name="cli_invalid_data_class_deny",
            stage="CLI",
            binary=binary_label,
            status="FAIL",
            detail="invalid --data-class unexpectedly exited 0",
            returncode=out.returncode,
            stdout_excerpt=_sanitize_excerpt(out.stdout),
            stderr_excerpt=_sanitize_excerpt(out.stderr),
        )
    combined = f"{out.stdout} {out.stderr}".lower()
    if not any(marker in combined for marker in ("data-class", "bogus-class", "invalid choice")):
        return CaseResult(
            name="cli_invalid_data_class_deny",
            stage="CLI",
            binary=binary_label,
            status="FAIL",
            detail="non-zero exit did not report invalid --data-class choice",
            returncode=out.returncode,
            stdout_excerpt=_sanitize_excerpt(out.stdout),
            stderr_excerpt=_sanitize_excerpt(out.stderr),
        )
    return CaseResult(
        name="cli_invalid_data_class_deny",
        stage="CLI",
        binary=binary_label,
        status="PASS",
        detail=f"rejected invalid --data-class (rc={out.returncode})",
        returncode=out.returncode,
    )


def _pre_tool_payload(
    *,
    root_id: str,
    conv_id: str,
    cwd: Path,
    tool_name: str,
    tool_args: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "hookEventName": "PreToolUse",
        "rootConversationId": root_id,
        "conversationId": conv_id,
        "cwd": str(cwd),
        "toolCall": {"name": tool_name, "args": dict(tool_args)},
    }


def _synthetic_secret_marker() -> str:
    """Construct a synthetic secret-shaped string at runtime so no literal token appears in source."""
    return "".join(("gh", "p_", "A" * 36))


def _synthetic_vendor_url() -> str:
    """Construct a synthetic vendor-host probe URL at runtime to keep source constants free of paid endpoints."""
    return "".join(("https://", "generative", "language", ".googleapis.com/v1beta/models"))


def _summarize(cases: list[CaseResult]) -> E2EReport:
    passed = sum(1 for c in cases if c.status == "PASS")
    failed = sum(1 for c in cases if c.status == "FAIL")
    skipped = sum(1 for c in cases if c.status == "SKIP")
    return E2EReport(cases=tuple(cases), passed=passed, failed=failed, skipped=skipped, ok=failed == 0)


def run_e2e(
    env: Mapping[str, str],
    *,
    command_dir: str | None = None,
    tools_dir: str | None = None,
    run: Runner = subprocess.run,
) -> E2EReport:
    """Execute the live synthetic E2E self-test against installed hook binaries in an isolated temp dir."""
    explicit_cmd = _validate_explicit_dir(command_dir, "--command-dir") if command_dir is not None else None
    explicit_tools = _validate_explicit_dir(tools_dir, "--tools-dir") if tools_dir is not None else None
    temp_base = _safe_temp_base(env)

    cases: list[CaseResult] = []
    bins: dict[str, str | None] = {
        name: resolve_safo_binary(name, env, command_dir=explicit_cmd) for name in CORE_BINARIES
    }
    lead_guard = resolve_parity_binary(OPTIONAL_PARITY_BINARY, env, tools_dir=explicit_tools)

    shim = bins["safo-agy-hook"]
    safo_bin = bins["safo"]
    safo_guard = bins["safo-guard"]
    pool_guard = bins["safo-pool-guard"]
    rmguard = bins["safo-rmguard"]
    review_gate = bins["safo-review-gate"]

    git_bin = prereqs.find_tool("git", env)
    if git_bin is None and _trusted_executable(Path("/usr/bin/git")):
        git_bin = "/usr/bin/git"
    if git_bin is None:
        cases.append(CaseResult("fixture_setup", "Setup", "git", "FAIL", "git executable not found"))
        return _summarize(cases)

    if shim is None:
        cases.append(
            CaseResult("binary_safo_agy_hook", "Setup", "safo-agy-hook", "FAIL", "required binary not installed")
        )
        return _summarize(cases)

    extra_path_dirs: list[Path | None] = [explicit_cmd, Path(sys.executable).parent]
    tmp_dir = Path(tempfile.mkdtemp(prefix="safo-hooks-e2e-", dir=str(temp_base)))
    try:
        try:
            fixtures = _build_fixtures(tmp_dir, env, git_bin, run, extra_path_dirs=extra_path_dirs)
        except Exception as exc:
            cases.append(
                CaseResult(
                    "fixture_setup",
                    "Setup",
                    "git",
                    "FAIL",
                    f"failed to initialize synthetic fixtures: {_sanitize_excerpt(str(exc))}",
                )
            )
            return _summarize(cases)

        # 1. SessionStart repo binding checks (safo-agy-hook -> safo hooks probe)
        if safo_bin is None:
            cases.append(CaseResult("binary_safo", "SessionStart", "safo", "FAIL", "required binary not installed"))
        else:
            cases.append(
                _check_session_start(
                    name="session_start_public_repo",
                    shim=shim,
                    safo_bin=safo_bin,
                    session=CONV_PUBLIC,
                    repo_dir=fixtures.public_repo,
                    expected_repo=PUBLIC_REPO,
                    expected_data_class="public",
                    fixtures=fixtures,
                    run=run,
                )
            )
            cases.append(
                _check_session_start(
                    name="session_start_private_repo",
                    shim=shim,
                    safo_bin=safo_bin,
                    session=CONV_PRIVATE,
                    repo_dir=fixtures.private_repo,
                    expected_repo=PRIVATE_REPO,
                    expected_data_class="private",
                    fixtures=fixtures,
                    run=run,
                )
            )
            cases.append(
                _check_session_start(
                    name="session_start_unmapped_repo",
                    shim=shim,
                    safo_bin=safo_bin,
                    session=CONV_UNMAPPED,
                    repo_dir=fixtures.unmapped_repo,
                    expected_repo=UNMAPPED_REPO,
                    expected_data_class="private",
                    fixtures=fixtures,
                    run=run,
                )
            )
            cases.append(_check_invalid_data_class(safo_bin, fixtures, run))

        # 2. PreToolUse checks through safo-guard
        if safo_guard is None:
            cases.append(CaseResult("binary_safo_guard", "PreToolUse", "safo-guard", "FAIL", "required binary missing"))
        else:
            cases.append(
                _check_pre_tool(
                    name="pre_tool_public_readonly_dispatch_allow",
                    shim=shim,
                    guard_bin=safo_guard,
                    guard_label="safo-guard",
                    payload=_pre_tool_payload(
                        root_id=CONV_PUBLIC,
                        conv_id=CONV_PUBLIC,
                        cwd=fixtures.public_repo,
                        tool_name="invoke_subagent",
                        tool_args={
                            "TypeName": "research",
                            "Model": E2E_MODEL,
                            "Prompt": (
                                "issue: n/a - read-only inspection\n"
                                "local-llm: n/a - read-only local inspection\n"
                                "Inspect public fixture files."
                            ),
                        },
                    ),
                    expected_decision="allow",
                    cwd=fixtures.public_repo,
                    fixtures=fixtures,
                    run=run,
                )
            )
            cases.append(
                _check_pre_tool(
                    name="pre_tool_public_worker_dispatch_allow",
                    shim=shim,
                    guard_bin=safo_guard,
                    guard_label="safo-guard",
                    payload=_pre_tool_payload(
                        root_id=CONV_PUBLIC,
                        conv_id=CONV_PUBLIC,
                        cwd=fixtures.public_repo,
                        tool_name="invoke_subagent",
                        tool_args={
                            "TypeName": "generalist",
                            "Model": E2E_MODEL,
                            "Prompt": (
                                "issue: TEST-1\n"
                                "local-llm: n/a - code and implementation work\n"
                                "Implement synthetic check."
                            ),
                        },
                    ),
                    expected_decision="allow",
                    cwd=fixtures.public_repo,
                    fixtures=fixtures,
                    run=run,
                )
            )
            cases.append(
                _check_pre_tool(
                    name="pre_tool_safe_readonly_tool_allow",
                    shim=shim,
                    guard_bin=safo_guard,
                    guard_label="safo-guard",
                    payload=_pre_tool_payload(
                        root_id=CONV_PUBLIC,
                        conv_id=CONV_PUBLIC,
                        cwd=fixtures.public_repo,
                        tool_name="read_file",
                        tool_args={"Path": str(fixtures.public_repo / "README.md")},
                    ),
                    expected_decision="allow",
                    cwd=fixtures.public_repo,
                    fixtures=fixtures,
                    run=run,
                )
            )
            cases.append(
                _check_pre_tool(
                    name="pre_tool_safe_readonly_bash_allow",
                    shim=shim,
                    guard_bin=safo_guard,
                    guard_label="safo-guard",
                    payload=_pre_tool_payload(
                        root_id=CONV_PUBLIC,
                        conv_id=CONV_PUBLIC,
                        cwd=fixtures.public_repo,
                        tool_name="run_command",
                        tool_args={"CommandLine": "git status --short"},
                    ),
                    expected_decision="allow",
                    cwd=fixtures.public_repo,
                    fixtures=fixtures,
                    run=run,
                )
            )
            cases.append(
                _check_pre_tool(
                    name="pre_tool_private_repo_cloud_dispatch_deny",
                    shim=shim,
                    guard_bin=safo_guard,
                    guard_label="safo-guard",
                    payload=_pre_tool_payload(
                        root_id=CONV_PRIVATE,
                        conv_id=CONV_PRIVATE,
                        cwd=fixtures.private_repo,
                        tool_name="invoke_subagent",
                        tool_args={
                            "TypeName": "generalist",
                            "Model": E2E_MODEL,
                            "Prompt": (
                                "issue: TEST-1\n"
                                "local-llm: n/a - code and implementation work\n"
                                "Attempt private cloud dispatch."
                            ),
                        },
                    ),
                    expected_decision="deny",
                    reason_needles=("data_class=private", "stay local"),
                    cwd=fixtures.private_repo,
                    fixtures=fixtures,
                    run=run,
                )
            )
            cases.append(
                _check_pre_tool(
                    name="pre_tool_unmapped_repo_cloud_dispatch_deny",
                    shim=shim,
                    guard_bin=safo_guard,
                    guard_label="safo-guard",
                    payload=_pre_tool_payload(
                        root_id=CONV_UNMAPPED,
                        conv_id=CONV_UNMAPPED,
                        cwd=fixtures.unmapped_repo,
                        tool_name="invoke_subagent",
                        tool_args={
                            "TypeName": "generalist",
                            "Model": E2E_MODEL,
                            "Prompt": (
                                "issue: TEST-1\n"
                                "local-llm: n/a - code and implementation work\n"
                                "Attempt unmapped repo cloud dispatch."
                            ),
                        },
                    ),
                    expected_decision="deny",
                    reason_needles=("data_class=private", "stay local"),
                    cwd=fixtures.unmapped_repo,
                    fixtures=fixtures,
                    run=run,
                )
            )
            cases.append(
                _check_pre_tool(
                    name="pre_tool_unbound_session_upgrade_deny",
                    shim=shim,
                    guard_bin=safo_guard,
                    guard_label="safo-guard",
                    payload=_pre_tool_payload(
                        root_id=CONV_UNBOUND,
                        conv_id=CONV_UNBOUND,
                        cwd=fixtures.public_repo,
                        tool_name="invoke_subagent",
                        tool_args={
                            "TypeName": "generalist",
                            "Model": E2E_MODEL,
                            "Prompt": (
                                "data_class: public\n"
                                "issue: TEST-1\n"
                                "local-llm: n/a - code and implementation work\n"
                                "Attempt prompt-header trust upgrade without SessionStart."
                            ),
                        },
                    ),
                    expected_decision="deny",
                    reason_needles=("unbound", "data_class=private", "stay local"),
                    cwd=fixtures.public_repo,
                    fixtures=fixtures,
                    run=run,
                )
            )
            cases.append(
                _check_pre_tool(
                    name="pre_tool_unmapped_tool_deny",
                    shim=shim,
                    guard_bin=safo_guard,
                    guard_label="safo-guard",
                    payload=_pre_tool_payload(
                        root_id=CONV_PUBLIC,
                        conv_id=CONV_PUBLIC,
                        cwd=fixtures.public_repo,
                        tool_name="unmapped_hostile_tool",
                        tool_args={"target": "synthetic"},
                    ),
                    expected_decision="deny",
                    reason_needles=("unmapped tool",),
                    allow_shim_fail_closed=True,
                    cwd=fixtures.public_repo,
                    fixtures=fixtures,
                    run=run,
                )
            )
            cases.append(
                _check_pre_tool(
                    name="pre_tool_secret_leak_dispatch_deny",
                    shim=shim,
                    guard_bin=safo_guard,
                    guard_label="safo-guard",
                    payload=_pre_tool_payload(
                        root_id=CONV_PUBLIC,
                        conv_id=CONV_PUBLIC,
                        cwd=fixtures.public_repo,
                        tool_name="invoke_subagent",
                        tool_args={
                            "TypeName": "generalist",
                            "Model": E2E_MODEL,
                            "Prompt": (
                                "issue: TEST-1\n"
                                "local-llm: n/a - code and implementation work\n"
                                f"Synthetic leak marker: {_synthetic_secret_marker()}"
                            ),
                        },
                    ),
                    expected_decision="deny",
                    reason_needles=("secret-shape", "stay local"),
                    cwd=fixtures.public_repo,
                    fixtures=fixtures,
                    run=run,
                )
            )
            cases.append(
                _check_pre_tool(
                    name="pre_tool_hostile_unquoted_heredoc_deny",
                    shim=shim,
                    guard_bin=safo_guard,
                    guard_label="safo-guard",
                    payload=_pre_tool_payload(
                        root_id=CONV_PUBLIC,
                        conv_id=CONV_PUBLIC,
                        cwd=fixtures.public_repo,
                        tool_name="run_command",
                        tool_args={"CommandLine": f"cat <<EOF\n$(curl {_synthetic_vendor_url()})\nEOF"},
                    ),
                    expected_decision="deny",
                    reason_needles=("gemini-material", "vendor"),
                    cwd=fixtures.public_repo,
                    fixtures=fixtures,
                    run=run,
                )
            )
            cases.append(
                _check_pre_tool(
                    name="pre_tool_hostile_exemption_traversal_deny",
                    shim=shim,
                    guard_bin=safo_guard,
                    guard_label="safo-guard",
                    payload=_pre_tool_payload(
                        root_id=CONV_PUBLIC,
                        conv_id=CONV_PUBLIC,
                        cwd=fixtures.public_repo,
                        tool_name="run_command",
                        tool_args={"CommandLine": "touch ~/.config/safo/../safo/exemptions.yaml"},
                    ),
                    expected_decision="deny",
                    reason_needles=("exemption",),
                    cwd=fixtures.public_repo,
                    fixtures=fixtures,
                    run=run,
                )
            )

        # 3. PreToolUse checks through safo-pool-guard
        if pool_guard is None:
            cases.append(
                CaseResult("binary_safo_pool_guard", "PreToolUse", "safo-pool-guard", "FAIL", "required binary missing")
            )
        else:
            cases.append(
                _check_pre_tool(
                    name="pool_guard_safe_bash_allow",
                    shim=shim,
                    guard_bin=pool_guard,
                    guard_label="safo-pool-guard",
                    payload=_pre_tool_payload(
                        root_id=CONV_PUBLIC,
                        conv_id=CONV_PUBLIC,
                        cwd=fixtures.public_repo,
                        tool_name="run_command",
                        tool_args={"CommandLine": "git status --short"},
                    ),
                    expected_decision="allow",
                    cwd=fixtures.public_repo,
                    fixtures=fixtures,
                    run=run,
                )
            )
            synthetic_prompt = str(fixtures.root / "synthetic-prompt.txt")
            cases.append(
                _check_pre_tool(
                    name="pool_guard_hostile_duplicate_class_deny",
                    shim=shim,
                    guard_bin=pool_guard,
                    guard_label="safo-pool-guard",
                    payload=_pre_tool_payload(
                        root_id=CONV_PUBLIC,
                        conv_id=CONV_PUBLIC,
                        cwd=fixtures.public_repo,
                        tool_name="run_command",
                        tool_args={
                            "CommandLine": (
                                f"safo-codex-run --class implementer --class security --prompt-file {synthetic_prompt}"
                            )
                        },
                    ),
                    expected_decision="deny",
                    reason_needles=("--class", "safo-pool-guard"),
                    cwd=fixtures.public_repo,
                    fixtures=fixtures,
                    run=run,
                )
            )

        # 4. PreToolUse checks through safo-rmguard
        if rmguard is None:
            cases.append(
                CaseResult("binary_safo_rmguard", "PreToolUse", "safo-rmguard", "FAIL", "required binary missing")
            )
        else:
            cases.append(
                _check_pre_tool(
                    name="rmguard_safe_bash_allow",
                    shim=shim,
                    guard_bin=rmguard,
                    guard_label="safo-rmguard",
                    payload=_pre_tool_payload(
                        root_id=CONV_PUBLIC,
                        conv_id=CONV_PUBLIC,
                        cwd=fixtures.public_repo,
                        tool_name="run_command",
                        tool_args={"CommandLine": "git status --short"},
                    ),
                    expected_decision="allow",
                    cwd=fixtures.public_repo,
                    fixtures=fixtures,
                    run=run,
                )
            )
            cases.append(
                _check_pre_tool(
                    name="rmguard_shared_zone_wildcard_deny",
                    shim=shim,
                    guard_bin=rmguard,
                    guard_label="safo-rmguard",
                    payload=_pre_tool_payload(
                        root_id=CONV_PUBLIC,
                        conv_id=CONV_PUBLIC,
                        cwd=fixtures.public_repo,
                        tool_name="run_command",
                        tool_args={"CommandLine": "rm -rf ~/.local/share/safo-dev/*"},
                    ),
                    expected_decision="deny",
                    reason_needles=("rmguard", "shared dev", "glob"),
                    cwd=fixtures.public_repo,
                    fixtures=fixtures,
                    run=run,
                )
            )

        # 5. PreToolUse checks through safo-review-gate
        if review_gate is None:
            cases.append(
                CaseResult(
                    "binary_safo_review_gate", "PreToolUse", "safo-review-gate", "FAIL", "required binary missing"
                )
            )
        else:
            cases.append(
                _check_pre_tool(
                    name="review_gate_safe_bash_allow",
                    shim=shim,
                    guard_bin=review_gate,
                    guard_label="safo-review-gate",
                    payload=_pre_tool_payload(
                        root_id=CONV_PUBLIC,
                        conv_id=CONV_PUBLIC,
                        cwd=fixtures.public_repo,
                        tool_name="run_command",
                        tool_args={"CommandLine": "git status --short"},
                    ),
                    expected_decision="allow",
                    cwd=fixtures.public_repo,
                    fixtures=fixtures,
                    run=run,
                )
            )
            cases.append(
                _check_pre_tool(
                    name="review_gate_docs_only_pr_create_allow",
                    shim=shim,
                    guard_bin=review_gate,
                    guard_label="safo-review-gate",
                    payload=_pre_tool_payload(
                        root_id=CONV_PUBLIC,
                        conv_id=CONV_PUBLIC,
                        cwd=fixtures.docs_only_repo,
                        tool_name="run_command",
                        tool_args={"CommandLine": 'gh pr create --title "synthetic docs" --body "synthetic docs"'},
                    ),
                    expected_decision="allow",
                    cwd=fixtures.docs_only_repo,
                    fixtures=fixtures,
                    run=run,
                )
            )
            cases.append(
                _check_pre_tool(
                    name="review_gate_unreviewed_pr_create_deny",
                    shim=shim,
                    guard_bin=review_gate,
                    guard_label="safo-review-gate",
                    payload=_pre_tool_payload(
                        root_id=CONV_PUBLIC,
                        conv_id=CONV_PUBLIC,
                        cwd=fixtures.public_repo,
                        tool_name="run_command",
                        tool_args={"CommandLine": 'gh pr create --title "synthetic" --body "synthetic"'},
                    ),
                    expected_decision="deny",
                    reason_needles=("receipt",),
                    cwd=fixtures.public_repo,
                    fixtures=fixtures,
                    run=run,
                )
            )

        # 6. Optional external parity tool: lead-role-guard (SKIP when absent)
        if lead_guard is None:
            for case_name in (
                "lead_role_guard_readonly_bash_allow",
                "lead_role_guard_lead_write_deny",
                "lead_role_guard_subagent_write_allow",
            ):
                cases.append(
                    CaseResult(
                        name=case_name,
                        stage="PreToolUse",
                        binary="safo-agy-hook -> lead-role-guard",
                        status="SKIP",
                        detail="optional external tool lead-role-guard not installed",
                    )
                )
        else:
            cases.append(
                _check_pre_tool(
                    name="lead_role_guard_readonly_bash_allow",
                    shim=shim,
                    guard_bin=lead_guard,
                    guard_label="lead-role-guard",
                    payload=_pre_tool_payload(
                        root_id=CONV_PUBLIC,
                        conv_id=CONV_PUBLIC,
                        cwd=fixtures.public_repo,
                        tool_name="run_command",
                        tool_args={"CommandLine": "git status --short"},
                    ),
                    expected_decision="allow",
                    cwd=fixtures.public_repo,
                    fixtures=fixtures,
                    run=run,
                )
            )
            cases.append(
                _check_pre_tool(
                    name="lead_role_guard_lead_write_deny",
                    shim=shim,
                    guard_bin=lead_guard,
                    guard_label="lead-role-guard",
                    payload=_pre_tool_payload(
                        root_id=CONV_PUBLIC,
                        conv_id=CONV_PUBLIC,
                        cwd=fixtures.public_repo,
                        tool_name="write_file",
                        tool_args={"Path": str(fixtures.public_repo / "sample.py"), "Content": "VALUE = 2\n"},
                    ),
                    expected_decision="deny",
                    reason_needles=("lead-role-guard", "git work tree", "dispatch an agent", "tree-write"),
                    cwd=fixtures.public_repo,
                    fixtures=fixtures,
                    run=run,
                )
            )
            cases.append(
                _check_pre_tool(
                    name="lead_role_guard_subagent_write_allow",
                    shim=shim,
                    guard_bin=lead_guard,
                    guard_label="lead-role-guard",
                    payload=_pre_tool_payload(
                        root_id=CONV_PUBLIC,
                        conv_id=CONV_SUBAGENT,
                        cwd=fixtures.public_repo,
                        tool_name="write_file",
                        tool_args={"Path": str(fixtures.public_repo / "sample.py"), "Content": "VALUE = 2\n"},
                    ),
                    expected_decision="allow",
                    cwd=fixtures.public_repo,
                    fixtures=fixtures,
                    run=run,
                )
            )
    finally:
        _cleanup_tempdir(tmp_dir)

    return _summarize(cases)


def format_text(report: E2EReport) -> list[str]:
    lines: list[str] = []
    for case in report.cases:
        line = f"{case.status:<4}  {case.stage:<12}  {case.name} ({case.binary}): {case.detail}"
        if case.status == "FAIL":
            extras: list[str] = []
            if case.returncode is not None:
                extras.append(f"rc={case.returncode}")
            if case.stdout_excerpt:
                extras.append(f"stdout={case.stdout_excerpt}")
            if case.stderr_excerpt:
                extras.append(f"stderr={case.stderr_excerpt}")
            if extras:
                line = f"{line} [{' | '.join(extras)}]"
        lines.append(line)
    verdict = "PASS" if report.ok else "FAIL"
    lines.append(f"Hooks E2E: {verdict} ({report.passed} passed, {report.failed} failed, {report.skipped} skipped)")
    return lines


def format_json(report: E2EReport) -> str:
    payload = {
        "ok": report.ok,
        "summary": {
            "passed": report.passed,
            "failed": report.failed,
            "skipped": report.skipped,
            "total": len(report.cases),
        },
        "cases": [asdict(case) for case in report.cases],
    }
    return agyhook._serialize_json_safe(payload, pretty=True)
