# SPDX-License-Identifier: Apache-2.0
"""Live synthetic end-to-end self-test for installed SAFO hook binaries (`safo doctor --hooks-e2e`).

Runs completely offline inside an isolated `0700` temporary directory with synthetic `HOME`, `XDG_CONFIG_HOME`,
`XDG_STATE_HOME`, `agents.yaml`, and local git repository fixtures. Never reads or mutates the user's live
`~/.config/safo`, `~/.local/state/safo`, or `~/.gemini` configuration.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

import yaml

from safo import agyhook, prereqs
from safo.errors import ConfigError

CaseStatus = Literal["PASS", "FAIL", "SKIP"]

CASE_TIMEOUT_SECONDS = 15.0
HOOK_INNER_TIMEOUT = 10
GIT_TIMEOUT_SECONDS = 10.0
MAX_EXCERPT_CHARS = 300

PUBLIC_REPO = "example-org/public-fixture"
PRIVATE_REPO = "example-org/private-fixture"
UNMAPPED_REPO = "example-org/unmapped-fixture"

CONV_PUBLIC = "e2e-pub-0000000000000001"
CONV_PRIVATE = "e2e-priv-0000000000000002"
CONV_UNMAPPED = "e2e-unmap-0000000000000003"
CONV_UNBOUND = "e2e-unbound-0000000000000004"
CONV_SUBAGENT = "e2e-sub-0000000000000005"

E2E_MODEL = "gemini-4-neon-high"

CORE_BINARIES = ("safo-agy-hook", "safo", "safo-guard", "safo-pool-guard", "safo-rmguard", "safo-review-gate")
OPTIONAL_PARITY_BINARY = "lead-role-guard"

_SAFE_PASSTHROUGH_ENV = ("PATH", "SYSTEMROOT", "TMPDIR")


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
    xdg_config: Path
    xdg_state: Path
    xdg_cache: Path
    safo_config: Path
    hooks_state: Path
    review_receipts: Path
    public_repo: Path
    private_repo: Path
    unmapped_repo: Path
    env: dict[str, str]


@dataclass(frozen=True)
class _RunOutput:
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool = False
    exec_error: str = ""


Runner = Callable[..., subprocess.CompletedProcess[str]]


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
            "approval_token": "E2E-SYNTHETIC-APPROVAL",
            "max_state_age_seconds": 300,
            "local_step_markers": ["safo local run", "llm-local"],
            "na_marker": "local-llm: n/a -",
            "tracking_repos": [PUBLIC_REPO, PRIVATE_REPO],
        },
        "repos": {
            PUBLIC_REPO: {"data_class": "public", "stage": "development"},
            PRIVATE_REPO: {"data_class": "private", "stage": "production"},
        },
    }


def _mkdir_private(path: Path) -> Path:
    path.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def _write_private(path: Path, text: str) -> None:
    _mkdir_private(path.parent)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)


def _git_env(base_path: str) -> dict[str, str]:
    return {
        "PATH": base_path or os.defpath,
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
    base_path: str,
    run: Runner,
    *,
    with_feature_commit: bool = False,
) -> None:
    _mkdir_private(repo_dir)
    env = _git_env(base_path)

    def git(*args: str) -> None:
        done = run(
            [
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
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=GIT_TIMEOUT_SECONDS,
            env=env,
        )
        if done.returncode != 0:
            raise OSError(f"git {' '.join(args[:2])} failed (rc={done.returncode}): {_sanitize_excerpt(done.stderr)}")

    git("-c", "init.defaultBranch=main", "init")
    git("remote", "add", "origin", f"https://github.com/{slug}.git")
    (repo_dir / "README.md").write_text(f"# {slug}\n", encoding="utf-8")
    git("add", "README.md")
    git("commit", "-m", "init synthetic fixture")
    if with_feature_commit:
        git("update-ref", "refs/remotes/origin/main", "HEAD")
        git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
        git("checkout", "-b", "feat/e2e-synthetic")
        (repo_dir / "sample.py").write_text('"""Synthetic E2E module."""\n\nVALUE = 1\n', encoding="utf-8")
        git("add", "sample.py")
        git("commit", "-m", "add synthetic python change")


def _build_fixtures(root: Path, caller_env: Mapping[str, str], git_bin: str, run: Runner) -> _Fixtures:
    os.chmod(root, 0o700)
    home = _mkdir_private(root / "home")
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

    path_env = caller_env.get("PATH", os.defpath)
    pub_repo = repos_root / "public-fixture"
    priv_repo = repos_root / "private-fixture"
    unmapped_repo = repos_root / "unmapped-fixture"

    _init_git_repo(git_bin, pub_repo, PUBLIC_REPO, path_env, run, with_feature_commit=True)
    _init_git_repo(git_bin, priv_repo, PRIVATE_REPO, path_env, run)
    _init_git_repo(git_bin, unmapped_repo, UNMAPPED_REPO, path_env, run)

    isolated_env: dict[str, str] = {k: caller_env[k] for k in _SAFE_PASSTHROUGH_ENV if k in caller_env}
    isolated_env.update(
        {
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
        xdg_config=xdg_config,
        xdg_state=xdg_state,
        xdg_cache=xdg_cache,
        safo_config=safo_config,
        hooks_state=hooks_state,
        review_receipts=review_receipts,
        public_repo=pub_repo,
        private_repo=priv_repo,
        unmapped_repo=unmapped_repo,
        env=isolated_env,
    )


def _exec(
    argv: list[str],
    payload_text: str,
    env: Mapping[str, str],
    cwd: Path,
    run: Runner,
    *,
    timeout: float = CASE_TIMEOUT_SECONDS,
) -> _RunOutput:
    try:
        done = run(
            argv,
            input=payload_text,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
            env=dict(env),
            cwd=str(cwd),
        )
    except subprocess.TimeoutExpired:
        return _RunOutput(returncode=None, stdout="", stderr="", timed_out=True)
    except (OSError, subprocess.SubprocessError) as exc:
        return _RunOutput(returncode=None, stdout="", stderr="", exec_error=type(exc).__name__)
    return _RunOutput(returncode=done.returncode, stdout=done.stdout or "", stderr=done.stderr or "")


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
        parsed = json.loads(text)
    except ValueError:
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
    out = _exec(argv, json.dumps(payload), fixtures.env, repo_dir, run)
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
        bound_doc = json.loads(binding.read_text(encoding="utf-8"))
    except (OSError, ValueError):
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
    out = _exec(argv, json.dumps(payload), fixtures.env, cwd, run)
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
    lowered_reason = reason.lower()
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
    out = _exec(argv, brief, fixtures.env, fixtures.public_repo, run)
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

    tmp_dir = Path(tempfile.mkdtemp(prefix="safo-hooks-e2e-"))
    try:
        try:
            fixtures = _build_fixtures(tmp_dir, env, git_bin, run)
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
                        tool_args={
                            "CommandLine": (
                                "cat <<EOF\n$(curl https://generativelanguage.googleapis.com/v1beta/models)\nEOF"
                            )
                        },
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
                    reason_needles=("--class", "safo-pool-guard", "denied"),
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
        shutil.rmtree(tmp_dir, ignore_errors=True)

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
