# SPDX-License-Identifier: Apache-2.0
"""Tests for `safo revert-proof` (Gap 25, #1304)."""

from __future__ import annotations

import argparse
import io
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from meterdata import NOW
from safo import revertproof, safegit
from safo.context import LocalContext
from safo.errors import ConfigError
from safo.modes import hooks, load_all
from safo.modes import revert_proof as revert_proof_mode

IDENT = {
    "GIT_AUTHOR_NAME": "Test User",
    "GIT_AUTHOR_EMAIL": "test@example.com",
    "GIT_COMMITTER_NAME": "Test User",
    "GIT_COMMITTER_EMAIL": "test@example.com",
}


def git(cwd: Path, *args: str) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update({**IDENT, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"})
    done = subprocess.run(  # noqa: S603 - test fixture setup with fixed git argv
        ["git", "-C", str(cwd), *args],  # noqa: S607
        env=env,
        check=True,
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        timeout=60,
    )
    return done.stdout.strip()


def make_repo(tmp_path: Path) -> tuple[Path, Path]:
    """Create a real git repo with `main` (buggy code) and a private worktree root outside it."""
    repo = tmp_path / "demo-repo"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "branch", "-M", "main")
    (repo / "src").mkdir()
    (repo / "src" / "calc.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a - b\n",
        encoding="utf-8",
    )
    (repo / "tests").mkdir()
    (repo / "tests" / "test_placeholder.py").write_text(
        "def test_placeholder() -> None:\n    assert 1 == 1\n",
        encoding="utf-8",
    )
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "initial buggy baseline")
    git(repo, "checkout", "-q", "-b", "feat/fix")
    wt_root = tmp_path / "wt-root"
    wt_root.mkdir(mode=0o700)
    wt_root.chmod(0o700)
    return repo, wt_root


def run_cli(
    *argv: str,
    env: dict[str, str] | None = None,
    test_runner: revertproof.TestRunner = revertproof.run_test_command,
) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    ctx = LocalContext(out, env or dict(os.environ), NOW, err=err)
    parser = argparse.ArgumentParser()
    revert_proof_mode.add_arguments(parser)
    args = parser.parse_args(list(argv))
    code = revert_proof_mode.run_with(ctx, args, test_runner=test_runner, python_exe=sys.executable)
    return code, out.getvalue(), err.getvalue()


def test_mode_is_registered_and_in_top_level_commands() -> None:
    assert "revert-proof" in load_all()
    assert "revert-proof" in hooks.TOP_LEVEL_COMMANDS


def test_end_to_end_verified_proof_and_unconditional_cleanup(tmp_path: Path) -> None:
    repo, wt_root = make_repo(tmp_path)
    (repo / "src" / "calc.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_calc.py").write_text(
        "from calc import add\n\ndef test_add() -> None:\n    assert add(2, 3) == 5\n",
        encoding="utf-8",
    )
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "fix add and add regression test")

    code, out, _ = run_cli(
        "--repo",
        str(repo),
        "--base",
        "main",
        "--pytest",
        "tests/test_calc.py",
        "--worktree-root",
        str(wt_root),
        "--json",
    )
    data = json.loads(out)
    assert code == 0, out
    assert data["result"] == "verified"
    assert data["reason"] == "tests-failed"
    assert data["reverted_files"] == ["src/calc.py"]
    assert data["kept_test_files"] == ["tests/test_calc.py"]
    assert data["baseline"]["exit"] == 0
    assert data["reverted"]["exit"] == 1
    assert data["cleaned_up"] is True
    # Caller's working tree was never mutated and throwaway worktree is completely gone.
    assert "return a + b" in (repo / "src" / "calc.py").read_text(encoding="utf-8")
    assert git(repo, "status", "--porcelain") == ""
    assert list(wt_root.iterdir()) == []
    assert len(git(repo, "worktree", "list", "--porcelain").split("\n\n")) == 1


def test_tautological_test_is_caught_with_exit_1(tmp_path: Path) -> None:
    repo, wt_root = make_repo(tmp_path)
    (repo / "src" / "calc.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_tautology.py").write_text(
        "def test_always_true() -> None:\n    assert True\n",
        encoding="utf-8",
    )
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "add tautological test")

    code, out, _ = run_cli(
        "--repo",
        str(repo),
        "--base",
        "main",
        "--pytest",
        "tests/test_tautology.py",
        "--worktree-root",
        str(wt_root),
        "--json",
    )
    data = json.loads(out)
    assert code == revertproof.EXIT_STILL_PASSED
    assert data["result"] == "failed"
    assert data["reason"] == "still-passed"
    assert data["baseline"]["exit"] == 0
    assert data["reverted"]["exit"] == 0
    assert data["cleaned_up"] is True
    assert list(wt_root.iterdir()) == []


def test_baseline_failure_stops_before_revert_with_exit_11(tmp_path: Path) -> None:
    repo, wt_root = make_repo(tmp_path)
    (repo / "src" / "calc.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_broken.py").write_text(
        "from calc import add\n\ndef test_wrong_expectation() -> None:\n    assert add(2, 3) == 999\n",
        encoding="utf-8",
    )
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "broken test")

    code, out, _ = run_cli(
        "--repo",
        str(repo),
        "--base",
        "main",
        "--pytest",
        "tests/test_broken.py",
        "--worktree-root",
        str(wt_root),
        "--json",
    )
    data = json.loads(out)
    assert code == revertproof.EXIT_BASELINE_FAILED
    assert data["result"] == "failed"
    assert data["reason"] == "baseline-failed"
    assert data["baseline"]["exit"] == 1
    assert data["reverted"]["exit"] is None
    assert data["cleaned_up"] is True
    assert list(wt_root.iterdir()) == []


def test_newly_added_module_revert_accepts_collection_import_error_after_green_baseline(tmp_path: Path) -> None:
    repo, wt_root = make_repo(tmp_path)
    (repo / "src" / "brand_new.py").write_text("VALUE = 42\n", encoding="utf-8")
    (repo / "tests" / "test_brand_new.py").write_text(
        "import brand_new\n\ndef test_val() -> None:\n    assert brand_new.VALUE == 42\n",
        encoding="utf-8",
    )
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "add new module and test")

    code, out, _ = run_cli(
        "--repo",
        str(repo),
        "--base",
        "main",
        "--pytest",
        "tests/test_brand_new.py",
        "--worktree-root",
        str(wt_root),
        "--json",
    )
    data = json.loads(out)
    assert code == 0, out
    assert data["result"] == "verified"
    assert data["reason"] == "collection-error-after-green-baseline"
    assert data["baseline"]["exit"] == 0
    assert data["reverted"]["exit"] == 2
    assert data["cleaned_up"] is True


def test_commit_mode_reverts_earlier_fix_commit_while_keeping_later_tests(tmp_path: Path) -> None:
    repo, wt_root = make_repo(tmp_path)
    (repo / "src" / "calc.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n",
        encoding="utf-8",
    )
    git(repo, "add", "src/calc.py")
    git(repo, "commit", "-q", "-m", "fix calc")
    fix_sha = git(repo, "rev-parse", "HEAD")

    (repo / "tests" / "test_calc.py").write_text(
        "from calc import add\n\ndef test_add() -> None:\n    assert add(4, 5) == 9\n",
        encoding="utf-8",
    )
    git(repo, "add", "tests/test_calc.py")
    git(repo, "commit", "-q", "-m", "add test in separate commit")

    code, out, _ = run_cli(
        "--repo",
        str(repo),
        "--commit",
        fix_sha,
        "--head",
        "HEAD",
        "--pytest",
        "tests/test_calc.py",
        "--worktree-root",
        str(wt_root),
        "--json",
    )
    data = json.loads(out)
    assert code == 0, out
    assert data["result"] == "verified"
    assert data["commit_sha"] == fix_sha
    assert data["reverted_files"] == ["src/calc.py"]
    assert data["cleaned_up"] is True


def test_unittest_runner_end_to_end_and_human_output(tmp_path: Path) -> None:
    repo, wt_root = make_repo(tmp_path)
    (repo / "src" / "calc.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_unit.py").write_text(
        "import unittest\nfrom calc import add\n\n"
        "class T(unittest.TestCase):\n    def test_add(self) -> None:\n        self.assertEqual(add(1, 2), 3)\n",
        encoding="utf-8",
    )
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "unittest fix")

    code, out, _ = run_cli(
        "--repo",
        str(repo),
        "--base",
        "main",
        "--runner",
        "unittest",
        "--pytest",
        "tests/test_unit.py",
        "--worktree-root",
        str(wt_root),
    )
    assert code == 0, out
    assert "REVERT-PROOF VERIFIED" in out
    assert "reverted_files: src/calc.py" in out


@pytest.mark.parametrize("bad_exit", [3, 4, 5, 124, -9])
def test_invalid_pytest_exit_codes_never_count_as_proof(tmp_path: Path, bad_exit: int) -> None:
    repo, wt_root = make_repo(tmp_path)
    (repo / "src" / "calc.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    git(repo, "commit", "-q", "-am", "fix")

    calls = iter(
        [
            revertproof.CommandRun(0, "1 passed", "", False, 0.1),
            revertproof.CommandRun(bad_exit, "no tests ran", "", False, 0.1),
        ]
    )

    def fake_runner(*_args: Any) -> revertproof.CommandRun:
        return next(calls)

    code, out, _ = run_cli(
        "--repo",
        str(repo),
        "--base",
        "main",
        "--pytest",
        "tests/test_placeholder.py",
        "--worktree-root",
        str(wt_root),
        "--json",
        test_runner=fake_runner,
    )
    data = json.loads(out)
    assert code == revertproof.EXIT_REVERT_ERROR
    assert data["reason"] == "invalid-reverted-exit"
    assert data["cleaned_up"] is True


def test_pytest_exit_2_without_baseline_is_refused(tmp_path: Path) -> None:
    repo, wt_root = make_repo(tmp_path)
    (repo / "src" / "calc.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    git(repo, "commit", "-q", "-am", "fix")

    def fake_runner(*_args: Any) -> revertproof.CommandRun:
        return revertproof.CommandRun(2, "ERROR collecting", "", False, 0.1)

    code, out, _ = run_cli(
        "--repo",
        str(repo),
        "--base",
        "main",
        "--skip-baseline",
        "--pytest",
        "tests/test_placeholder.py",
        "--worktree-root",
        str(wt_root),
        "--json",
        test_runner=fake_runner,
    )
    data = json.loads(out)
    assert code == revertproof.EXIT_REVERT_ERROR
    assert data["reason"] == "invalid-reverted-exit"


def test_timeout_returns_exit_12_and_cleans_up(tmp_path: Path) -> None:
    repo, wt_root = make_repo(tmp_path)
    (repo / "src" / "calc.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    git(repo, "commit", "-q", "-am", "fix")

    def fake_runner(*_args: Any) -> revertproof.CommandRun:
        return revertproof.CommandRun(None, "", "", True, 5.0)

    code, out, _ = run_cli(
        "--repo",
        str(repo),
        "--base",
        "main",
        "--timeout",
        "5",
        "--pytest",
        "tests/test_placeholder.py",
        "--worktree-root",
        str(wt_root),
        "--json",
        test_runner=fake_runner,
    )
    data = json.loads(out)
    assert code == revertproof.EXIT_TIMEOUT
    assert data["reason"] == "baseline-timeout"
    assert data["cleaned_up"] is True
    assert list(wt_root.iterdir()) == []


def test_cleanup_failure_exits_14_and_never_succeeds_silently(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, wt_root = make_repo(tmp_path)
    (repo / "src" / "calc.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    git(repo, "commit", "-q", "-am", "fix")

    calls = iter(
        [
            revertproof.CommandRun(0, "1 passed", "", False, 0.1),
            revertproof.CommandRun(1, "1 failed", "", False, 0.1),
        ]
    )
    real_cleanup = revertproof._cleanup_worktree

    def failing_cleanup(repo_real: Path, root_real: Path, wt_dir: Path) -> bool:
        real_cleanup(repo_real, root_real, wt_dir)
        return False

    monkeypatch.setattr(revertproof, "_cleanup_worktree", failing_cleanup)

    code, out, _ = run_cli(
        "--repo",
        str(repo),
        "--base",
        "main",
        "--pytest",
        "tests/test_placeholder.py",
        "--worktree-root",
        str(wt_root),
        "--json",
        test_runner=lambda *_a: next(calls),
    )
    data = json.loads(out)
    assert code == revertproof.EXIT_CLEANUP_FAILED
    assert data["reason"] == "cleanup-failed"
    assert data["cleaned_up"] is False


def test_child_env_strips_ambient_secrets_and_pins_worktree_pythonpath(tmp_path: Path) -> None:
    repo, wt_root = make_repo(tmp_path)
    (repo / "src" / "calc.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    git(repo, "commit", "-q", "-am", "fix")

    seen_envs: list[dict[str, str]] = []
    calls = iter(
        [
            revertproof.CommandRun(0, "ok", "", False, 0.05),
            revertproof.CommandRun(1, "fail", "", False, 0.05),
        ]
    )

    def capture_runner(_argv: Any, _cwd: Path, env: Any, _timeout: float) -> revertproof.CommandRun:
        seen_envs.append(dict(env))
        return next(calls)

    noisy_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/tmp/caller-real-home",
        "SAFO_TOKEN": "secret-safo-token",
        "GH_TOKEN": "secret-gh-token",
        "GITHUB_TOKEN": "secret-github-token",
        "OPENAI_API_KEY": "secret-openai-key",
    }
    code, _, _ = run_cli(
        "--repo",
        str(repo),
        "--base",
        "main",
        "--pytest",
        "tests/test_placeholder.py",
        "--worktree-root",
        str(wt_root),
        env=noisy_env,
        test_runner=capture_runner,
    )
    assert code == 0
    assert len(seen_envs) == 2
    for env in seen_envs:
        for secret in ("SAFO_TOKEN", "GH_TOKEN", "GITHUB_TOKEN", "OPENAI_API_KEY"):
            assert secret not in env
        assert env["HOME"] != "/tmp/caller-real-home"
        assert env["HOME"].startswith(str(wt_root) + os.sep)
        assert env["XDG_CONFIG_HOME"].startswith(env["HOME"] + os.sep)
        assert env["XDG_STATE_HOME"].startswith(env["HOME"] + os.sep)
        assert env["XDG_CACHE_HOME"].startswith(env["HOME"] + os.sep)
        assert str(wt_root) in env["PYTHONPATH"].split(os.pathsep)[0]
    # Both throwaway worktree and synthetic HOME were cleaned up unconditionally.
    assert list(wt_root.iterdir()) == []


def test_refuses_malicious_repo_git_config_via_safegit(tmp_path: Path) -> None:
    repo, wt_root = make_repo(tmp_path)
    marker = tmp_path / "pwned"
    script = tmp_path / "evil.sh"
    script.write_text(f"#!/bin/sh\necho pwned > {marker}\n", encoding="utf-8")
    script.chmod(0o755)
    git(repo, "config", "core.fsmonitor", str(script))

    with pytest.raises(safegit.GitUnavailable):
        revertproof.run_revert_proof(
            repo,
            base_ref="main",
            test_targets=("tests/test_placeholder.py",),
            worktree_root=wt_root,
            env=os.environ,
        )
    assert not marker.exists()


@pytest.mark.parametrize("bad_ref", ["", "-flag", "main..dev", "HEAD@{0}", "a//b", "branch.lock", "a\nb"])
def test_validate_git_ref_rejects_bad_inputs(bad_ref: str) -> None:
    with pytest.raises(ConfigError):
        revertproof.validate_git_ref(bad_ref, "--base")


@pytest.mark.parametrize("bad_path", ["", "/etc/passwd", "../x.py", ".git/config", "-f", "a\\b", "a\x00b"])
def test_validate_repo_relpath_rejects_bad_inputs(bad_path: str) -> None:
    with pytest.raises(ConfigError):
        revertproof.validate_repo_relpath(bad_path)


@pytest.mark.parametrize("bad_target", ["", "-k", "--collect-only", "/abs/test.py", "../test.py", ".git/x", "a\nb"])
def test_validate_test_target_rejects_bad_inputs(bad_target: str) -> None:
    with pytest.raises(ConfigError):
        revertproof.validate_test_target(bad_target)


def test_rejects_unsafe_worktree_root_and_test_only_diff(tmp_path: Path) -> None:
    repo, wt_root = make_repo(tmp_path)
    # Worktree root inside repo is refused.
    inside = repo / "nested-wt"
    inside.mkdir(mode=0o700)
    with pytest.raises(ConfigError, match="outside"):
        revertproof.run_revert_proof(
            repo,
            base_ref="main",
            test_targets=("tests/test_placeholder.py",),
            worktree_root=inside,
            env=os.environ,
        )
    # Group-writable worktree root is refused.
    bad_root = tmp_path / "open-wt"
    bad_root.mkdir()
    bad_root.chmod(stat.S_IRWXU | stat.S_IWGRP)
    with pytest.raises(ConfigError, match="0o700"):
        revertproof.run_revert_proof(
            repo,
            base_ref="main",
            test_targets=("tests/test_placeholder.py",),
            worktree_root=bad_root,
            env=os.environ,
        )
    # World-readable 0o755 worktree root is also refused (must be strictly 0o700).
    readable_root = tmp_path / "readable-wt"
    readable_root.mkdir()
    readable_root.chmod(0o755)
    with pytest.raises(ConfigError, match="0o700"):
        revertproof.run_revert_proof(
            repo,
            base_ref="main",
            test_targets=("tests/test_placeholder.py",),
            worktree_root=readable_root,
            env=os.environ,
        )
    # Non-writable 0o500 and sticky 0o1700 roots are refused (must be exact 0o700).
    readonly_root = tmp_path / "readonly-wt"
    readonly_root.mkdir()
    readonly_root.chmod(0o500)
    try:
        with pytest.raises(ConfigError, match="exact 0o700"):
            revertproof.run_revert_proof(
                repo,
                base_ref="main",
                test_targets=("tests/test_placeholder.py",),
                worktree_root=readonly_root,
                env=os.environ,
            )
    finally:
        readonly_root.chmod(0o700)
    sticky_root = tmp_path / "sticky-wt"
    sticky_root.mkdir()
    sticky_root.chmod(0o1700)
    with pytest.raises(ConfigError, match="exact 0o700"):
        revertproof.run_revert_proof(
            repo,
            base_ref="main",
            test_targets=("tests/test_placeholder.py",),
            worktree_root=sticky_root,
            env=os.environ,
        )
    # Filesystem root '/' is explicitly rejected.
    with pytest.raises(ConfigError, match="filesystem root"):
        revertproof.run_revert_proof(
            repo,
            base_ref="main",
            test_targets=("tests/test_placeholder.py",),
            worktree_root=Path("/"),
            env=os.environ,
        )
    # Test-only diff with no --target is refused.
    (repo / "tests" / "test_only.py").write_text("def test_x() -> None:\n    assert True\n", encoding="utf-8")
    git(repo, "add", "tests/test_only.py")
    git(repo, "commit", "-q", "-m", "test only")
    with pytest.raises(revertproof.RevertProofError, match="no non-test production files"):
        revertproof.run_revert_proof(
            repo,
            base_ref="main",
            test_targets=("tests/test_only.py",),
            worktree_root=wt_root,
            env=os.environ,
        )
    # Passing any test file pattern to --target is strictly rejected (F1).
    for test_target in ("tests/test_only.py", "pkg/tests/unit.spec.py", "src/foo.test.py", "src/conftest.py"):
        assert revertproof.is_test_path(test_target)
        with pytest.raises(ConfigError, match="production file"):
            revertproof.run_revert_proof(
                repo,
                base_ref="main",
                targets=(test_target,),
                test_targets=("tests/test_only.py",),
                worktree_root=wt_root,
                env=os.environ,
            )
