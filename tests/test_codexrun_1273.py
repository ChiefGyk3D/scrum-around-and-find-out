# SPDX-License-Identifier: Apache-2.0
"""#1273: safo-codex-run auto-prepends Reviewed-Commit header to security .out reports."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from codexrundata import World, make_world
from gitrepo import IDENTITY, git
from safo import codexrun, codexrun_header, review_gate

VALID_SHA = "a" * 40
OTHER_SHA = "b" * 40
CLEAN_BODY = (
    "FRAMEWORKS_COVERED: CIA\n"
    "| id | severity | disposition |\n"
    "| --- | --- | --- |\n"
    "None\n"
    "COVERED: F1 S1 O1 L1 P1 B1 E1 K1 T1 D1 G1 X1\n"
    "NOT COVERED: none\n"
    "Stop rule: S1\n"
)


@pytest.fixture(autouse=True)
def _no_dispatch_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(codexrun, "require_dispatch_ok", lambda prompt, cls, home: None)


@pytest.fixture
def world(tmp_path: Path) -> World:
    return make_world(tmp_path)


def _install_custom_codex(world: World, body: str, exit_code: int = 0) -> None:
    """Replace the fake codex binary so it writes `body` to `-o` and exits with `exit_code`."""
    script = (
        f"#!{os.path.abspath(sys.executable)}\n"
        "import sys\n"
        "argv = sys.argv[1:]\n"
        'out = argv[argv.index("-o") + 1]\n'
        f"open(out, 'wb').write({body.encode('utf-8')!r})\n"
        f"sys.exit({exit_code})\n"
    )
    fake = world.bin / "codex"
    fake.write_text(script)
    fake.chmod(0o755)


def _run(world: World, cls: str, *extra: str, prompt: Path | None = None) -> int:
    argv = ["--class", cls, "--prompt-file", str(prompt or world.prompt)]
    if cls in ("implementer", "review"):
        argv += ["--worktree", str(world.worktree)]
    return codexrun.main([*argv, *extra], env=world.env, home=str(world.home))


def _prompt_for_commit(world: World, sha: str, name: str = "commit-prompt.txt") -> Path:
    return world.write_prompt(f"Review commit {sha}.\n", name=name)


def _latest_out(world: World) -> Path:
    results = sorted((world.home / ".local" / "state" / "safo" / "codex-runs").glob("*.out"))
    assert results
    return results[-1]


# -- Direct unit tests for codexrun_header.prepend_reviewed_commit ----------------------------------------------------


def test_prepend_adds_header_and_enforces_private_mode(tmp_path: Path) -> None:
    report = tmp_path / "run.out"
    report.write_text(CLEAN_BODY)
    report.chmod(0o644)

    changed = codexrun_header.prepend_reviewed_commit(str(report), VALID_SHA)
    assert changed is True
    assert report.read_text() == f"Reviewed-Commit: {VALID_SHA}\n{CLEAN_BODY}"
    assert stat.S_IMODE(report.stat().st_mode) == (stat.S_IRUSR | stat.S_IWUSR)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["run.out"]


@pytest.mark.parametrize(
    "existing_header",
    [
        f"Reviewed-Commit: {VALID_SHA}\n",
        f"Commit: {VALID_SHA}\n",
        f"**Reviewed-Commit:** `{VALID_SHA}`\n",
        f"**Reviewed-Commit**: **{VALID_SHA}**\n",
    ],
)
def test_prepend_is_idempotent_when_same_commit_already_bound(tmp_path: Path, existing_header: str) -> None:
    original = existing_header + CLEAN_BODY
    report = tmp_path / "run.out"
    report.write_text(original)
    report.chmod(0o600)

    changed = codexrun_header.prepend_reviewed_commit(str(report), VALID_SHA)
    assert changed is False
    assert report.read_text() == original


@pytest.mark.parametrize(
    "bad_header",
    [
        f"Reviewed-Commit: {OTHER_SHA}\n",
        f"Commit: {OTHER_SHA}\n",
        f"Reviewed-Tree: {VALID_SHA}\n",
        "Reviewed-Commit: not-a-sha\n",
        f"Reviewed-Commit: {VALID_SHA.upper()}\n",
        f"Reviewed-Commit: {VALID_SHA}\nReviewed-Commit: {VALID_SHA}\n",
    ],
)
def test_prepend_refuses_conflicting_or_malformed_binding(tmp_path: Path, bad_header: str) -> None:
    original = bad_header + CLEAN_BODY
    report = tmp_path / "run.out"
    report.write_text(original)
    report.chmod(0o600)

    with pytest.raises(codexrun_header.ReviewedCommitConflictError):
        codexrun_header.prepend_reviewed_commit(str(report), VALID_SHA)
    assert report.read_text() == original


def test_prepend_refuses_invalid_utf8(tmp_path: Path) -> None:
    report = tmp_path / "run.out"
    raw = b"\xff\xfeinvalid"
    report.write_bytes(raw)
    report.chmod(0o600)

    with pytest.raises(codexrun_header.ReviewedCommitConflictError, match="UTF-8"):
        codexrun_header.prepend_reviewed_commit(str(report), VALID_SHA)
    assert report.read_bytes() == raw


@pytest.mark.parametrize("bad_sha", ["A" * 40, "a" * 39, "a" * 41, "g" * 40, "", f"{VALID_SHA}\n"])
def test_prepend_validates_commit_sha_strictly(tmp_path: Path, bad_sha: str) -> None:
    report = tmp_path / "run.out"
    report.write_text(CLEAN_BODY)
    report.chmod(0o600)

    with pytest.raises(ValueError, match="40 lowercase"):
        codexrun_header.prepend_reviewed_commit(str(report), bad_sha)
    assert report.read_text() == CLEAN_BODY


def test_prepend_refuses_symlink(tmp_path: Path) -> None:
    target = tmp_path / "target.out"
    target.write_text(CLEAN_BODY)
    link = tmp_path / "link.out"
    link.symlink_to(target)

    with pytest.raises(OSError):
        codexrun_header.prepend_reviewed_commit(str(link), VALID_SHA)
    assert target.read_text() == CLEAN_BODY


def test_prepend_refuses_fifo(tmp_path: Path) -> None:
    fifo = tmp_path / "pipe.out"
    os.mkfifo(fifo, stat.S_IRUSR | stat.S_IWUSR)

    with pytest.raises(OSError):
        codexrun_header.prepend_reviewed_commit(str(fifo), VALID_SHA)


def test_prepend_refuses_hardlink(tmp_path: Path) -> None:
    report = tmp_path / "run.out"
    report.write_text(CLEAN_BODY)
    report.chmod(0o600)
    (tmp_path / "alias.out").hardlink_to(report)

    with pytest.raises(OSError, match="unsafe result file"):
        codexrun_header.prepend_reviewed_commit(str(report), VALID_SHA)
    assert report.read_text() == CLEAN_BODY


def test_prepend_refuses_group_or_world_writable(tmp_path: Path) -> None:
    report = tmp_path / "run.out"
    report.write_text(CLEAN_BODY)
    report.chmod(0o660)

    with pytest.raises(OSError, match="unsafe result file"):
        codexrun_header.prepend_reviewed_commit(str(report), VALID_SHA)
    assert report.read_text() == CLEAN_BODY


def test_prepend_cleans_temp_file_on_short_write(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    report = tmp_path / "run.out"
    report.write_text(CLEAN_BODY)
    report.chmod(0o600)
    real_write = os.write
    calls = 0

    def short_write(fd: int, data: bytes) -> int:
        nonlocal calls
        calls += 1
        return real_write(fd, data[:5]) if calls == 1 else 0

    monkeypatch.setattr(os, "write", short_write)
    with pytest.raises(OSError, match="short write"):
        codexrun_header.prepend_reviewed_commit(str(report), VALID_SHA)
    assert report.read_text() == CLEAN_BODY
    assert sorted(p.name for p in tmp_path.iterdir()) == ["run.out"]


def test_prepend_fails_when_path_replaced_after_publish(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    report = tmp_path / "run.out"
    report.write_text(CLEAN_BODY)
    report.chmod(0o600)
    real_replace = os.replace

    def replace_then_swap(src: Any, dst: Any) -> None:
        real_replace(src, dst)
        other = tmp_path / "swapped"
        other.write_bytes(b"replaced")
        real_replace(other, dst)

    monkeypatch.setattr(os, "replace", replace_then_swap)
    with pytest.raises(OSError, match="replaced"):
        codexrun_header.prepend_reviewed_commit(str(report), VALID_SHA)


# -- Direct unit tests for verify_review_input_targets_commit ---------------------------------------------------------


def test_verify_input_accepts_prompt_containing_target_sha() -> None:
    codexrun_header.verify_review_input_targets_commit(f"Review diff for {VALID_SHA}\n".encode(), VALID_SHA)


def test_verify_input_refuses_prompt_without_target_sha() -> None:
    with pytest.raises(codexrun_header.ReviewedCommitConflictError, match="does not reference"):
        codexrun_header.verify_review_input_targets_commit(b"Review the change.\n", VALID_SHA)


def test_verify_input_refuses_substring_of_longer_hex_token() -> None:
    with pytest.raises(codexrun_header.ReviewedCommitConflictError, match="does not reference"):
        codexrun_header.verify_review_input_targets_commit(f"sha256={VALID_SHA}ff\n".encode(), VALID_SHA)


def test_verify_input_refuses_conflicting_reviewed_commit_header_in_prompt() -> None:
    raw = f"Reviewed-Commit: {OTHER_SHA}\nAlso mentions {VALID_SHA}\n".encode()
    with pytest.raises(codexrun_header.ReviewedCommitConflictError, match="conflicting Reviewed-Commit SHA"):
        codexrun_header.verify_review_input_targets_commit(raw, VALID_SHA)


# -- End-to-end tests with codexrun.main and review_gate.record_receipt -----------------------------------------------


def test_security_run_refuses_prompt_missing_reviewed_commit_sha(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    _install_custom_codex(world, CLEAN_BODY, exit_code=0)

    assert _run(world, "security", "--reviewed-commit", VALID_SHA) == codexrun.EXIT_REFUSED
    assert world.ledger_all() == []
    assert "does not reference" in capsys.readouterr().err


def test_security_run_refuses_prompt_with_conflicting_reviewed_commit_header(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    bad_prompt = world.write_prompt(f"Reviewed-Commit: {OTHER_SHA}\nTarget {VALID_SHA}\n", name="conflict.txt")
    _install_custom_codex(world, CLEAN_BODY, exit_code=0)

    assert _run(world, "security", "--reviewed-commit", VALID_SHA, prompt=bad_prompt) == codexrun.EXIT_REFUSED
    assert world.ledger_all() == []
    assert "conflicting Reviewed-Commit SHA" in capsys.readouterr().err


def test_security_run_prepends_header_and_review_gate_accepts(world: World, tmp_path: Path) -> None:
    repo = world.dev / "gate-repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    (repo / "app.py").write_text("x = 1\n")
    git(repo, "add", "app.py")
    git(repo, "commit", "-q", "-m", "init")
    wt = world.dev / "agents" / "gate-wt"
    subprocess.run(  # noqa: S603 - fixed git command in test fixture
        ["git", *IDENTITY, "-C", str(repo), "worktree", "add", "-q", "-b", "feat/test", str(wt)],  # noqa: S607
        check=True,
        capture_output=True,
        stdin=subprocess.DEVNULL,
    )
    (wt / "app.py").write_text("x = 2\n")
    git(wt, "add", "app.py")
    git(wt, "commit", "-q", "-m", "change")
    head_sha = git(wt, "rev-parse", "HEAD").strip()
    diff_text = git(wt, "diff", "main...HEAD")
    prompt = world.write_prompt(f"Review commit {head_sha}.\n\n{diff_text}\n", name="gate-prompt.txt")

    _install_custom_codex(world, CLEAN_BODY, exit_code=0)
    assert _run(world, "security", "--reviewed-commit", head_sha, prompt=prompt) == 0

    finished = world.ledger()[-1]
    assert finished["exit"] == 0
    assert finished["reviewed_commit"] == head_sha
    out_path = Path(finished["out"])
    assert out_path.read_text().startswith(f"Reviewed-Commit: {head_sha}\n")
    assert stat.S_IMODE(out_path.stat().st_mode) == (stat.S_IRUSR | stat.S_IWUSR)

    ledger_path = world.home / ".local" / "state" / "safo" / "codex-runs.jsonl"
    receipts_dir = tmp_path / "receipts"
    receipt = review_gate.record_receipt(
        wt,
        out_path,
        receipts_dir=receipts_dir,
        base_ref="main",
        ledger_path=ledger_path,
    )
    assert receipt["head_sha"] == head_sha
    assert receipt["stop_rule"] == "S1"
    assert receipt["ledger_out"] == str(out_path)


def test_security_run_idempotent_when_model_already_emitted_header(world: World) -> None:
    expected = f"Reviewed-Commit: {VALID_SHA}\n{CLEAN_BODY}"
    _install_custom_codex(world, expected, exit_code=0)
    prompt = _prompt_for_commit(world, VALID_SHA)

    assert _run(world, "security", "--reviewed-commit", VALID_SHA, prompt=prompt) == 0
    out_path = Path(world.ledger()[-1]["out"])
    assert out_path.read_text() == expected
    assert out_path.read_text().count("Reviewed-Commit:") == 1


def test_security_run_fails_closed_on_conflicting_commit_in_report(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    conflicting = f"Reviewed-Commit: {OTHER_SHA}\n{CLEAN_BODY}"
    _install_custom_codex(world, conflicting, exit_code=0)
    prompt = _prompt_for_commit(world, VALID_SHA)

    assert _run(world, "security", "--reviewed-commit", VALID_SHA, prompt=prompt) == codexrun.EXIT_INCOMPLETE
    finished = world.ledger()[-1]
    assert finished["exit"] == codexrun.EXIT_INCOMPLETE
    assert "out" not in finished
    assert _latest_out(world).read_text() == conflicting
    assert "conflicting Reviewed-Commit SHA" in capsys.readouterr().err


def test_security_run_does_not_prepend_on_nonzero_exit(world: World) -> None:
    _install_custom_codex(world, CLEAN_BODY, exit_code=3)
    prompt = _prompt_for_commit(world, VALID_SHA)

    assert _run(world, "security", "--reviewed-commit", VALID_SHA, prompt=prompt) == codexrun.EXIT_CODEX_FAILED
    assert _latest_out(world).read_text() == CLEAN_BODY


def test_security_run_does_not_prepend_when_flag_omitted(world: World) -> None:
    _install_custom_codex(world, CLEAN_BODY, exit_code=0)

    assert _run(world, "security") == 0
    out_path = Path(world.ledger()[-1]["out"])
    assert out_path.read_text() == CLEAN_BODY


def test_security_run_does_not_prepend_on_incomplete_empty_output(world: World) -> None:
    world.mode("empty")
    prompt = _prompt_for_commit(world, VALID_SHA)

    assert _run(world, "security", "--reviewed-commit", VALID_SHA, prompt=prompt) == codexrun.EXIT_INCOMPLETE
    assert _latest_out(world).read_bytes() == b""


def test_security_run_fails_closed_on_symlinked_result(world: World) -> None:
    target = world.bin / "state" / "target"
    target.write_text(CLEAN_BODY)
    world.mode("result-symlink")
    prompt = _prompt_for_commit(world, VALID_SHA)

    assert _run(world, "security", "--reviewed-commit", VALID_SHA, prompt=prompt) == codexrun.EXIT_INCOMPLETE
    finished = world.ledger()[-1]
    assert finished["exit"] == codexrun.EXIT_INCOMPLETE
    assert "out" not in finished
    assert target.read_text() == CLEAN_BODY
