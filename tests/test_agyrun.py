# SPDX-License-Identifier: Apache-2.0
"""safo-agy-run against a fake agy (#1073): classes, providers, refusals, environment, timeout, ledger."""

from __future__ import annotations

import json
import os
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest

from codexrundata import OUTPUT_CANARY, PROMPT_CANARY, World, make_world
from safo import agyrun

REPO = Path(__file__).resolve().parent.parent
BRIEF = "issue: ChiefGyk3D/scrum-around-and-find-out#1073\nlocal-llm: n/a - unit test, no public prose\n"

FAKE = """#!{python}
import json, os, sys, time

base = {base!r}
mode = open(base + "/mode").read().strip()
record = {{"argv": sys.argv[1:], "env": dict(os.environ), "cwd": os.getcwd(), "listing": sorted(os.listdir("."))}}
with open(base + "/calls.jsonl", "a") as handle:
    handle.write(json.dumps(record) + "\\n")
if mode == "ok":
    print("{output} done")
elif mode == "empty":
    pass
elif mode == "no-start":
    print("The worker failed to start.")
elif mode == "sleep":
    time.sleep(60)
elif mode == "fail":
    sys.exit(3)
"""


@pytest.fixture
def world(tmp_path: Path) -> World:
    w = make_world(tmp_path)
    state = tmp_path / "agystate"
    state.mkdir()
    (state / "mode").write_text("ok")
    fake = tmp_path / "fakebin" / "agy"
    fake.write_text(FAKE.format(python=os.path.abspath(sys.executable), base=str(state), output=OUTPUT_CANARY))
    fake.chmod(0o755)
    config = w.home / ".config" / "safo" / "agy-run.json"
    config.write_text(json.dumps({"agy": str(fake)}))
    config.chmod(0o600)
    w.write_prompt(f"{BRIEF}Do the thing. {PROMPT_CANARY}\n")
    w.env = {"PATH": "/usr/bin:/bin", "GH_TOKEN": "ghp_leak", "GEMINI_API_KEY": "key-leak", "SAFO_ROLE": "lead"}
    return w


def mode(w: World, name: str) -> None:
    (w.bin.parent / "agystate" / "mode").write_text(name)


def calls(w: World) -> list[dict[str, Any]]:
    path = w.bin.parent / "agystate" / "calls.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def ledger(w: World) -> list[dict[str, Any]]:
    path = w.home / ".local" / "state" / "safo" / "agy-runs.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def go(w: World, cls: str, *extra: str, prompt: Path | None = None, worktree: bool | None = None) -> int:
    needs = agyrun.SPECS[cls].needs_worktree if worktree is None else worktree
    argv = ["--class", cls, "--prompt-file", str(prompt or w.prompt)]
    if needs:
        argv += ["--worktree", str(w.worktree)]
    return agyrun.main([*argv, *extra], env=w.env, home=str(w.home))


EXPECTED = {
    "implementer-sonnet": ("claude-sonnet-5-5-medium", "anthropic", "accept-edits", "worker"),
    "review-sonnet": ("claude-sonnet-5-5-medium", "anthropic", "plan", "reviewer"),
    "implementer-gemini": ("gemini-4-neon-high", "google", "accept-edits", "worker"),
    "review-gemini": ("gemini-4-neon-high", "google", "plan", "reviewer"),
    "fast-gemini": ("gemini-4-hydrogen-medium", "google", "accept-edits", "worker"),
    "research": ("gemini-4-carbon-medium", "google", "plan", "worker"),
}


@pytest.mark.parametrize("cls", sorted(EXPECTED))
def test_each_class_runs_with_its_provider_and_flags(
    world: World, cls: str, capsys: pytest.CaptureFixture[str]
) -> None:
    model, provider, agy_mode, role = EXPECTED[cls]
    assert go(world, cls, "--parent-run-id", "a" * 32, "--task-id", "t-1", "--attempt", "2") == 0
    (call,) = calls(world)
    argv = call["argv"]
    assert argv[:6] == ["--model", model, "--mode", agy_mode, "--sandbox", "--output-format"]
    assert argv[6] == "text"
    assert argv[7] == "--print-timeout"
    assert argv[8] == f"{agyrun.DEFAULT_TIMEOUT}s"
    assert argv[9] == "-p"
    assert PROMPT_CANARY in argv[10]
    assert "--dangerously-skip-permissions" not in argv
    env = call["env"]
    assert env["SAFO_PROVIDER"] == provider
    assert env["SAFO_ROLE"] == role
    assert env["SAFO_MODEL"] == model
    assert env["SAFO_ENVELOPE_VERSION"] == "1"
    assert len(env["SAFO_RUN_ID"]) == 32
    assert (env["SAFO_PARENT_RUN_ID"], env["SAFO_TASK_ID"], env["SAFO_ATTEMPT"]) == ("a" * 32, "t-1", "2")
    out = capsys.readouterr().out
    assert f"class={cls}" in out
    if cls == "research":
        assert call["cwd"] != str(world.worktree)
        assert call["listing"] == []
    else:
        assert call["cwd"] == str(world.worktree.resolve())


def test_sonnet_and_gemini_providers_are_never_conflated() -> None:
    for cls, spec in agyrun.SPECS.items():
        assert spec.provider == ("anthropic" if "sonnet" in cls else "google")


def test_environment_is_scrubbed_and_envelope_overwritten(world: World) -> None:
    assert go(world, "review-gemini") == 0
    env = calls(world)[0]["env"]
    assert env["SAFO_ROLE"] == "reviewer"
    assert "GH_TOKEN" not in env
    assert "GEMINI_API_KEY" not in env
    assert env["HOME"] == str(world.home)
    assert env["PATH"].startswith(str(world.bin.parent / "fakebin"))
    assert not [k for k in env if k.endswith("_API_KEY") or k.startswith("GH_")]


@pytest.mark.parametrize("flag", ["--model", "--mode", "--dangerously-skip-permissions", "--sandbox", "--bogus"])
def test_unknown_and_forbidden_flags_are_refused(world: World, flag: str) -> None:
    extra = [flag] if flag.startswith("--dang") or flag == "--bogus" else [flag, "x"]
    assert go(world, "review-gemini", *extra) == 2
    assert calls(world) == []


def test_missing_issue_line_is_refused(world: World) -> None:
    p = world.write_prompt("local-llm: n/a - test\nbody\n", "noissue.txt")
    assert go(world, "review-gemini", prompt=p) == 2
    assert calls(world) == []


@pytest.mark.parametrize("marker", ["", "local-llm: maybe\n", "local-llm: n/a\n"])
def test_missing_local_llm_marker_is_refused(world: World, marker: str) -> None:
    p = world.write_prompt("issue: ChiefGyk3D/scrum-around-and-find-out#1073\n" + marker, "nollm.txt")
    assert go(world, "review-gemini", prompt=p) == 2
    assert calls(world) == []


@pytest.mark.parametrize("marker", ["local-llm: safo local run", "local-llm: llm-local did the draft"])
def test_local_llm_markers_are_accepted(world: World, marker: str) -> None:
    p = world.write_prompt(f"issue: ChiefGyk3D/scrum-around-and-find-out#1073\n{marker}\n", "llm.txt")
    assert go(world, "review-gemini", prompt=p) == 0


def test_prompt_outside_allowed_folder_is_refused(world: World, tmp_path: Path) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text(BRIEF)
    outside.chmod(0o600)
    assert go(world, "review-gemini", prompt=outside) == 2
    assert calls(world) == []


def test_prompt_in_antigravity_brain_folder_is_allowed(world: World) -> None:
    brain = world.home / ".gemini" / "antigravity-cli" / "brain" / "conv"
    brain.mkdir(parents=True)
    p = brain / "p.md"
    p.write_text(BRIEF)
    p.chmod(0o600)
    assert go(world, "review-gemini", prompt=p) == 0


def test_symlink_prompt_is_refused(world: World) -> None:
    link = world.dev / "prompts" / "link.txt"
    link.symlink_to(world.prompt)
    assert go(world, "review-gemini", prompt=link) == 2
    assert calls(world) == []


def test_group_writable_prompt_is_refused(world: World) -> None:
    world.prompt.chmod(0o664)
    assert go(world, "review-gemini") == 2


def test_invalid_utf8_and_oversize_prompts_are_refused(world: World) -> None:
    bad = world.dev / "prompts" / "bad.txt"
    bad.write_bytes(BRIEF.encode() + b"\xff\xfe")
    bad.chmod(0o600)
    assert go(world, "review-gemini", prompt=bad) == 2
    big = world.dev / "prompts" / "big.txt"
    big.write_text(BRIEF + "x" * (agyrun.MAX_ARG_BYTES + 10))
    big.chmod(0o600)
    assert go(world, "review-gemini", prompt=big) == 2
    assert calls(world) == []


def test_secret_shape_is_refused(world: World) -> None:
    p = world.write_prompt(BRIEF + "token ghp_" + "a" * 36 + "\n", "secret.txt")
    assert go(world, "review-gemini", prompt=p) == 2
    assert calls(world) == []


def test_deny_list_hit_is_refused_without_naming_the_entry(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    deny = world.home / ".config" / "safo" / "agy-deny.txt"
    deny.write_text("# c\nsecret-host-name\n")
    deny.chmod(0o600)
    p = world.write_prompt(BRIEF + "see Secret-Host-Name here\n", "deny.txt")
    assert go(world, "review-gemini", prompt=p) == 2
    err = capsys.readouterr().err
    assert "entry 1" in err
    assert "secret-host-name" not in err.lower()
    assert calls(world) == []


@pytest.mark.parametrize("cls", ["implementer-sonnet", "implementer-gemini", "fast-gemini"])
def test_dirty_worktree_is_refused_on_clean_tree_classes(world: World, cls: str) -> None:
    (world.worktree / "dirty.txt").write_text("x")
    assert go(world, cls) == 2
    assert calls(world) == []
    assert go(world, cls, "--allow-dirty", "dirty.txt") == 0


@pytest.mark.parametrize("cls", ["review-sonnet", "review-gemini"])
def test_dirty_worktree_is_allowed_on_review_classes(world: World, cls: str) -> None:
    (world.worktree / "dirty.txt").write_text("x")
    assert go(world, cls) == 0
    assert go(world, cls, "--allow-dirty", "dirty.txt") == 2  # not an implementer class


def test_research_refuses_worktree_and_worktree_classes_need_one(world: World) -> None:
    assert go(world, "research", worktree=True) == 2
    assert go(world, "review-gemini", worktree=False) == 2
    assert calls(world) == []


def test_bad_envelope_values_are_refused(world: World) -> None:
    for extra in (["--parent-run-id", "xyz"], ["--task-id", "Bad Slug"], ["--attempt", "0"], ["--timeout", "99999"]):
        assert go(world, "review-gemini", *extra) == 2
    assert calls(world) == []


def test_unconfigured_or_unsafe_agy_is_refused(world: World) -> None:
    config = world.home / ".config" / "safo" / "agy-run.json"
    config.write_text(json.dumps({"agy": "agy"}))
    assert go(world, "review-gemini") == 2
    config.write_text('{"agy": "/x", "agy": "/y"}')
    assert go(world, "review-gemini") == 2
    config.unlink()
    assert go(world, "review-gemini") == 2
    assert calls(world) == []


def test_agy_is_never_found_on_the_callers_path(world: World) -> None:
    (world.home / ".config" / "safo" / "agy-run.json").unlink()
    world.env["PATH"] = f"{world.bin.parent / 'fakebin'}:/usr/bin:/bin"
    assert go(world, "review-gemini") == 2
    assert calls(world) == []


def test_timeout_kills_the_group_with_124(world: World) -> None:
    mode(world, "sleep")
    assert go(world, "review-gemini", "--timeout", "1") == 124
    rows = ledger(world)
    assert [r["status"] for r in rows] == ["started", "finished"]
    assert rows[1]["exit"] == 124
    assert rows[1]["agy_exit"] is None


def test_empty_and_did_not_start_results_are_exit_60(world: World) -> None:
    for name in ("empty", "no-start"):
        mode(world, name)
        assert go(world, "review-gemini") == 60


def test_agy_failure_is_exit_30(world: World) -> None:
    mode(world, "fail")
    assert go(world, "review-gemini") == 30
    assert ledger(world)[-1]["agy_exit"] == 3


def test_ledger_rows_hold_no_prompt_or_output_text(world: World) -> None:
    assert go(world, "review-sonnet") == 0
    path = world.home / ".local" / "state" / "safo" / "agy-runs.jsonl"
    raw = path.read_text()
    assert PROMPT_CANARY not in raw
    assert OUTPUT_CANARY not in raw
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    started, finished = ledger(world)
    assert started["run"] == finished["run"]
    assert (started["status"], finished["status"]) == ("started", "finished")
    for row in (started, finished):
        assert row["client"] == "antigravity-cli"
        assert row["provider"] == "anthropic"
        assert row["role"] == "reviewer"
        assert row["mode"] == "plan"
        assert row["model"] == "claude-sonnet-5-5-medium"
        assert len(row["prompt_sha256"]) == 64
    assert finished["exit"] == 0
    assert finished["agy_exit"] == 0
    result = world.home / ".local" / "state" / "safo" / "agy-runs" / f"{finished['run']}.txt"
    assert OUTPUT_CANARY in result.read_text()
    assert oct(result.stat().st_mode & 0o777) == "0o600"


def test_cyber_tier_env_override_is_refused(world: World) -> None:
    world.env["SAFO_TIER"] = "daybreak_blue"
    assert go(world, "review-gemini") == 2
    assert calls(world) == []


def test_spec_table_never_names_opus_fable_or_cyber() -> None:
    bad = {"x": agyrun.ClassSpec("claude-opus-5", "anthropic", "plan", "worker", True, False)}
    with pytest.raises(RuntimeError):
        agyrun._check_table(bad)
    bad = {"x": agyrun.ClassSpec("gpt-6-sol", "google", "plan", "worker", True, False)}
    with pytest.raises(RuntimeError):
        agyrun._check_table(bad)


def test_pyproject_registers_the_entry_point() -> None:
    scripts = tomllib.loads((REPO / "pyproject.toml").read_text())["project"]["scripts"]
    assert scripts["safo-agy-run"] == "safo.agyrun:run"
