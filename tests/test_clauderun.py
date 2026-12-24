# SPDX-License-Identifier: Apache-2.0
"""Tests for `safo-claude-run`: classes, brief/pace/worktree/secret guards, env scrubbing, timeouts, ledger (#1102)."""

from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml

from agentsdata import agents_dict
from gitrepo import IDENTITY, git
from safo import clauderun, codexrun, dispatchcheck, pace
from safo.context import LocalContext
from safo.tracking import Resolver

PROMPT_CANARY = "CLAUDE-PROMPT-CANARY-8b4e"
OUTPUT_CANARY = "CLAUDE-OUTPUT-CANARY-29fa"
ROOT = Path(__file__).parent.parent

FAKE_CLAUDE = """#!{python}
import json, os, subprocess, sys, time

state = {state!r}
mode = open(state + "/mode").read().strip()
record = {{
    "argv": sys.argv[1:],
    "env": dict(os.environ),
    "cwd": os.getcwd(),
    "listing": sorted(os.listdir(".")),
    "stdin": sys.stdin.read(),
}}
with open(state + "/calls.jsonl", "a") as handle:
    handle.write(json.dumps(record) + "\\n")

if mode == "ok":
    sys.stdout.write("{output} finished cleanly\\n")
elif mode == "fail":
    sys.stderr.write("claude worker error\\n")
    sys.exit(7)
elif mode == "empty":
    pass
elif mode == "no-start":
    sys.stdout.write("The worker failed to start because of an internal issue.\\n")
elif mode == "long-quotes-no-start":
    sys.stdout.write("analysis line\\n" * 80 + "older log said: failed to start\\n")
elif mode == "stray":
    with open("stray.txt", "w") as handle:
        handle.write("x\\n")
    sys.stdout.write("{output} wrote stray\\n")
elif mode == "chmod-cwd":
    os.chmod(os.getcwd(), 0o000)
    sys.stdout.write("{output} locked cwd\\n")
elif mode == "sleep-group":
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    with open(state + "/child.pid", "w") as handle:
        handle.write(str(child.pid))
    time.sleep(60)
"""


def valid_prompt(extra: str = "") -> str:
    return (
        "issue: ChiefGyk3D/scrum-around-and-find-out#1102\n"
        "local-llm: n/a - unit test fixture for clauderun\n"
        f"Do the requested work. {PROMPT_CANARY}\n"
        f"{extra}"
    )


@dataclass
class World:
    home: Path
    dev: Path
    bin: Path
    state: Path
    prompt: Path
    worktree: Path
    env: dict[str, str]

    def mode(self, name: str) -> None:
        (self.state / "mode").write_text(name, encoding="utf-8")

    def calls(self) -> list[dict[str, Any]]:
        path = self.state / "calls.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def ledger_all(self) -> list[dict[str, Any]]:
        path = self.home / ".local" / "state" / "safo" / "claude-runs.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def ledger_finished(self) -> list[dict[str, Any]]:
        return [row for row in self.ledger_all() if row["event"] == "finished"]

    def configure(self, body: dict[str, Any] | None = None) -> None:
        config = self.home / ".config" / "safo" / "claude-run.json"
        config.parent.mkdir(parents=True, exist_ok=True)
        payload = {"claude": str(self.bin / "claude")} if body is None else body
        config.write_text(json.dumps(payload), encoding="utf-8")
        config.chmod(0o600)

    def write_prompt(self, text: str, name: str = "p.txt", folder: Path | None = None) -> Path:
        base = self.dev / "prompts" if folder is None else folder
        base.mkdir(parents=True, exist_ok=True)
        path = base / name
        path.write_text(text, encoding="utf-8")
        path.chmod(0o600)
        return path

    def write_pace_cache(self, used_percent: float) -> Path:
        now = time.time()
        cache = self.home / ".cache" / "safo" / "claude-usage.json"
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.parent.chmod(0o700)
        payload = {
            "captured_at": now,
            "windows": [
                {
                    "label": "weekly",
                    "used_percent": used_percent,
                    "resets_at": now + 3 * 24 * 3600,
                    "captured_at": now,
                }
            ],
        }
        cache.write_text(json.dumps(payload), encoding="utf-8")
        cache.chmod(0o600)
        return cache


def write_test_agents(path: Path, *, exempt_repos: tuple[str, ...] = ()) -> Path:
    data = agents_dict()
    data["hooks"] = {
        **data.get("hooks", {}),
        "tracking_repos": ["owner/repo", "ChiefGyk3D/scrum-around-and-find-out"],
    }
    if exempt_repos:
        data["hooks"]["tracking_exempt_repos"] = list(exempt_repos)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    path.chmod(0o600)
    lessons = path.parent / "docs" / "lessons.md"
    lessons.parent.mkdir(exist_ok=True)
    lessons.write_bytes((ROOT / "docs" / "lessons.md").read_bytes())
    return path


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> World:
    home = tmp_path / "home"
    dev = home / ".local" / "share" / "t-dev"
    dev.mkdir(parents=True)
    bin_dir = tmp_path / "fakebin"
    bin_dir.mkdir(mode=0o755)
    state_dir = tmp_path / "fakestate"
    state_dir.mkdir(mode=0o700)
    (state_dir / "mode").write_text("ok", encoding="utf-8")
    fake = bin_dir / "claude"
    fake.write_text(
        FAKE_CLAUDE.format(python=os.path.abspath(sys.executable), state=str(state_dir), output=OUTPUT_CANARY),
        encoding="utf-8",
    )
    fake.chmod(0o755)
    repo = dev / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    (repo / "a.txt").write_text("a\n", encoding="utf-8")
    git(repo, "add", "a.txt")
    git(repo, "commit", "-q", "-m", "init")
    worktree = dev / "agents" / "wt"
    worktree.parent.mkdir()
    subprocess.run(  # noqa: S603 - fixed argv in a test helper, no shell
        ["git", *IDENTITY, "-C", str(repo), "worktree", "add", "-q", "-b", "work", str(worktree)],  # noqa: S607
        check=True,
        capture_output=True,
        stdin=subprocess.DEVNULL,
        timeout=30,
        env={
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
        },
    )
    w = World(home, dev, bin_dir, state_dir, dev / "prompts" / "p.txt", worktree, {"PATH": f"{bin_dir}:/usr/bin:/bin"})
    w.configure()
    # Pool-guard disables claude-code by default (#1178); isolate runner tests from pool policy.
    pool_cfg = home / ".config" / "safo" / "pool-guard.json"
    pool_cfg.write_text('{"mode": "off"}\n', encoding="utf-8")
    pool_cfg.chmod(0o600)
    write_test_agents(home / ".config" / "safo" / "agents.yaml")
    monkeypatch.setattr(dispatchcheck, "make_resolver", lambda ctx: lambda ref: "open")
    w.write_prompt(valid_prompt())
    return w


def go(
    w: World,
    cls: str,
    *extra: str,
    worktree: bool | None = None,
    prompt: Path | None = None,
    env: dict[str, str] | None = None,
    data_class: str | None = "public",
) -> int:
    needs = cls in ("implementer", "transcriber", "review") if worktree is None else worktree
    argv = ["--class", cls, "--prompt-file", str(prompt or w.prompt)]
    if data_class is not None:
        argv += ["--data-class", data_class]
    if needs:
        argv += ["--worktree", str(w.worktree)]
    return clauderun.main([*argv, *extra], env=w.env if env is None else env, home=str(w.home))


def refused(w: World, code: int) -> None:
    assert code == 2
    assert w.calls() == []
    assert w.ledger_all() == []


def test_missing_data_class_fails_closed(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    refused(world, go(world, "research", data_class=None))
    assert "stay local" in capsys.readouterr().err


# -- 1. happy paths for all four classes -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("cls", "model", "perm_mode", "role", "uses_worktree"),
    [
        ("implementer", "claude-sonnet-5-5", "acceptEdits", "worker", True),
        ("transcriber", "claude-haiku-5-5", "acceptEdits", "worker", True),
        ("review", "claude-sonnet-5-5", "plan", "reviewer", True),
        ("research", "claude-sonnet-5-5", "plan", "worker", False),
    ],
)
def test_all_four_classes_run_with_pinned_flags_and_env(
    world: World,
    cls: str,
    model: str,
    perm_mode: str,
    role: str,
    uses_worktree: bool,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert go(world, cls) == 0
    (call,) = world.calls()
    assert call["argv"] == [
        "-p",
        "--model",
        model,
        "--permission-mode",
        perm_mode,
        "--permission-prompts",
        "none",
        "--output-format",
        "text",
        "--no-session-persistence",
        "--",
    ]
    assert call["stdin"] == world.prompt.read_text(encoding="utf-8")
    assert PROMPT_CANARY not in " ".join(call["argv"])
    if uses_worktree:
        assert call["cwd"] == str(world.worktree.resolve())
    else:
        assert os.path.basename(call["cwd"]).startswith("empty-")
        assert call["listing"] == []
    assert call["env"]["SAFO_ENVELOPE_VERSION"] == "1"
    assert call["env"]["SAFO_ROLE"] == role
    assert call["env"]["SAFO_PROVIDER"] == "anthropic"
    assert call["env"]["SAFO_MODEL"] == model
    run_id = call["env"]["SAFO_RUN_ID"]
    assert re.fullmatch(r"[0-9a-f]{32}", run_id)

    result_path = world.home / ".local" / "state" / "safo" / "claude-runs" / f"{run_id}.txt"
    assert result_path.is_file()
    assert stat.S_IMODE(result_path.stat().st_mode) == 0o600
    assert OUTPUT_CANARY in result_path.read_text(encoding="utf-8")

    out = capsys.readouterr().out.strip()
    assert f"run={run_id}" in out
    assert f"class={cls}" in out
    assert f"model={model}" in out
    assert "exit=0" in out
    assert f"result={result_path}" in out


def test_accepts_antigravity_brain_prompt_and_local_step_and_jira_key(world: World) -> None:
    brain_dir = world.home / ".gemini" / "antigravity-cli" / "brain" / "conv-1" / "scratch"
    prompt = world.write_prompt(
        "issue: OPS-42\nlocal-llm: safo local run for drafting.\nCheck docs.\n",
        name="brief.txt",
        folder=brain_dir,
    )
    assert go(world, "research", prompt=prompt) == 0
    assert len(world.calls()) == 1


# -- 2. CLI refusal tests --------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "flag",
    [
        "--model",
        "--permission-mode",
        "--dangerously-skip-permissions",
        "--allow-dangerously-skip-permissions",
        "-m",
        "-p",
        "--output-format",
    ],
)
def test_refuses_disallowed_flags(world: World, flag: str) -> None:
    refused(world, go(world, "review", flag, "bypassPermissions"))
    refused(world, go(world, "review", f"{flag}=bypassPermissions"))


def test_refuses_positional_prompt_and_abbreviated_option_and_unknown_class(world: World) -> None:
    refused(world, go(world, "review", "extra prompt string"))
    refused(
        world, clauderun.main(["--class", "review", "--prompt", str(world.prompt)], env=world.env, home=str(world.home))
    )
    for bad_cls in ("opus", "fable", "security", "lead"):
        refused(
            world,
            clauderun.main(
                ["--class", bad_cls, "--prompt-file", str(world.prompt)], env=world.env, home=str(world.home)
            ),
        )


def test_worktree_and_allow_dirty_class_rules(world: World) -> None:
    refused(world, go(world, "research", "--worktree", str(world.worktree), worktree=False))
    for cls in ("implementer", "transcriber", "review"):
        refused(world, go(world, cls, worktree=False))
    refused(world, go(world, "review", "--allow-dirty", "a.txt"))
    refused(world, go(world, "research", "--allow-dirty", "a.txt"))


@pytest.mark.parametrize("seconds", ["0", "-1", "3601", "abc"])
def test_refuses_out_of_bounds_timeout(world: World, seconds: str) -> None:
    refused(world, go(world, "research", "--timeout", seconds))


def test_envelope_cli_args_validated_and_forwarded(world: World) -> None:
    parent = "a" * 32
    assert go(world, "research", "--parent-run-id", parent, "--task-id", "safo-1102", "--attempt", "3") == 0
    env = world.calls()[0]["env"]
    assert env["SAFO_PARENT_RUN_ID"] == parent
    assert env["SAFO_TASK_ID"] == "safo-1102"
    assert env["SAFO_ATTEMPT"] == "3"

    for bad_flag, bad_val in (
        ("--parent-run-id", "A" * 32),
        ("--parent-run-id", "short"),
        ("--task-id", "Bad Slug"),
        ("--attempt", "0"),
        ("--attempt", "-1"),
        ("--attempt", "two"),
    ):
        before = len(world.calls())
        assert go(world, "research", bad_flag, bad_val) == 2
        assert len(world.calls()) == before


# -- 3. brief discipline & weekly pace -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "local-llm: n/a - no issue line at all\n",
        "issue: not-a-ref\nlocal-llm: n/a - bad ref\n",
        "- issue: ChiefGyk3D/scrum-around-and-find-out#1102\nlocal-llm: n/a - bulleted issue\n",
    ],
)
def test_refuses_missing_or_invalid_issue_line(world: World, text: str) -> None:
    refused(world, go(world, "research", prompt=world.write_prompt(text, "no-issue.txt")))


@pytest.mark.parametrize(
    "text",
    [
        "issue: ChiefGyk3D/scrum-around-and-find-out#1102\nNo local marker here.\n",
        "issue: ChiefGyk3D/scrum-around-and-find-out#1102\nlocal-llm: n/a -\n",
        "issue: ChiefGyk3D/scrum-around-and-find-out#1102\nlocal-llm: n/a -   \nNext line text.\n",
        "issue: ChiefGyk3D/scrum-around-and-find-out#1102\nlocal-llm: n/a - ---\n",
    ],
)
def test_refuses_missing_or_empty_local_llm_line(world: World, text: str) -> None:
    refused(world, go(world, "research", prompt=world.write_prompt(text, "no-local.txt")))


def test_lockdown_pace_refuses_and_normal_pace_records_mode(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    world.write_pace_cache(100.0)
    refused(world, go(world, "research"))
    assert "lockdown" in capsys.readouterr().err.lower()

    world.write_pace_cache(10.0)
    assert go(world, "research") == 0
    rows = world.ledger_all()
    assert len(rows) == 2
    assert all(row["pace_mode"] == "normal" for row in rows)


def test_refuses_cyber_tier_env_override(world: World) -> None:
    env = {**world.env, "SAFO_MODEL": "daybreak_blue"}
    refused(world, go(world, "research", env=env))


# -- 4. prompt confinement, file safety, secret scan, deny list ------------------------------------------------------


def test_refuses_prompt_outside_allowed_folders(world: World, tmp_path: Path) -> None:
    for outside in (
        tmp_path / "elsewhere.txt",
        world.home / "notes.txt",
        world.home / ".gemini" / "antigravity-cli" / "other.txt",
    ):
        outside.parent.mkdir(parents=True, exist_ok=True)
        outside.write_text(valid_prompt(), encoding="utf-8")
        outside.chmod(0o600)
        refused(world, go(world, "research", prompt=outside))


def test_refuses_symlink_fifo_hardlink_writable_empty_oversize_nonutf8_nul_prompts(world: World) -> None:
    link = world.dev / "prompts" / "link.txt"
    link.symlink_to(world.prompt)
    refused(world, go(world, "research", prompt=link))

    fifo = world.dev / "prompts" / "fifo"
    os.mkfifo(fifo, 0o600)
    refused(world, go(world, "research", prompt=fifo))

    hardlink = world.dev / "prompts" / "hard.txt"
    os.link(world.prompt, hardlink)
    refused(world, go(world, "research", prompt=world.prompt))
    hardlink.unlink()

    writable = world.write_prompt(valid_prompt(), "writable.txt")
    writable.chmod(0o666)
    refused(world, go(world, "research", prompt=writable))

    refused(world, go(world, "research", prompt=world.write_prompt("", "empty.txt")))
    refused(
        world,
        go(world, "research", prompt=world.write_prompt(valid_prompt("x" * clauderun.MAX_PROMPT_BYTES), "big.txt")),
    )

    bad_utf8 = world.dev / "prompts" / "badutf8.txt"
    bad_utf8.write_bytes(b"issue: a/b#1\nlocal-llm: n/a - test\n\xff\xfe")
    bad_utf8.chmod(0o600)
    refused(world, go(world, "research", prompt=bad_utf8))

    nul_prompt = world.dev / "prompts" / "nul.txt"
    nul_prompt.write_bytes(valid_prompt().encode("utf-8") + b"\x00")
    nul_prompt.chmod(0o600)
    refused(world, go(world, "research", prompt=nul_prompt))


def test_refuses_secret_and_private_deny_list_entry(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    secret = "ghp_" + "a1B2" * 9
    refused(world, go(world, "research", prompt=world.write_prompt(valid_prompt(f"tok={secret}\n"), "secret.txt")))

    deny = world.home / ".config" / "safo" / "claude-deny.txt"
    deny.parent.mkdir(parents=True, exist_ok=True)
    deny.write_text("# comment\nVerySecretHost\n", encoding="utf-8")
    deny.chmod(0o600)
    refused(world, go(world, "research", prompt=world.write_prompt(valid_prompt("reach verysecrethost\n"), "deny.txt")))
    err = capsys.readouterr().err
    assert "entry 1" in err and "verysecrethost" not in err.lower()

    deny.chmod(0o666)
    refused(world, go(world, "research"))


# -- 5. worktree and gitconfig checks --------------------------------------------------------------------------------


def test_dirty_worktree_refused_on_implementer_and_transcriber_but_allowed_on_review(world: World) -> None:
    (world.worktree / "a.txt").write_text("changed\n", encoding="utf-8")
    refused(world, go(world, "implementer"))
    refused(world, go(world, "transcriber"))
    assert go(world, "review") == 0
    assert go(world, "implementer", "--allow-dirty", "a.txt") == 0
    assert go(world, "transcriber", "--allow-dirty", "a.txt") == 0


def test_refuses_non_worktree_and_hostile_gitconfig(world: World, tmp_path: Path) -> None:
    plain = world.dev / "plain"
    plain.mkdir()
    for folder in (plain, world.dev / "repo", world.worktree / "sub"):
        folder.mkdir(exist_ok=True)
        refused(
            world,
            clauderun.main(
                [
                    "--class",
                    "review",
                    "--data-class",
                    "public",
                    "--prompt-file",
                    str(world.prompt),
                    "--worktree",
                    str(folder),
                ],
                env=world.env,
                home=str(world.home),
            ),
        )

    marker = tmp_path / "hostile-ran"
    script = tmp_path / "hostile.sh"
    script.write_text(f"#!/bin/sh\necho ran > {marker}\n", encoding="utf-8")
    script.chmod(0o755)
    git(world.dev / "repo", "config", "--local", "core.fsmonitor", str(script))
    refused(world, go(world, "review"))
    assert not marker.exists()


def test_review_accepts_clean_standalone_clone_in_agent_folder_while_implementer_refuses(world: World) -> None:
    clone = world.dev / "agents" / "ext-review" / "repo"
    clone.mkdir(parents=True)
    git(clone, "init", "-q", "-b", "main")
    (clone / "a.txt").write_text("clean\n", encoding="utf-8")
    git(clone, "add", "a.txt")
    git(clone, "commit", "-q", "-m", "init")
    clone.chmod(0o700)
    (clone / ".git").chmod(0o700)
    refused(
        world,
        clauderun.main(
            [
                "--class",
                "implementer",
                "--data-class",
                "public",
                "--prompt-file",
                str(world.prompt),
                "--worktree",
                str(clone),
            ],
            env=world.env,
            home=str(world.home),
        ),
    )
    assert (
        clauderun.main(
            [
                "--class",
                "review",
                "--data-class",
                "public",
                "--prompt-file",
                str(world.prompt),
                "--worktree",
                str(clone),
            ],
            env=world.env,
            home=str(world.home),
        )
        == 0
    )


# -- 6. config & binary trust checks ---------------------------------------------------------------------------------


def test_missing_bad_or_unknown_key_config_refused_and_path_never_searched(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = world.home / ".config" / "safo" / "claude-run.json"
    cfg.unlink()
    assert (world.bin / "claude").exists() and str(world.bin) in world.env["PATH"]
    refused(world, go(world, "research"))
    assert "claude-run.json" in capsys.readouterr().err

    for raw in (
        "not json",
        "[]",
        '{"claude": "/bin/true", "claude": "/bin/false"}',
        '{"claude": "relative/claude"}',
        json.dumps({"claude": str(world.bin / "claude"), "models": {"implementer": "claude-opus-5-5"}}),
        json.dumps({"claude": str(world.bin / "claude"), "permission_mode": "bypassPermissions"}),
    ):
        cfg.write_text(raw, encoding="utf-8")
        cfg.chmod(0o600)
        refused(world, go(world, "research"))


def test_config_binary_permissions_and_optional_claude_config_dir(world: World) -> None:
    cfg = world.home / ".config" / "safo" / "claude-run.json"
    cfg.chmod(0o664)
    refused(world, go(world, "research"))
    cfg.chmod(0o600)

    (world.bin / "claude").chmod(0o777)
    refused(world, go(world, "research"))
    (world.bin / "claude").chmod(0o755)

    cdir = world.home / ".claude-private"
    cdir.mkdir(mode=0o700)
    world.configure({"claude": str(world.bin / "claude"), "claude_config_dir": str(cdir)})
    assert go(world, "research") == 0
    assert world.calls()[0]["env"]["CLAUDE_CONFIG_DIR"] == str(cdir)

    cdir.chmod(0o777)
    assert go(world, "research") == 2


# -- 7. env scrubbing, timeout, incomplete result, ledger, entry point -----------------------------------------------


def test_env_scrubbing_removes_secrets_and_overwrites_caller_safo_role(world: World) -> None:
    caller_env = {
        "PATH": f"{world.bin}:/usr/bin:/bin",
        "GH_TOKEN": "ghp_secret_value_should_never_leak",
        "GITHUB_TOKEN": "ghs_secret_value_should_never_leak",
        "ANTHROPIC_API_KEY": "sk-ant-secret-key",
        "OPENAI_API_KEY": "sk-openai-secret-key",
        "AWS_SECRET_ACCESS_KEY": "aws-secret",
        "SAFO_ROLE": "lead",
        "SAFO_RUN_ID": "0" * 32,
        "CLAUDE_CONFIG_DIR": "/tmp/spoof-dir",
    }
    assert go(world, "review", env=caller_env) == 0
    child_env = world.calls()[0]["env"]
    for forbidden in (
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "CLAUDE_CONFIG_DIR",
    ):
        assert forbidden not in child_env
    assert child_env["SAFO_ROLE"] == "reviewer"
    assert child_env["SAFO_RUN_ID"] != "0" * 32
    assert re.fullmatch(r"[0-9a-f]{32}", child_env["SAFO_RUN_ID"])


def test_timeout_kills_whole_process_group_and_returns_124(world: World) -> None:
    world.mode("sleep-group")
    code = go(world, "research", "--timeout", "1")
    assert code == 124
    pid_file = world.state / "child.pid"
    assert pid_file.exists()
    grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
    # SIGKILL delivery is asynchronous; wait briefly and confirm grandchild is gone.
    deadline = time.monotonic() + 2.0
    alive = True
    while time.monotonic() < deadline:
        try:
            os.kill(grandchild_pid, 0)
            time.sleep(0.05)
        except ProcessLookupError:
            alive = False
            break
    assert not alive
    finished = world.ledger_finished()
    assert len(finished) == 1
    assert finished[0]["exit"] == 124
    assert finished[0]["claude_exit"] is None


def test_claude_failure_and_incomplete_detection(world: World) -> None:
    world.mode("fail")
    assert go(world, "research") == 30
    assert world.ledger_finished()[-1]["claude_exit"] == 7

    world.mode("empty")
    assert go(world, "research") == 60

    world.mode("no-start")
    assert go(world, "research") == 60

    world.mode("long-quotes-no-start")
    assert go(world, "research") == 0


def test_ledger_schema_privacy_and_write_failure_codes(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    assert go(world, "implementer") == 0
    raw_ledger = (world.home / ".local" / "state" / "safo" / "claude-runs.jsonl").read_text(encoding="utf-8")
    assert PROMPT_CANARY not in raw_ledger
    assert OUTPUT_CANARY not in raw_ledger

    rows = world.ledger_all()
    assert len(rows) == 2
    started, finished = rows
    assert started["event"] == "started" and finished["event"] == "finished"
    assert started["run"] == finished["run"]
    assert re.fullmatch(r"[0-9a-f]{32}", started["run"])
    expected_sha = hashlib.sha256(world.prompt.read_bytes()).hexdigest()
    required_keys = {
        "ts",
        "run",
        "event",
        "class",
        "model",
        "client",
        "provider",
        "role",
        "permission_mode",
        "pace_mode",
        "exit",
        "claude_exit",
        "seconds",
        "prompt_bytes",
        "prompt_sha256",
    }
    assert required_keys <= set(finished)
    assert finished["client"] == "claude-code"
    assert finished["provider"] == "anthropic"
    assert finished["role"] == "worker"
    assert finished["permission_mode"] == "acceptEdits"
    assert finished["prompt_sha256"] == expected_sha
    assert finished["exit"] == 0 and finished["claude_exit"] == 0

    # If the closing ledger write fails, exit must be 50 (never 0).
    orig_append = clauderun.append_row
    count = {"n": 0}

    def fail_second(fd: int, row: Any) -> None:
        count["n"] += 1
        if count["n"] == 2:
            raise OSError("disk full")
        orig_append(fd, row)

    monkeypatch.setattr(clauderun, "append_row", fail_second)
    assert go(world, "research") == 50

    # If the opening ledger write fails, exit must be 2 and nothing runs.
    calls_before = len(world.calls())
    monkeypatch.setattr(clauderun, "append_row", lambda fd, row: (_ for _ in ()).throw(OSError("ro fs")))
    assert go(world, "research") == 2
    assert len(world.calls()) == calls_before


def test_spec_table_guard_and_pyproject_script_entry() -> None:
    with pytest.raises(RuntimeError):
        clauderun._check_table({"bad": clauderun.ClassSpec("claude-opus-5-5", "acceptEdits", "worker", True, True)})
    with pytest.raises(RuntimeError):
        clauderun._check_table({"bad": clauderun.ClassSpec("claude-fable-5-5", "acceptEdits", "worker", True, True)})
    with pytest.raises(RuntimeError):
        clauderun._check_table(
            {"bad": clauderun.ClassSpec("claude-sonnet-5-5", "bypassPermissions", "worker", True, True)}
        )
    with pytest.raises(RuntimeError):
        clauderun._check_table({"bad": clauderun.ClassSpec("claude-sonnet-5-5", "plan", "lead", False, False)})

    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert data["project"]["scripts"]["safo-claude-run"] == "safo.clauderun:run"


# -- 8. Round 1 hardening tests (CR-01..CR-06, Sonnet #3/#4/#5) ------------------------------------------------------


def test_ledger_fifo_and_hardlink_refused_without_hanging(world: World) -> None:
    state_dir = world.home / ".local" / "state" / "safo"
    state_dir.mkdir(parents=True, mode=0o700)
    ledger = state_dir / "claude-runs.jsonl"
    os.mkfifo(ledger, 0o600)
    t0 = time.monotonic()
    assert go(world, "research") == 2
    assert time.monotonic() - t0 < 2.0
    assert world.calls() == []
    ledger.unlink()

    ledger.write_text("", encoding="utf-8")
    ledger.chmod(0o600)
    alias = state_dir / "claude-runs-link.jsonl"
    os.link(ledger, alias)
    assert go(world, "research") == 2
    assert world.calls() == []


def test_corrupt_unreadable_stale_or_erroring_pace_cache_fails_closed(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache = world.write_pace_cache(10.0)
    cache.write_text("{corrupt json", encoding="utf-8")
    refused(world, go(world, "research"))

    world.write_pace_cache(10.0)
    cache.chmod(0o666)
    refused(world, go(world, "research"))
    cache.chmod(0o600)

    # Stale reading (> 30 min old) below shift threshold returns mode=unknown, reason=stale -> fail closed.
    old = time.time() - 7200
    cache.write_text(
        json.dumps(
            {
                "captured_at": old,
                "windows": [
                    {
                        "label": "weekly",
                        "used_percent": 5.0,
                        "resets_at": time.time() + 3 * 24 * 3600,
                        "captured_at": old,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    refused(world, go(world, "research"))
    cache.unlink()

    # Reader exception must fail closed, never return "unknown".
    monkeypatch.setattr(pace, "read_decision", lambda **_: (_ for _ in ()).throw(RuntimeError("boom")))
    refused(world, go(world, "research"))


def test_sigterm_kills_worker_group_writes_finished_ledger_and_cleans_scratch(world: World) -> None:
    world.mode("sleep-group")
    code_str = (
        "import sys; from safo import clauderun, dispatchcheck, hooks; "
        "dispatchcheck.make_resolver = lambda ctx: (lambda ref: 'open'); "
        "hooks._pace_mode = lambda: 'normal'; "
        "raise SystemExit(clauderun.main(['--class', 'research', '--data-class', 'public', "
        f"'--prompt-file', {str(world.prompt)!r}], "
        f"env={{'PATH': '/usr/bin:/bin'}}, home={str(world.home)!r}))"
    )
    proc = subprocess.Popen(  # noqa: S603 - test-controlled python invocation, no shell
        [sys.executable, "-c", code_str],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
    )
    pid_file = world.state / "child.pid"
    deadline = time.monotonic() + 5.0
    while not pid_file.exists() and time.monotonic() < deadline:
        assert proc.poll() is None
        time.sleep(0.05)
    assert pid_file.exists()
    grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())

    proc.send_signal(signal.SIGTERM)
    proc.wait(timeout=5)
    assert proc.returncode == clauderun.EXIT_TERMINATED == 143

    kill_deadline = time.monotonic() + 2.0
    alive = True
    while time.monotonic() < kill_deadline:
        try:
            os.kill(grandchild_pid, 0)
            time.sleep(0.05)
        except ProcessLookupError:
            alive = False
            break
    assert not alive

    rows = world.ledger_all()
    assert len(rows) == 2
    assert rows[0]["event"] == "started" and rows[1]["event"] == "finished"
    assert rows[0]["run"] == rows[1]["run"]
    assert rows[1]["exit"] == 143
    assert rows[1]["claude_exit"] is None

    scratch = world.home / ".local" / "state" / "safo" / "claude-run-scratch"
    assert list(scratch.iterdir()) == []


def test_ledger_lock_timeout_fails_bounded(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    state_dir = world.home / ".local" / "state" / "safo"
    state_dir.mkdir(parents=True, mode=0o700)
    ledger = state_dir / "claude-runs.jsonl"
    ledger.write_text("", encoding="utf-8")
    ledger.chmod(0o600)
    monkeypatch.setattr(clauderun, "LEDGER_LOCK_TIMEOUT", 0.1)

    holder = os.open(ledger, os.O_RDWR)
    try:
        fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
        t0 = time.monotonic()
        assert go(world, "research") == 2
        assert time.monotonic() - t0 < 1.5
        assert world.calls() == []
    finally:
        fcntl.flock(holder, fcntl.LOCK_UN)
        os.close(holder)


def test_lines_caps_huge_sparse_result_file_without_scanning(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    sparse = tmp_path / "sparse.txt"
    fd = os.open(sparse, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.ftruncate(fd, 64 * 1024 * 1024)
    finally:
        os.close(fd)
    t0 = time.monotonic()
    assert clauderun._lines(str(sparse)) is None
    assert time.monotonic() - t0 < 0.2

    normal = tmp_path / "normal.txt"
    normal.write_text("one\ntwo\nthree", encoding="utf-8")
    assert clauderun._lines(str(normal)) == 3
    normal.write_text("one\ntwo\n", encoding="utf-8")
    assert clauderun._lines(str(normal)) == 2

    monkeypatch.setattr(clauderun, "MAX_RESULT_SCAN_BYTES", 4)
    assert go(world, "research") == 0
    assert "lines=capped" in capsys.readouterr().out


def test_partial_ledger_write_is_truncated_back_to_valid_jsonl(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    fd = clauderun.open_ledger(str(world.home))
    try:
        clauderun.append_row(fd, {"run": "1", "event": "started"})
        real_write = os.write
        calls = {"n": 0}

        def partial_then_fail(target_fd: int, data: bytes) -> int:
            calls["n"] += 1
            if calls["n"] == 1:
                return real_write(target_fd, data[:12])
            raise OSError("ENOSPC")

        monkeypatch.setattr(os, "write", partial_then_fail)
        with pytest.raises(OSError, match="ENOSPC"):
            clauderun.append_row(fd, {"run": "2", "event": "finished"})
    finally:
        os.close(fd)

    ledger = world.home / ".local" / "state" / "safo" / "claude-runs.jsonl"
    lines = ledger.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0]) == {"run": "1", "event": "started"}


def test_popen_oserror_unlinks_empty_result_file(world: World) -> None:
    bad = world.bin / "broken-claude"
    bad.write_text("#!/nonexistent/safo-test-interpreter\n", encoding="utf-8")
    bad.chmod(0o755)
    world.configure({"claude": str(bad)})
    assert go(world, "research") == 2
    results_dir = world.home / ".local" / "state" / "safo" / "claude-runs"
    assert list(results_dir.glob("*.txt")) == []
    rows = world.ledger_all()
    assert len(rows) == 2 and rows[1]["event"] == "finished" and rows[1]["exit"] == 2


def test_research_records_wrote_empty_cwd_in_finished_ledger(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    assert go(world, "research") == 0
    assert world.ledger_finished()[-1]["wrote_empty_cwd"] is False

    world.mode("stray")
    assert go(world, "research") == 0
    assert world.ledger_finished()[-1]["wrote_empty_cwd"] is True
    assert "empty working folder was written to" in capsys.readouterr().err


def test_deny_list_ignores_indented_comments(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    deny = world.home / ".config" / "safo" / "claude-deny.txt"
    deny.parent.mkdir(parents=True, exist_ok=True)
    deny.write_text("   # indented comment\nRealDenyToken\n", encoding="utf-8")
    deny.chmod(0o600)

    ok_prompt = world.write_prompt(valid_prompt("note: # indented comment is fine\n"), "ok-comment.txt")
    assert go(world, "research", prompt=ok_prompt) == 0

    bad_prompt = world.write_prompt(valid_prompt("hit realdenytoken here\n"), "bad-deny.txt")
    assert go(world, "research", prompt=bad_prompt) == 2
    err = capsys.readouterr().err
    assert "entry 1" in err and "realdenytoken" not in err.lower()


# -- 9. Round 2 lifecycle edge-case tests (R2-01..R2-04) -------------------------------------------------------------


def test_sigterm_after_started_and_during_popen_kills_group_and_closes_ledger(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    # R2-04: SIGTERM arriving right after the `started` row is written (before Popen) still writes `finished` (143).
    real_append = clauderun.append_row

    def sigterm_after_started(fd: int, row: Any, *, lock_timeout: float | None = None) -> None:
        real_append(fd, row, lock_timeout=lock_timeout)
        if row.get("event") == "started":
            os.kill(os.getpid(), signal.SIGTERM)

    monkeypatch.setattr(clauderun, "append_row", sigterm_after_started)
    assert go(world, "research") == 143
    assert world.calls() == []
    rows = world.ledger_all()
    assert len(rows) == 2 and rows[0]["event"] == "started" and rows[1]["event"] == "finished"
    assert rows[1]["exit"] == 143 and rows[1]["claude_exit"] is None
    monkeypatch.setattr(clauderun, "append_row", real_append)

    # R2-01: SIGTERM arriving during subprocess.Popen (before wait begins) still kills the spawned group and closes.
    world.mode("sleep-group")
    real_popen = subprocess.Popen
    spawned: list[int] = []

    def popen_with_sigterm(*args: Any, **kwargs: Any) -> subprocess.Popen[Any]:
        proc = real_popen(*args, **kwargs)
        spawned.append(proc.pid)
        os.kill(os.getpid(), signal.SIGTERM)
        return proc

    monkeypatch.setattr(subprocess, "Popen", popen_with_sigterm)
    assert go(world, "research") == 143
    assert len(spawned) == 1
    deadline = time.monotonic() + 2.0
    alive = True
    while time.monotonic() < deadline:
        try:
            os.kill(spawned[0], 0)
            time.sleep(0.05)
        except ProcessLookupError:
            alive = False
            break
    assert not alive
    rows = world.ledger_all()
    assert len(rows) == 4 and rows[2]["event"] == "started" and rows[3]["event"] == "finished"
    assert rows[3]["exit"] == 143 and rows[3]["claude_exit"] is None
    scratch = world.home / ".local" / "state" / "safo" / "claude-run-scratch"
    assert list(scratch.iterdir()) == []


def test_post_start_oserror_preserves_result_and_writes_finished(
    world: World, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    real_wait = subprocess.Popen.wait
    tripped = {"done": False}

    def wait_then_oserror(self: subprocess.Popen[Any], timeout: float | None = None) -> int:
        code = real_wait(self, timeout=timeout)
        if not tripped["done"]:
            tripped["done"] = True
            raise OSError(errno.EIO, "simulated post-start io error")
        return code

    monkeypatch.setattr(subprocess.Popen, "wait", wait_then_oserror)
    assert go(world, "research") == clauderun.EXIT_CLAUDE_FAILED == 30
    err = capsys.readouterr().err
    assert "nothing was run" not in err.lower()
    assert "result preserved" in err.lower()

    rows = world.ledger_all()
    assert len(rows) == 2 and rows[0]["event"] == "started" and rows[1]["event"] == "finished"
    assert rows[1]["exit"] == 30 and rows[1]["claude_exit"] is None
    result_file = world.home / ".local" / "state" / "safo" / "claude-runs" / f"{rows[1]['run']}.txt"
    assert result_file.is_file()
    assert OUTPUT_CANARY in result_file.read_text(encoding="utf-8")


def test_research_chmod_000_cwd_records_finished_ledger_and_cleans_up(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    world.mode("chmod-cwd")
    assert go(world, "research") == 0
    rows = world.ledger_all()
    assert len(rows) == 2 and rows[0]["event"] == "started" and rows[1]["event"] == "finished"
    assert rows[1]["wrote_empty_cwd"] is True
    assert "empty working folder was written to or modified" in capsys.readouterr().err
    scratch = world.home / ".local" / "state" / "safo" / "claude-run-scratch"
    assert list(scratch.iterdir()) == []


def test_remove_scratch_dir_never_chmods_symlink_target(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir(mode=0o500)
    link = tmp_path / "link"
    link.symlink_to(target)
    try:
        clauderun._remove_scratch_dir(str(link))
        assert stat.S_IMODE(target.stat().st_mode) == 0o500
    finally:
        target.chmod(0o700)


def test_sigterm_as_wait_returns_records_143_and_preserves_result(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_wait = subprocess.Popen.wait

    def wait_with_late_sigterm(self: subprocess.Popen[Any], timeout: float | None = None) -> int:
        code = real_wait(self, timeout=timeout)
        os.kill(os.getpid(), signal.SIGTERM)
        return code

    monkeypatch.setattr(subprocess.Popen, "wait", wait_with_late_sigterm)
    assert go(world, "research") == 143
    rows = world.ledger_all()
    assert len(rows) == 2 and rows[0]["event"] == "started" and rows[1]["event"] == "finished"
    assert rows[1]["exit"] == 143 and rows[1]["claude_exit"] is None
    result_file = world.home / ".local" / "state" / "safo" / "claude-runs" / f"{rows[1]['run']}.txt"
    assert result_file.is_file()
    assert OUTPUT_CANARY in result_file.read_text(encoding="utf-8")


def test_stale_lower_bound_pace_refused(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        pace,
        "read_decision",
        lambda **_: pace.Decision(mode="shift", reason=pace.STALE_LOWER_BOUND),
    )
    refused(world, go(world, "research"))


def test_group_readable_ledger_refused(world: World) -> None:
    state_dir = world.home / ".local" / "state" / "safo"
    state_dir.mkdir(parents=True, mode=0o700)
    ledger = state_dir / "claude-runs.jsonl"
    ledger.write_text("", encoding="utf-8")
    ledger.chmod(0o640)
    assert go(world, "research") == 2
    assert world.calls() == []


def test_normal_exit_does_not_killpg_after_reap(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    killed: list[int] = []
    monkeypatch.setattr(clauderun, "_kill_group", killed.append)
    assert go(world, "research") == 0
    assert killed == []


# -- 10. dispatch-check integration (#1102) --------------------------------------------------------------------------


def test_dispatch_check_denial_and_error_refuse_before_launch_and_ledger(
    world: World, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Closed issue denied by real dispatchcheck.check_brief -> exit 2, nothing launched, no ledger row.
    monkeypatch.setattr(dispatchcheck, "make_resolver", lambda ctx: lambda ref: "closed")
    refused(world, go(world, "research"))
    assert "dispatch check refused" in capsys.readouterr().err.lower()

    # Missing agents.yaml -> dispatchcheck fails closed -> exit 2, nothing launched, no ledger row.
    monkeypatch.setattr(dispatchcheck, "make_resolver", lambda ctx: lambda ref: "open")
    agents_path = world.home / ".config" / "safo" / "agents.yaml"
    agents_path.unlink()
    refused(world, go(world, "research"))
    assert "dispatch check refused" in capsys.readouterr().err.lower()
    write_test_agents(agents_path)

    # Explicit denial from dispatchcheck.check_brief -> exit 2, nothing launched, no ledger row.
    monkeypatch.setattr(
        dispatchcheck,
        "check_brief",
        lambda ctx, args, client, model, text: dispatchcheck.Result(False, ("approval required",)),
    )
    refused(world, go(world, "implementer"))
    assert "approval required" in capsys.readouterr().err.lower()

    # Unexpected exception from dispatchcheck.check_brief -> fail closed exit 2, nothing launched, no ledger row.
    def boom(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("dispatch failure")

    monkeypatch.setattr(dispatchcheck, "check_brief", boom)
    refused(world, go(world, "research"))
    assert "runtimeerror" in capsys.readouterr().err.lower()


def test_dispatch_check_passes_claude_client_pinned_model_and_scrubbed_env(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_gh = world.bin / "gh"
    fake_gh.write_text(f"#!/bin/sh\ntouch {world.bin}/gh-ran\necho open\n", encoding="utf-8")
    fake_gh.chmod(0o755)

    seen_calls: list[tuple[str, str, str, dict[str, str]]] = []
    real_check_brief = dispatchcheck.check_brief

    def spy_check_brief(ctx: LocalContext, args: Any, client: str, model: str, text: str) -> dispatchcheck.Result:
        seen_calls.append((client, model, text, dict(ctx.env)))
        return real_check_brief(ctx, args, client, model, text)

    seen_resolver_env: list[tuple[str, str | None]] = []

    def spy_resolver(ctx: LocalContext) -> Resolver:
        seen_resolver_env.append((ctx.env["PATH"], ctx.which("gh")))
        return lambda ref: "open"

    monkeypatch.setattr(dispatchcheck, "check_brief", spy_check_brief)
    monkeypatch.setattr(dispatchcheck, "make_resolver", spy_resolver)

    hostile_env = {
        "PATH": f"{world.bin}:/usr/bin:/bin",
        "GH_HOST": "evil.example",
        "GH_TOKEN": "ghp_should_not_reach_dispatchcheck",
        "SAFO_AGENTS": "/tmp/looser-agents.yaml",
    }
    assert go(world, "implementer", env=hostile_env) == 0
    assert go(world, "transcriber", env=hostile_env) == 0

    expected_env = {"HOME": str(world.home), "PATH": codexrun.SAFE_PATH}
    expected_text = world.prompt.read_text(encoding="utf-8")
    assert seen_calls == [
        ("claude", "claude-sonnet-5-5", expected_text, expected_env),
        ("claude", "claude-haiku-5-5", expected_text, expected_env),
    ]
    assert [path for path, _ in seen_resolver_env] == [codexrun.SAFE_PATH, codexrun.SAFE_PATH]
    assert all(found is None or not found.startswith(str(world.bin)) for _, found in seen_resolver_env)
    assert not (world.bin / "gh-ran").exists()
    assert len(world.calls()) == 2
    assert len(world.ledger_finished()) == 2


def test_dispatch_check_no_repo_opt_out_for_claude_wrapper(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    write_test_agents(world.home / ".config" / "safo" / "agents.yaml", exempt_repos=("owner/free",))
    git(world.worktree, "remote", "add", "origin", "https://github.com/owner/free.git")
    monkeypatch.chdir(world.worktree)
    bad = world.write_prompt("local-llm: n/a - code implementation\nReview it.\n", "exempt.txt")
    refused(world, go(world, "review", prompt=bad))


def test_dispatch_check_ignores_hostile_xdg_cache_home(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hostile_cache = tmp_path / "hostile-cache"
    hostile_cache.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_CACHE_HOME", str(hostile_cache))
    orig_home = os.environ.get("HOME")

    seen: list[tuple[str | None, str | None]] = []
    real_check_brief = dispatchcheck.check_brief

    def spy_check_brief(ctx: LocalContext, args: Any, client: str, model: str, text: str) -> dispatchcheck.Result:
        seen.append((os.environ.get("XDG_CACHE_HOME"), os.environ.get("HOME")))
        return real_check_brief(ctx, args, client, model, text)

    monkeypatch.setattr(dispatchcheck, "check_brief", spy_check_brief)
    assert go(world, "research") == 0
    assert seen == [(None, str(world.home))]
    assert os.environ.get("XDG_CACHE_HOME") == str(hostile_cache)
    assert os.environ.get("HOME") == orig_home


def test_dispatch_check_ignores_hostile_xdg_state_home(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hostile_state = tmp_path / "hostile-state"
    hostile_config = tmp_path / "hostile-config"
    hostile_state.mkdir(mode=0o700)
    hostile_config.mkdir(mode=0o700)
    overrides = {
        "XDG_STATE_HOME": str(hostile_state),
        "XDG_CONFIG_HOME": str(hostile_config),
        "SAFO_EXEMPTIONS": str(tmp_path / "exemptions.json"),
        "SAFO_AGENTS": str(tmp_path / "agents.yaml"),
        "SAFO_AGENTS_LOCAL": str(tmp_path / "agents-local.yaml"),
        "SAFO_HOME": str(tmp_path / "safo-home"),
    }
    for key, value in overrides.items():
        monkeypatch.setenv(key, value)
    orig_home = os.environ.get("HOME")

    seen_ok: list[dict[str, str | None]] = []
    real_check_brief = dispatchcheck.check_brief

    def spy_check_brief(ctx: LocalContext, args: Any, client: str, model: str, text: str) -> dispatchcheck.Result:
        seen_ok.append({key: os.environ.get(key) for key in (*overrides, "HOME")})
        return real_check_brief(ctx, args, client, model, text)

    monkeypatch.setattr(dispatchcheck, "check_brief", spy_check_brief)
    assert go(world, "research") == 0
    assert seen_ok == [{**{key: None for key in overrides}, "HOME": str(world.home)}]
    for key, value in overrides.items():
        assert os.environ.get(key) == value
    assert os.environ.get("HOME") == orig_home

    seen_boom: list[dict[str, str | None]] = []

    def boom_check_brief(ctx: LocalContext, args: Any, client: str, model: str, text: str) -> dispatchcheck.Result:
        seen_boom.append({key: os.environ.get(key) for key in (*overrides, "HOME")})
        raise RuntimeError("boom")

    monkeypatch.setattr(dispatchcheck, "check_brief", boom_check_brief)
    calls_before = len(world.calls())
    assert go(world, "research") == 2
    assert len(world.calls()) == calls_before
    assert seen_boom == [{**{key: None for key in overrides}, "HOME": str(world.home)}]
    for key, value in overrides.items():
        assert os.environ.get(key) == value
    assert os.environ.get("HOME") == orig_home
