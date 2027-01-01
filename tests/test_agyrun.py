# SPDX-License-Identifier: Apache-2.0
"""safo-agy-run against a fake agy (#1073): classes, providers, refusals, environment, timeout, ledger."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import os
import signal
import stat
import subprocess
import sys
import time
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

from agentsdata import agents_dict
from codexrundata import OUTPUT_CANARY, PROMPT_CANARY, World, make_world
from gitrepo import git
from safo import agyrun, dispatchcheck, multipool, router, router_activity

REPO = Path(__file__).resolve().parent.parent
BRIEF = "issue: ChiefGyk3D/scrum-around-and-find-out#1073\nlocal-llm: n/a - unit test, no public prose\n"

FAKE = """#!{python}
import json, os, stat, sys, time

base = {base!r}
mode = open(base + "/mode").read().strip()
settings_doc = None
settings_mode = None
if "--settings" in sys.argv:
    idx = sys.argv.index("--settings")
    if idx + 1 < len(sys.argv):
        spath = sys.argv[idx + 1]
        settings_mode = stat.S_IMODE(os.stat(spath).st_mode)
        with open(spath, encoding="utf-8") as sh:
            settings_doc = json.load(sh)
record = {{
    "argv": sys.argv[1:],
    "env": dict(os.environ),
    "cwd": os.getcwd(),
    "listing": sorted(os.listdir(".")),
    "settings_doc": settings_doc,
    "settings_mode": settings_mode,
}}
with open(base + "/calls.jsonl", "a") as handle:
    handle.write(json.dumps(record) + "\\n")
if mode == "perm-denied":
    print("Permission denied for command: private-canary-xyz not in permissions.allow", file=sys.stderr, flush=True)
elif mode == "perm-denied-secret":
    print("Permission denied for token ghp_" + "a" * 36, file=sys.stderr, flush=True)
else:
    print("diagnostic\\nline\\x1b", file=sys.stderr, flush=True)
if mode == "ok":
    print("{output} done")
elif mode in ("empty", "perm-denied", "perm-denied-secret"):
    pass
elif mode == "no-start":
    print("The worker failed to start.")
elif mode == "sleep":
    time.sleep(60)
elif mode == "fail":
    sys.exit(3)
elif mode == "delete-cwd":
    os.rmdir(os.getcwd())
    print("{output} done")
elif mode == "chmod-cwd":
    os.chmod(os.getcwd(), 0)
    print("{output} done")
elif mode == "write-cwd":
    with open("stray.txt", "w") as h:
        h.write("x")
    print("{output} done")
elif mode == "exit-with-child":
    import subprocess
    child = subprocess.Popen(["sleep", "60"])
    with open(base + "/child.pid", "w") as h:
        h.write(str(child.pid))
    sys.exit(0)
elif mode == "grandchild":
    import subprocess
    child = subprocess.Popen(
        [sys.executable, "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    with open(base + "/grandchild.pid", "w") as h:
        h.write(str(child.pid))
    with open(base + "/ready", "w") as h:
        h.write("ready")
    time.sleep(60)
elif mode == "sparse":
    sys.stdout.write("{output} done\\n")
    sys.stdout.flush()
    os.ftruncate(1, 9 * 1024 * 1024)
"""


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> World:
    w = make_world(tmp_path)
    monkeypatch.setattr(router_activity, "_folder", lambda: w.home / ".local/state/safo")
    reading = multipool.PoolReading(
        "agy-sonnet-3p",
        "antigravity",
        "anthropic",
        "normal",
        "ok",
        weekly=multipool.WindowUsage(10, time.time() + 3600, 604800, time.time()),
        weekly_elapsed=50,
        available=True,
    )
    monkeypatch.setattr(multipool, "read_antigravity_usage", lambda **kwargs: {"agy-sonnet-3p": reading})
    state = tmp_path / "agystate"
    state.mkdir()
    (state / "mode").write_text("ok")
    fake = tmp_path / "fakebin" / "agy"
    fake.write_text(FAKE.format(python=os.path.abspath(sys.executable), base=str(state), output=OUTPUT_CANARY))
    fake.chmod(0o755)
    config = w.home / ".config" / "safo" / "agy-run.json"
    config.write_text(json.dumps({"agy": str(fake)}))
    config.chmod(0o600)
    agents_data = agents_dict()
    agents_data["hooks"] = {
        **agents_data.get("hooks", {}),
        "tracking_repos": ["ChiefGyk3D/scrum-around-and-find-out"],
    }
    agents_path = w.home / ".config" / "safo" / "agents.yaml"
    agents_path.write_text(yaml.safe_dump(agents_data), encoding="utf-8")
    agents_path.chmod(0o600)
    lessons = agents_path.parent / "docs" / "lessons.md"
    lessons.parent.mkdir(exist_ok=True)
    lessons.write_bytes((REPO / "docs" / "lessons.md").read_bytes())
    monkeypatch.setattr(dispatchcheck, "make_resolver", lambda ctx: lambda ref: "open")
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


def go(
    w: World,
    cls: str,
    *extra: str,
    prompt: Path | None = None,
    worktree: bool | None = None,
    data_class: str | None = "public",
) -> int:
    needs = agyrun.SPECS[cls].needs_worktree if worktree is None else worktree
    argv = ["--class", cls, "--prompt-file", str(prompt or w.prompt)]
    if data_class is not None:
        argv += ["--data-class", data_class]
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
    assert argv[:6] == ["--model", model, "--mode", agy_mode, "--sandbox", "--settings"]
    settings_path = argv[6]
    assert settings_path.endswith("/worker-settings.json")
    assert not Path(settings_path).exists()  # cleaned up with scratch dir
    assert argv[7:12] == ["--output-format", "text", "--print-timeout", f"{agyrun.DEFAULT_TIMEOUT}s", "-p"]
    assert PROMPT_CANARY in argv[12]
    assert "--dangerously-skip-permissions" not in argv
    assert call["settings_mode"] == 0o600
    allow = call["settings_doc"]["permissions"]["allow"]
    if agy_mode == "accept-edits":
        assert "command(git)" in allow
        assert "command(python3)" in allow and "command(ruff)" in allow and "command(safo-suite)" in allow
    else:
        assert "command(ls)" in allow and "command(rg)" in allow
        for forbidden in (
            "command(git)",
            "command(find)",
            "command(bash)",
            "command(python3)",
            "command(chmod)",
            "command(pytest)",
        ):
            assert forbidden not in allow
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


def test_review_accepts_clean_standalone_clone_in_agent_folder_while_implementer_refuses(world: World) -> None:
    clone = world.dev / "agents" / "ext-review" / "repo"
    clone.mkdir(parents=True)
    git(clone, "init", "-q", "-b", "main")
    (clone / "a.txt").write_text("clean\n")
    git(clone, "add", "a.txt")
    git(clone, "commit", "-q", "-m", "init")
    clone.chmod(0o700)
    (clone / ".git").chmod(0o700)
    assert (
        agyrun.main(
            [
                "--class",
                "implementer-gemini",
                "--prompt-file",
                str(world.prompt),
                "--worktree",
                str(clone),
                "--data-class",
                "public",
            ],
            env=world.env,
            home=str(world.home),
        )
        == 2
    )
    assert calls(world) == []
    assert (
        agyrun.main(
            [
                "--class",
                "review-gemini",
                "--prompt-file",
                str(world.prompt),
                "--worktree",
                str(clone),
                "--data-class",
                "public",
            ],
            env=world.env,
            home=str(world.home),
        )
        == 0
    )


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


@pytest.mark.parametrize(("name", "code"), [("fail", 30), ("empty", 60), ("sleep", 124), ("ok", 0)])
def test_failure_stderr(world: World, capsys: pytest.CaptureFixture[str], name: str, code: int) -> None:
    mode(world, name)
    assert go(world, "review-gemini", "--timeout", "1") == code
    err = capsys.readouterr().err
    assert ("safo-agy-run: stderr: diagnostic line" in err) == bool(code)
    assert "\x1b" not in err


def test_stderr_limits_and_secrets(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "stderr"
    path.write_text("first\n" + "x" * 5000 + "hidden")
    path.chmod(0o600)
    agyrun._report_stderr(str(path))
    err = capsys.readouterr().err
    assert "first" in err and "hidden" not in err and len(err) < 550
    path.write_text("hidden\n" + "ghp_" + "a" * 35)
    agyrun._report_stderr(str(path))
    assert capsys.readouterr().err.strip() == "safo-agy-run: stderr suppressed (possible secret)"
    link = tmp_path / "link"
    link.symlink_to(path)
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    for unsafe in (fifo, link, tmp_path):
        agyrun._report_stderr(str(unsafe))
    assert not capsys.readouterr().err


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


# -- Round 1 & sibling hardening tests (AGY-01 .. AGY-05 + lock/rollback/lines) --------------------------------------


class _AlarmTimeout(BaseException):
    """Distinct from OSError so code under test cannot catch an alarm timeout as an I/O refusal."""


def _run_with_alarm(seconds: int, fn: Any) -> Any:
    def _on_alarm(_signum: int, _frame: object) -> None:
        raise _AlarmTimeout(f"operation hung past {seconds}s")

    prev = signal.signal(signal.SIGALRM, _on_alarm)
    signal.alarm(seconds)
    try:
        return fn()
    finally:
        signal.alarm(0)
        if prev is not None:
            signal.signal(signal.SIGALRM, prev)


def test_fifo_deny_list_is_refused_without_hanging(world: World) -> None:
    deny = world.home / ".config" / "safo" / "agy-deny.txt"
    os.mkfifo(deny, 0o600)
    assert _run_with_alarm(2, lambda: go(world, "review-gemini")) == 2
    assert calls(world) == []


def test_fifo_config_is_refused_without_hanging(world: World) -> None:
    config = world.home / ".config" / "safo" / "agy-run.json"
    config.unlink()
    os.mkfifo(config, 0o600)
    assert _run_with_alarm(2, lambda: go(world, "review-gemini")) == 2
    assert calls(world) == []


def test_fifo_ledger_is_refused_without_hanging(world: World) -> None:
    state = world.home / ".local" / "state" / "safo"
    state.mkdir(parents=True, exist_ok=True)
    state.chmod(0o700)
    ledger_path = state / "agy-runs.jsonl"
    os.mkfifo(ledger_path, 0o600)
    # Without a reader: O_WRONLY | O_NONBLOCK fails immediately with ENXIO -> exit 2
    assert _run_with_alarm(2, lambda: go(world, "review-gemini")) == 2
    # With a reader open: O_WRONLY | O_NONBLOCK opens immediately, fstat S_ISREG refuses -> exit 2
    rfd = os.open(ledger_path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        assert _run_with_alarm(2, lambda: go(world, "review-gemini")) == 2
    finally:
        os.close(rfd)
    assert calls(world) == []


def test_hardlinked_deny_config_and_ledger_are_refused(world: World, tmp_path: Path) -> None:
    deny = world.home / ".config" / "safo" / "agy-deny.txt"
    deny.write_text("secret-host\n")
    deny.chmod(0o600)
    os.link(deny, tmp_path / "deny-link")
    assert go(world, "review-gemini") == 2
    (tmp_path / "deny-link").unlink()
    deny.unlink()

    config = world.home / ".config" / "safo" / "agy-run.json"
    os.link(config, tmp_path / "config-link")
    assert go(world, "review-gemini") == 2
    (tmp_path / "config-link").unlink()

    state = world.home / ".local" / "state" / "safo"
    state.mkdir(parents=True, exist_ok=True)
    state.chmod(0o700)
    ledger_path = state / "agy-runs.jsonl"
    ledger_path.write_text("")
    ledger_path.chmod(0o600)
    os.link(ledger_path, tmp_path / "ledger-link")
    assert go(world, "review-gemini") == 2
    assert calls(world) == []


def test_sigterm_kills_grandchild_writes_finished_row_and_cleans_scratch(world: World) -> None:
    mode(world, "grandchild")
    state_dir = world.bin.parent / "agystate"
    ready_file = state_dir / "ready"
    pid_file = state_dir / "grandchild.pid"
    script = (
        "import json, sys; from safo import agyrun; "
        "args, env, home = json.loads(sys.argv[1]); "
        "raise SystemExit(agyrun.main(args, env=env, home=home))"
    )
    sigterm_prompt = world.write_prompt(
        f"issue: TEST-1\nlocal-llm: n/a - unit test, no public prose\nDo the thing. {PROMPT_CANARY}\n",
        name="sigterm.txt",
    )
    payload = json.dumps(
        [
            [
                "--class",
                "research",
                "--prompt-file",
                str(sigterm_prompt),
                "--data-class",
                "public",
                "--timeout",
                "60",
            ],
            world.env,
            str(world.home),
        ]
    )
    env = {**os.environ, "PYTHONPATH": str(REPO / "src")}
    proc = subprocess.Popen(  # noqa: S603 - test subprocess calling safo.agyrun directly
        [sys.executable, "-c", script, payload],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    grandchild_pid: int | None = None
    try:
        deadline = time.monotonic() + 10.0
        while not ready_file.exists():
            assert time.monotonic() < deadline, "fake agy never reached ready state"
            assert proc.poll() is None, f"wrapper exited early: {proc.returncode}"
            time.sleep(0.05)
        grandchild_pid = int(pid_file.read_text().strip())
        os.kill(grandchild_pid, 0)  # confirm grandchild is alive before SIGTERM
        proc.send_signal(signal.SIGTERM)
        _, stderr = proc.communicate(timeout=10)
        assert b"diagnostic line" in stderr
        assert proc.returncode == 143
        # Grandchild must be dead (SIGKILLed with the process group)
        dead_deadline = time.monotonic() + 3.0
        while time.monotonic() < dead_deadline:
            try:
                os.kill(grandchild_pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.05)
        with pytest.raises(ProcessLookupError):
            os.kill(grandchild_pid, 0)
        rows = ledger(world)
        assert [r["status"] for r in rows] == ["started", "finished"]
        assert rows[1]["exit"] == 143
        assert rows[1]["agy_exit"] is None
        scratch = world.home / ".local" / "state" / "safo" / "agy-run-scratch"
        assert list(scratch.iterdir()) == []
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if grandchild_pid is not None:
            with contextlib.suppress(ProcessLookupError):
                os.kill(grandchild_pid, signal.SIGKILL)


def test_deleted_empty_cwd_still_writes_finished_ledger_row(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    mode(world, "delete-cwd")
    assert go(world, "research") == 0
    err = capsys.readouterr().err
    assert "could not be inspected" in err
    rows = ledger(world)
    assert [r["status"] for r in rows] == ["started", "finished"]
    assert rows[1]["exit"] == 0
    assert rows[1]["empty_cwd_unreadable"] is True


def test_chmod_zero_empty_cwd_writes_finished_and_cleans_up(world: World) -> None:
    mode(world, "chmod-cwd")
    assert go(world, "research") == 0
    rows = ledger(world)
    assert [r["status"] for r in rows] == ["started", "finished"]
    assert rows[1]["empty_cwd_unreadable"] is True
    scratch = world.home / ".local" / "state" / "safo" / "agy-run-scratch"
    assert list(scratch.iterdir()) == []


def test_written_empty_cwd_records_warning_flag(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    mode(world, "write-cwd")
    assert go(world, "research") == 0
    err = capsys.readouterr().err
    assert "written to during the run" in err
    rows = ledger(world)
    assert [r["status"] for r in rows] == ["started", "finished"]
    assert rows[1]["wrote_empty_cwd"] is True


def test_invalid_utf8_deny_list_is_refused(world: World) -> None:
    deny = world.home / ".config" / "safo" / "agy-deny.txt"
    deny.write_bytes(b"valid-entry\n\xff\xfe-bad\n")
    deny.chmod(0o600)
    assert go(world, "review-gemini") == 2
    assert calls(world) == []


def test_indented_comment_in_deny_list_is_ignored(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    deny = world.home / ".config" / "safo" / "agy-deny.txt"
    deny.write_text("  # indented comment\nsecret-token-name\n")
    deny.chmod(0o600)
    p = world.write_prompt(BRIEF + "mentions # indented comment cleanly\n", "okcomment.txt")
    assert go(world, "review-gemini", prompt=p) == 0
    p2 = world.write_prompt(BRIEF + "mentions secret-token-name\n", "hit.txt")
    assert go(world, "review-gemini", prompt=p2) == 2
    assert "entry 1" in capsys.readouterr().err


def test_popen_oserror_returns_exit_2_and_leaves_no_result_file(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    broken = world.bin.parent / "fakebin" / "broken-agy"
    broken.write_text("#!/nonexistent/path/to/interpreter\n")
    broken.chmod(0o755)
    config = world.home / ".config" / "safo" / "agy-run.json"
    config.write_text(json.dumps({"agy": str(broken)}))
    config.chmod(0o600)
    assert go(world, "review-gemini") == 2
    err = capsys.readouterr().err
    assert "could not be started" in err
    results_dir = world.home / ".local" / "state" / "safo" / "agy-runs"
    assert list(results_dir.iterdir()) == []
    rows = ledger(world)
    assert [r["status"] for r in rows] == ["started", "finished"]
    assert rows[1]["exit"] == 2
    assert rows[1]["agy_exit"] is None


def test_ledger_lock_timeout_fails_closed_without_hanging(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    state = world.home / ".local" / "state" / "safo"
    state.mkdir(parents=True, exist_ok=True)
    state.chmod(0o700)
    ledger_path = state / "agy-runs.jsonl"
    ledger_path.write_text("")
    ledger_path.chmod(0o600)
    monkeypatch.setattr(agyrun, "LEDGER_LOCK_TIMEOUT", 0.15)
    holder = os.open(ledger_path, os.O_WRONLY)
    fcntl.flock(holder, fcntl.LOCK_EX)
    try:
        assert _run_with_alarm(2, lambda: go(world, "review-gemini")) == 2
    finally:
        fcntl.flock(holder, fcntl.LOCK_UN)
        os.close(holder)
    assert calls(world) == []


def test_partial_ledger_write_rolls_back_cleanly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "agy-runs.jsonl"
    initial = '{"run":"prev","status":"finished"}\n'
    path.write_text(initial)
    path.chmod(0o600)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND)
    real_write = os.write
    calls_made = 0

    def failing_write(target_fd: int, data: Any) -> int:
        nonlocal calls_made
        if target_fd == fd:
            calls_made += 1
            if calls_made == 1:
                return real_write(target_fd, bytes(data)[:10])
            raise OSError(errno.ENOSPC, "No space left on device")
        return real_write(target_fd, data)

    monkeypatch.setattr(os, "write", failing_write)
    try:
        with pytest.raises(OSError):
            agyrun.append_row(fd, {"run": "new", "status": "started"})
    finally:
        os.close(fd)
    assert path.read_text() == initial


def test_sparse_huge_result_file_reports_capped_lines(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    mode(world, "sparse")
    assert _run_with_alarm(5, lambda: go(world, "review-gemini")) == 0
    out = capsys.readouterr().out
    assert "lines=capped" in out
    rows = ledger(world)
    result = world.home / ".local" / "state" / "safo" / "agy-runs" / f"{rows[1]['run']}.txt"
    assert agyrun._lines(str(result)) is None


def test_post_start_oserror_keeps_result_and_writes_finished_row(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    class _FailingWaitPopen(subprocess.Popen[bytes]):
        def wait(self, timeout: float | None = None) -> int:
            if timeout is not None:
                raise OSError(errno.ECHILD, "No child processes")
            return super().wait()

    monkeypatch.setattr(subprocess, "Popen", _FailingWaitPopen)
    assert go(world, "research") == 30
    rows = ledger(world)
    assert [r["status"] for r in rows] == ["started", "finished"]
    assert rows[1]["exit"] == 30
    result = world.home / ".local" / "state" / "safo" / "agy-runs" / f"{rows[1]['run']}.txt"
    assert result.exists()


def test_group_readable_ledger_is_refused(world: World) -> None:
    state = world.home / ".local" / "state" / "safo"
    state.mkdir(parents=True, exist_ok=True)
    state.chmod(0o700)
    ledger_path = state / "agy-runs.jsonl"
    ledger_path.write_text("")
    ledger_path.chmod(0o640)
    assert go(world, "review-gemini") == 2
    assert calls(world) == []


@pytest.mark.parametrize("perm", [0o604, 0o644])
def test_world_readable_ledger_mode_is_refused(world: World, monkeypatch: pytest.MonkeyPatch, perm: int) -> None:
    state = world.home / ".local" / "state" / "safo"
    state.mkdir(parents=True, exist_ok=True)
    state.chmod(0o700)
    ledger_path = state / "agy-runs.jsonl"
    ledger_path.write_text("")
    ledger_path.chmod(0o600)
    target_ino = ledger_path.stat().st_ino
    real_fstat = os.fstat

    def fake_fstat(fd: int) -> os.stat_result:
        st = real_fstat(fd)
        if st.st_ino == target_ino:
            fields = list(st)
            fields[0] = stat.S_IFREG | perm
            return os.stat_result(fields)
        return st

    monkeypatch.setattr(os, "fstat", fake_fstat)
    assert go(world, "review-gemini") == 2
    assert calls(world) == []


def test_normal_exit_kills_background_child(world: World, tmp_path: Path) -> None:
    mode(world, "exit-with-child")
    with (tmp_path / "stdout").open("wb") as output:
        result = agyrun.run_agy(
            [str(world.bin / "agy")], world.env, str(world.worktree), output.fileno(), str(tmp_path / "stderr"), 5
        )
    pid = int((tmp_path / "agystate" / "child.pid").read_text())
    try:
        assert result == (0, False, False)
        # Allow the system to reap the orphan after SIGKILL.
        for _ in range(100):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            time.sleep(0.01)
        pytest.fail("background sleep survived normal agy exit")
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, signal.SIGKILL)


def test_group_writable_config_parent_dir_is_refused(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("safo.trust.private_group", lambda gid: False)
    cfg_dir = world.home / ".config" / "safo"
    cfg_dir.chmod(0o770)
    try:
        assert go(world, "review-gemini") == 2
        assert calls(world) == []
    finally:
        cfg_dir.chmod(0o700)


def test_read_time_oserror_in_prompt_and_deny_list_returns_exit_2(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _BrokenReader:
        def __init__(self, fd: int) -> None:
            self._fd = fd

        def __enter__(self) -> _BrokenReader:
            return self

        def __exit__(self, *exc: object) -> None:
            os.close(self._fd)

        def read(self, _n: int = -1) -> bytes:
            raise OSError(errno.EIO, "Input/output error")

    real_fdopen = os.fdopen
    fail_on_call = 1
    seen = 0

    def flaky_fdopen(fd: int, mode_str: str = "r", *args: Any, **kwargs: Any) -> Any:
        nonlocal seen
        if mode_str == "rb":
            seen += 1
            if seen == fail_on_call:
                return _BrokenReader(fd)
        return real_fdopen(fd, mode_str, *args, **kwargs)

    monkeypatch.setattr(os, "fdopen", flaky_fdopen)
    # 1st rb fdopen is read_prompt
    assert go(world, "review-gemini") == 2
    assert calls(world) == []

    # 2nd rb fdopen is deny_entries
    deny = world.home / ".config" / "safo" / "agy-deny.txt"
    deny.write_text("some-term\n")
    deny.chmod(0o600)
    seen = 0
    fail_on_call = 2
    assert go(world, "review-gemini") == 2
    assert calls(world) == []


def test_sigterm_before_started_cleans_up_temp_resources_and_exits_143(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_new_result = agyrun._new_result

    def sigterm_after_new_result(home: str, run_id: str) -> tuple[str, int]:
        path, fd = real_new_result(home, run_id)
        os.kill(os.getpid(), signal.SIGTERM)
        return path, fd

    monkeypatch.setattr(agyrun, "_new_result", sigterm_after_new_result)
    assert go(world, "research") == 143
    assert calls(world) == []
    assert ledger(world) == []
    scratch = world.home / ".local" / "state" / "safo" / "agy-run-scratch"
    assert list(scratch.iterdir()) == []
    results_dir = world.home / ".local" / "state" / "safo" / "agy-runs"
    assert list(results_dir.iterdir()) == []


@pytest.mark.parametrize("cls", ["research", "implementer-gemini", "implementer-sonnet"])
def test_missing_data_class_fails_closed(world: World, cls: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert go(world, cls, data_class=None) == 2
    assert calls(world) == []
    assert ledger(world) == []
    assert "stay local" in capsys.readouterr().err


@pytest.mark.parametrize("data_class", ["private", "sensitive"])
def test_private_and_sensitive_data_class_fail_closed(
    world: World, data_class: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert go(world, "research", data_class=data_class) == 2
    assert calls(world) == []
    assert ledger(world) == []
    assert "stay local" in capsys.readouterr().err


def test_prompt_private_classification_overrides_public_flag(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    p = world.write_prompt(f"data-class: private\n{BRIEF}Do the thing.\n", name="priv.txt")
    assert go(world, "implementer-gemini", prompt=p, data_class="public") == 2
    assert calls(world) == []
    assert ledger(world) == []
    assert "stay local" in capsys.readouterr().err


@pytest.mark.parametrize("cls", ["review-sonnet", "implementer-sonnet"])
@pytest.mark.parametrize("limit", ["weekly", "concurrency"])
def test_standalone_shared_limits(
    world: World, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], cls: str, limit: str
) -> None:
    config = {"third_party_weekly_pct": 10} if limit == "weekly" else {"max_concurrent_3p": 1}
    monkeypatch.setattr(router, "settings", lambda home: config)
    if limit == "concurrency":
        assert router_activity.reserve("native", 1, lambda _: "") == ""
    assert go(world, cls) == 2
    assert f"3p {limit} limit" in capsys.readouterr().err
    assert calls(world) == ledger(world) == []


def test_standalone_started_row_under_reservation_lock(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    append = agyrun.append_row

    def check_lock(fd: int, row: dict[str, Any]) -> None:
        if row["status"] == "started":
            with (
                (world.home / ".local/state/safo/router-slots.lock").open() as lock,
                pytest.raises(BlockingIOError),
            ):
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        append(fd, row)
        assert router_activity.active_3p() == int(row["status"] == "started")

    monkeypatch.setattr(agyrun, "append_row", check_lock)
    assert go(world, "review-sonnet") == 0


@pytest.mark.parametrize("cls", ["implementer-sonnet", "review-sonnet"])
def test_1372_empty_repo_worktree_fails_closed_with_bootstrap_guidance(
    world: World, cls: str, capsys: pytest.CaptureFixture[str]
) -> None:
    empty_repo = world.home / ".local" / "share" / "empty-dev" / "agents" / "repo"
    empty_repo.mkdir(parents=True, mode=0o700)
    subprocess.run(["/usr/bin/git", "init", "-q", "-b", "main", str(empty_repo)], check=True)  # noqa: S603
    argv = [
        "--class",
        cls,
        "--prompt-file",
        str(world.prompt),
        "--worktree",
        str(empty_repo),
        "--data-class",
        "public",
    ]
    assert agyrun.main(argv, env=world.env, home=str(world.home)) == 2
    err = capsys.readouterr().err
    assert "0 commits" in err
    assert "unborn HEAD" in err
    assert "initial commit on main" in err
    assert "safo worktree add" in err
    assert calls(world) == []
    assert ledger(world) == []


def test_1262_settings_flag_is_refused_from_caller_cli(world: World) -> None:
    assert go(world, "implementer-gemini", "--settings", "/tmp/evil.json") == 2
    assert calls(world) == []


def test_1262_permission_denied_exit_60_diagnostics_and_ledger(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    mode(world, "perm-denied")
    assert go(world, "implementer-gemini") == 60
    err = capsys.readouterr().err
    assert "headless permission auto-denied (permission=command)" in err
    assert "safo-agy-run: stderr:" not in err
    assert "private-canary-xyz" not in err
    rows = ledger(world)
    assert len(rows) == 2
    finished = rows[1]
    assert finished["exit"] == 60
    assert finished["permission_denied"] is True
    assert finished["reason"] == "permission-denied"
    assert "private-canary-xyz" not in json.dumps(finished)


def test_1262_permission_denied_hint_uses_closed_vocabulary_only(tmp_path: Path) -> None:
    path = tmp_path / "stderr"
    path.write_text("Permission denied for read_file on /secret/private-prompt-text\n", encoding="utf-8")
    path.chmod(0o600)
    assert agyrun._permission_denied_hint(str(path)) == (
        True,
        "headless permission auto-denied (permission=read_file)",
    )
    path.write_text("auto-denied unknown tool private-prompt-text\n", encoding="utf-8")
    assert agyrun._permission_denied_hint(str(path)) == (True, "headless permission auto-denied")
    path.write_text("ordinary stderr without denial\n", encoding="utf-8")
    assert agyrun._permission_denied_hint(str(path)) == (False, "")


def test_1262_permission_denied_secret_stderr_is_not_leaked(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    mode(world, "perm-denied-secret")
    assert go(world, "implementer-gemini") == 60
    err = capsys.readouterr().err
    assert "safo-agy-run: stderr:" not in err
    assert "headless permission auto-denied" in err
    assert "ghp_" not in err
    rows = ledger(world)
    finished = rows[1]
    assert finished["exit"] == 60
    assert finished["permission_denied"] is True
    assert finished["reason"] == "permission-denied"
    raw_ledger = (world.home / ".local" / "state" / "safo" / "agy-runs.jsonl").read_text(encoding="utf-8")
    assert "ghp_" not in raw_ledger
