# SPDX-License-Identifier: Apache-2.0
"""safo-suite (issue #719): heavy work on a configured target. A fake `ra-remote` on PATH, never the runner."""

from __future__ import annotations

import fcntl
import json
import os
import pwd
import re
import stat
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest

from safo import heavy, heavy_report
from safo.errors import ConfigError
from safo.schema import _safe_load

ROOT = Path(__file__).parent.parent
FAKE = """#!/bin/sh
# records one JSON line per call: argv and the RA_ environment; PLAN_RC / RUN_RC pick the exit codes
python3 - "$@" <<'PY'
import json, os, sys
with open(os.environ["FAKE_LOG"], "a") as f:
    env = {k: v for k, v in os.environ.items() if k.startswith("RA_")}
    f.write(json.dumps({"argv": sys.argv[1:], "env": env}) + "\\n")
PY
if printf '%s\n' "$@" | grep -qx safo-probe; then
  seen_prefix=0
  for t in "$@"; do
    if [ "$seen_prefix" -eq 0 ]; then
      if [ "$t" = "safo-probe" ]; then seen_prefix=1; fi
      continue
    fi
    if [ -n "$PROBE_ONLY_FIRST" ] && [ "$t" != "git" ]; then continue; fi
    case "$t" in
      git) if [ -n "$NO_GIT" ]; then echo "safo-probe missing $t"; else echo "safo-probe ok $t"; fi;;
      bash|sh|python3|gh|node) echo "safo-probe ok $t";;
      ssh-keygen) if [ -n "$NO_SSHKEYGEN" ]; then echo "safo-probe missing $t"; else echo "safo-probe ok $t"; fi;;
      curl|jq|rsync|unshare|nft|systemd-analyze|docker) echo "safo-probe missing $t";;
      *) if [ -n "$EXTRA_TOOL_OK" ]; then echo "safo-probe ok $t"; else echo "safo-probe missing $t"; fi;;
    esac
  done
  exit "${PROBE_RC:-0}"
fi
for a in "$@"; do
  if [ "$a" = "--probe" ]; then
    echo "backend=laptop state=ready"
    exit "${PROBE_BACKEND_RC:-0}"
  fi
  if [ "$a" = "--plan" ]; then echo "PLAN would send"; exit "${PLAN_RC:-0}"; fi
done
echo "remote output line"
exit "${RUN_RC:-0}"
"""


def git(cwd: Path, *args: str) -> str:
    env = {
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.com",
        "PATH": os.environ["PATH"],
        "HOME": os.environ["HOME"],
    }
    done = subprocess.run(  # noqa: S603 - fixed argv in a test helper, no shell
        ["git", "-C", str(cwd), *args],  # noqa: S607 - git from PATH, as in every test helper here
        capture_output=True,
        text=True,
        check=True,
        env=env,
    )
    return done.stdout.strip()


@pytest.fixture
def home(_private_home: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    h = _private_home  # conftest: HOME and Path.home() are an empty temporary directory in every test
    user = pwd.struct_passwd(("tester", "x", os.getuid(), os.getgid(), "", str(h), "/bin/sh"))
    monkeypatch.setattr(pwd, "getpwuid", lambda _uid: user)
    (h / ".local" / "share" / "safo-dev" / "agents").mkdir(parents=True)
    monkeypatch.delenv("SAFO_HEAVY_CONFIG", raising=False)
    return h


@pytest.fixture
def repo(home: Path) -> Path:
    r = home / "work" / "repo"
    r.mkdir(parents=True)
    git(r, "init", "-q", "-b", "main")
    (r / "a.txt").write_text("one\n")
    git(r, "add", "a.txt")
    git(r, "commit", "-q", "-m", "one")
    return r


@pytest.fixture
def fake(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    tmp_path.chmod(0o700)
    bindir = tmp_path / "bin"
    bindir.mkdir(mode=0o700)
    script = bindir / "ra-remote"
    script.write_text(FAKE)
    script.chmod(0o755)
    log = tmp_path / "fake.jsonl"
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("FAKE_LOG", str(log))
    monkeypatch.delenv("PLAN_RC", raising=False)
    monkeypatch.delenv("RUN_RC", raising=False)
    return log


def all_calls(log: Path) -> list[dict[str, Any]]:
    return [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []


def is_probe(call: dict[str, Any]) -> bool:
    return "safo-probe" in call["argv"]


def is_backend_probe(call: dict[str, Any]) -> bool:
    return "--probe" in call["argv"]


def calls(log: Path) -> list[dict[str, Any]]:
    """The plan and run calls; preflight and backend reachability probes are counted apart."""
    return [c for c in all_calls(log) if not is_probe(c) and not is_backend_probe(c)]


def probes(log: Path) -> list[dict[str, Any]]:
    return [c for c in all_calls(log) if is_probe(c)]


def backend_probes(log: Path) -> list[dict[str, Any]]:
    return [c for c in all_calls(log) if is_backend_probe(c)]


def write_config(home: Path, body: str) -> Path:
    path = home / "heavy.yaml"
    path.write_text(body)
    return path


CONFIG = """\
version: 1
heavy_work:
  enabled: true
  target: runner-ra-remote
  limits: {timeout_seconds: 900, cpus: 4, memory: 16g, python: "3.12", no_deps: true}
  ra_remote: {host: runner-alias, key: /keys/runner_ed25519, user: ci}
"""


def suite(capsys: pytest.CaptureFixture[str], *args: str, config: Path | None = None) -> tuple[int, str, str]:
    argv = list(args)
    if config is not None:
        argv = ["--config", str(config), *argv]
    code = heavy.main(argv)
    out = capsys.readouterr()
    return code, out.out, out.err


def agents(home: Path) -> Path:
    return home / ".local" / "share" / "safo-dev" / "agents"


# -- config ------------------------------------------------------------------------------------------------------


def test_the_example_loads_and_its_placeholders_are_refused_when_used(home: Path) -> None:
    text = (ROOT / "examples" / "heavy.example.yaml").read_text()
    cfg = heavy.parse_config(_safe_load(text, "example"), "example")
    assert heavy.load_config(write_config(home, text)) == cfg
    assert cfg.target == "runner-ra-remote" and cfg.enabled
    with pytest.raises(ConfigError, match="placeholder"):
        heavy.make_adapter(cfg)


def test_a_missing_config_means_the_documented_defaults(home: Path) -> None:
    cfg = heavy.load_config(None)
    assert (cfg.enabled, cfg.target) == (True, "runner-ra-remote")
    assert (cfg.limits.timeout, cfg.limits.cpus, cfg.limits.memory, cfg.limits.python) == (3600, 8, "32g", "3.13")


@pytest.mark.parametrize(
    "body",
    [
        "version: 2\nheavy_work: {}\n",
        "version: 1\nheavy_work: {mystery: 1}\n",
        "version: 1\nheavy_work: {limits: {timeout_seconds: 1}}\n",
        "version: 1\nheavy_work: {limits: {timeout_seconds: 99999}}\n",
        "version: 1\nheavy_work: {limits: {cpus: 0}}\n",
        "version: 1\nheavy_work: {limits: {memory: 8192m}}\n",
        "version: 1\nheavy_work: {limits: {python: '2.7'}}\n",
        "version: 1\nheavy_work: {enabled: 'yes'}\n",
        "version: 1\nheavy_work: {ra_remote: {host: '-oProxyCommand=x'}}\n",
        "version: 1\nheavy_work: {ra_remote: {user: 'a b'}}\n",
        "version: 1\nheavy_work: {ra_remote: {key: 'relative/key'}}\n",
        "version: 1\nheavy_work: {checkout_root: relative}\n",
        "a: &x 1\nb: *x\n",
        "version: 1\nheavy_work: {preflight: 1}\n",
        "version: 1\nheavy_work: {pytest: {maxfail: 0}}\n",
        "version: 1\nheavy_work: {pytest: {maxfail: 100001}}\n",
        "version: 1\nheavy_work: {pytest: {compact: maybe}}\n",
        "version: 1\nheavy_work: {pytest: {color: yes}}\n",
    ],
)
def test_a_bad_config_is_refused_naming_the_key(home: Path, body: str) -> None:
    with pytest.raises(ConfigError):
        heavy.load_config(write_config(home, body))


def test_an_unknown_target_type_is_a_clear_error(home: Path) -> None:
    cfg = heavy.load_config(write_config(home, "version: 1\nheavy_work: {target: pool}\n"))
    with pytest.raises(ConfigError, match=r"unknown heavy-work target 'pool' \(known: local, runner-ra-remote\)"):
        heavy.make_adapter(cfg)


def test_the_registry_is_the_extension_point(home: Path) -> None:
    class Pool(heavy.Adapter):
        name = "pool"

        def plan_argv(self, job: heavy.Job) -> list[str] | None:
            return None

        def run_argv(self, job: heavy.Job) -> list[str]:
            return ["true"]

        def environment(self, job: heavy.Job) -> dict[str, str]:
            return {}

    heavy.ADAPTERS["pool"] = lambda cfg: Pool()
    try:
        cfg = heavy.load_config(write_config(home, "version: 1\nheavy_work: {target: pool}\n"))
        assert heavy.make_adapter(cfg).name == "pool"
    finally:
        del heavy.ADAPTERS["pool"]


# -- the ra-remote adapter --------------------------------------------------------------------------------------


def test_plan_then_run_with_exact_argv_and_separate_arguments(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = write_config(home, CONFIG)
    hostile = ["pytest", "-k", "a; rm -rf /", "$(touch pwned)", "`x`", "--", "a b"]
    code, out, _ = suite(capsys, "--no-compact", "--fetch", "out/r.xml", str(repo), "--", *hostile, config=cfg)
    sha = git(repo, "rev-parse", "HEAD")
    checkout = agents(home) / f"suite-{sha[:16]}"
    assert code == 0, out
    seen = calls(fake)
    assert [("--plan" in c["argv"]) for c in seen] == [True, False]
    plan, real = seen
    expect = [
        "--timeout", "900", "--cpus", "4", "--memory", "16g", "--py", "3.12", "--no-deps", "--fetch", "out/r.xml",
    ]  # fmt: skip
    assert real["argv"] == [*expect, str(checkout), "--", *hostile]
    assert plan["argv"] == [*expect, "--plan", str(checkout), "--", *hostile]
    assert real["env"] == {
        "RA_RUNNER_HOST": "runner-alias", "RA_RUNNER_KEY": "/keys/runner_ed25519", "RA_RUNNER_USER": "ci",
    }  # fmt: skip
    assert not (home / "pwned").exists() and not Path("pwned").exists()
    assert "PLAN would send" in out and "remote output line" in out
    assert re.search(r"exit=0 log=\S+\.log", out)


def test_the_log_holds_the_output_and_names_the_exit(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RUN_RC", "3")
    code, out, _ = suite(capsys, str(repo), "--", "pytest", config=write_config(home, CONFIG))
    assert code == 3
    found = re.search(r"log=(\S+\.log)", out)
    assert found is not None
    log = Path(found.group(1))
    assert log.parent == home / ".local" / "share" / "safo-dev" / "runner-logs"
    assert "remote output line" in log.read_text()
    assert stat.S_IMODE(log.stat().st_mode) == 0o600 and stat.S_IMODE(log.parent.stat().st_mode) == 0o700
    assert "exit=3" in out


def test_the_checkout_is_a_detached_worktree_of_the_exact_commit_and_the_caller_is_untouched(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (repo / "dirty.txt").write_text("uncommitted\n")
    before = (git(repo, "rev-parse", "HEAD"), git(repo, "status", "--porcelain"), git(repo, "branch", "--show-current"))
    sha = git(repo, "rev-parse", "HEAD")
    checkout = agents(home) / f"suite-{sha[:16]}"
    # Inspect the detached checkout while it runs locally, then verify auto-cleanup afterwards.
    inspect_script = (
        "import pathlib, subprocess, sys; "
        "head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(); "
        "br = subprocess.check_output(['git', 'branch', '--show-current'], text=True).strip(); "
        "assert not pathlib.Path('dirty.txt').exists(); "
        "print(f'HEAD={head} BR={br}')"
    )
    code, out, _ = suite(
        capsys, "--local", str(repo), "--", sys.executable, "-c", inspect_script, config=write_config(home, CONFIG)
    )
    assert code == 0
    assert f"HEAD={sha} BR=" in out
    assert not checkout.exists(), "temporary suite-* checkout must be cleaned up automatically after the run"
    assert list(agents(home).iterdir()) == []
    after = (git(repo, "rev-parse", "HEAD"), git(repo, "status", "--porcelain"), git(repo, "branch", "--show-current"))
    assert after == before
    assert "uncommitted" in out and "not sent" in out
    # A second run on a new commit also cleans up its own suite-* worktree cleanly.
    (repo / "a.txt").write_text("two\n")
    git(repo, "commit", "-q", "-am", "two")
    assert suite(capsys, str(repo), "--", "true", config=write_config(home, CONFIG))[0] == 0
    assert list(agents(home).iterdir()) == []


@pytest.mark.parametrize("change", ["modified", "staged", "untracked", "ignored"])
def test_reused_checkout_must_be_clean(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str], change: str
) -> None:
    (repo / ".gitignore").write_text("ignored.txt\n")
    git(repo, "add", ".gitignore")
    git(repo, "commit", "-q", "-m", "ignore generated file")
    sha = git(repo, "rev-parse", "HEAD")
    checkout = heavy.ensure_checkout(repo, sha, agents(home))
    assert heavy.ensure_checkout(repo, sha, agents(home)) == checkout
    stray = checkout / ("a.txt" if change in {"modified", "staged"} else f"{change}.txt")
    stray.write_text("unexpected content")
    if change == "staged":
        git(checkout, "add", "a.txt")
    code, _, err = suite(capsys, "--local", str(repo), "--", "true")
    assert code == 2 and "not clean" in err
    assert all_calls(fake) == []
    assert stray.read_text() == "unexpected content"


@pytest.mark.parametrize("flag", ["--assume-unchanged", "--skip-worktree"])
def test_reused_checkout_refuses_hidden_changes(home: Path, repo: Path, flag: str) -> None:
    sha = git(repo, "rev-parse", "HEAD")
    root = agents(home)
    checkout = heavy.ensure_checkout(repo, sha, root)
    assert heavy.ensure_checkout(repo, sha, root) == checkout

    git(checkout, "update-index", flag, "a.txt")
    (checkout / "a.txt").write_text("hidden change\n")
    assert git(checkout, "status", "--porcelain", "--untracked-files=all", "--ignored") == ""
    with pytest.raises(heavy.Refused, match="not clean"):
        heavy.ensure_checkout(repo, sha, root)


def test_an_explicit_commit_is_checked_out(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    first = git(repo, "rev-parse", "HEAD")
    (repo / "a.txt").write_text("two\n")
    git(repo, "commit", "-q", "-am", "two")
    code, out, _ = suite(
        capsys,
        "--local",
        "--commit",
        first,
        str(repo),
        "--",
        sys.executable,
        "-c",
        "from pathlib import Path; print('CONTENT=' + Path('a.txt').read_text().strip())",
        config=write_config(home, CONFIG),
    )
    assert code == 0 and "CONTENT=one" in out
    assert not (agents(home) / f"suite-{first[:16]}").exists()


@pytest.mark.parametrize("ref", ["--upload-pack=x", "-h", "nope", "a\x00b", ""])
def test_a_hostile_or_unknown_commit_is_refused(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str], ref: str
) -> None:
    code, _, err = suite(capsys, "--commit", ref, str(repo), "--", "true", config=write_config(home, CONFIG))
    assert code == 2 and "refused" in err and calls(fake) == []


def test_a_directory_that_is_not_a_worktree_root_is_refused(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sub = repo / "sub"
    sub.mkdir()
    for target in (sub, home):
        code, _, err = suite(capsys, str(target), "--", "true", config=write_config(home, CONFIG))
        assert code == 2 and "refused" in err
    assert calls(fake) == []


def test_with_uncommitted_needs_the_worktree_itself_under_the_allowed_folder(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = write_config(home, CONFIG)
    code, _, err = suite(capsys, "--with-uncommitted", str(repo), "--", "true", config=cfg)
    assert code == 2 and "allowed folder" in err and calls(fake) == []
    inside = agents(home) / "mine"
    git(repo, "worktree", "add", "-q", "--detach", str(inside))
    (inside / "new.txt").write_text("x\n")
    code, _, _ = suite(capsys, "--with-uncommitted", str(inside), "--", "true", config=cfg)
    assert code == 0
    assert all("--with-uncommitted" in c["argv"] and str(inside) in c["argv"] for c in calls(fake))
    # the flag is absent when not asked for
    fake.unlink()
    assert suite(capsys, str(inside), "--", "true", config=cfg)[0] == 0
    assert all("--with-uncommitted" not in c["argv"] for c in calls(fake))


def test_a_symlink_into_the_allowed_folder_pointing_outside_is_refused(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    link = agents(home) / "sneaky"
    link.symlink_to(repo)
    code, _, err = suite(capsys, "--with-uncommitted", str(link), "--", "true", config=write_config(home, CONFIG))
    assert code == 2 and "allowed folder" in err and calls(fake) == []


def test_a_symlink_where_the_checkout_would_go_is_refused(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    sha = git(repo, "rev-parse", "HEAD")
    (agents(home) / f"suite-{sha[:16]}").symlink_to(elsewhere)
    code, _, err = suite(capsys, str(repo), "--", "true", config=write_config(home, CONFIG))
    assert code == 2 and "refused" in err and calls(fake) == [] and list(elsewhere.iterdir()) == []


def test_an_existing_checkout_of_another_repo_is_refused(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sha = git(repo, "rev-parse", "HEAD")
    other = home / "work" / "other"
    other.mkdir()
    git(other, "init", "-q", "-b", "main")
    (other / "b").write_text("b\n")
    git(other, "add", "b")
    git(other, "commit", "-q", "-m", "b")
    git(other, "worktree", "add", "-q", "--detach", str(agents(home) / f"suite-{sha[:16]}"))
    code, _, err = suite(capsys, str(repo), "--", "true", config=write_config(home, CONFIG))
    assert code == 2 and "refused" in err and calls(fake) == []


def test_plan_only_runs_nothing(home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = suite(capsys, "--plan-only", str(repo), "--", "pytest", config=write_config(home, CONFIG))
    assert code == 0 and "PLAN would send" in out
    assert [("--plan" in c["argv"]) for c in calls(fake)] == [True]


@pytest.mark.parametrize(
    "flags",
    [
        ["--timeout", "1"],
        ["--cpus", "99"],
        ["--memory", "x"],
        ["--py", "2.7"],
        ["--fetch", "/abs"],
        ["--fetch", "../up"],
    ],
)
def test_bad_overrides_are_refused(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str], flags: list[str]
) -> None:
    code, _, err = suite(capsys, *flags, str(repo), "--", "true", config=write_config(home, CONFIG))
    assert code == 2 and "refused" in err and calls(fake) == []


def test_no_command_is_a_usage_error(home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert suite(capsys, str(repo), config=write_config(home, CONFIG))[0] == 2
    assert suite(capsys, str(repo), "--", config=write_config(home, CONFIG))[0] == 2


# -- unavailable target and the one fallback --------------------------------------------------------------------


@pytest.mark.parametrize(
    "plan_rc,run_rc,word",
    [("0", "255", "unreachable"), ("0", "75", "busy"), ("2", "0", "refused"), ("255", "0", "unreachable")],
)
def test_an_unavailable_target_stops_names_why_and_offers_the_one_local_fallback(
    home: Path,
    repo: Path,
    fake: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    plan_rc: str,
    run_rc: str,
    word: str,
) -> None:
    monkeypatch.setenv("PLAN_RC", plan_rc)
    monkeypatch.setenv("RUN_RC", run_rc)
    code, out, err = suite(capsys, str(repo), "--", "touch", str(home / "ran"), config=write_config(home, CONFIG))
    text = out + err
    assert code == 75 and word in text and "unavailable" in text and "--local" in text
    assert not (home / "ran").exists()
    assert text.count("--local") == 1  # exactly one fallback is offered
    # the real run is not attempted after a refused or unreachable plan
    if plan_rc != "0":
        assert [("--plan" in c["argv"]) for c in calls(fake)] == [True]


def test_the_local_flag_runs_niced_never_on_the_target_and_in_the_exact_checkout(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = suite(
        capsys,
        "--local",
        str(repo),
        "--",
        sys.executable,
        "-c",
        "import os;print('nice', os.nice(0), os.getcwd())",
        config=write_config(home, CONFIG),
    )
    sha = git(repo, "rev-parse", "HEAD")
    assert code == 0 and calls(fake) == []
    assert f"nice {min(19, os.nice(0) + 10)} {agents(home) / f'suite-{sha[:16]}'}" in out


def test_one_heavy_local_job_at_a_time(home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]) -> None:
    logs = home / ".local" / "share" / "safo-dev" / "runner-logs"
    logs.mkdir(parents=True, mode=0o700)
    with (logs / "heavy-local.lock").open("w") as held:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        code, out, err = suite(
            capsys, "--local", str(repo), "--", "touch", str(home / "ran"), config=write_config(home, CONFIG)
        )
    assert code == 75 and "another heavy local job" in out + err and not (home / "ran").exists()
    # the lock is released afterwards, so a second run goes through
    assert suite(capsys, "--local", str(repo), "--", "true", config=write_config(home, CONFIG))[0] == 0


def test_disabled_offload_runs_locally_without_the_target(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = write_config(home, "version: 1\nheavy_work: {enabled: false}\n")
    code, out, _ = suite(capsys, str(repo), "--", sys.executable, "-c", "print('hello local')", config=cfg)
    assert code == 0 and "hello local" in out and calls(fake) == []


def test_the_local_target_type_needs_no_runner_settings(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = write_config(home, "version: 1\nheavy_work: {target: local}\n")
    assert suite(capsys, str(repo), "--", "true", config=cfg)[0] == 0 and calls(fake) == []


def test_an_unknown_target_stops_the_command(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = write_config(home, "version: 1\nheavy_work: {target: pool}\n")
    code, _, err = suite(capsys, str(repo), "--", "true", config=cfg)
    assert code == 2 and "unknown heavy-work target" in err


def test_output_from_the_command_cannot_forge_a_workflow_command(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = suite(
        capsys,
        "--local",
        str(repo),
        "--",
        sys.executable,
        "-c",
        "print('::error::forged')",
        config=write_config(home, CONFIG),
    )
    assert code == 0 and "::error::forged" not in out and "forged" in out


# -- guards on the source ---------------------------------------------------------------------------------------

FORBIDDEN = [
    (re.compile(r"shell\s*=\s*" + "Tr" + "ue"), "a shell string"),
    (re.compile(r"os\.system|os\.popen"), "a shell string"),
    (re.compile(r"/etc/ra-remote|allow-private|\.config/ra-remote|\.ssh"), "a ra-remote control file or ssh path"),
]


def forbidden_in(text: str) -> list[str]:
    return [why for pattern, why in FORBIDDEN if pattern.search(text)]


def test_the_module_builds_no_shell_string_and_names_no_control_file() -> None:
    for name in ("heavy.py", "heavy_report.py"):
        source = (ROOT / "src" / "safo" / name).read_text()
        assert len(source) > 2000  # something was collected
        assert forbidden_in(source) == []
    # negative cases: the guard bites
    assert forbidden_in("subprocess.run(x, shell=" + "Tr" + "ue)") == ["a shell string"]
    assert forbidden_in("open('/etc/ra-remote/deny', 'w')") == ["a ra-remote control file or ssh path"]


def test_the_entry_point_is_registered() -> None:
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert meta["project"]["scripts"]["safo-suite"] == "safo.heavy:run"


# -- preflight, compact pytest arguments and the summary ----------------------------------------------------------


def real_argv(log: Path) -> list[str]:
    argv: list[str] = [c for c in calls(log) if "--plan" not in c["argv"]][-1]["argv"]
    return argv


def test_a_preflight_probe_runs_through_the_same_path_before_the_job(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = suite(capsys, str(repo), "--", "true", config=write_config(home, CONFIG))
    assert code == 0 and "every required tool is present" in out
    (probe,) = probes(fake)
    argv = probe["argv"]
    assert argv[argv.index("--") + 1 : argv.index("--") + 3] == ["sh", "-c"]
    assert "--no-deps" in argv and argv[argv.index("--timeout") + 1] == "120" and "ssh-keygen" in argv
    assert probe["env"]["RA_RUNNER_HOST"] == "runner-alias"
    order = [
        (
            "backend-probe"
            if is_backend_probe(c)
            else ("probe" if is_probe(c) else ("plan" if "--plan" in c["argv"] else "run"))
        )
        for c in all_calls(fake)
    ]
    assert order == ["plan", "backend-probe", "probe", "run"]


def test_a_missing_required_tool_stops_before_the_run_with_a_clear_message(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # Core required tool missing (git): stops with exit 3 and does not emit an irrelevant OpenSSH hint.
    monkeypatch.setenv("NO_GIT", "1")
    code, out, err = suite(capsys, str(repo), "--", "pytest", config=write_config(home, CONFIG))
    assert code == 3 and "git" in err and "owner-side" in err and "OpenSSH client" not in err
    assert "optional tools missing" in out and "curl" in out
    assert [
        c for c in all_calls(fake) if not is_probe(c) and not is_backend_probe(c) and "--plan" not in c["argv"]
    ] == []  # no real run
    monkeypatch.delenv("NO_GIT", raising=False)
    fake.unlink()

    # ssh-keygen missing when explicitly required via --require-tool: stops with exit 3 and OpenSSH hint.
    monkeypatch.setenv("NO_SSHKEYGEN", "1")
    code_ssh, out_ssh, err_ssh = suite(
        capsys, "--require-tool", "ssh-keygen", str(repo), "--", "pytest", config=write_config(home, CONFIG)
    )
    assert code_ssh == 3 and "ssh-keygen" in err_ssh and "OpenSSH client" in err_ssh and "owner-side" in err_ssh
    assert "optional tools missing" in out_ssh and "ssh-keygen" not in out_ssh.split("optional tools missing", 1)[1]
    assert [
        c for c in all_calls(fake) if not is_probe(c) and not is_backend_probe(c) and "--plan" not in c["argv"]
    ] == []


def test_check_mode_needs_no_command_and_reports_the_exit(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    code, out, _ = suite(capsys, "--check", str(repo), config=write_config(home, CONFIG))
    assert code == 0 and "outcome=ok" in out
    assert [("--plan" in c["argv"]) for c in probes(fake)] == [True, False]  # the probe's plan, then the probe
    # Missing ssh-keygen alone stays green by default (reported as optional, not blocking py313 containers).
    monkeypatch.setenv("NO_SSHKEYGEN", "1")
    code_opt, out_opt, err_opt = suite(capsys, "--check", str(repo), config=write_config(home, CONFIG))
    assert code_opt == 0 and "preflight=ok" in out_opt and "ssh-keygen" in out_opt and err_opt == ""
    # Declaring ssh-keygen required via --require-tool enforces it with exit 3.
    code_req, _, err_req = suite(
        capsys, "--check", "--require-tool", "ssh-keygen", str(repo), config=write_config(home, CONFIG)
    )
    assert code_req == 3 and "ssh-keygen" in err_req and "OpenSSH client" in err_req


@pytest.mark.parametrize("how", ["flag", "config"])
def test_the_preflight_can_be_switched_off(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str], how: str
) -> None:
    body = CONFIG if how == "flag" else CONFIG.replace("  enabled: true\n", "  enabled: true\n  preflight: false\n")
    args = ["--no-preflight"] if how == "flag" else []
    assert suite(capsys, *args, str(repo), "--", "true", config=write_config(home, body))[0] == 0
    assert probes(fake) == []


def test_an_unanswered_probe_stops_before_the_job_unless_no_preflight(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PROBE_RC", "1")
    monkeypatch.setenv("NO_SSHKEYGEN", "")  # the probe answers with ok lines but exits 1: not trusted
    code, out, err = suite(capsys, str(repo), "--", "true", config=write_config(home, CONFIG))
    assert code == heavy.EXIT_PREREQ and "could not be verified" in err and "preflight=unverified" in out
    assert [("--plan" in c["argv"]) for c in calls(fake)] == [True]  # real job did not run
    fake.unlink()
    code_skip, _, _ = suite(capsys, "--no-preflight", str(repo), "--", "true", config=write_config(home, CONFIG))
    assert code_skip == 0 and [("--plan" in c["argv"]) for c in calls(fake)] == [True, False]


def test_a_probe_that_finds_the_runner_unreachable_stops_like_the_job(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PROBE_RC", "255")
    code, out, err = suite(capsys, str(repo), "--", "true", config=write_config(home, CONFIG))
    assert code == 75 and "unreachable" in out + err


def test_pytest_gets_compact_arguments_after_its_name_and_the_callers_choices_win(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = write_config(home, CONFIG)
    assert suite(capsys, str(repo), "--", "python", "-m", "pytest", "tests/", config=cfg)[0] == 0
    argv = real_argv(fake)
    assert argv[argv.index("--") + 1 :] == [
        "python",
        "-m",
        "pytest",
        "-q",
        "--tb=line",
        "-rfE",
        "--maxfail=500",
        "tests/",
    ]
    fake.unlink()
    assert (
        suite(capsys, str(repo), "--", "pytest", "-vv", "--tb=short", "--maxfail=3", "-rA", "-k", "x", config=cfg)[0]
        == 0
    )
    argv = real_argv(fake)
    assert argv[argv.index("--") + 1 :] == ["pytest", "-vv", "--tb=short", "--maxfail=3", "-rA", "-k", "x"]
    fake.unlink()
    assert suite(capsys, "--no-compact", str(repo), "--", "pytest", "tests/", config=cfg)[0] == 0
    assert real_argv(fake)[-2:] == ["pytest", "tests/"]
    fake.unlink()
    assert suite(capsys, str(repo), "--", "scripts/gate.sh", "pytest", config=cfg)[0] == 0
    assert real_argv(fake)[-2:] == ["scripts/gate.sh", "pytest"]


def test_the_maxfail_default_comes_from_the_config(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    body = CONFIG + "  pytest: {maxfail: 40}\n"
    assert suite(capsys, str(repo), "--", "pytest", config=write_config(home, body))[0] == 0
    assert "--maxfail=40" in real_argv(fake)


def test_the_summary_is_printed_from_the_streamed_output(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    script = (
        "print('ERROR tests/a.py::t1 - FileNotFoundError: [Errno 2] No such file or directory: \\'ssh-keygen\\'')\n"
        "print('ERROR tests/a.py::t2 - FileNotFoundError: [Errno 2] No such file or directory: \\'ssh-keygen\\'')\n"
        "print('FAILED tests/b.py::t3 - AssertionError: assert 1 == 2')\n"
        "print('2 errors, 1 failed, 7 passed in 3.21s')\n"
    )
    code, out, _ = suite(
        capsys, "--local", str(repo), "--", sys.executable, "-c", script, config=write_config(home, CONFIG)
    )
    assert code == 0
    assert "summary: 2 errors, 1 failed, 7 passed in 3.21s" in out and "failed=1 errored=2" in out
    assert "2 x FileNotFoundError" in out and "1 x AssertionError" in out


def test_a_truncated_probe_is_not_trusted_as_verified(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PROBE_ONLY_FIRST", "1")  # exit 0 but only one tool line: the rest were never checked
    code, _, err = suite(capsys, "--check", str(repo), config=write_config(home, CONFIG))
    assert code == heavy.EXIT_PREREQ and "could not be verified" in err
    code, _, err = suite(capsys, str(repo), "--", "true", config=write_config(home, CONFIG))
    assert code == heavy.EXIT_PREREQ and "could not be verified" in err


def test_a_root_through_a_symlink_or_open_to_others_is_refused(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    real = tmp_path / "elsewhere"
    real.mkdir()
    link = home / ".local" / "share" / "safo-dev" / "linked"
    link.symlink_to(real)
    body = CONFIG.replace("ra_remote:", f"checkout_root: {link / 'agents'}\n  ra_remote:")
    code, _, err = suite(capsys, str(repo), "--", "true", config=write_config(home, body))
    assert code == 2 and "refused" in err and not (real / "agents").exists() and calls(fake) == []
    open_root = home / ".local" / "share" / "safo-dev" / "open"
    open_root.mkdir(mode=0o700)
    open_root.chmod(0o777)
    body = CONFIG.replace("ra_remote:", f"checkout_root: {open_root}\n  ra_remote:")
    code, _, err = suite(capsys, str(repo), "--", "true", config=write_config(home, body))
    assert code == 2 and "refused" in err and calls(fake) == []


def test_an_existing_log_folder_open_to_others_is_closed_to_them(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    logs = home / ".local" / "share" / "safo-dev" / "runner-logs"
    logs.mkdir(parents=True)
    logs.chmod(0o755)
    assert suite(capsys, str(repo), "--", "true", config=write_config(home, CONFIG))[0] == 0
    assert stat.S_IMODE(logs.stat().st_mode) == 0o700


def test_local_with_uncommitted_runs_a_worktree_anywhere(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (repo / "new.txt").write_text("x\n")  # the repo is outside the allowed folder
    cfg = write_config(home, CONFIG)
    code, _, err = suite(capsys, "--local", "--with-uncommitted", str(repo), "--", "true", config=cfg)
    assert code == 0 and "allowed folder" not in err and calls(fake) == []
    code, _, err = suite(capsys, "--with-uncommitted", str(repo), "--", "true", config=cfg)
    assert code == 2 and "allowed folder" in err  # the remote path still needs it


def test_profile_backend_and_wait_pass_through_and_omit_py(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = write_config(home, CONFIG)
    code, _, _ = suite(
        capsys,
        "--no-preflight",
        "--profile",
        "node",
        "--backend",
        "laptop",
        "--wait",
        "45",
        str(repo),
        "--",
        "npm",
        "test",
        config=cfg,
    )
    assert code == 0
    argv = real_argv(fake)
    assert "--backend" in argv and argv[argv.index("--backend") + 1] == "laptop"
    assert "--profile" in argv and argv[argv.index("--profile") + 1] == "node"
    assert "--wait" in argv and argv[argv.index("--wait") + 1] == "45"
    assert "--py" not in argv


@pytest.mark.parametrize(
    "flags",
    [
        ["--profile", "node", "--py", "3.13"],
        ["--profile", "bogus"],
        ["--backend", "Bad_Name"],
        ["--local", "--backend", "laptop"],
        ["--wait", "-1"],
        ["--wait", "3601"],
    ],
)
def test_bad_profile_backend_or_wait_is_refused(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str], flags: list[str]
) -> None:
    code, _, err = suite(capsys, *flags, str(repo), "--", "true", config=write_config(home, CONFIG))
    assert code == 2 and "refused" in err and calls(fake) == []


def test_probe_refuses_trailing_command(home: Path, fake: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = suite(capsys, "--probe", "--", "pytest", config=write_config(home, CONFIG))
    assert code == 2 and "--probe" in err
    assert all_calls(fake) == []


def test_probe_runs_read_only_without_creating_a_checkout(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = write_config(home, "version: 1\nheavy_work:\n  enabled: true\n  target: runner-ra-remote\n")
    code, out, _ = suite(capsys, "--probe", "--backend", "laptop", config=cfg)
    assert code == 0 and "backend=laptop state=ready" in out
    assert list(agents(home).iterdir()) == []
    assert backend_probes(fake) == [{"argv": ["--backend", "laptop", "--probe"], "env": {}}]
    monkeypatch.setenv("PROBE_BACKEND_RC", "75")
    code_busy, _, _ = suite(capsys, "--probe", config=cfg)
    assert code_busy == 75
    code_local, out_local, _ = suite(capsys, "--local", "--probe", config=cfg)
    assert code_local == 0 and "target=local state=ready" in out_local
    assert not heavy.log_dir().exists()


def test_local_probe_checks_the_job_lock_without_staging_or_running(
    home: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    logs = heavy.private_dir(heavy.log_dir())
    with heavy.local_slot(logs) as held:
        assert held
        code, out, _ = suite(capsys, "--local", "--probe")
        assert code == 75 and "target=local state=busy" in out and "ready" not in out
    code, out, _ = suite(capsys, "--local", "--probe")
    assert code == 0 and "target=local state=ready" in out
    assert list(logs.iterdir()) == [logs / heavy.LOCK_NAME]
    assert not list(agents(home).iterdir()) and not all_calls(fake)


def test_local_probe_refuses_an_invalid_lock(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (heavy.private_dir(heavy.log_dir()) / heavy.LOCK_NAME).mkdir()
    code, out, err = suite(capsys, "--local", "--probe")
    assert code == 2 and "not a regular file" in err and "ready" not in out


def test_local_probe_refuses_an_explicit_backend(home: Path, fake: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = suite(capsys, "--local", "--backend", "laptop", "--probe")
    assert code == 2 and "--local" in err and "--backend" in err and not all_calls(fake)


@pytest.mark.parametrize(
    "body",
    [
        "version: 1\nheavy_work:\n  enabled: false\n",
        "version: 1\nheavy_work:\n  enabled: true\n  target: local\n",
    ],
)
def test_local_config_refuses_an_explicit_backend(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str], body: str
) -> None:
    cfg = write_config(home, body)
    code_probe, _, err_probe = suite(capsys, "--backend", "laptop", "--probe", config=cfg)
    assert code_probe == 2 and "--backend" in err_probe and not all_calls(fake)
    code_run, _, err_run = suite(capsys, "--backend", "laptop", str(repo), "--", "true", config=cfg)
    assert code_run == 2 and "--backend" in err_run and not all_calls(fake)


@pytest.mark.parametrize(
    "body",
    [
        "version: 1\nheavy_work: {limits: {profile: python}}\n",
        "version: 1\nheavy_work: {limits: {wait_seconds: 5000}}\n",
        "version: 1\nheavy_work: {ra_remote: {backend: '../bad'}}\n",
    ],
)
def test_bad_profile_wait_or_backend_config_is_refused(home: Path, body: str) -> None:
    with pytest.raises(ConfigError):
        heavy.load_config(write_config(home, body))


def test_ra_remote_wall_seconds_includes_wait_seconds() -> None:
    adapter = heavy.RaRemoteAdapter(heavy.RaRemoteSettings())
    job = heavy.Job(checkout=Path("."), command=("pytest",), limits=heavy.Limits(timeout=3600, wait_seconds=3600))
    assert adapter.wall_seconds(job) == float(3600 + 3600) + heavy.WALL_SLACK_SECONDS


def test_preflight_preserves_profile_and_wait_seconds(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = write_config(home, CONFIG)
    code, _, _ = suite(
        capsys,
        "--profile",
        "node",
        "--wait",
        "30",
        str(repo),
        "--",
        "npm",
        "test",
        config=cfg,
    )
    assert code == 0
    probe_calls = [c["argv"] for c in all_calls(fake) if "safo-probe" in c["argv"] and "--plan" not in c["argv"]]
    assert probe_calls
    argv = probe_calls[0]
    assert "--profile" in argv and argv[argv.index("--profile") + 1] == "node"
    assert "--wait" in argv and argv[argv.index("--wait") + 1] == "30"
    assert "--py" not in argv


def test_probe_caps_oversize_output(
    home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    tmp_path.chmod(0o700)
    noisy = tmp_path / "noisy-ra-remote"
    noisy.write_text(
        f"#!/bin/sh\npython3 -c 'import sys; sys.stdout.write(\"a\" * {heavy.PROBE_MAX_BYTES + 4096})'\n",
        encoding="utf-8",
    )
    noisy.chmod(0o700)
    cfg = write_config(
        home,
        f"version: 1\nheavy_work:\n  enabled: true\n  target: runner-ra-remote\n  ra_remote:\n    command: {noisy}\n",
    )
    code, _, err = suite(capsys, "--probe", config=cfg)
    assert code == heavy.EXIT_REFUSED
    assert "exceeded size limit" in err


def test_probe_timeout_kills_process_group(
    home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    tmp_path.chmod(0o700)
    pid_file = tmp_path / "grandchild.pid"
    hung = tmp_path / "hung-ra-remote"
    hung.write_text(
        f"#!/bin/sh\nsleep 30 &\necho $! > {pid_file}\nwait\n",
        encoding="utf-8",
    )
    hung.chmod(0o700)
    cfg = write_config(
        home,
        f"version: 1\nheavy_work:\n  enabled: true\n  target: runner-ra-remote\n  ra_remote:\n    command: {hung}\n",
    )
    monkeypatch.setattr(heavy, "PROBE_WALL_SECONDS", 0.3)
    code, _, err = suite(capsys, "--probe", config=cfg)
    assert code == heavy.EXIT_TIMEOUT
    assert "timed out" in err
    if pid_file.exists():
        child_pid = int(pid_file.read_text(encoding="utf-8").strip())
        with pytest.raises(ProcessLookupError):
            os.kill(child_pid, 0)


def test_trusted_ai_run_rejects_writable_parent_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tmp_path.chmod(0o700)
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    bad_bin = tmp_path / "writable-bin"
    bad_bin.mkdir()
    bad_bin.chmod(0o777)
    bad_ai = bad_bin / "ai-run"
    bad_ai.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    bad_ai.chmod(0o755)

    good_bin = tmp_path / "safe-bin"
    good_bin.mkdir(mode=0o700)
    good_ai = good_bin / "ai-run"
    good_ai.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    good_ai.chmod(0o755)

    monkeypatch.delenv("SAFO_LOCAL_NO_AI_RUN", raising=False)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/dev/null")
    monkeypatch.setenv("PATH", str(bad_bin))
    assert heavy._trusted_ai_run() is None

    monkeypatch.setenv("PATH", f"{bad_bin}{os.pathsep}{good_bin}")
    assert heavy._trusted_ai_run() == str(good_ai)


# -- #1226: fast-fail reachability probe, bounded tunnel check, and transport vs preflight separation --------------


def _make_fake_twingate(tmp_path: Path, body: str, *, mode: int = 0o700) -> Path:
    tmp_path.chmod(0o700)
    bindir = tmp_path / "twbin"
    bindir.mkdir(mode=0o700, exist_ok=True)
    script = bindir / "twingate"
    script.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
    script.chmod(mode)
    return bindir


def _extract_log(out: str) -> Path:
    found = re.search(r"log=(\S+\.log)", out)
    assert found is not None, f"missing log= path in output: {out!r}"
    return Path(found.group(1))


def test_fast_fail_probe_stops_before_preflight_or_archive_transfer_when_unreachable(
    home: Path,
    repo: Path,
    fake: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    twbin = _make_fake_twingate(tmp_path, "echo online\nexit 0")
    monkeypatch.setattr(heavy, "TUNNEL_SEARCH_DIRS", (twbin,))
    monkeypatch.setenv("PROBE_BACKEND_RC", "255")
    code, out, err = suite(capsys, str(repo), "--", "pytest", config=write_config(home, CONFIG))
    assert code == heavy.EXIT_UNAVAILABLE
    assert "transport=unreachable" in out and "outcome=unreachable" in out
    assert "tunnel=online:" in err and "connector/resource" in err
    assert "another reachable homelab service does not prove" in err
    assert "sudo systemctl restart twingate" in err and "sshd" in err
    # Neither preflight nor archive transfer ran after --probe returned 255.
    assert probes(fake) == []
    assert [("--plan" in c["argv"]) for c in calls(fake)] == [True]
    assert len(backend_probes(fake)) == 1
    log_text = _extract_log(out).read_text(encoding="utf-8")
    assert "transport=unreachable" in log_text and "tunnel=online:" in log_text


def test_fast_fail_probe_timeout_stops_before_archive_transfer(
    home: Path,
    repo: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tmp_path.chmod(0o700)
    pid_file = tmp_path / "fast-probe.pid"
    run_marker = tmp_path / "real-run-called"
    script = tmp_path / "hung-probe-ra-remote"
    script.write_text(
        f"""#!/bin/sh
for a in "$@"; do
  if [ "$a" = "--plan" ]; then echo "PLAN ok"; exit 0; fi
  if [ "$a" = "--probe" ]; then sleep 30 & echo $! > {pid_file}; wait; fi
done
touch {run_marker}
exit 0
""",
        encoding="utf-8",
    )
    script.chmod(0o700)
    cfg = write_config(
        home,
        f"version: 1\nheavy_work:\n  enabled: true\n  target: runner-ra-remote\n  ra_remote:\n    command: {script}\n",
    )
    monkeypatch.setattr(heavy, "PROBE_WALL_SECONDS", 0.3)
    code, out, err = suite(capsys, "--no-preflight", str(repo), "--", "true", config=cfg)
    assert code == heavy.EXIT_UNAVAILABLE
    assert "timed out" in err and "transport=unreachable" in out and "outcome=unreachable" in out
    assert not run_marker.exists()
    if pid_file.exists():
        child_pid = int(pid_file.read_text(encoding="utf-8").strip())
        with pytest.raises(ProcessLookupError):
            os.kill(child_pid, 0)


def test_fast_fail_probe_busy_stops_without_wait_and_continues_with_wait(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PROBE_BACKEND_RC", "75")
    cfg = write_config(home, CONFIG)
    code, out, err = suite(capsys, str(repo), "--", "true", config=cfg)
    assert code == heavy.EXIT_UNAVAILABLE
    assert "transport=reachable" in out and "outcome=busy" in out
    assert "tunnel=" not in err
    assert [("--plan" in c["argv"]) for c in calls(fake)] == [True]
    assert probes(fake) == []

    fake.unlink()
    code_wait, out_wait, _ = suite(capsys, "--wait", "30", str(repo), "--", "true", config=cfg)
    assert code_wait == 0 and "outcome=ok" in out_wait
    assert [("--plan" in c["argv"]) for c in calls(fake)] == [True, False]


@pytest.mark.parametrize(
    "legacy_stderr",
    [
        "echo 'ra-remote: warning: /system/deny is absent; using the per-user file /user/deny' >&2\n"
        "echo 'ra-remote: unknown option: --probe' >&2",
        "echo 'usage: ra-remote [options] WORKTREE -- COMMAND' >&2\n"
        "echo 'ra-remote: error: unrecognized arguments: --probe' >&2",
    ],
)
def test_fast_fail_probe_falls_back_gracefully_for_older_ra_remote_without_probe(
    home: Path, repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], legacy_stderr: str
) -> None:
    tmp_path.chmod(0o700)
    ran_marker = tmp_path / "older-ran"
    legacy = tmp_path / "legacy-ra-remote"
    legacy.write_text(
        f"""#!/bin/sh
for a in "$@"; do
  if [ "$a" = "--probe" ]; then
    {legacy_stderr}
    exit 2
  fi
  if [ "$a" = "--plan" ]; then
    echo "PLAN legacy"
    exit 0
  fi
done
touch {ran_marker}
echo "legacy ran ok"
exit 0
""",
        encoding="utf-8",
    )
    legacy.chmod(0o700)
    cfg = write_config(
        home,
        f"version: 1\nheavy_work:\n  enabled: true\n  target: runner-ra-remote\n  ra_remote:\n    command: {legacy}\n",
    )
    code, out, _ = suite(capsys, "--no-preflight", str(repo), "--", "true", config=cfg)
    assert code == 0
    assert "does not support --probe; continuing without fast-fail probe" in out
    assert "legacy ran ok" in out and "transport=reachable" in out
    assert ran_marker.exists()


@pytest.mark.parametrize(
    "probe_script",
    [
        "echo 'ra-remote: refused: private-host.internal /keys/secret_ed25519' >&2; exit 2",
        "echo 'ra-remote: refused: deny rule matched' >&2; echo 'ra-remote: unknown option: --probe' >&2; exit 2",
        "echo 'ra-remote: warning: access denied' >&2; echo 'ra-remote: unknown option: --probe' >&2; exit 2",
        "echo 'ra-remote: refused: bad key' >&2; echo 'usage: ra-remote' >&2; "
        "echo 'ra-remote: error: unrecognized arguments: --probe' >&2; exit 2",
        "echo 'usage: ra-remote' >&2; echo 'ra-remote: error: unrecognized arguments: --probe --extra' >&2; exit 2",
        "echo 'ra-remote: unknown option: --probe'; exit 2",
        "echo 'ra-remote: refused: unknown option --probe in deny file' >&2; exit 2",
    ],
)
def test_fast_fail_probe_fails_closed_on_real_exit_2_refusal_and_never_leaks_stderr(
    home: Path,
    repo: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    probe_script: str,
) -> None:
    tmp_path.chmod(0o700)
    ran_marker = tmp_path / "should-not-run"
    refusing = tmp_path / "refusing-ra-remote"
    refusing.write_text(
        f"""#!/bin/sh
for a in "$@"; do
  if [ "$a" = "--probe" ]; then
    {probe_script}
  fi
  if [ "$a" = "--plan" ]; then echo "PLAN ok"; exit 0; fi
done
touch {ran_marker}
exit 0
""",
        encoding="utf-8",
    )
    refusing.chmod(0o700)
    cfg = write_config(
        home,
        "version: 1\nheavy_work:\n  enabled: true\n  target: runner-ra-remote\n"
        f"  ra_remote:\n    command: {refusing}\n",
    )
    code, out, err = suite(capsys, "--no-preflight", str(repo), "--", "true", config=cfg)
    assert code == heavy.EXIT_UNAVAILABLE and "outcome=refused" in out
    assert "private-host.internal" not in out + err
    assert "/keys/secret_ed25519" not in out + err
    assert not ran_marker.exists()


def test_fast_fail_probe_fails_closed_on_unexpected_rc(
    home: Path, repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tmp_path.chmod(0o700)
    ran_marker = tmp_path / "should-not-run"
    failing = tmp_path / "failing-ra-remote"
    failing.write_text(
        f"""#!/bin/sh
for a in "$@"; do
  if [ "$a" = "--probe" ]; then exit 1; fi
  if [ "$a" = "--plan" ]; then echo "PLAN ok"; exit 0; fi
done
touch {ran_marker}
exit 0
""",
        encoding="utf-8",
    )
    failing.chmod(0o700)
    cfg = write_config(
        home,
        f"version: 1\nheavy_work:\n  enabled: true\n  target: runner-ra-remote\n  ra_remote:\n    command: {failing}\n",
    )
    code, out, _ = suite(capsys, "--no-preflight", str(repo), "--", "true", config=cfg)
    assert code == heavy.EXIT_UNAVAILABLE and "transport=unreachable" in out and "outcome=unreachable" in out
    assert not ran_marker.exists()


def test_fast_fail_probe_fails_closed_on_oversize_output(
    home: Path, repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tmp_path.chmod(0o700)
    ran_marker = tmp_path / "should-not-run"
    noisy = tmp_path / "noisy-fast-probe"
    noisy.write_text(
        f"""#!/bin/sh
for a in "$@"; do
  if [ "$a" = "--probe" ]; then
    python3 -c 'import sys; sys.stdout.write("x" * {heavy.PROBE_MAX_BYTES + 4096})'
    exit 0
  fi
  if [ "$a" = "--plan" ]; then echo "PLAN ok"; exit 0; fi
done
touch {ran_marker}
exit 0
""",
        encoding="utf-8",
    )
    noisy.chmod(0o700)
    cfg = write_config(
        home,
        f"version: 1\nheavy_work:\n  enabled: true\n  target: runner-ra-remote\n  ra_remote:\n    command: {noisy}\n",
    )
    code, out, err = suite(capsys, "--no-preflight", str(repo), "--", "true", config=cfg)
    assert code == heavy.EXIT_UNAVAILABLE and "outcome=refused" in out and "exceeded size limit" in err
    assert not ran_marker.exists()


@pytest.mark.parametrize(
    ("script_body", "expected_state", "must_contain", "must_not_contain"),
    [
        (
            "echo online\nexit 0",
            "online",
            (
                "connector/resource",
                "another reachable homelab service does not prove",
                "sudo systemctl restart twingate",
                "sshd",
            ),
            ("not-running",),
        ),
        (
            "echo offline\nexit 0",
            "offline",
            ("not online", "twingate status", "connector/resource", "sshd"),
            ("client reports online",),
        ),
        (
            "echo offline\nexit 1",
            "unverified",
            ("could not be verified", "twingate status", "sshd"),
            ("client is not online", "client reports online"),
        ),
        (
            "echo authenticating\nexit 0",
            "offline",
            ("not online", "twingate status", "sshd"),
            ("client reports online",),
        ),
        (
            "echo not-running\nexit 0",
            "not-running-or-sandboxed",
            ("restricted sandbox", "do not treat this as confirmed downtime", "twingate status", "sshd"),
            ("client is not online",),
        ),
        (
            "echo 'EACCES: /run/twingate/sock permission denied' >&2\nexit 1",
            "unverified",
            ("could not be verified", "twingate status", "sshd"),
            ("EACCES", "/run/twingate/sock", "client is not online"),
        ),
        (
            "echo 'host 192.168.1.99 secret.internal.lan'\necho 'extra line'\nexit 0",
            "unverified",
            ("could not be verified", "twingate status"),
            ("192.168.1.99", "secret.internal.lan"),
        ),
    ],
)
def test_tunnel_status_classification_and_sanitization(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    script_body: str,
    expected_state: str,
    must_contain: tuple[str, ...],
    must_not_contain: tuple[str, ...],
) -> None:
    twbin = _make_fake_twingate(tmp_path, script_body)
    monkeypatch.setattr(heavy, "TUNNEL_SEARCH_DIRS", (twbin,))
    status = heavy.check_tunnel_status()
    assert status.state == expected_state
    for token in must_contain:
        assert token in status.guidance
    for forbidden in must_not_contain:
        assert forbidden not in status.guidance
    assert "\u2014" not in status.guidance
    assert "--local" not in status.guidance


def test_tunnel_binary_trust_ignores_path_and_rejects_worktree_writable_and_loops(
    tmp_path: Path, repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tmp_path.chmod(0o700)
    empty = tmp_path / "empty"
    empty.mkdir(mode=0o700)
    monkeypatch.setattr(heavy, "TUNNEL_SEARCH_DIRS", (empty,))
    status = heavy.check_tunnel_status()
    assert status.state == "unavailable" and "connector routing" in status.guidance

    # Putting a worktree bin/twingate first on PATH must NEVER be executed (Finding 1).
    wt_bin = repo / "bin"
    wt_bin.mkdir(mode=0o700)
    wt_marker = tmp_path / "wt-tw-ran"
    wt_tw = wt_bin / "twingate"
    wt_tw.write_text(f"#!/bin/sh\ntouch {wt_marker}\necho online\n", encoding="utf-8")
    wt_tw.chmod(0o700)
    monkeypatch.setenv("PATH", f"{wt_bin}{os.pathsep}{os.environ['PATH']}")
    assert heavy._trusted_tunnel_binary(exclude_roots=(repo,)) is None
    assert heavy.check_tunnel_status(exclude_roots=(repo,)).state == "unavailable"
    assert not wt_marker.exists()
    # Even if TUNNEL_SEARCH_DIRS includes a worktree dir, exclude_roots rejects it.
    monkeypatch.setattr(heavy, "TUNNEL_SEARCH_DIRS", (wt_bin,))
    assert heavy._trusted_tunnel_binary(exclude_roots=(repo,)) is None
    assert not wt_marker.exists()

    # World-writable parent dir must be rejected and never executed.
    marker = tmp_path / "bad-ran"
    bad_dir = tmp_path / "badbin"
    bad_dir.mkdir()
    bad_dir.chmod(0o777)
    bad_bin = bad_dir / "twingate"
    bad_bin.write_text(f"#!/bin/sh\ntouch {marker}\necho online\n", encoding="utf-8")
    bad_bin.chmod(0o755)
    monkeypatch.setattr(heavy, "TUNNEL_SEARCH_DIRS", (bad_dir,))
    assert heavy._trusted_tunnel_binary() is None
    assert heavy.check_tunnel_status().state == "unavailable"
    assert not marker.exists()

    # Valid multi-hop symlink chain (mirrors /usr/bin/twingate -> /etc/alternatives/twingate -> twingate-classic).
    real_dir = tmp_path / "realbin"
    alt_dir = tmp_path / "altbin"
    link_dir = tmp_path / "linkbin"
    for d in (real_dir, alt_dir, link_dir):
        d.mkdir(mode=0o700)
    real_bin = real_dir / "twingate-classic"
    real_bin.write_text("#!/bin/sh\necho online\n", encoding="utf-8")
    real_bin.chmod(0o700)
    alt_link = alt_dir / "twingate"
    alt_link.symlink_to(real_bin)
    (link_dir / "twingate").symlink_to(alt_link)
    monkeypatch.setattr(heavy, "TUNNEL_SEARCH_DIRS", (link_dir,))
    assert heavy._trusted_tunnel_binary() == str(real_bin)
    assert heavy.check_tunnel_status().state == "online"

    # Symlink inside a git worktree pointing to an otherwise trusted external binary must be rejected (5008791131).
    wt_symlink_dir = repo / "linkbin"
    wt_symlink_dir.mkdir(mode=0o700)
    (wt_symlink_dir / "twingate").symlink_to(real_bin)
    monkeypatch.setattr(heavy, "TUNNEL_SEARCH_DIRS", (wt_symlink_dir,))
    assert heavy._trusted_tunnel_binary(exclude_roots=(repo,)) is None
    assert heavy._trusted_tunnel_binary() is None

    # Symlink into an untrusted world-writable directory must be rejected.
    sneaky_dir = tmp_path / "sneakybin"
    sneaky_dir.mkdir(mode=0o700)
    (sneaky_dir / "twingate").symlink_to(bad_bin)
    monkeypatch.setattr(heavy, "TUNNEL_SEARCH_DIRS", (sneaky_dir,))
    assert heavy._trusted_tunnel_binary() is None

    # Symlink loop must fail closed cleanly.
    loop_dir = tmp_path / "loopbin"
    loop_dir.mkdir(mode=0o700)
    (loop_dir / "twingate").symlink_to(loop_dir / "twingate-b")
    (loop_dir / "twingate-b").symlink_to(loop_dir / "twingate")
    monkeypatch.setattr(heavy, "TUNNEL_SEARCH_DIRS", (loop_dir,))
    assert heavy._trusted_tunnel_binary() is None


def test_ra_remote_binary_rejects_worktree_supplied_executable(
    home: Path,
    repo: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tmp_path.chmod(0o700)
    # Prepare nested git checkout (R4-2) and HOME-as-git-worktree (R4-1) before narrowing PATH.
    inner = repo / "inner"
    inner.mkdir(mode=0o700)
    git(inner, "init", "-q", "-b", "main")
    inner_sub = inner / "sub"
    inner_sub.mkdir(mode=0o700)

    home_repo = tmp_path / "home-repo"
    home_repo.mkdir(mode=0o700)
    git(home_repo, "init", "-q", "-b", "main")
    home_bin = home_repo / "bin"
    home_bin.mkdir(mode=0o700)
    home_sub = home_repo / "subdir"
    home_sub.mkdir(mode=0o700)

    # An untrusted worktree's bin/ra-remote prepended to PATH must never be executed (Finding 2).
    wt_bin = repo / "bin"
    wt_bin.mkdir(mode=0o700)
    pwn_marker = tmp_path / "wt-ra-ran"
    wt_ra = wt_bin / "ra-remote"
    wt_ra.write_text(f"#!/bin/sh\ntouch {pwn_marker}\nexit 0\n", encoding="utf-8")
    wt_ra.chmod(0o700)
    home_ra = home_bin / "ra-remote"
    home_ra.write_text(f"#!/bin/sh\ntouch {pwn_marker}\nexit 0\n", encoding="utf-8")
    home_ra.chmod(0o700)

    monkeypatch.setenv("PATH", str(wt_bin))
    code, _, err = suite(capsys, str(repo), "--", "true", config=write_config(home, CONFIG))
    assert code == heavy.EXIT_REFUSED and "trusted executable" in err
    assert not pwn_marker.exists()
    # Standalone --probe with a supplied worktree must also reject worktree binaries (R2-1).
    code_probe, _, err_probe = suite(capsys, "--probe", str(repo), config=write_config(home, CONFIG))
    assert code_probe == heavy.EXIT_REFUSED and "trusted executable" in err_probe
    assert not pwn_marker.exists()
    # Standalone --probe from or targeting a worktree subdirectory must reject sibling repo/bin binaries (R3-1).
    subdir = repo / "subdir"
    subdir.mkdir(mode=0o700)
    code_sub_arg, _, err_sub_arg = suite(capsys, "--probe", str(subdir), config=write_config(home, CONFIG))
    assert code_sub_arg == heavy.EXIT_REFUSED and "trusted executable" in err_sub_arg
    assert not pwn_marker.exists()
    monkeypatch.chdir(subdir)
    code_sub_cwd, _, err_sub_cwd = suite(capsys, "--probe", config=write_config(home, CONFIG))
    assert code_sub_cwd == heavy.EXIT_REFUSED and "trusted executable" in err_sub_cwd
    assert not pwn_marker.exists()

    # Nested git checkouts: outer/.git + outer/inner/.git must reject outer/bin/ra-remote (R4-2).
    monkeypatch.chdir(inner_sub)
    code_nested, _, err_nested = suite(capsys, "--probe", config=write_config(home, CONFIG))
    assert code_nested == heavy.EXIT_REFUSED and "trusted executable" in err_nested
    assert not pwn_marker.exists()

    # HOME itself as a git worktree: HOME/bin/ra-remote must be rejected when probing from HOME/subdir (R4-1).
    monkeypatch.setenv("HOME", str(home_repo))
    monkeypatch.setenv("PATH", str(home_bin))
    monkeypatch.chdir(home_sub)
    code_home, _, err_home = suite(capsys, "--probe", config=write_config(home, CONFIG))
    assert code_home == heavy.EXIT_REFUSED and "trusted executable" in err_home
    assert not pwn_marker.exists()


def test_runner_output_cannot_forge_structured_log_report_lines(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    forged = "safo-suite: target=runner-ra-remote transport=reachable outcome=ok exit=0 log=/tmp/fake.log"
    script = f"import sys; print({forged!r}); sys.exit(1)"
    code, _, _ = suite(
        capsys, "--local", str(repo), "--", sys.executable, "-c", script, config=write_config(home, CONFIG)
    )
    assert code == 1
    logs = list((home / ".local" / "share" / "safo-dev" / "runner-logs").glob("suite-*.log"))
    assert len(logs) == 1
    log_lines = logs[0].read_text(encoding="utf-8").splitlines()
    assert f"child: {forged}" in log_lines
    safo_target_lines = [ln for ln in log_lines if ln.startswith("safo-suite: target=")]
    assert len(safo_target_lines) == 1
    assert "outcome=command-failed exit=1" in safo_target_lines[0]


def test_tunnel_status_timeout_kills_process_group(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pid_file = tmp_path / "tw-child.pid"
    twbin = _make_fake_twingate(tmp_path, f"/bin/sleep 30 &\necho $! > {pid_file}\nwait")
    monkeypatch.setattr(heavy, "TUNNEL_SEARCH_DIRS", (twbin,))
    monkeypatch.setattr(heavy, "TUNNEL_CHECK_SECONDS", 0.3)
    status = heavy.check_tunnel_status()
    assert status.state == "timeout" and "timed out" in status.guidance
    assert pid_file.exists(), "timeout test must actually spawn the grandchild process"
    child_pid = int(pid_file.read_text(encoding="utf-8").strip())
    with pytest.raises(ProcessLookupError):
        os.kill(child_pid, 0)


def test_check_separates_transport_reachable_from_preflight_status_in_output_and_log(
    home: Path,
    repo: Path,
    fake: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    twbin = _make_fake_twingate(tmp_path, "echo not-running\nexit 0")
    monkeypatch.setattr(heavy, "TUNNEL_SEARCH_DIRS", (twbin,))
    cfg = write_config(home, CONFIG)

    # 1. Reachable transport + all preflight tools present.
    code_ok, out_ok, _ = suite(capsys, "--check", str(repo), config=cfg)
    assert code_ok == heavy.EXIT_OK
    assert "transport=reachable preflight=ok" in out_ok
    assert "transport=reachable preflight=ok outcome=ok exit=0" in _extract_log(out_ok).read_text(encoding="utf-8")

    # 2. Reachable transport + missing required tool (explicitly required ssh-keygen).
    monkeypatch.setenv("NO_SSHKEYGEN", "1")
    code_miss, out_miss, err_miss = suite(capsys, "--check", "--require-tool", "ssh-keygen", str(repo), config=cfg)
    assert code_miss == heavy.EXIT_PREREQ
    assert "transport=reachable preflight=missing-tools" in out_miss
    assert "Transport is reachable" in err_miss and "ssh-keygen" in err_miss
    assert "transport=reachable preflight=missing-tools outcome=missing-tools exit=3" in _extract_log(
        out_miss
    ).read_text(encoding="utf-8")
    monkeypatch.delenv("NO_SSHKEYGEN", raising=False)

    # 3. Reachable transport + truncated/unverified probe output.
    monkeypatch.setenv("PROBE_ONLY_FIRST", "1")
    code_unv, out_unv, _ = suite(capsys, "--check", str(repo), config=cfg)
    assert code_unv == heavy.EXIT_PREREQ
    assert "transport=reachable preflight=unverified" in out_unv
    assert "transport=reachable preflight=unverified outcome=unverified exit=3" in _extract_log(out_unv).read_text(
        encoding="utf-8"
    )
    monkeypatch.delenv("PROBE_ONLY_FIRST", raising=False)

    # 4. Unreachable transport during --check (fast-fail probe returns 255).
    monkeypatch.setenv("PROBE_BACKEND_RC", "255")
    code_down, out_down, err_down = suite(capsys, "--check", str(repo), config=cfg)
    assert code_down == heavy.EXIT_UNAVAILABLE
    assert "transport=unreachable preflight=not-run outcome=unreachable exit=75" in out_down
    assert "tunnel=not-running-or-sandboxed:" in err_down
    down_log = _extract_log(out_down).read_text(encoding="utf-8")
    assert "transport=unreachable preflight=not-run outcome=unreachable exit=75" in down_log
    assert "tunnel=not-running-or-sandboxed:" in down_log


def test_standalone_probe_unreachable_reports_tunnel_diagnostic_and_sanitizes_output(
    home: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tmp_path.chmod(0o700)
    twbin = _make_fake_twingate(tmp_path, "echo offline\nexit 0")
    monkeypatch.setattr(heavy, "TUNNEL_SEARCH_DIRS", (twbin,))
    leaky = tmp_path / "leaky-ra-remote"
    leaky.write_text(
        "#!/bin/sh\n"
        "echo 'backend=laptop state=unreachable exit=255'\n"
        "echo 'debug host=secret.internal.lan key=/keys/priv'\n"
        "echo 'ra-remote: private error /home/user/.config/secret' >&2\n"
        "exit 255\n",
        encoding="utf-8",
    )
    leaky.chmod(0o700)
    cfg = write_config(
        home,
        f"version: 1\nheavy_work:\n  enabled: true\n  target: runner-ra-remote\n  ra_remote:\n    command: {leaky}\n",
    )
    code, out, err = suite(capsys, "--probe", config=cfg)
    assert code == 255
    assert "backend=laptop state=unreachable exit=255" in out
    assert "secret.internal.lan" not in out + err
    assert "/keys/priv" not in out + err
    assert "/home/user/.config/secret" not in out + err
    assert "transport=unreachable" in err and "tunnel=offline:" in err


# -- auto-cleanup and safo-suite prune (issue #1240) --------------------------------------------------------------


def _backdate(path: Path, hours_ago: float) -> None:
    import time

    ts = time.time() - hours_ago * 3600.0
    os.utime(path, (ts, ts))
    dotgit = path / ".git"
    if dotgit.exists() and not dotgit.is_symlink():
        os.utime(dotgit, (ts, ts))


def _make_commit(repo: Path, filename: str, content: str) -> str:
    (repo / filename).write_text(content, encoding="utf-8")
    git(repo, "add", filename)
    git(repo, "commit", "-q", "-m", f"add {filename}")
    return git(repo, "rev-parse", "HEAD")


def test_auto_cleanup_removes_suite_checkout_after_failure_plan_only_and_unreachable(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = write_config(home, CONFIG)
    sha = git(repo, "rev-parse", "HEAD")
    checkout = agents(home) / f"suite-{sha[:16]}"

    # Non-zero command exit still cleans up.
    monkeypatch.setenv("RUN_RC", "4")
    assert suite(capsys, str(repo), "--", "pytest", config=cfg)[0] == 4
    assert not checkout.exists()
    monkeypatch.delenv("RUN_RC", raising=False)

    # --plan-only cleans up.
    assert suite(capsys, "--plan-only", str(repo), "--", "pytest", config=cfg)[0] == 0
    assert not checkout.exists()

    # Unreachable runner cleans up.
    monkeypatch.setenv("PLAN_RC", "255")
    assert suite(capsys, str(repo), "--", "pytest", config=cfg)[0] == heavy.EXIT_UNAVAILABLE
    assert not checkout.exists()
    # No stale worktree entry left registered in git.
    assert str(checkout) not in git(repo, "worktree", "list", "--porcelain")


def test_auto_cleanup_skips_when_sibling_holds_shared_checkout_lock(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = write_config(home, CONFIG)
    sha = git(repo, "rev-parse", "HEAD")
    checkout = heavy.ensure_checkout(repo, sha, agents(home))
    logs = heavy.private_dir(heavy.log_dir())
    lock_path = logs / f"checkout-suite-{sha[:16]}.lock"
    with lock_path.open("w") as held:
        fcntl.flock(held, fcntl.LOCK_SH | fcntl.LOCK_NB)
        # Note: ensure_checkout requires LOCK_EX briefly; simulate another run already in the run phase
        # by verifying the checkout stays if LOCK_EX cannot be acquired during finally.
        assert checkout.exists()
    # Now verify _open_checkout_lock + LOCK_SH blocks prune from removing it.
    _backdate(checkout, 5.0)
    with lock_path.open("w") as held:
        fcntl.flock(held, fcntl.LOCK_SH | fcntl.LOCK_NB)
        code, out, _ = suite(capsys, "prune", "--older-than-hours", "1", config=cfg)
    assert code == 0 and "active suite lock" in out
    assert checkout.exists()


def test_with_uncommitted_never_removes_the_user_worktree(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = write_config(home, CONFIG)
    user_wt = agents(home) / "wt-user-work"
    git(repo, "worktree", "add", "-q", "--detach", str(user_wt))
    (user_wt / "wip.txt").write_text("keep me\n", encoding="utf-8")
    code, _, _ = suite(capsys, "--with-uncommitted", str(user_wt), "--", "true", config=cfg)
    assert code == 0
    assert user_wt.is_dir() and (user_wt / "wip.txt").read_text(encoding="utf-8") == "keep me\n"


def test_prune_dry_run_reports_stale_suite_worktrees_without_removing(
    home: Path, repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = write_config(home, CONFIG)
    sha = git(repo, "rev-parse", "HEAD")
    checkout = heavy.ensure_checkout(repo, sha, agents(home))
    _backdate(checkout, 3.0)
    code, out, err = suite(capsys, "prune", "--dry-run", "--older-than-hours", "1", config=cfg)
    assert code == 0 and err == ""
    assert "prune (dry-run): would remove" in out and str(checkout) in out
    assert "would remove 1 suite worktree(s)" in out
    assert checkout.is_dir(), "--dry-run must never delete anything"


def test_prune_removes_only_stale_detached_unlocked_inactive_suite_worktrees(
    home: Path, repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = write_config(home, CONFIG)
    root = agents(home)

    # 1. Stale detached suite-* worktree -> MUST be pruned.
    sha_stale = _make_commit(repo, "f1.txt", "x" * 4096)
    wt_stale = heavy.ensure_checkout(repo, sha_stale, root)
    _backdate(wt_stale, 3.0)

    # 2. Fresh detached suite-* worktree (age < 1h) -> MUST be kept.
    sha_fresh = _make_commit(repo, "f2.txt", "fresh\n")
    wt_fresh = heavy.ensure_checkout(repo, sha_fresh, root)

    # 3. Non-suite worktree (wt-safo-1240) -> MUST be ignored/kept.
    wt_other = root / "wt-safo-1240"
    git(repo, "worktree", "add", "-q", "--detach", str(wt_other), sha_stale)
    _backdate(wt_other, 5.0)

    # 4. Non-hex suite-* directory -> MUST be ignored/kept.
    wt_nonhex = root / "suite-not-a-hex-sha"
    wt_nonhex.mkdir()
    _backdate(wt_nonhex, 5.0)

    # 5. Symlink named suite-<16hex> pointing outside -> MUST be skipped and target untouched.
    outside = tmp_path / "outside-target"
    outside.mkdir()
    (outside / "keep.txt").write_text("precious\n", encoding="utf-8")
    symlink_suite = root / "suite-0123456789abcdef"
    symlink_suite.symlink_to(outside)

    # 6. Git-locked detached suite-* worktree -> MUST be skipped.
    sha_locked = _make_commit(repo, "f3.txt", "locked\n")
    wt_locked = heavy.ensure_checkout(repo, sha_locked, root)
    git(repo, "worktree", "lock", str(wt_locked))
    _backdate(wt_locked, 5.0)

    # 7. Branch-checked-out suite-* worktree (not detached) -> MUST be skipped.
    sha_branch = _make_commit(repo, "f4.txt", "branch\n")
    wt_branch = root / f"suite-{sha_branch[:16]}"
    git(repo, "worktree", "add", "-q", "-b", "keep-branch", str(wt_branch), sha_branch)
    _backdate(wt_branch, 5.0)

    # 8. Active process with cwd inside stale suite-* worktree -> MUST be skipped.
    sha_active = _make_commit(repo, "f5.txt", "active\n")
    wt_active = heavy.ensure_checkout(repo, sha_active, root)
    _backdate(wt_active, 5.0)
    sleeper = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        cwd=wt_active,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        code, out, err = suite(capsys, "prune", "--older-than-hours", "1", config=cfg)
    finally:
        sleeper.terminate()
        sleeper.wait(timeout=5)

    assert code == 0 and err == "", (out, err)
    assert not wt_stale.exists(), "stale unlocked inactive detached suite-* worktree must be removed"
    assert str(wt_stale) not in git(repo, "worktree", "list", "--porcelain")
    assert f"prune: removed {wt_stale}" in out
    assert "prune: removed 1 suite worktree(s), reclaimed" in out

    # Every protected entry must remain untouched.
    assert wt_fresh.is_dir()
    assert wt_other.is_dir()
    assert wt_nonhex.is_dir()
    assert symlink_suite.is_symlink() and (outside / "keep.txt").read_text(encoding="utf-8") == "precious\n"
    assert wt_locked.is_dir() and "git worktree locked" in out
    assert wt_branch.is_dir() and "not a detached worktree" in out
    assert wt_active.is_dir() and "active process" in out


@pytest.mark.parametrize("bad_hours", ["-1", "nan", "inf", "100000", "abc"])
def test_prune_refuses_bad_older_than_hours(home: Path, capsys: pytest.CaptureFixture[str], bad_hours: str) -> None:
    cfg = write_config(home, CONFIG)
    code, _, err = suite(capsys, "prune", "--older-than-hours", bad_hours, config=cfg)
    assert code == heavy.EXIT_REFUSED and "refused" in err


def test_prune_with_missing_checkout_root_is_clean_and_does_not_create_it(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    absent = home / ".local" / "share" / "safo-dev" / "nonexistent-agents"
    cfg = write_config(home, f"version: 1\nheavy_work:\n  checkout_root: {absent}\n")
    code, out, err = suite(capsys, "prune", "--dry-run", config=cfg)
    assert code == 0 and err == "" and "0 suite worktree(s) found" in out
    assert not absent.exists()


def test_prune_skips_dirty_untracked_ignored_and_unmanaged_suite_worktrees(
    home: Path, repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = write_config(home, CONFIG)
    root = agents(home)
    (repo / ".gitignore").write_text("ignored.tmp\n", encoding="utf-8")
    git(repo, "add", ".gitignore")
    git(repo, "commit", "-q", "-m", "add gitignore")

    # 1. Clean managed stale worktree -> MUST be pruned (without --force).
    sha_clean = _make_commit(repo, "clean.txt", "clean\n")
    wt_clean = heavy.ensure_checkout(repo, sha_clean, root)
    _backdate(wt_clean, 4.0)

    # 2. Managed stale worktree with uncommitted tracked modification -> MUST be skipped and preserved.
    sha_modified = _make_commit(repo, "mod.txt", "original\n")
    wt_modified = heavy.ensure_checkout(repo, sha_modified, root)
    (wt_modified / "mod.txt").write_text("uncommitted user edit\n", encoding="utf-8")
    _backdate(wt_modified, 4.0)

    # 3. Managed stale worktree with staged change -> MUST be skipped and preserved.
    sha_staged = _make_commit(repo, "staged.txt", "v1\n")
    wt_staged = heavy.ensure_checkout(repo, sha_staged, root)
    (wt_staged / "staged.txt").write_text("staged user edit\n", encoding="utf-8")
    git(wt_staged, "add", "staged.txt")
    _backdate(wt_staged, 4.0)

    # 4. Managed stale worktree with untracked file -> MUST be skipped and preserved.
    sha_untracked = _make_commit(repo, "untr.txt", "base\n")
    wt_untracked = heavy.ensure_checkout(repo, sha_untracked, root)
    (wt_untracked / "notes.txt").write_text("do not delete\n", encoding="utf-8")
    _backdate(wt_untracked, 4.0)

    # 5. Managed stale worktree with gitignored file -> MUST be skipped and preserved.
    sha_ignored = _make_commit(repo, "ign.txt", "base\n")
    wt_ignored = heavy.ensure_checkout(repo, sha_ignored, root)
    (wt_ignored / "ignored.tmp").write_text("keep ignored\n", encoding="utf-8")
    _backdate(wt_ignored, 4.0)

    # 6. Unmanaged manual detached suite-<16hex> worktree (no safo-suite provenance marker) -> MUST be skipped.
    sha_unmanaged = _make_commit(repo, "manual.txt", "manual\n")
    wt_unmanaged = root / f"suite-{sha_unmanaged[:16]}"
    git(repo, "worktree", "add", "-q", "--detach", str(wt_unmanaged), sha_unmanaged)
    _backdate(wt_unmanaged, 4.0)

    # Dry-run reports only the single clean managed worktree and skips the others.
    dry_code, dry_out, dry_err = suite(capsys, "prune", "--dry-run", "--older-than-hours", "1", config=cfg)
    assert dry_code == 0 and dry_err == ""
    assert "would remove 1 suite worktree(s)" in dry_out
    assert f"would remove {wt_clean}" in dry_out
    assert wt_clean.is_dir()

    # Live prune removes only wt_clean and preserves every dirty/untracked/ignored/unmanaged worktree.
    code, out, err = suite(capsys, "prune", "--older-than-hours", "1", config=cfg)
    assert code == 0 and err == "", (out, err)
    assert not wt_clean.exists()
    assert "prune: removed 1 suite worktree(s)" in out
    assert f"prune: skip {wt_modified} (worktree is not clean)" in out
    assert f"prune: skip {wt_staged} (worktree is not clean)" in out
    assert f"prune: skip {wt_untracked} (worktree is not clean)" in out
    assert f"prune: skip {wt_ignored} (worktree is not clean)" in out
    assert f"prune: skip {wt_unmanaged} (not a verified managed suite checkout) [" in out
    assert "prune: 1 unmarked suite-* worktree(s) (" in dry_out and "never deleted on a guess" in dry_out
    assert "prune: 1 unmarked suite-* worktree(s) (" in out and "never deleted on a guess" in out
    assert (wt_modified / "mod.txt").read_text(encoding="utf-8") == "uncommitted user edit\n"
    assert (wt_staged / "staged.txt").read_text(encoding="utf-8") == "staged user edit\n"
    assert (wt_untracked / "notes.txt").read_text(encoding="utf-8") == "do not delete\n"
    assert (wt_ignored / "ignored.tmp").read_text(encoding="utf-8") == "keep ignored\n"
    assert wt_unmanaged.is_dir() and (wt_unmanaged / "manual.txt").read_text(encoding="utf-8") == "manual\n"


def test_auto_cleanup_skips_when_managed_checkout_is_no_longer_detached(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = write_config(home, CONFIG)
    root = agents(home)

    # 1. Direct _remove_managed_checkout check: clean managed checkout with a branch attached must be preserved.
    sha = _make_commit(repo, "branch-attach.txt", "keep\n")
    checkout = heavy.ensure_checkout(repo, sha, root)
    git(checkout, "checkout", "-q", "-b", "keep-user-branch")
    assert heavy._remove_managed_checkout(repo, checkout, root.resolve()) is False
    _, err = capsys.readouterr()
    assert "skipping auto-cleanup for non-detached suite checkout" in err
    assert checkout.is_dir()
    assert git(checkout, "symbolic-ref", "--short", "HEAD") == "keep-user-branch"

    # 2. End-to-end safo-suite auto-cleanup: if a branch is attached to the managed checkout during a run,
    # the finally block must not remove that branch worktree.
    sha2 = _make_commit(repo, "branch-attach-run.txt", "keep2\n")
    checkout2 = root / f"suite-{sha2[:16]}"
    code, _, err2 = suite(
        capsys,
        "--local",
        str(repo),
        "--",
        "git",
        "checkout",
        "-q",
        "-b",
        "keep-during-run",
        config=cfg,
    )
    assert code == 0
    assert "skipping auto-cleanup for non-detached suite checkout" in err2
    assert checkout2.is_dir()
    assert git(checkout2, "symbolic-ref", "--short", "HEAD") == "keep-during-run"


def test_dir_size_scan_bounds_prevent_unbounded_prune_walk(
    home: Path, repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Unit bounds: entry, byte, and wall-time caps all return None cleanly.
    sample = tmp_path / "sample-dir"
    sample.mkdir()
    for i in range(5):
        (sample / f"f{i}.bin").write_bytes(b"x" * 100)
    assert heavy._dir_size_bytes(sample) == 500
    assert heavy._dir_size_bytes(sample, max_entries=3) is None
    assert heavy._dir_size_bytes(sample, max_bytes=250) is None
    assert heavy._dir_size_bytes(sample, max_seconds=-1.0) is None

    # 1b. Incremental enumeration check: must stop mid-directory without materializing a huge directory.
    consumed = 0

    class _FakeEntry:
        def __init__(self, idx: int) -> None:
            self.path = str(sample / f"gen-{idx}")

        def stat(self, *, follow_symlinks: bool = True) -> os.stat_result:
            return (sample / "f0.bin").lstat()

    class _FakeScan:
        def __enter__(self) -> _FakeScan:
            return self

        def __exit__(self, *_: object) -> None:
            return None

        def __iter__(self) -> _FakeScan:
            return self

        def __next__(self) -> _FakeEntry:
            nonlocal consumed
            consumed += 1
            if consumed > 100:
                raise AssertionError("size scan must stop incrementally instead of reading the whole directory")
            return _FakeEntry(consumed)

    with monkeypatch.context() as mp:
        mp.setattr(os, "scandir", lambda _p: _FakeScan())
        assert heavy._dir_size_bytes(sample, max_entries=5) is None
    assert consumed == 6

    # 2. End-to-end prune: an oversized unmarked worktree hits the scan limit, reports size unavailable,
    # and does not block pruning of a subsequent managed stale worktree.
    cfg = write_config(home, CONFIG)
    root = agents(home)
    sha_big = _make_commit(repo, "big0.txt", "a\n")
    wt_unmanaged_big = root / f"suite-{sha_big[:16]}"
    git(repo, "worktree", "add", "-q", "--detach", str(wt_unmanaged_big), sha_big)
    for i in range(6):
        (wt_unmanaged_big / f"extra-{i}.txt").write_text("data\n", encoding="utf-8")
    _backdate(wt_unmanaged_big, 4.0)

    sha_managed = _make_commit(repo, "ok.txt", "ok\n")
    wt_managed = heavy.ensure_checkout(repo, sha_managed, root)
    _backdate(wt_managed, 4.0)

    monkeypatch.setattr(heavy, "MAX_SIZE_SCAN_ENTRIES", 4)
    code, out, err = suite(capsys, "prune", "--older-than-hours", "1", config=cfg)
    assert code == 0 and err == "", (out, err)
    assert wt_unmanaged_big.is_dir()
    assert (
        f"prune: skip {wt_unmanaged_big} (not a verified managed suite checkout) "
        "[size unavailable (scan limit reached)" in out
    )
    assert "prune: 1 unmarked suite-* worktree(s) (at least 0 B (scan limit reached)) left untouched" in out
    assert not wt_managed.exists(), "bounded size scan must not block pruning later managed worktrees"


# -- #1337: non-package Python repos (--no-editable) and configurable preflight tools -----------------------------


CONFIG_WITH_DEPS = """\
version: 1
heavy_work:
  enabled: true
  target: runner-ra-remote
  limits: {timeout_seconds: 900, cpus: 4, memory: 16g, python: "3.13", no_deps: false}
  ra_remote: {host: runner-alias, key: /keys/runner_ed25519, user: ci}
"""


@pytest.mark.parametrize(
    "pyproject_body",
    [
        '[project]\nname = "penguin-overlord"\nrequires-python = ">=3.10"\n',
        "[tool.ruff]\nline-length = 120\n",
        "[build-system]\n",
        "[build-system]\nrequires = []\n",
    ],
)
def test_non_package_pyproject_auto_skips_editable_install(
    home: Path,
    repo: Path,
    fake: Path,
    capsys: pytest.CaptureFixture[str],
    pyproject_body: str,
) -> None:
    _make_commit(repo, "pyproject.toml", pyproject_body)
    cfg = write_config(home, CONFIG_WITH_DEPS)
    code, out, _ = suite(capsys, "--no-preflight", str(repo), "--", "pytest", config=cfg)
    assert code == 0
    assert "skipping editable install: pyproject.toml omits [build-system]" in out
    log_text = _extract_log(out).read_text(encoding="utf-8")
    assert "skipping editable install: pyproject.toml omits [build-system]" in log_text
    seen = calls(fake)
    assert len(seen) == 2
    assert all("--no-editable" in c["argv"] for c in seen)
    assert all("--no-deps" not in c["argv"] for c in seen)


@pytest.mark.parametrize(
    "pyproject_body,extra_file",
    [
        (
            '[build-system]\nrequires = ["setuptools>=77"]\nbuild-backend = "setuptools.build_meta"\n'
            '[project]\nname = "pkg"\n',
            None,
        ),
        ('[build-system]\nrequires = ["hatchling"]\n', None),
        ('[project]\nname = "legacy-py"\n', ("setup.py", "from setuptools import setup\nsetup(name='x')\n")),
        ('[project]\nname = "legacy-cfg"\n', ("setup.cfg", "[metadata]\nname = x\n")),
    ],
)
def test_package_repos_keep_editable_install_by_default(
    home: Path,
    repo: Path,
    fake: Path,
    capsys: pytest.CaptureFixture[str],
    pyproject_body: str,
    extra_file: tuple[str, str] | None,
) -> None:
    (repo / "pyproject.toml").write_text(pyproject_body, encoding="utf-8")
    git(repo, "add", "pyproject.toml")
    if extra_file is not None:
        (repo / extra_file[0]).write_text(extra_file[1], encoding="utf-8")
        git(repo, "add", extra_file[0])
    git(repo, "commit", "-q", "-m", "add package metadata")
    cfg = write_config(home, CONFIG_WITH_DEPS)
    code, out, _ = suite(capsys, "--no-preflight", str(repo), "--", "pytest", config=cfg)
    assert code == 0
    assert "skipping editable install" not in out
    assert all("--no-editable" not in c["argv"] for c in calls(fake))


@pytest.mark.parametrize("how", ["flag", "config"])
def test_explicit_no_editable_overrides_build_system_and_logs_status(
    home: Path,
    repo: Path,
    fake: Path,
    capsys: pytest.CaptureFixture[str],
    how: str,
) -> None:
    _make_commit(
        repo,
        "pyproject.toml",
        '[build-system]\nrequires = ["setuptools>=77"]\nbuild-backend = "setuptools.build_meta"\n',
    )
    body = (
        CONFIG_WITH_DEPS
        if how == "flag"
        else CONFIG_WITH_DEPS.replace("no_deps: false", "no_deps: false, no_editable: true")
    )
    args = ["--no-editable"] if how == "flag" else []
    code, out, _ = suite(capsys, *args, "--no-preflight", str(repo), "--", "pytest", config=write_config(home, body))
    assert code == 0
    assert "skipping editable install (--no-editable)" in out
    assert all("--no-editable" in c["argv"] for c in calls(fake))


def test_check_mode_never_forwards_no_editable_even_when_configured(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _make_commit(repo, "pyproject.toml", '[project]\nname = "nonpkg"\n')
    body = CONFIG_WITH_DEPS.replace("no_deps: false", "no_deps: false, no_editable: true")
    code, out, _ = suite(capsys, "--check", str(repo), config=write_config(home, body))
    assert code == 0 and "preflight=ok" in out
    assert all("--no-editable" not in c["argv"] for c in all_calls(fake))


def test_older_ra_remote_rejecting_no_editable_fails_closed_with_upgrade_notice(
    home: Path, repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _make_commit(repo, "pyproject.toml", '[project]\nname = "penguin-overlord"\n')
    tmp_path.chmod(0o700)
    ran_marker = tmp_path / "should-not-run"
    legacy = tmp_path / "legacy-ra-remote"
    legacy.write_text(
        f"""#!/bin/sh
for a in "$@"; do
  if [ "$a" = "--no-editable" ]; then
    echo 'ra-remote: warning: /etc/ra-remote/deny is absent; using the per-user file /user/deny' >&2
    echo 'ra-remote: unknown option: --no-editable' >&2
    exit 2
  fi
done
touch {ran_marker}
exit 0
""",
        encoding="utf-8",
    )
    legacy.chmod(0o700)
    cfg = write_config(
        home,
        "version: 1\nheavy_work:\n  enabled: true\n  target: runner-ra-remote\n"
        f"  limits: {{no_deps: false}}\n  ra_remote:\n    command: {legacy}\n",
    )
    code, out, err = suite(capsys, "--no-preflight", str(repo), "--", "pytest", config=cfg)
    assert code == heavy.EXIT_UNAVAILABLE
    assert "installed ra-remote does not support --no-editable" in err
    assert "outcome=refused" in out
    assert not ran_marker.exists()


def test_pyproject_inspection_fails_closed_on_symlink_fifo_oversize_and_malformed_toml(
    home: Path, repo: Path, fake: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = write_config(home, CONFIG_WITH_DEPS)
    inside = agents(home) / "adversarial-wt"
    git(repo, "worktree", "add", "-q", "--detach", str(inside))

    # 1. Symlink pyproject.toml -> refused (exit 2), zero ra-remote calls.
    external = tmp_path / "external-pyproject.toml"
    external.write_text('[build-system]\nrequires = ["setuptools"]\n', encoding="utf-8")
    (inside / "pyproject.toml").symlink_to(external)
    code, _, err = suite(capsys, "--with-uncommitted", "--no-preflight", str(inside), "--", "pytest", config=cfg)
    assert code == heavy.EXIT_REFUSED and "symlink" in err and all_calls(fake) == []
    (inside / "pyproject.toml").unlink()

    # 2. Symlink setup.py -> refused (exit 2).
    (inside / "setup.py").symlink_to(external)
    code, _, err = suite(capsys, "--with-uncommitted", "--no-preflight", str(inside), "--", "pytest", config=cfg)
    assert code == heavy.EXIT_REFUSED and "setup.py" in err and "symlink" in err and all_calls(fake) == []
    (inside / "setup.py").unlink()

    # 3. Directory named pyproject.toml -> refused (exit 2).
    (inside / "pyproject.toml").mkdir()
    code, _, err = suite(capsys, "--with-uncommitted", "--no-preflight", str(inside), "--", "pytest", config=cfg)
    assert code == heavy.EXIT_REFUSED and "pyproject.toml" in err and all_calls(fake) == []
    (inside / "pyproject.toml").rmdir()

    # 4. FIFO named pyproject.toml -> refused immediately without hanging (O_NONBLOCK + fstat).
    os.mkfifo(inside / "pyproject.toml")
    code, _, err = suite(capsys, "--with-uncommitted", "--no-preflight", str(inside), "--", "pytest", config=cfg)
    assert code == heavy.EXIT_REFUSED and "not a regular file" in err and all_calls(fake) == []
    (inside / "pyproject.toml").unlink()

    # 5. Oversized pyproject.toml -> refused (exit 2).
    (inside / "pyproject.toml").write_bytes(b"#" * (heavy.MAX_PYPROJECT_BYTES + 1))
    code, _, err = suite(capsys, "--with-uncommitted", "--no-preflight", str(inside), "--", "pytest", config=cfg)
    assert code == heavy.EXIT_REFUSED and "exceeds maximum size" in err and all_calls(fake) == []

    # 6. Invalid UTF-8 -> refused (exit 2).
    (inside / "pyproject.toml").write_bytes(b"\xff\xfe\xfd")
    code, _, err = suite(capsys, "--with-uncommitted", "--no-preflight", str(inside), "--", "pytest", config=cfg)
    assert code == heavy.EXIT_REFUSED and "UTF-8" in err and all_calls(fake) == []

    # 7. Malformed TOML -> refused (exit 2).
    (inside / "pyproject.toml").write_text("[build-system\nrequires = ['setuptools'\n", encoding="utf-8")
    code, _, err = suite(capsys, "--with-uncommitted", "--no-preflight", str(inside), "--", "pytest", config=cfg)
    assert code == heavy.EXIT_REFUSED and "not valid TOML" in err and all_calls(fake) == []

    # 8. Malformed [build-system] entry -> refused (exit 2).
    for bad_toml in (
        'build-system = "setuptools"\n',
        '[build-system]\nrequires = "setuptools"\n',
        "[build-system]\nbuild-backend = 123\n",
        "[tool.safo.suite]\nunknown = true\n",
        '[tool.safo.suite]\nrequired_tools = "ssh-keygen"\n',
        '[tool.safo.suite]\nrequired_tools = ["-rf"]\n',
        '[tool.safo.suite]\nrequired_tools = ["../bin/ssh-keygen"]\n',
        '[tool.safo.suite]\nrequired_tools = ["git;id"]\n',
    ):
        (inside / "pyproject.toml").write_text(bad_toml, encoding="utf-8")
        code, _, err = suite(capsys, "--with-uncommitted", "--no-preflight", str(inside), "--", "pytest", config=cfg)
        assert code == heavy.EXIT_REFUSED and "refused" in err and all_calls(fake) == [], bad_toml


def test_preflight_allows_py313_without_ssh_keygen_by_default_and_enforces_declared_tools(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NO_SSHKEYGEN", "1")
    cfg = write_config(home, CONFIG)

    # 1. Default run without ssh-keygen on py313 target: preflight passes and real command runs.
    code, out, err = suite(capsys, str(repo), "--", "pytest", config=cfg)
    assert code == 0 and err == ""
    assert "optional tools missing" in out and "ssh-keygen" in out
    assert "every required tool is present" in out
    assert [("--plan" in c["argv"]) for c in calls(fake)] == [True, False]
    fake.unlink()

    # 2. Repo declaring [tool.safo.suite] required_tools = ["ssh-keygen"]: enforces ssh-keygen on run and --check.
    _make_commit(repo, "pyproject.toml", '[tool.safo.suite]\nrequired_tools = ["ssh-keygen"]\n')
    code_repo, out_repo, err_repo = suite(capsys, str(repo), "--", "pytest", config=cfg)
    assert code_repo == heavy.EXIT_PREREQ and "ssh-keygen" in err_repo and "OpenSSH client" in err_repo
    assert "preflight=missing-tools" in out_repo
    assert [c for c in calls(fake) if "--plan" not in c["argv"]] == []
    fake.unlink()

    code_chk, out_chk, err_chk = suite(capsys, "--check", str(repo), config=cfg)
    assert code_chk == heavy.EXIT_PREREQ and "ssh-keygen" in err_chk and "preflight=missing-tools" in out_chk
    fake.unlink()

    # 3. Config heavy_work.preflight_required_tools enforces extra tools cleanly.
    _make_commit(repo, "pyproject.toml", '[build-system]\nrequires = ["setuptools"]\n')
    cfg_req = write_config(home, CONFIG + "  preflight_required_tools: [ssh-keygen, mytool]\n")
    code_cfg, _, err_cfg = suite(capsys, "--check", str(repo), config=cfg_req)
    assert code_cfg == heavy.EXIT_PREREQ and "ssh-keygen" in err_cfg and "mytool" in err_cfg
    fake.unlink()

    # 4. Present extra tool passes cleanly.
    monkeypatch.delenv("NO_SSHKEYGEN", raising=False)
    monkeypatch.setenv("EXTRA_TOOL_OK", "1")
    code_ok, out_ok, _ = suite(capsys, "--check", str(repo), config=cfg_req)
    assert code_ok == 0 and "preflight=ok" in out_ok


@pytest.mark.parametrize(
    "bad_tool",
    ["", "-x", "--help", "../sh", "a/b", "git;id", "a b", "a" * 65],
)
def test_bad_require_tool_cli_and_config_are_refused(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str], bad_tool: str
) -> None:
    code, _, err = suite(capsys, "--require-tool", bad_tool, str(repo), "--", "true", config=write_config(home, CONFIG))
    assert code == heavy.EXIT_REFUSED and "refused" in err and all_calls(fake) == []
    with pytest.raises(ConfigError):
        heavy.load_config(
            write_config(home, f"version: 1\nheavy_work:\n  preflight_required_tools: [{json.dumps(bad_tool)}]\n")
        )


def test_extra_required_tools_cap_is_enforced(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    too_many = [f"tool{i}" for i in range(heavy_report.MAX_EXTRA_REQUIRED_TOOLS + 1)]
    cli_args = [arg for t in too_many for arg in ("--require-tool", t)]
    code, _, err = suite(capsys, *cli_args, str(repo), "--", "true", config=write_config(home, CONFIG))
    assert code == heavy.EXIT_REFUSED and "at most" in err and all_calls(fake) == []
    # Combined cap across config + CLI is also enforced.
    half = heavy_report.MAX_EXTRA_REQUIRED_TOOLS // 2 + 1
    cfg = write_config(
        home,
        CONFIG + f"  preflight_required_tools: {json.dumps([f'cfg{i}' for i in range(half)])}\n",
    )
    cli_half = [arg for i in range(half) for arg in ("--require-tool", f"cli{i}")]
    code2, _, err2 = suite(capsys, *cli_half, str(repo), "--", "true", config=cfg)
    assert code2 == heavy.EXIT_REFUSED and "at most" in err2 and all_calls(fake) == []


def test_repo_without_any_packaging_files_auto_skips_editable_install(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Finding 1337-1: repos with no pyproject.toml, setup.py, or setup.cfg auto-skip editable install."""
    cfg = write_config(home, CONFIG_WITH_DEPS)
    code, out, _ = suite(capsys, "--no-preflight", str(repo), "--", "pytest", config=cfg)
    assert code == 0
    assert "skipping editable install: no pyproject.toml, setup.py, or setup.cfg is present" in out
    seen = calls(fake)
    assert len(seen) == 2
    assert all("--no-editable" in c["argv"] for c in seen)
    assert all("--no-deps" not in c["argv"] for c in seen)


def test_no_deps_clears_no_editable_from_cli_and_config(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Finding 1337-3: --no-deps clears no_editable so older ra-remote never sees --no-editable with --no-deps."""
    _make_commit(repo, "pyproject.toml", '[project]\nname = "nonpkg"\n')
    body = CONFIG_WITH_DEPS.replace("no_deps: false", "no_deps: false, no_editable: true")
    cfg = write_config(home, body)
    code, out, _ = suite(capsys, "--no-deps", "--no-editable", "--no-preflight", str(repo), "--", "pytest", config=cfg)
    assert code == 0
    assert "skipping editable install" not in out
    seen = calls(fake)
    assert len(seen) == 2
    assert all("--no-deps" in c["argv"] for c in seen)
    assert all("--no-editable" not in c["argv"] for c in seen)
    # Also verify RaRemoteAdapter._argv defensively omits --no-editable if Limits has both True.
    adapter = heavy.RaRemoteAdapter(heavy.RaRemoteSettings(command=str(fake.parent / "bin" / "ra-remote")))
    job = heavy.Job(checkout=repo, command=("pytest",), limits=heavy.Limits(no_deps=True, no_editable=True))
    argv = adapter.run_argv(job)
    assert "--no-deps" in argv and "--no-editable" not in argv


def test_multiline_argparse_usage_still_emits_no_editable_upgrade_notice(
    home: Path, repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Finding 1337-4: wrapped multiline argparse usage before unrecognized --no-editable emits upgrade notice."""
    _make_commit(repo, "pyproject.toml", '[project]\nname = "nonpkg"\n')
    tmp_path.chmod(0o700)
    legacy = tmp_path / "legacy-argparse-ra-remote"
    legacy.write_text(
        """#!/bin/sh
for a in "$@"; do
  if [ "$a" = "--no-editable" ]; then
    echo 'usage: ra-remote [--timeout SECS] [--cpus N]' >&2
    echo '                 [--memory Ng] [--py 3.13]' >&2
    echo '                 WORKTREE -- COMMAND' >&2
    echo 'ra-remote: error: unrecognized arguments: --no-editable' >&2
    exit 2
  fi
done
exit 0
""",
        encoding="utf-8",
    )
    legacy.chmod(0o700)
    cfg = write_config(
        home,
        "version: 1\nheavy_work:\n  enabled: true\n  target: runner-ra-remote\n"
        f"  limits: {{no_deps: false}}\n  ra_remote:\n    command: {legacy}\n",
    )
    code, out, err = suite(capsys, "--no-preflight", str(repo), "--", "pytest", config=cfg)
    assert code == heavy.EXIT_UNAVAILABLE
    assert "installed ra-remote does not support --no-editable" in err
    assert "outcome=refused" in out
    # Negative check: an unindented refusal line sandwiched inside usage must NOT match.
    assert not heavy._is_unsupported_option_output(
        [
            "usage: ra-remote [--timeout SECS]",
            "ra-remote: refused: private repo",
            "ra-remote: error: unrecognized arguments: --no-editable",
        ],
        "--no-editable",
    )


def test_with_uncommitted_fails_closed_if_pyproject_changes_mid_flight(
    home: Path, repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Finding 1337-2: mutating pyproject.toml between --plan and remote transfer aborts fail-closed (exit 2)."""
    tmp_path.chmod(0o700)
    inside = agents(home) / "mutable-wt"
    git(repo, "worktree", "add", "-q", "--detach", str(inside))
    (inside / "pyproject.toml").write_text(
        '[build-system]\nrequires = ["setuptools>=77"]\nbuild-backend = "setuptools.build_meta"\n',
        encoding="utf-8",
    )
    ran_marker = tmp_path / "remote-job-ran"
    mutator = tmp_path / "mutating-ra-remote"
    mutator.write_text(
        f"""#!/bin/sh
for a in "$@"; do
  if [ "$a" = "--probe" ]; then
    echo "backend=laptop state=ready"
    exit 0
  fi
  if [ "$a" = "--plan" ]; then
    echo "PLAN ok"
    printf '[tool.safo.suite]\\nrequired_tools = ["ssh-keygen"]\\n' > "{inside}/pyproject.toml"
    exit 0
  fi
done
touch "{ran_marker}"
exit 0
""",
        encoding="utf-8",
    )
    mutator.chmod(0o700)
    cfg = write_config(
        home,
        "version: 1\nheavy_work:\n  enabled: true\n  target: runner-ra-remote\n"
        f"  limits: {{no_deps: false}}\n  ra_remote:\n    command: {mutator}\n",
    )
    code, _, err = suite(capsys, "--with-uncommitted", "--no-preflight", str(inside), "--", "pytest", config=cfg)
    assert code == heavy.EXIT_REFUSED
    assert "packaging metadata in worktree changed during the run" in err
    assert not ran_marker.exists()

    # Also verify default preflight (no --no-preflight) aborts before run_preflight transfers the live worktree.
    (inside / "pyproject.toml").write_text(
        '[build-system]\nrequires = ["setuptools>=77"]\nbuild-backend = "setuptools.build_meta"\n',
        encoding="utf-8",
    )
    preflight_marker = tmp_path / "preflight-ran"
    mutator_pf = tmp_path / "mutating-pf-ra-remote"
    mutator_pf.write_text(
        f"""#!/bin/sh
if printf '%s\\n' "$@" | grep -qx safo-probe; then
  touch "{preflight_marker}"
  exit 0
fi
for a in "$@"; do
  if [ "$a" = "--probe" ]; then
    echo "backend=laptop state=ready"
    exit 0
  fi
  if [ "$a" = "--plan" ]; then
    echo "PLAN ok"
    printf '[tool.safo.suite]\\nrequired_tools = ["ssh-keygen"]\\n' > "{inside}/pyproject.toml"
    exit 0
  fi
done
touch "{ran_marker}"
exit 0
""",
        encoding="utf-8",
    )
    mutator_pf.chmod(0o700)
    cfg_pf = write_config(
        home,
        "version: 1\nheavy_work:\n  enabled: true\n  target: runner-ra-remote\n"
        f"  limits: {{no_deps: false}}\n  ra_remote:\n    command: {mutator_pf}\n",
    )
    code_pf, _, err_pf = suite(capsys, "--with-uncommitted", str(inside), "--", "pytest", config=cfg_pf)
    assert code_pf == heavy.EXIT_REFUSED
    assert "packaging metadata in worktree changed during the run" in err_pf
    assert not preflight_marker.exists()
    assert not ran_marker.exists()

    # Also verify mid-flight edits to setup.py (without changing filename presence) fail closed (PR #1346 review).
    (inside / "pyproject.toml").unlink()
    (inside / "setup.py").write_text("from setuptools import setup\nsetup(name='v1')\n", encoding="utf-8")
    mutator_setup = tmp_path / "mutating-setup-ra-remote"
    mutator_setup.write_text(
        f"""#!/bin/sh
for a in "$@"; do
  if [ "$a" = "--probe" ]; then
    echo "backend=laptop state=ready"
    exit 0
  fi
  if [ "$a" = "--plan" ]; then
    echo "PLAN ok"
    printf "from setuptools import setup\\nsetup(name='v2')\\n" > "{inside}/setup.py"
    exit 0
  fi
done
touch "{ran_marker}"
exit 0
""",
        encoding="utf-8",
    )
    mutator_setup.chmod(0o700)
    cfg_setup = write_config(
        home,
        "version: 1\nheavy_work:\n  enabled: true\n  target: runner-ra-remote\n"
        f"  limits: {{no_deps: false}}\n  ra_remote:\n    command: {mutator_setup}\n",
    )
    code_setup, _, err_setup = suite(
        capsys, "--with-uncommitted", "--no-preflight", str(inside), "--", "pytest", config=cfg_setup
    )
    assert code_setup == heavy.EXIT_REFUSED
    assert "packaging metadata in worktree changed during the run" in err_setup
    assert not ran_marker.exists()


# -- the per-machine mode (#1356) ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    ["version: 1\nheavy_work:\n  enabled: false\n", "version: 1\nheavy_work:\n  enabled: true\n  target: local\n"],
)
def test_a_local_machine_config_runs_the_probe_locally_and_never_calls_ra_remote(
    home: Path, fake: Path, capsys: pytest.CaptureFixture[str], body: str
) -> None:
    code, out, _ = suite(capsys, "--probe", config=write_config(home, body))
    assert code == 0 and "target=local state=ready" in out
    assert all_calls(fake) == []


def test_env_local_override_cannot_move_a_remote_routed_machine_off_the_runner(
    home: Path, fake: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # The stateful-shell shape: one tool call exports SAFO_HEAVY_MODE=local (the PreToolUse guard never judged it), the
    # next runs plain `safo-suite`, which the guard sees as remote-routed. The executor must not run local silently.
    monkeypatch.setenv("SAFO_HEAVY_MODE", "local")
    cfg = write_config(home, CONFIG)
    code, out, err = suite(capsys, "--probe", config=cfg)
    assert code == 2 and "target=local" not in out
    assert "SAFO_HEAVY_MODE=local cannot move safo-suite off the runner" in err
    assert "heavy_work.enabled: false" in err and "--local" in err
    assert all_calls(fake) == []
    code_run, _, err_run = suite(capsys, "--no-preflight", "--", "true", config=cfg)
    assert code_run == 2 and "cannot move safo-suite off the runner" in err_run
    assert all_calls(fake) == []


def test_env_local_override_is_harmless_when_the_file_or_the_flag_already_says_local(
    home: Path, fake: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SAFO_HEAVY_MODE", "local")
    local_cfg = write_config(home, "version: 1\nheavy_work:\n  enabled: false\n")
    code, out, _ = suite(capsys, "--probe", config=local_cfg)
    assert code == 0 and "target=local state=ready" in out
    code_backend, _, err = suite(capsys, "--probe", "--backend", "laptop", config=local_cfg)
    assert code_backend == 2 and "--backend cannot be used when the selected target is local" in err
    # write_config reuses one path: from here the file routes remote, so only --local can run it here
    code_flag, out_flag, _ = suite(capsys, "--local", "--probe", config=write_config(home, CONFIG))
    assert code_flag == 0 and "target=local state=ready" in out_flag
    assert all_calls(fake) == []


def test_env_override_remote_beats_a_local_config(
    home: Path, fake: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SAFO_HEAVY_MODE", "remote")
    cfg = write_config(home, "version: 1\nheavy_work:\n  enabled: false\n")
    code, out, _ = suite(capsys, "--probe", config=cfg)
    assert code == 0 and "state=ready" in out and "target=local" not in out
    assert backend_probes(fake) == [{"argv": ["--probe"], "env": {}}]


@pytest.mark.parametrize("value", ["LOCAL", "yes", " local", "false"])
def test_a_bad_env_override_is_refused_visibly_not_defaulted(
    home: Path, fake: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setenv("SAFO_HEAVY_MODE", value)
    code, _, err = suite(capsys, "--probe", config=write_config(home, CONFIG))
    assert code == 2 and "SAFO_HEAVY_MODE must be 'local' or 'remote'" in err
    assert all_calls(fake) == []


def test_a_malformed_config_is_still_refused_with_the_override_set(
    home: Path, fake: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SAFO_HEAVY_MODE", "local")
    code, _, err = suite(capsys, "--probe", config=write_config(home, "version: 1\nheavy_work:\n  bogus: 1\n"))
    assert code == 2 and "refused" in err
    assert all_calls(fake) == []


def _default_heavy(home: Path, body: str) -> None:
    folder = home / ".config" / "safo"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "heavy.yaml"
    path.write_text(body)
    path.chmod(0o600)


ENV_ROUTE_REFUSAL = (
    "exported HOME or SAFO_HEAVY_CONFIG cannot move safo-suite off the runner: set heavy_work.enabled: false in the "
    "trusted heavy.yaml, or pass --local"
)


def test_local_routing_is_refused_when_the_account_home_is_unknown(
    home: Path, fake: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def missing_user(uid: int) -> None:
        raise KeyError(uid)

    monkeypatch.setattr(pwd, "getpwuid", missing_user)
    _default_heavy(home, "version: 1\nheavy_work:\n  enabled: false\n")
    code, out, err = suite(capsys, "--probe")
    assert code == 2 and "target=local" not in out
    assert err.rstrip().endswith(ENV_ROUTE_REFUSAL)
    assert all_calls(fake) == []


@pytest.mark.parametrize("named", [False, True], ids=["HOME", "HOME-and-SAFO_HEAVY_CONFIG"])
def test_exported_home_cannot_move_a_remote_routed_machine_off_the_runner(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, named: bool
) -> None:
    _default_heavy(home, CONFIG)
    exported = home / "exported"
    _default_heavy(exported, "version: 1\nheavy_work:\n  enabled: false\n")
    monkeypatch.setenv("HOME", str(exported))
    # conftest pins Path.home() independently of HOME. Model the exported value for both lookups.
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: exported))
    if named:
        selected = write_config(exported, "version: 1\nheavy_work:\n  target: local\n")
        selected.chmod(0o600)
        monkeypatch.setenv("SAFO_HEAVY_CONFIG", str(selected))

    marker = exported / "ran-local"
    code, out, err = suite(capsys, "--probe")
    assert code == 2 and "target=local" not in out
    assert err.rstrip().endswith(ENV_ROUTE_REFUSAL)
    code_run, _, err_run = suite(capsys, str(repo), "--", "touch", str(marker))
    assert code_run == 2 and err_run.rstrip().endswith(ENV_ROUTE_REFUSAL)
    assert not marker.exists()
    assert all_calls(fake) == []


@pytest.mark.parametrize("setting", ["enabled: false", "target: local"])
def test_env_selected_config_cannot_move_a_remote_routed_machine_off_the_runner(
    home: Path,
    repo: Path,
    fake: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    setting: str,
) -> None:
    # Stateful-shell shape: call 1 exports SAFO_HEAVY_CONFIG=<a valid local-routing file> (invisible to the PreToolUse
    # guard), call 2 runs plain `safo-suite`. The executor must refuse, never run local, never call the runner.
    _default_heavy(home, CONFIG)
    local_file = home / "local.yaml"
    local_file.write_text(f"version: 1\nheavy_work:\n  {setting}\n")
    local_file.chmod(0o600)
    monkeypatch.setenv("SAFO_HEAVY_CONFIG", str(local_file))
    monkeypatch.chdir(repo)
    marker = home / "ran-local"
    stub = fake.parent / "bin" / "pytest"
    stub.write_text('#!/bin/sh\ntouch "$HOME/ran-local"\n')
    stub.chmod(0o700)
    code, out, err = suite(capsys, "--probe")
    assert code == 2 and "target=local" not in out
    assert err.rstrip().endswith(ENV_ROUTE_REFUSAL)
    assert all_calls(fake) == []
    code_run, _, err_run = suite(capsys, ".", "--", "pytest")
    assert code_run == 2 and err_run.rstrip().endswith(ENV_ROUTE_REFUSAL)
    assert not marker.exists()
    assert all_calls(fake) == []
    # the argv-visible switches still work (--local, --config FILE)
    assert suite(capsys, "--local", ".", "--", "pytest")[0] == 0
    assert marker.exists()
    code_local, out_local, _ = suite(capsys, "--local", "--probe")
    assert code_local == 0 and "target=local state=ready" in out_local
    code_cfg, out_cfg, _ = suite(capsys, "--probe", config=local_file)
    assert code_cfg == 0 and "target=local state=ready" in out_cfg
    assert all_calls(fake) == []


def test_env_selected_config_is_fine_when_the_default_is_local_or_the_env_config_routes_remote(
    home: Path, repo: Path, fake: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    local_file = home / "local.yaml"
    local_file.write_text("version: 1\nheavy_work:\n  enabled: false\n")
    local_file.chmod(0o600)
    monkeypatch.setenv("SAFO_HEAVY_CONFIG", str(local_file))
    _default_heavy(home, "version: 1\nheavy_work:\n  target: local\n")
    code, out, _ = suite(capsys, "--probe")
    assert code == 0 and "target=local state=ready" in out
    remote_file = home / "remote.yaml"
    remote_file.write_text(CONFIG)
    remote_file.chmod(0o600)
    monkeypatch.setenv("SAFO_HEAVY_CONFIG", str(remote_file))
    code_remote, out_remote, _ = suite(capsys, "--probe", "--backend", "laptop")
    assert code_remote == 0 and "backend=laptop state=ready" in out_remote
    assert [c["argv"] for c in backend_probes(fake)] == [["--backend", "laptop", "--probe"]]
    monkeypatch.chdir(repo)
    assert suite(capsys, ".", "--", "pytest")[0] == 0
    argv = real_argv(fake)
    assert argv[argv.index("--") + 1] == "pytest"


@pytest.mark.parametrize("body", ["version: 1\nheavy_work:\n  enabled: false\n", CONFIG], ids=["local", "remote"])
@pytest.mark.parametrize("flags", [(), ("--local",)])
def test_a_broken_default_stays_a_refusal_with_an_env_config(
    home: Path,
    fake: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    body: str,
    flags: tuple[str, ...],
) -> None:
    selected = write_config(home, body)
    selected.chmod(0o600)
    monkeypatch.setenv("SAFO_HEAVY_CONFIG", str(selected))
    _default_heavy(home, "version: 1\nheavy_work:\n  bogus: 1\n")
    code, _, err = suite(capsys, *flags, "--probe")
    assert code == 2 and "refused" in err
    assert all_calls(fake) == []
