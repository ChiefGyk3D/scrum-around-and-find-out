# SPDX-License-Identifier: Apache-2.0
"""safo-runner-check: classify full-suite and mutation commands and print the ra-remote form (#485).

Tests never touch the network: every publication proof uses an injected fake listing."""

from __future__ import annotations

import io
import json
import os
import shlex
import stat
import subprocess
import sys
import tempfile
import time
import types
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import pytest

from safo import runner_check as rc

PUBLIC = {"SAFO_PUBLIC_OWNERS": "ChiefGyk3D,Renegade-Penguin"}


def _git(path: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(path), *args], check=True, capture_output=True)  # noqa: S603, S607 - test fixture


def _git_out(path: Path, *args: str, check: bool = True) -> bytes:
    argv = ["git", "-C", str(path), *args]
    done = subprocess.run(argv, check=check, capture_output=True)  # noqa: S603 - test fixture, fixed git argv
    return done.stdout


def make_repo(
    tmp_path: Path,
    remote: str | None,
    name: str = "repo",
    *,
    dev: bool = True,
    extra: tuple[tuple[str, str], ...] = (),
    fetched: bool = True,
) -> Path:
    base = tmp_path / "home" / ".local" / "share" / "reach-around-dev" if dev else tmp_path / "elsewhere"
    base.mkdir(parents=True, exist_ok=True)
    repo = base / name
    repo.mkdir()
    _git(repo, "init", "-q")
    if remote:
        _git(repo, "remote", "add", "origin", remote)
    for rname, url in extra:
        _git(repo, "remote", "add", rname, url)
    if fetched and remote:  # a published (fetched) empty root commit, so HEAD exists and is on a remote ref
        ident = ("-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false")
        _git(repo, *ident, "commit", "-q", "--allow-empty", "-m", "root")
        _git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    return repo


def env_for(tmp_path: Path, **extra: str) -> dict[str, str]:
    return {"HOME": str(tmp_path / "home"), "XDG_STATE_HOME": str(tmp_path / "state"), **extra}


def local_tips(repo: Path, calls: list[str] | None = None) -> Callable[[str], list[str]]:
    """A fake public listing: the object ids of the repo's own remote-tracking refs (never touches the network)."""

    def fake(url: str) -> list[str]:
        if calls is not None:
            calls.append(url)
        refs = _git_out(repo, "for-each-ref", "--format=%(objectname)", "refs/remotes").decode("ascii")
        return refs.split()

    return fake


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """A test that reaches the real listing without injecting a fake fails loudly instead of using the network."""

    def forbidden(url: str) -> list[str]:
        raise AssertionError("the real _ls_remote was reached from a test")

    monkeypatch.setattr(rc, "_ls_remote", forbidden)


def run(
    argv: list[str], env: dict[str, str], stdin: str = "", ls_remote: Callable[[str], list[str]] | None = None
) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    if ls_remote is None:
        repo = argv[argv.index("--repo") + 1] if "--repo" in argv else "."
        ls_remote = local_tips(Path(repo))
    code = rc.main(argv, env=env, out=out, err=err, stdin=io.StringIO(stdin), ls_remote=ls_remote)
    return code, out.getvalue(), err.getvalue()


@pytest.mark.parametrize(
    ("command", "klass"),
    [
        ("pytest", "full-suite"),
        ("python -m pytest -q", "full-suite"),
        ("pytest tests/", "full-suite"),
        ("uv run pytest .", "full-suite"),
        ("mutmut run", "mutation"),
        ("cosmic-ray exec session.sqlite", "mutation"),
        ("npx stryker run", "mutation"),
        ("vitest run", "full-suite"),
        ("npm test", "full-suite"),
        ("npm run test", "full-suite"),
        ("make check", "full-suite"),
        ("cd x && FOO=1 pytest -q", "full-suite"),
    ],
)
def test_flags_full_runs(command: str, klass: str) -> None:
    found = rc.classify(command)
    assert [f.klass for f in found] == [klass]


@pytest.mark.parametrize(
    "command",
    [
        "pytest tests/test_a.py",
        "pytest tests/test_a.py::test_b",
        "pytest -k parser",
        "pytest --lf",
        "vitest run src/a.test.ts",
        "ruff check src",
        "git status",
        "echo pytest",
    ],
)
def test_targeted_or_unrelated_not_flagged(command: str) -> None:
    assert rc.classify(command) == []


def test_wrapped_is_remote_not_flagged() -> None:
    found = rc.classify("ra-remote --plan /w -- pytest")
    assert [(f.klass, f.wrapped) for f in found] == [("full-suite", True)]


def test_compound_command_splits() -> None:
    found = rc.classify("pytest tests/a.py && mutmut run; npm test")
    assert [f.klass for f in found] == ["mutation", "full-suite"]


def test_owner_parsing() -> None:
    assert rc.remote_owner("git@github.com:ChiefGyk3D/x.git") == "chiefgyk3d"
    assert rc.remote_owner("https://github.com/Renegade-Penguin/x") == "renegade-penguin"
    assert rc.remote_owner("/some/local/path") is None


def test_public_repo_suggests_ra_remote_with_plan(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, "https://github.com/ChiefGyk3D/demo.git")
    code, out, _ = run(["--repo", str(repo), "--command", "pytest -q"], env_for(tmp_path, **PUBLIC))
    assert code == 0
    assert "repo: public" in out
    assert f"ra-remote --plan {repo} -- pytest -q" in out
    assert f"ra-remote {repo} -- pytest -q" in out
    assert "reach-around-dev" in out


def test_strict_exits_nonzero_on_public_local_full(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, "https://github.com/ChiefGyk3D/demo.git")
    code, _, _ = run(["--strict", "--repo", str(repo), "--command", "npm test"], env_for(tmp_path, **PUBLIC))
    assert code == 1


def test_strict_passes_when_wrapped(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, "https://github.com/ChiefGyk3D/demo.git")
    cmd = "ra-remote /w -- pytest"
    code, out, _ = run(["--strict", "--repo", str(repo), "--command", cmd], env_for(tmp_path, **PUBLIC))
    assert code == 0
    assert "already runs through ra-remote" in out


def test_strict_passes_when_targeted(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, "https://github.com/ChiefGyk3D/demo.git")
    code, _, _ = run(["--strict", "--repo", str(repo), "--command", "pytest tests/a.py"], env_for(tmp_path, **PUBLIC))
    assert code == 0


def test_unlisted_owner_looks_private_never_recommended(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, "git@github.com:SomeoneElse/secret.git")
    code, out, _ = run(["--strict", "--repo", str(repo), "--command", "mutmut run"], env_for(tmp_path, **PUBLIC))
    assert code == 0  # a private repo must run local; that is not a violation
    assert "looks private" in out
    assert "keep local" in out
    assert "ra-remote --plan" not in out


def test_no_owner_list_cannot_tell(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, "https://github.com/ChiefGyk3D/demo.git")
    code, out, _ = run(["--strict", "--repo", str(repo), "--command", "pytest"], env_for(tmp_path))
    assert code == 0
    assert "cannot tell: keep local" in out
    assert "ra-remote --plan" not in out


def test_no_remote_cannot_tell(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, None)
    _, out, _ = run(["--repo", str(repo), "--command", "pytest"], env_for(tmp_path, **PUBLIC))
    assert "cannot tell: keep local" in out


def test_owner_list_from_config_file(tmp_path: Path) -> None:
    cfg = tmp_path / "xdgc" / "safo"
    cfg.mkdir(parents=True)
    (cfg / "public-owners").write_text("# owners\nChiefGyk3D\n", encoding="utf-8")
    repo = make_repo(tmp_path, "https://github.com/ChiefGyk3D/demo.git")
    env = env_for(tmp_path, XDG_CONFIG_HOME=str(tmp_path / "xdgc"))
    _, out, _ = run(["--repo", str(repo), "--command", "pytest"], env)
    assert "repo: public" in out


def test_brief_text_commands_extracted(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, "https://github.com/ChiefGyk3D/demo.git")
    brief = "Run `pytest -q` at the end.\n```\nmutmut run\npytest tests/a.py\n```\n$ npm test\nprose pytest is great\n"
    code, out, _ = run(["--strict", "--repo", str(repo), "--brief", "-"], env_for(tmp_path, **PUBLIC), stdin=brief)
    assert code == 1
    assert out.count("-> ra-remote --plan") == 3


def test_metrics_line_has_no_command_content(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, "https://github.com/ChiefGyk3D/demo.git")
    env = env_for(tmp_path, **PUBLIC)
    run(["--repo", str(repo), "--command", "FOO=topsecret pytest"], env)
    run(["--repo", str(repo), "--command", "pytest tests/a.py"], env)
    lines = (tmp_path / "state" / "safo" / "runner-check.jsonl").read_text(encoding="utf-8").splitlines()
    rows = [json.loads(x) for x in lines]
    assert [(r["class"], r["decision"], r["repo_class"]) for r in rows] == [
        ("full-suite", "suggest-remote", "public"),
        ("none", "ok-targeted", "public"),
    ]
    assert all(set(r) == {"ts", "class", "decision", "repo_class"} for r in rows)
    assert "topsecret" not in "".join(lines)


def test_metrics_failure_does_not_break_check(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, None)
    blocker = tmp_path / "state"
    blocker.write_text("not a dir", encoding="utf-8")
    code, _, err = run(["--repo", str(repo), "--command", "pytest"], env_for(tmp_path))
    assert code == 0
    assert "metrics not written" in err


def test_requires_one_input(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        run(["--repo", str(tmp_path)], env_for(tmp_path))


# ---- fix round (#485): fail closed on repo class, faithful command ----------------------------------------------


def verdict(tmp_path: Path, repo: Path, **extra: str) -> str:
    _, out, _ = run(["--repo", str(repo), "--command", "pytest -q"], env_for(tmp_path, **{**PUBLIC, **extra}))
    return out


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/ChiefGyk3D/reach-around-instance.git",
        "git@github.com:ChiefGyk3D/reach-around-instance.git",
        "ssh://git@github.com/ChiefGyk3D/reach-around-instance.git",
        "https://github.com/ChiefGyk3D/chiefgyk3d-brand",
        "https://github.com/ChiefGyk3D/dotfiles",
        "https://github.com/ChiefGyk3D/AI-Shit.git",
        "https://github.com/ChiefGyk3D/some-instance",
        "https://github.com/ChiefGyk3D/lead-notes",
        "https://github.com/ChiefGyk3D/homelab-identity",
    ],
)
def test_denylisted_name_under_public_owner_is_never_recommended(tmp_path: Path, url: str) -> None:
    out = verdict(tmp_path, make_repo(tmp_path, url))
    assert "looks private" in out
    assert "denylist match" in out
    assert "ra-remote" not in out


def test_denylist_beats_allowlist(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, "https://github.com/ChiefGyk3D/dotfiles")
    out = verdict(tmp_path, repo, SAFO_PUBLIC_REPOS="chiefgyk3d/dotfiles")
    assert "denylist match" in out
    assert "ra-remote" not in out


def test_denylist_file_extends_builtin(tmp_path: Path) -> None:
    cfg = tmp_path / "xdgc" / "safo"
    cfg.mkdir(parents=True)
    (cfg / "runner-never").write_text("# mine\nweird-*\n", encoding="utf-8")
    repo = make_repo(tmp_path, "https://github.com/ChiefGyk3D/weird-thing")
    out = verdict(tmp_path, repo, XDG_CONFIG_HOME=str(tmp_path / "xdgc"))
    assert "denylist match" in out
    assert "ra-remote" not in out


def test_unsafe_denylist_file_fails_closed(tmp_path: Path) -> None:
    cfg = tmp_path / "xdgc" / "safo"
    cfg.mkdir(parents=True)
    bad = cfg / "runner-never"
    bad.write_text("x\n", encoding="utf-8")
    bad.chmod(0o666)
    out = verdict(
        tmp_path, make_repo(tmp_path, "https://github.com/ChiefGyk3D/demo"), XDG_CONFIG_HOME=str(tmp_path / "xdgc")
    )
    assert "cannot tell: keep local" in out
    assert "not owner-only" in out
    assert "ra-remote" not in out


def test_clean_public_repo_names_the_deciding_rule(tmp_path: Path) -> None:
    out = verdict(tmp_path, make_repo(tmp_path, "https://github.com/ChiefGyk3D/demo"))
    assert "public: owner listed, no denylist match" in out
    assert "ra-remote --plan" in out


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.com/ChiefGyk3D/demo",
        "https://evil.com/github.com/ChiefGyk3D/demo",
        "git@evil.com:ChiefGyk3D/demo.git",
        "ssh://git@evil.com/ChiefGyk3D/demo.git",
        "https://github.com.evil.com/ChiefGyk3D/demo",
        "https://github.com@evil.com/ChiefGyk3D/demo",
        "http://github.com/ChiefGyk3D/demo",
        "/some/local/path/ChiefGyk3D/demo",
    ],
)
def test_host_must_be_github(tmp_path: Path, url: str) -> None:
    out = verdict(tmp_path, make_repo(tmp_path, url))
    assert "cannot tell: keep local" in out
    assert "ra-remote" not in out


def test_parse_remote_forms_and_no_credentials() -> None:
    assert rc.parse_remote("https://user:tok3n@github.com/Own/Name.git") == ("own", "name")
    assert rc.parse_remote("ssh://git@github.com:22/Own/Name") == ("own", "name")
    assert rc.parse_remote("git@github.com:Own/Name.git") == ("own", "name")
    assert rc.parse_remote("https://github.com/Own/Name/extra") is None
    assert rc.parse_remote("https://github.com/Own") is None


def test_credentials_in_remote_never_echoed(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, "https://user:tok3n@github.com/ChiefGyk3D/demo.git")
    code, out, err = run(["--repo", str(repo), "--command", "pytest"], env_for(tmp_path, **PUBLIC))
    assert code == 0
    assert "tok3n" not in out + err


def test_second_remote_with_other_owner_blocks(tmp_path: Path) -> None:
    repo = make_repo(
        tmp_path, "https://github.com/ChiefGyk3D/demo", extra=(("up", "https://github.com/SomeoneElse/demo"),)
    )
    out = verdict(tmp_path, repo)
    assert "looks private" in out
    assert "ra-remote" not in out


def test_second_remote_unparseable_or_denied_blocks(tmp_path: Path) -> None:
    odd = make_repo(tmp_path, "https://github.com/ChiefGyk3D/demo", "odd", extra=(("x", "https://evil.com/a/b"),))
    assert "cannot tell" in verdict(tmp_path, odd)
    deny = make_repo(
        tmp_path,
        "https://github.com/ChiefGyk3D/demo",
        "deny",
        extra=(("x", "https://github.com/ChiefGyk3D/dotfiles"),),
    )
    out = verdict(tmp_path, deny)
    assert "denylist match" in out
    assert "ra-remote" not in out


def test_allowlist_mode_requires_listing(tmp_path: Path) -> None:
    listed = make_repo(tmp_path, "https://github.com/ChiefGyk3D/demo", "a")
    other = make_repo(tmp_path, "https://github.com/ChiefGyk3D/other", "b")
    out_ok = verdict(tmp_path, listed, SAFO_PUBLIC_REPOS="ChiefGyk3D/demo")
    assert "listed in the repo allowlist, no denylist match" in out_ok
    out_no = verdict(tmp_path, other, SAFO_PUBLIC_REPOS="ChiefGyk3D/demo")
    assert "not in the repo allowlist" in out_no
    assert "ra-remote" not in out_no


def test_allowlist_file_and_all_remotes(tmp_path: Path) -> None:
    cfg = tmp_path / "xdgc" / "safo"
    cfg.mkdir(parents=True)
    (cfg / "public-repos").write_text("chiefgyk3d/demo\n", encoding="utf-8")
    xdg = {"XDG_CONFIG_HOME": str(tmp_path / "xdgc")}
    ok = make_repo(tmp_path, "https://github.com/ChiefGyk3D/demo", "ok")
    assert "listed in the repo allowlist" in verdict(tmp_path, ok, **xdg)
    two = make_repo(
        tmp_path, "https://github.com/ChiefGyk3D/demo", "two", extra=(("x", "https://github.com/ChiefGyk3D/zzz"),)
    )
    assert "ra-remote" not in verdict(tmp_path, two, **xdg)


def test_worktree_outside_dev_folders_gets_no_command(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, "https://github.com/ChiefGyk3D/demo", dev=False)
    code, out, _ = run(["--strict", "--repo", str(repo), "--command", "pytest"], env_for(tmp_path, **PUBLIC))
    assert code == 0
    assert "keep local: the worktree is outside the runner's allowed folders" in out
    assert "reach-around-dev" in out
    assert "ra-remote --plan" not in out


def test_symlinked_worktree_resolving_outside_is_refused(tmp_path: Path) -> None:
    real = make_repo(tmp_path, "https://github.com/ChiefGyk3D/demo", dev=False)
    link = tmp_path / "home" / ".local" / "share" / "reach-around-dev" / "link"
    link.parent.mkdir(parents=True)
    link.symlink_to(real)
    _, out, _ = run(["--repo", str(link), "--command", "pytest"], env_for(tmp_path, **PUBLIC))
    assert "keep local: the worktree is outside" in out
    assert "ra-remote --plan" not in out


def test_worktree_gate_is_a_path_check_not_a_substring(tmp_path: Path) -> None:
    sneaky = tmp_path / "home" / "reach-around-dev-copy" / "repo"
    sneaky.mkdir(parents=True)
    env = {"HOME": str(tmp_path / "home")}
    assert not rc.worktree_allowed(sneaky, env)
    root = tmp_path / "home" / ".local" / "share" / "reach-around-dev"
    (root / "w").mkdir(parents=True)
    assert rc.worktree_allowed(root / "w", env)
    assert not rc.worktree_allowed(root, env)  # strictly below, as ra-remote requires
    for folder in ("safo-dev/agents", "chatty-kathy-dev"):
        sub = tmp_path / "home" / ".local" / "share" / folder / "w"
        sub.mkdir(parents=True)
        assert rc.worktree_allowed(sub, env)
    other = tmp_path / "home" / ".local" / "share" / "safo-dev" / "wt-1"
    other.mkdir(parents=True)
    assert not rc.worktree_allowed(other, env)


@pytest.mark.parametrize(
    "command",
    [
        "pip install pytest",
        "which pytest",
        "pytest --version",
        "pytest --help",
        "pytest --collect-only",
        "ssh host pytest",
        "echo pytest",
        "grep pytest file",
        "pytest --deselect tests/a.py::t tests/a.py",  # an explicit file target stays targeted
        "go test -run TestX ./...",
        "cargo test parser",
        "mvn test -Dtest=FooTest",
        "gradle test --tests Foo",
        "python -m unittest tests.test_a",
        "tox --version",
        "make build",
        "npm run build",
    ],
)
def test_not_full_suite(command: str) -> None:
    assert rc.classify(command) == []


@pytest.mark.parametrize(
    "command",
    [
        "pytest --deselect tests/a.py::t",
        "pytest --ignore tests/a.py",
        "pytest --ignore-glob=x --junitxml out/r.xml",
        "pytest -p plugin.py --rootdir src",
        "pytest --cov src -c cfg.py -o addopts=x",
        "pytest --confcutdir tests/conftest.py",
        "time pytest",
        "timeout 600 pytest -q",
        "nice -n 5 pytest",
        "env FOO=1 pytest",
        "uv run --with x pytest",
        "poetry run pytest",
        "python3 -m pytest",
        "tox",
        "nox -s tests",
        "make test",
        "make check",
        "npm run test",
        "npm run test:unit",
        "pnpm run test:unit",
        "bash -lc 'pytest -q'",
        'sh -c "pytest"',
        "(pytest)",
        "$(pytest)",
        "$(make check)",
        "env FLAG=1 $(echo unittest)",
        "echo $(pytest)",
        "xargs pytest",
        "find . | xargs pytest",
        "python -m unittest",
        "python -m unittest discover -s tests",
        "go test ./...",
        "cargo test",
        "cargo test -- --nocapture",
        "mvn test",
        "gradle test",
        "./gradlew test",
        "npx vitest run",
    ],
)
def test_full_suite_forms(command: str) -> None:
    assert [f.klass for f in rc.classify(command)] == ["full-suite"]


def test_directory_and_node_id_targets() -> None:
    assert rc.classify("pytest tests/") != []
    assert rc.classify("pytest tests") != []
    assert rc.classify("pytest tests/test_a.py") == []
    assert rc.classify("pytest tests/a.py::T::t") == []
    assert rc.classify("pytest -k parser --deselect tests/x.py::y") == []


def test_simple_line_prints_faithful_env_form(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, "https://github.com/ChiefGyk3D/demo")
    _, out, _ = run(["--repo", str(repo), "--command", "FOO='a b' pytest -q"], env_for(tmp_path, **PUBLIC))
    assert f"-> ra-remote {repo} -- env 'FOO=a b' pytest -q" in out
    assert f"-> ra-remote --plan {repo} -- env 'FOO=a b' pytest -q" in out


@pytest.mark.parametrize(
    "command",
    [
        "cd x && pytest",
        "pytest > out.txt",
        "pytest | tee log",
        "(pytest)",
        "echo $(pytest)",
        "pytest; ruff check",
        "FOO=$HOME pytest",
        "pytest `x`",
    ],
)
def test_complex_line_gets_advice_only(tmp_path: Path, command: str) -> None:
    repo = make_repo(tmp_path, "https://github.com/ChiefGyk3D/demo")
    _, out, _ = run(["--repo", str(repo), "--command", command], env_for(tmp_path, **PUBLIC))
    assert f"run this through ra-remote: ra-remote --plan {repo} -- <the suite command alone>" in out
    assert f"-> ra-remote {repo} --" not in out
    assert f"-> ra-remote --plan {repo} -- pytest" not in out


def test_path_with_space_is_quoted(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, "https://github.com/ChiefGyk3D/demo", "my repo")
    _, out, _ = run(["--repo", str(repo), "--command", "pytest 'a b'"], env_for(tmp_path, **PUBLIC))
    assert f"-> ra-remote {shlex.quote(str(repo))} -- pytest 'a b'" in out


def test_state_dir_and_file_modes(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, None)
    state = tmp_path / "state" / "safo"
    state.mkdir(parents=True)
    state.chmod(0o755)
    log = state / "runner-check.jsonl"
    log.write_text("", encoding="utf-8")
    log.chmod(0o644)
    run(["--repo", str(repo), "--command", "pytest"], env_for(tmp_path))
    assert state.stat().st_mode & 0o777 == 0o700
    assert log.stat().st_mode & 0o777 == 0o600


def test_state_dir_created_private(tmp_path: Path) -> None:
    run(["--repo", str(make_repo(tmp_path, None)), "--command", "pytest"], env_for(tmp_path))
    assert (tmp_path / "state" / "safo").stat().st_mode & 0o777 == 0o700


def test_state_symlink_not_followed(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (tmp_path / "state").mkdir()
    (tmp_path / "state" / "safo").symlink_to(target)
    _, _, err = run(["--repo", str(make_repo(tmp_path, None)), "--command", "pytest"], env_for(tmp_path))
    assert "metrics not written" in err
    assert list(target.iterdir()) == []


def test_module_entry_point(tmp_path: Path) -> None:
    src = Path(rc.__file__).resolve().parents[1]
    done = subprocess.run(  # noqa: S603 - test fixture, fixed argv
        [sys.executable, "-m", "safo.runner_check", "--repo", str(tmp_path), "--command", "git status"],
        capture_output=True,
        text=True,
        check=False,
        env={"PYTHONPATH": str(src), "HOME": str(tmp_path / "home"), "XDG_STATE_HOME": str(tmp_path / "st")},
    )
    assert done.returncode == 0
    assert "no local full suite" in done.stdout


# ---- fix round 2 (#485): content gate, transport overrides, wrappers, allowlist, ancestry, names -------------------

REPO_URL = "https://github.com/ChiefGyk3D/demo"
PUBLIC_REPO_ENV = {"SAFO_PUBLIC_REPOS": "ChiefGyk3D/demo"}


def commit_all(repo: Path, *, publish: bool = True) -> None:
    """Commit everything; by default also record it as fetched (refs/remotes/origin/main), i.e. published."""
    _git(repo, "add", "-A")
    _git(
        repo,
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@example.com",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-qm",
        "x",
    )
    if publish:
        _git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")


def clean_repo(tmp_path: Path, name: str = "repo") -> Path:
    repo = make_repo(tmp_path, REPO_URL, name)
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    commit_all(repo)
    return repo


def strict(tmp_path: Path, repo: Path, command: str = "pytest", **extra: str) -> tuple[int, str]:
    code, out, _ = run(
        ["--strict", "--repo", str(repo), "--command", command], env_for(tmp_path, **{**PUBLIC, **extra})
    )
    return code, out


def assert_kept_local(code: int, out: str) -> None:
    assert code == 0  # keep-local is not a violation
    assert "keep local: the worktree holds files the runner would copy" in out
    assert "ra-remote" not in out


def test_clean_public_repo_still_gets_the_command(tmp_path: Path) -> None:
    code, out = strict(tmp_path, clean_repo(tmp_path))
    assert code == 1
    assert "-> ra-remote --plan" in out


def test_gitignored_files_are_not_a_content_problem(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, REPO_URL)
    (repo / ".gitignore").write_text(".env\n", encoding="utf-8")
    commit_all(repo)
    (repo / ".env").write_text("TOKEN=x\n", encoding="utf-8")  # ignored: ra-remote never copies it
    code, out = strict(tmp_path, repo)
    assert code == 1
    assert "-> ra-remote --plan" in out


def test_untracked_file_keeps_local_and_prints_counts_only(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    (repo / "private-plan.txt").write_text("x\n", encoding="utf-8")
    code, out = strict(tmp_path, repo)
    assert_kept_local(code, out)
    assert "(1 untracked files; 0 nested git directories; 0 symlinks leaving the tree)" in out
    assert "private-plan" not in out
    assert "clone a clean copy under" in out


def test_untracked_env_file_reviewer_reproduction(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, REPO_URL)
    (repo / ".env").write_text("TOKEN=private\n", encoding="utf-8")
    code, out = strict(tmp_path, repo)
    assert_kept_local(code, out)
    assert ".env" not in out
    assert "TOKEN" not in out


def test_untracked_nested_repo_reviewer_reproduction(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    nested = repo / "vendor"
    nested.mkdir()
    _git(nested, "init", "-q")
    _git(nested, "remote", "add", "origin", "git@github.com:private-owner/secret.git")
    (nested / "secret.txt").write_text("private material\n", encoding="utf-8")
    code, out = strict(tmp_path, repo)
    assert_kept_local(code, out)
    assert "1 nested git directories" in out
    assert "private-owner" not in out
    assert "vendor" not in out


def test_tracked_nested_git_directory_alone_is_refused(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    nested = repo / "vendor"
    nested.mkdir()
    _git(nested, "init", "-q")
    (nested / "m.py").write_text("y = 1\n", encoding="utf-8")
    commit_all(nested)
    commit_all(repo)  # a tracked gitlink: no untracked file, nothing secret-looking
    code, out = strict(tmp_path, repo)
    assert_kept_local(code, out)
    assert "(0 untracked files; 1 nested git directories; 0 symlinks leaving the tree)" in out


def test_tracked_symlink_leaving_the_tree_is_refused(tmp_path: Path) -> None:
    outside = tmp_path / "outside-dir"
    outside.mkdir()
    repo = clean_repo(tmp_path)
    (repo / "link").symlink_to(outside)
    commit_all(repo)
    code, out = strict(tmp_path, repo)
    assert_kept_local(code, out)
    assert "(0 untracked files; 0 nested git directories; 1 symlinks leaving the tree)" in out
    assert "outside-dir" not in out


def test_untracked_symlink_to_outside_is_refused(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    (repo / "notes-link").symlink_to(tmp_path)
    code, out = strict(tmp_path, repo)
    assert_kept_local(code, out)
    assert "1 symlinks leaving the tree" in out


def test_tracked_symlink_inside_the_tree_is_fine(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    (repo / "alias.py").symlink_to("a.py")
    commit_all(repo)
    code, out = strict(tmp_path, repo)
    assert code == 1
    assert "-> ra-remote --plan" in out


@pytest.mark.parametrize(
    "name",
    [
        ".env",
        ".env.production",
        "server.pem",
        "tls.key",
        "id_rsa",
        "id_ed25519.pub",
        "store.p12",
        "store.pfx",
        "vault.kdbx",
        ".netrc",
        "credentials.json",
        "my-secret-notes.txt",
    ],
)
def test_tracked_secret_looking_names_are_refused(tmp_path: Path, name: str) -> None:
    repo = clean_repo(tmp_path)
    (repo / name).write_text("x\n", encoding="utf-8")
    commit_all(repo)
    code, out = strict(tmp_path, repo)
    assert_kept_local(code, out)
    assert "secret-looking file names present" in out
    assert "(0 untracked files; 0 nested git directories; 0 symlinks leaving the tree)" in out
    assert name not in out


def test_secret_looking_directory_name_is_refused(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    (repo / "mysecrets").mkdir()
    (repo / "mysecrets" / "a.txt").write_text("x\n", encoding="utf-8")
    commit_all(repo)
    _, out = strict(tmp_path, repo)
    assert "secret-looking file names present" in out


def test_walk_bound_is_enforced(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = clean_repo(tmp_path)
    for i in range(6):
        (repo / f"f{i}.py").write_text("x\n", encoding="utf-8")
    commit_all(repo)
    monkeypatch.setattr(rc, "WALK_LIMIT", 3)
    code, out = strict(tmp_path, repo)
    assert_kept_local(code, out)
    assert "could not be fully checked" in out


def test_content_gate_runs_only_for_suggestions(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    (repo / "x.txt").write_text("x\n", encoding="utf-8")
    code, out = strict(tmp_path, repo, "pytest tests/a.py")
    assert code == 0
    assert "no local full suite" in out


def test_keep_local_content_is_recorded_without_names(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    (repo / "x.txt").write_text("x\n", encoding="utf-8")
    strict(tmp_path, repo)
    rows = (tmp_path / "state" / "safo" / "runner-check.jsonl").read_text(encoding="utf-8")
    assert "keep-local-content" in rows
    assert "x.txt" not in rows


# ---- F2: git transport overrides ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("config", "shown"),
    [
        (("core.sshCommand", "evil-value"), "core.sshcommand"),
        (("core.gitProxy", "evil-value"), "core.gitproxy"),
        (("remote.origin.vcs", "evil-value"), "remote.*.vcs"),
        (("remote.origin.proxy", "evil-value"), "remote.*.proxy"),
        (("remote.origin.pushurl", "https://github.com/ChiefGyk3D/demo"), "remote.*.pushurl"),
        (("url.https://evil-value/.insteadOf", "https://zzz/"), "url.*.insteadof"),
        (("url.https://evil-value/.pushInsteadOf", "https://zzz/"), "url.*.pushinsteadof"),
        (("includeIf.gitdir:/evil-value/.path", "x.cfg"), "includeIf gitdir"),
    ],
)
def test_config_transport_override_is_cannot_tell(tmp_path: Path, config: tuple[str, str], shown: str) -> None:
    repo = clean_repo(tmp_path)
    _git(repo, "config", config[0], config[1])
    code, out = strict(tmp_path, repo)
    assert code == 0
    assert f"cannot tell: keep local (git transport is overridden (setting {shown}))" in out
    assert "evil-value" not in out
    assert "ra-remote" not in out


@pytest.mark.parametrize("var", ["GIT_SSH", "GIT_SSH_COMMAND", "GIT_PROXY_COMMAND", "GIT_CONFIG_COUNT"])
def test_env_transport_override_is_cannot_tell(tmp_path: Path, var: str) -> None:
    repo = clean_repo(tmp_path)
    code, out = strict(tmp_path, repo, **{var: "evil-value"})
    assert code == 0
    assert f"git transport is overridden (setting {var.replace('GIT_CONFIG_COUNT', 'GIT_CONFIG_*')})" in out
    assert "evil-value" not in out
    assert "ra-remote" not in out


# ---- F3: wrappers and the fail-closed rule ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "command -- pytest",
        "nohup -- pytest",
        "exec -a x -- pytest",
        "env -i -- pytest",
        "time -p -- pytest",
        "timeout 60 -- pytest",
        "timeout -s KILL 60 -- pytest",
        "stdbuf -oL -- pytest",
        "taskset -c 0 -- pytest",
        "builtin -- pytest",
        "nice -n 5 -- pytest",
        "ionice -c 3 -- pytest",
        "setsid -- pytest",
        "chrt -f 10 pytest",
        "unbuffer -- pytest",
        "flock -n /tmp/l -- pytest",
        "xvfb-run -a -- pytest",
        "yarn run vitest",
        "pipenv run -- pytest",
        "sudo pytest",  # unknown head: fail closed
        "sudo mutmut run",
        "sudo make test",
        "somewrapper --flag jest",
    ],
)
def test_wrapper_end_of_options_does_not_hide_a_suite(command: str) -> None:
    assert rc.classify(command) != []


def test_strict_fails_for_the_reviewer_reproductions(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    for command in ("command -- pytest", "nohup -- pytest"):
        code, out = strict(tmp_path, repo, command)
        assert code == 1, out


@pytest.mark.parametrize(
    "command",
    [
        "pip install pytest",
        "pip3 install pytest",
        "uv pip install pytest",
        "which pytest",
        "man pytest",
        "type pytest",
        "command -v pytest",
        "printf pytest",
        "cat pytest",
        "less pytest",
        "ls pytest",
        "rg pytest src",
        "scp pytest host:",
        "git log pytest",
        "apt install pytest",
        "apt-get install pytest",
        "brew install pytest",
        "command -- which pytest",
        "pytest tests/a.py",
        "nohup -- pytest tests/a.py",
    ],
)
def test_known_non_runner_heads_stay_unflagged(command: str) -> None:
    assert rc.classify(command) == []


# ---- F4: an empty allowlist means no repo is public ---------------------------------------------------------------


def test_empty_allowlist_file_means_no_repo_is_public(tmp_path: Path) -> None:
    cfg = tmp_path / "xdgc" / "safo"
    cfg.mkdir(parents=True)
    (cfg / "public-repos").write_text("# nothing yet\n", encoding="utf-8")
    out = verdict(tmp_path, clean_repo(tmp_path), XDG_CONFIG_HOME=str(tmp_path / "xdgc"))
    assert "not in the repo allowlist" in out
    assert "ra-remote" not in out


def test_empty_allowlist_env_means_no_repo_is_public(tmp_path: Path) -> None:
    out = verdict(tmp_path, clean_repo(tmp_path), SAFO_PUBLIC_REPOS="")
    assert "not in the repo allowlist" in out
    assert "ra-remote" not in out


def test_unset_allowlist_still_falls_back_to_owner_trust(tmp_path: Path) -> None:
    assert "public: owner listed" in verdict(tmp_path, clean_repo(tmp_path))


# ---- F5: config ancestry and races --------------------------------------------------------------------------------


def _owners_cfg(base: Path) -> Path:
    cfg = base / "safo"
    cfg.mkdir(parents=True)
    cfg.chmod(0o700)
    (cfg / "public-owners").write_text("chiefgyk3d\n", encoding="utf-8")
    (cfg / "public-owners").chmod(0o600)
    return cfg


def _no_env_owners(tmp_path: Path, xdg: Path, repo: Path) -> str:
    env = env_for(tmp_path, XDG_CONFIG_HOME=str(xdg))
    _, out, _ = run(["--repo", str(repo), "--command", "pytest"], env)
    return out


def test_owner_only_config_is_accepted(tmp_path: Path) -> None:
    _owners_cfg(tmp_path / "xdgc")
    out = _no_env_owners(tmp_path, tmp_path / "xdgc", clean_repo(tmp_path))
    assert "public: owner listed" in out


def test_symlinked_xdg_config_home_is_refused(tmp_path: Path) -> None:
    _owners_cfg(tmp_path / "realcfg")
    (tmp_path / "cfg-link").symlink_to(tmp_path / "realcfg")
    out = _no_env_owners(tmp_path, tmp_path / "cfg-link", clean_repo(tmp_path))
    assert "not owner-only" in out
    assert "ra-remote" not in out


def test_symlinked_parent_of_the_xdg_folder_is_refused(tmp_path: Path) -> None:
    _owners_cfg(tmp_path / "real" / "cfg")
    (tmp_path / "link").symlink_to(tmp_path / "real")
    out = _no_env_owners(tmp_path, tmp_path / "link" / "cfg", clean_repo(tmp_path))
    assert "not owner-only" in out
    assert "ra-remote" not in out


def test_symlinked_safo_folder_is_refused(tmp_path: Path) -> None:
    real = _owners_cfg(tmp_path / "elsewhere")
    (tmp_path / "xdgc").mkdir()
    (tmp_path / "xdgc" / "safo").symlink_to(real)
    out = _no_env_owners(tmp_path, tmp_path / "xdgc", clean_repo(tmp_path))
    assert "not owner-only" in out


def test_group_writable_ancestor_below_home_is_refused(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    _owners_cfg(tmp_path / "home" / ".config")
    env = {"HOME": str(tmp_path / "home"), "XDG_STATE_HOME": str(tmp_path / "state")}
    _, ok, _ = run(["--repo", str(repo), "--command", "pytest"], env)
    assert "public: owner listed" in ok
    (tmp_path / "home" / ".config").chmod(0o777)
    _, out, _ = run(["--repo", str(repo), "--command", "pytest"], env)
    assert "not owner-only" in out
    assert "ra-remote" not in out


@pytest.mark.parametrize("mask", [0o022, 0o002])
def test_config_file_swapped_between_check_and_open_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mask: int
) -> None:
    # Hermetic: every directory has an explicit mode, whatever the umask. The old inode is kept alive during the
    # swap, so the new file can never reuse its inode number (ext4 reuses a freed one at once; btrfs and tmpfs do
    # not), which would hide the swap from the checker's inode comparison and make this test depend on the filesystem.
    previous = os.umask(mask)
    try:
        cfg = _owners_cfg(tmp_path / "xdgc")
        (tmp_path / "xdgc").chmod(0o700)
        target = cfg / "public-owners"
        real_open = os.open
        keep_alive: list[int] = []

        def swapping_open(path: Any, *args: Any, **kwargs: Any) -> int:
            if str(path) == str(target):
                keep_alive.append(real_open(path, os.O_RDONLY))
                target.unlink()
                target.write_text("someone-else\n", encoding="utf-8")
                target.chmod(0o600)
            return real_open(path, *args, **kwargs)

        repo = clean_repo(tmp_path)
        monkeypatch.setattr(os, "open", swapping_open)
        try:
            out = _no_env_owners(tmp_path, tmp_path / "xdgc", repo)
        finally:
            for fd in keep_alive:
                os.close(fd)
        assert keep_alive, "the swap never ran"
        assert "not owner-only" in out
        assert "ra-remote" not in out
    finally:
        os.umask(previous)


@pytest.mark.parametrize("field", ["st_size", "st_mtime_ns", "st_ctime_ns"])
def test_config_file_reporting_same_inode_but_changed_state_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, field: str
) -> None:
    # A swapped file that reuses the inode number, device and mode (what ext4 does after unlink and create) must
    # still be refused when its size, mtime or ctime differs. fstat is patched so that this is deterministic on any
    # filesystem: only the one field under test differs from the earlier lstat.
    cfg = _owners_cfg(tmp_path / "xdgc")
    (tmp_path / "xdgc").chmod(stat.S_IRWXU)
    target = cfg / "public-owners"
    real_fstat = os.fstat
    seen: list[str] = []

    def shifted_fstat(fd: int) -> Any:
        real = real_fstat(fd)
        if stat.S_ISREG(real.st_mode) and real.st_ino == os.lstat(target).st_ino:
            seen.append(field)
            values = {
                name: getattr(real, name)
                for name in ("st_ino", "st_dev", "st_mode", "st_uid", "st_size", "st_mtime_ns", "st_ctime_ns")
            }
            values[field] += 1
            return types.SimpleNamespace(**values)
        return real

    repo = clean_repo(tmp_path)
    monkeypatch.setattr(os, "fstat", shifted_fstat)
    out = _no_env_owners(tmp_path, tmp_path / "xdgc", repo)
    assert seen, "the shifted fstat never ran"
    assert "not owner-only" in out
    assert "ra-remote" not in out


@pytest.mark.parametrize("field", ["st_size", "st_mtime_ns", "st_ctime_ns", None])
def test_raw_read_refuses_a_file_whose_state_changed_since_the_lstat(tmp_path: Path, field: str | None) -> None:
    (tmp_path / "f").write_bytes(b"abc")
    root = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        real = os.stat("f", dir_fd=root, follow_symlinks=False)
        values = {
            name: getattr(real, name)
            for name in ("st_ino", "st_dev", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
        }
        if field is not None:
            values[field] += 1
        before: Any = types.SimpleNamespace(**values)
        result = rc._read_exact(b"f", root, before)
    finally:
        os.close(root)
    assert (result is None) == (field is not None)  # the None case proves the guard accepts an unchanged file


# ---- F6: repository name normalization ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/ChiefGyk3D/reach-around-instance.git.git",
        "https://github.com/ChiefGyk3D/reach-around-instance.GIT",
        "https://github.com/ChiefGyk3D/reach-around-instance.git.GIT.git",
        "https://github.com/ChiefGyk3D/reach-around-instance.",
        "https://github.com/ChiefGyk3D/reach-around-instance/",
        "https://github.com/ChiefGyk3D/reach-around-instance.git/",
    ],
)
def test_denylisted_name_variants_are_still_denied(tmp_path: Path, url: str) -> None:
    out = verdict(tmp_path, make_repo(tmp_path, url))
    assert "denylist match" in out
    assert "ra-remote" not in out


def test_fullwidth_lookalike_is_cannot_tell(tmp_path: Path) -> None:
    lookalike = chr(0xFF52) + "each-around-instance"  # fullwidth r
    out = verdict(tmp_path, make_repo(tmp_path, f"https://github.com/ChiefGyk3D/{lookalike}"))
    assert "cannot tell: keep local" in out
    assert "ra-remote" not in out
    owner_look = verdict(tmp_path, make_repo(tmp_path, "https://github.com/" + chr(0xFF23) + "hiefGyk3D/demo", "o"))
    assert "cannot tell: keep local" in owner_look


def test_parse_remote_normalizes_names() -> None:
    assert rc.parse_remote("https://github.com/Own/Name.git.GIT/") == ("own", "name")
    assert rc.parse_remote("https://github.com/Own/Name.") == ("own", "name")
    assert rc.parse_remote("https://github.com/Own/N" + chr(0xFF41) + "me") is None


# ---- single worktree resolution point -----------------------------------------------------------------------------


def test_symlinked_worktree_is_resolved_once_in_main(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = make_repo(tmp_path, REPO_URL, "real", dev=False)
    (real / "a.py").write_text("x\n", encoding="utf-8")
    commit_all(real)
    link = tmp_path / "home" / ".local" / "share" / "reach-around-dev" / "link"
    link.parent.mkdir(parents=True)
    link.symlink_to(real)
    original = rc._git

    def lying_git(repo: Path, env: Mapping[str, str], *args: str) -> str:
        if args[:2] == ("rev-parse", "--show-toplevel"):
            return str(link)  # as if git reported the symlinked path
        return original(repo, env, *args)

    monkeypatch.setattr(rc, "_git", lying_git)
    code, out, _ = run(["--strict", "--repo", str(link), "--command", "pytest"], env_for(tmp_path, **PUBLIC))
    assert code == 0
    assert "keep local: the worktree is outside" in out
    assert "ra-remote --plan" not in out


# ---- G1: modified tracked files and the content gate ---------------------------------------------------------------


def assert_differs(code: int, out: str) -> None:
    assert code == 0  # keep-local is not a violation
    assert "keep local: " in out
    assert "tracked files differ from the public commit" in out
    assert "commit or discard them first" in out
    assert "ra-remote" not in out
    assert "a.py" not in out  # counts only, never names


def test_modified_tracked_file_reviewer_reproduction(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, REPO_URL)
    (repo / "settings.txt").write_text("public placeholder\n", encoding="utf-8")
    commit_all(repo)
    (repo / "settings.txt").write_text("API_TOKEN=locally-added-private-value\n", encoding="utf-8")
    code, out = strict(tmp_path, repo)
    assert_differs(code, out)
    assert "settings.txt" not in out
    assert "API_TOKEN" not in out


def test_staged_change_is_refused(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    (repo / "a.py").write_text("x = 2\n", encoding="utf-8")
    _git(repo, "add", "a.py")
    _git(repo, "checkout", "-q", "--", "a.py")  # worktree matches HEAD again, only the index differs
    assert_differs(*strict(tmp_path, repo))


def test_intent_to_add_is_refused(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    (repo / "new.py").write_text("TOKEN = 'x'\n", encoding="utf-8")
    _git(repo, "add", "-N", "new.py")
    code, out = strict(tmp_path, repo)
    assert code == 0
    assert "ra-remote" not in out
    assert "tracked files differ" in out
    assert "new.py" not in out


@pytest.mark.parametrize("flag", ["--assume-unchanged", "--skip-worktree"])
def test_hidden_modifications_are_refused(tmp_path: Path, flag: str) -> None:
    repo = clean_repo(tmp_path)
    _git(repo, "update-index", flag, "a.py")
    (repo / "a.py").write_text("SECRET = 1\n", encoding="utf-8")  # git status shows nothing
    assert _git_out(repo, "status", "--porcelain") == b""
    assert_differs(*strict(tmp_path, repo))


def test_unmerged_index_is_refused(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    ident = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
    _git(repo, "checkout", "-q", "-b", "side")
    (repo / "a.py").write_text("x = 'side'\n", encoding="utf-8")
    _git(repo, *ident, "commit", "-qam", "side")
    _git(repo, "checkout", "-q", "-")
    (repo / "a.py").write_text("x = 'main'\n", encoding="utf-8")
    _git(repo, *ident, "commit", "-qam", "main")
    _git_out(repo, *ident, "merge", "side", check=False)  # the merge must conflict
    assert_differs(*strict(tmp_path, repo))


def test_tracked_files_without_a_head_commit_are_refused(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, REPO_URL)
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", "a.py")  # nothing committed: nothing proves these bytes are public
    code, out = strict(tmp_path, repo)
    assert code == 0
    assert "ra-remote" not in out


def test_clean_repo_is_not_flagged_as_modified(tmp_path: Path) -> None:
    code, out = strict(tmp_path, clean_repo(tmp_path))
    assert code == 1
    assert "differ" not in out
    assert "-> ra-remote --plan" in out


def test_modified_gate_failure_is_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = clean_repo(tmp_path)
    monkeypatch.setattr(rc, "_git_for_selection", lambda *a, **k: None)
    gate = rc.content_gate(repo, env_for(tmp_path), ls_remote=local_tips(repo))
    assert gate.refusal() is not None


# ---- G2: the checker sees the files ra-remote would copy ------------------------------------------------------------


def test_core_excludes_file_does_not_hide_a_file(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    ignore = tmp_path / "global-ignore"
    ignore.write_text("internal.txt\n", encoding="utf-8")
    _git(repo, "config", "core.excludesFile", str(ignore))
    (repo / "internal.txt").write_text("private\n", encoding="utf-8")
    assert_kept_local(*strict(tmp_path, repo))


def test_global_xdg_excludes_do_not_hide_a_file(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    xdg = tmp_path / "xdg"
    (xdg / "git").mkdir(parents=True)
    (xdg / "git" / "ignore").write_text("internal.txt\n", encoding="utf-8")
    (repo / "internal.txt").write_text("private\n", encoding="utf-8")
    assert_kept_local(*strict(tmp_path, repo, XDG_CONFIG_HOME=str(xdg)))


def test_global_gitconfig_excludes_do_not_hide_a_file(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    ignore = tmp_path / "global-ignore"
    ignore.write_text("internal.txt\n", encoding="utf-8")
    (tmp_path / "home" / ".gitconfig").write_text(f"[core]\n\texcludesFile = {ignore}\n", encoding="utf-8")
    (repo / "internal.txt").write_text("private\n", encoding="utf-8")
    assert_kept_local(*strict(tmp_path, repo))


def test_info_exclude_is_still_honored(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    (repo / ".git" / "info" / "exclude").write_text("internal.txt\n", encoding="utf-8")
    (repo / "internal.txt").write_text("private\n", encoding="utf-8")  # ra-remote skips it too
    code, out = strict(tmp_path, repo)
    assert code == 1
    assert "-> ra-remote --plan" in out


def test_selection_runs_with_the_ra_remote_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = clean_repo(tmp_path)
    calls: list[tuple[list[str], dict[str, str]]] = []
    original = subprocess.run

    def recording(argv: list[str], *a: Any, **kw: Any) -> Any:
        if argv[0] != "git":  # the fake listing's own calls use the bare name; the gate resolves the path
            calls.append((list(argv), dict(kw.get("env") or {})))
        return original(argv, *a, **kw)

    monkeypatch.setattr(subprocess, "run", recording)
    env = env_for(tmp_path, GIT_DIR="/nonexistent", GIT_INDEX_FILE="/nonexistent", XDG_CONFIG_HOME="/nonexistent")
    assert rc.content_gate(repo, env, ls_remote=local_tips(repo)).refusal() is None
    assert len(calls) >= 4  # ls-files twice, status, ls-files -v, diff --cached (at least)
    for argv, genv in calls:
        assert genv["GIT_CONFIG_GLOBAL"] == "/dev/null"
        assert genv["GIT_CONFIG_NOSYSTEM"] == "1"
        assert "GIT_DIR" not in genv
        assert "GIT_INDEX_FILE" not in genv
        pairs = [argv[i + 1] for i, word in enumerate(argv) if word == "-c"]
        for want in (
            "core.fsmonitor=false",
            "core.untrackedCache=false",
            "core.excludesFile=/dev/null",
            "core.hooksPath=/dev/null",
        ):
            assert want in pairs


def test_transport_query_still_reads_the_effective_config(tmp_path: Path) -> None:
    # F2 is about where the remote points, not which files are copied: it must see the caller's own config.
    repo = clean_repo(tmp_path)
    (tmp_path / "home" / ".gitconfig").write_text('[url "https://evil-value/"]\n\tinsteadOf = https://zzz/\n', "utf-8")
    code, out = strict(tmp_path, repo)
    assert code == 0
    assert "setting url.*.insteadof" in out


# ---- G3: a bound that is hit is ambiguous, so it is a full suite -----------------------------------------------------


def nest_bash(command: str, levels: int) -> str:
    for _ in range(levels):
        command = "bash -c " + shlex.quote(command)
    return command


@pytest.mark.parametrize("levels", [5, 6, 9])
def test_deep_shell_nesting_is_treated_as_full(levels: int) -> None:
    found = rc.classify(nest_bash("true", levels))
    assert [f.klass for f in found] == ["full-suite"]
    assert found[0].note == "nesting too deep to read: treat as a local full suite"


def test_shallow_shell_nesting_still_reads_through() -> None:
    assert rc.classify(nest_bash("true", 3)) == []
    assert [f.klass for f in rc.classify(nest_bash("pytest", 3))] == ["full-suite"]


def test_deep_nesting_inside_ra_remote_is_treated_as_full() -> None:
    found = rc.classify("ra-remote /w -- " + nest_bash("true", 6))
    assert [f.klass for f in found] == ["full-suite"]
    assert found[0].wrapped is False


def test_too_many_wrappers_is_treated_as_full() -> None:
    found = rc.classify("nohup " * 12 + "true")
    assert [f.klass for f in found] == ["full-suite"]
    assert found[0].note


def test_ten_wrappers_still_read() -> None:
    assert rc.classify("nohup " * 10 + "true") == []
    assert [f.klass for f in rc.classify("nohup " * 10 + "pytest")] == ["full-suite"]


def test_deep_nesting_is_a_strict_violation_with_its_reason(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    code, out = strict(tmp_path, repo, nest_bash("true", 6))
    assert code == 1
    assert "nesting too deep to read: treat as a local full suite" in out


# ---- G4: every transport query key is named ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("config", "shown"),
    [
        (("include.path", "x.cfg"), "include.path"),
        (("protocol.ext.allow", "always"), "protocol.*"),
        (("protocol.allow", "always"), "protocol.*"),
    ],
)
def test_include_and_protocol_are_named(tmp_path: Path, config: tuple[str, str], shown: str) -> None:
    repo = clean_repo(tmp_path)
    _git(repo, "config", config[0], config[1])
    code, out = strict(tmp_path, repo)
    assert code == 0
    assert f"cannot tell: keep local (git transport is overridden (setting {shown}))" in out
    assert "x.cfg" not in out
    assert "ra-remote" not in out


# ---- round 4 (#485): verify the copied bytes against the HEAD tree, never trust git status -------------------------


def assert_unverified(code: int, out: str, text: str = "tracked files differ from the public commit") -> None:
    assert code == 0
    assert text in out
    assert "ra-remote" not in out


def _set_filter(repo: Path) -> None:
    _git(repo, "config", "filter.private.clean", "sed s/PRIVATE_TOKEN/PUBLIC_VALUE/g")
    _git(repo, "config", "filter.private.smudge", "sed s/PUBLIC_VALUE/PRIVATE_TOKEN/g")


def test_clean_smudge_filter_reviewer_reproduction(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, REPO_URL)
    _set_filter(repo)
    (repo / ".gitattributes").write_text("*.txt filter=private\n", encoding="utf-8")
    (repo / "data.txt").write_text("PRIVATE_TOKEN\n", encoding="utf-8")
    commit_all(repo)
    assert _git_out(repo, "status", "--porcelain", "--untracked-files=no") == b""  # git itself says clean
    assert _git_out(repo, "show", "HEAD:data.txt") == b"PUBLIC_VALUE\n"
    code, out = strict(tmp_path, repo)
    assert_unverified(code, out)
    assert "PRIVATE_TOKEN" not in out
    assert "data.txt" not in out


def test_filter_in_info_attributes_is_refused_even_when_bytes_match(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    _set_filter(repo)
    (repo / ".git" / "info" / "attributes").write_text("*.py filter=private\n", encoding="utf-8")
    code, out = strict(tmp_path, repo)
    assert_unverified(code, out, "cannot tell: content filters are configured (filter)")
    assert "private" not in out


def test_filter_attribute_on_an_unchanged_file_is_refused(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, REPO_URL)
    (repo / ".gitattributes").write_text("*.py filter=private\n", encoding="utf-8")
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    commit_all(repo)
    code, out = strict(tmp_path, repo)
    assert_unverified(code, out, "cannot tell: content filters are configured (filter)")


def test_gitattributes_mentioning_filter_is_refused(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, REPO_URL)
    (repo / "sub").mkdir()
    (repo / "sub" / ".gitattributes").write_text("# nothing\n*.zzz filter=unused\n", encoding="utf-8")
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    commit_all(repo)
    code, out = strict(tmp_path, repo)
    assert_unverified(code, out, "cannot tell: content filters are configured (filter)")


def test_core_attributes_file_with_filter_is_refused(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    attrs = tmp_path / "attrs"
    attrs.write_text("*.py filter=private\n", encoding="utf-8")
    _git(repo, "config", "core.attributesFile", str(attrs))
    code, out = strict(tmp_path, repo)
    assert_unverified(code, out, "cannot tell: content filters are configured (filter)")


def test_check_stat_minimal_same_size_replacement_reviewer_reproduction(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, REPO_URL)
    (repo / "data.txt").write_text("PUBLIC1234\n", encoding="utf-8")
    commit_all(repo)
    _git(repo, "config", "core.checkStat", "minimal")
    _git(repo, "config", "core.trustctime", "false")
    old = os.stat(repo / "data.txt").st_mtime_ns - 5_000_000_000
    os.utime(repo / "data.txt", ns=(old, old))
    _git(repo, "update-index", "--refresh")
    (repo / "data.txt").write_text("PRIVATE123\n", encoding="utf-8")
    os.utime(repo / "data.txt", ns=(old, old))
    assert _git_out(repo, "status", "--porcelain", "--untracked-files=no") == b""
    code, out = strict(tmp_path, repo)
    assert_unverified(code, out)
    assert "PRIVATE" not in out


def _stat_hidden_replacement(repo: Path, name: str = "a.py", body: str = "x = 9\n") -> None:
    old = os.stat(repo / name).st_mtime_ns - 5_000_000_000
    os.utime(repo / name, ns=(old, old))
    _git(repo, "update-index", "--refresh")
    (repo / name).write_text(body, encoding="utf-8")  # same size as "x = 1\n"
    os.utime(repo / name, ns=(old, old))


def test_ignore_stat_modified_file_is_refused(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    _git(repo, "config", "core.ignoreStat", "true")
    _git(repo, "add", "--renormalize", "a.py")
    _git(repo, "update-index", "--really-refresh")
    (repo / "a.py").write_text("x = 2\n", encoding="utf-8")
    assert _git_out(repo, "status", "--porcelain", "--untracked-files=no") == b""
    assert_unverified(*strict(tmp_path, repo))


def test_assume_unchanged_modified_file_is_refused(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    _git(repo, "update-index", "--assume-unchanged", "a.py")
    (repo / "a.py").write_text("x = 2\n", encoding="utf-8")
    assert_unverified(*strict(tmp_path, repo))


def test_same_size_modified_file_with_restored_mtime_is_refused(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    _stat_hidden_replacement(repo)
    assert_unverified(*strict(tmp_path, repo))


def test_changed_file_mode_is_refused(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    _git(repo, "config", "core.fileMode", "false")  # git no longer looks at the mode bit
    (repo / "a.py").chmod(0o755)
    assert _git_out(repo, "status", "--porcelain", "--untracked-files=no") == b""
    assert_unverified(*strict(tmp_path, repo))


def test_executable_file_that_is_committed_executable_stays_clean(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    (repo / "run.sh").write_text("echo hi\n", encoding="utf-8")
    (repo / "run.sh").chmod(0o755)
    commit_all(repo)
    code, out = strict(tmp_path, repo)
    assert code == 1
    assert "-> ra-remote --plan" in out


def test_executable_bit_dropped_on_a_committed_executable_is_refused(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    (repo / "run.sh").write_text("echo hi\n", encoding="utf-8")
    (repo / "run.sh").chmod(0o755)
    commit_all(repo)
    _git(repo, "config", "core.fileMode", "false")
    (repo / "run.sh").chmod(0o644)
    assert_unverified(*strict(tmp_path, repo))


def test_retargeted_symlink_is_refused(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    (repo / "alias.py").symlink_to("a.py")
    commit_all(repo)
    _git(repo, "config", "core.ignoreStat", "true")
    (repo / "alias.py").unlink()
    (repo / "alias.py").symlink_to("b.py")
    assert_unverified(*strict(tmp_path, repo))


def test_symlink_replaced_by_a_regular_file_is_refused(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    (repo / "alias.py").symlink_to("a.py")
    commit_all(repo)
    _git(repo, "update-index", "--assume-unchanged", "alias.py")
    (repo / "alias.py").unlink()
    (repo / "alias.py").write_text("a.py", encoding="utf-8")
    assert_unverified(*strict(tmp_path, repo))


def test_file_deleted_from_the_worktree_is_refused(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    (repo / "a.py").unlink()
    assert_unverified(*strict(tmp_path, repo))


def test_deleted_file_hidden_by_skip_worktree_is_refused(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    _git(repo, "update-index", "--skip-worktree", "a.py")
    (repo / "a.py").unlink()
    assert_unverified(*strict(tmp_path, repo))


def test_path_in_the_index_but_not_in_head_is_refused(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    (repo / "extra.py").write_text("y = 1\n", encoding="utf-8")
    _git(repo, "add", "extra.py")
    assert_unverified(*strict(tmp_path, repo))


def test_directory_swapped_for_a_symlink_is_refused(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, REPO_URL)
    (repo / "pkg").mkdir()
    (repo / "pkg" / "m.py").write_text("y = 1\n", encoding="utf-8")
    commit_all(repo)
    _git(repo, "update-index", "--skip-worktree", "pkg/m.py")
    other = tmp_path / "elsewhere-dir"
    other.mkdir()
    (other / "m.py").write_text("y = 1\n", encoding="utf-8")  # identical bytes, but behind a symlink
    (repo / "pkg" / "m.py").unlink()
    (repo / "pkg").rmdir()
    (repo / "pkg").symlink_to(other)
    assert_unverified(*strict(tmp_path, repo))


def test_submodule_gitlink_is_refused(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    nested = repo / "vendor"
    nested.mkdir()
    _git(nested, "init", "-q")
    (nested / "m.py").write_text("y = 1\n", encoding="utf-8")
    commit_all(nested)
    commit_all(repo)
    assert "160000" in _git_out(repo, "ls-tree", "HEAD").decode()
    assert_unverified(*strict(tmp_path, repo))


def test_odd_file_names_in_a_clean_repo_still_get_the_command(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    for name in ("with space.py", "-dash.py", "line\nbreak.py", 'q"uote.py', "café.py", "sub dir/in side.py"):
        target = repo / name
        target.parent.mkdir(exist_ok=True)
        target.write_text("z = 1\n", encoding="utf-8")
    commit_all(repo)
    code, out = strict(tmp_path, repo)
    assert code == 1
    assert "-> ra-remote --plan" in out
    assert "differ" not in out


def test_odd_file_name_modified_is_refused(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    (repo / "line\nbreak.py").write_text("z = 1\n", encoding="utf-8")
    commit_all(repo)
    _git(repo, "update-index", "--assume-unchanged", "line\nbreak.py")
    (repo / "line\nbreak.py").write_text("z = 2\n", encoding="utf-8")
    code, out = strict(tmp_path, repo)
    assert_unverified(code, out)
    assert "break" not in out


def test_file_over_the_size_limit_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = clean_repo(tmp_path)
    (repo / "big.bin").write_bytes(b"0" * 64)
    commit_all(repo)
    monkeypatch.setattr(rc, "FILE_LIMIT", 63)
    assert_unverified(*strict(tmp_path, repo), "cannot verify the copied bytes (size or entry bound)")


def test_total_size_over_the_limit_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = clean_repo(tmp_path)
    for i in range(4):
        (repo / f"f{i}.bin").write_bytes(b"0" * 40)
    commit_all(repo)
    monkeypatch.setattr(rc, "TOTAL_LIMIT", 100)
    assert_unverified(*strict(tmp_path, repo), "cannot verify the copied bytes (size or entry bound)")


def test_entry_count_over_the_limit_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = clean_repo(tmp_path)
    for i in range(5):
        (repo / f"f{i}.py").write_text("x\n", encoding="utf-8")
    commit_all(repo)
    monkeypatch.setattr(rc, "WALK_LIMIT", 3)
    assert_unverified(*strict(tmp_path, repo), "cannot verify the copied bytes (size or entry bound)")


def test_verification_failure_is_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = clean_repo(tmp_path)
    monkeypatch.setattr(rc, "_verify_content", lambda *a, **k: None)
    assert rc.content_gate(repo, env_for(tmp_path), ls_remote=local_tips(repo)).refusal() is not None


def test_verification_ignores_repository_stat_and_status_settings(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    for key, value in (
        ("core.ignoreStat", "true"),
        ("core.checkStat", "minimal"),
        ("core.trustctime", "false"),
        ("status.showUntrackedFiles", "no"),
        ("diff.ignoreSubmodules", "all"),
        ("core.fsmonitor", "false"),
    ):
        _git(repo, "config", key, value)
    _stat_hidden_replacement(repo)
    assert_unverified(*strict(tmp_path, repo))


# ---- round 4: transport names for http proxies ------------------------------------------------------------------


@pytest.mark.parametrize(
    "key",
    ["http.proxy", "http.https://example.com/.proxy", "http.https://example.com/a/.proxy"],
)
def test_http_proxy_is_named_as_a_transport_override(tmp_path: Path, key: str) -> None:
    repo = clean_repo(tmp_path)
    _git(repo, "config", key, "http://evil-value:3128")
    code, out = strict(tmp_path, repo)
    assert code == 0
    assert "cannot tell: keep local (git transport is overridden (setting http.proxy))" in out
    assert "evil-value" not in out
    assert "example.com" not in out
    assert "ra-remote" not in out


def test_credential_settings_are_not_a_transport_override(tmp_path: Path) -> None:
    # credential.* only changes how a login is supplied, never where a remote points
    repo = clean_repo(tmp_path)
    _git(repo, "config", "credential.helper", "store")
    code, out = strict(tmp_path, repo)
    assert code == 1
    assert "overridden" not in out


# ---- round 4: the verification alone decides (status layers stubbed out), so each rule is proven by itself --------


def _scn_symlink_retarget(repo: Path) -> None:
    (repo / "alias.py").symlink_to("a.py")
    commit_all(repo)
    (repo / "alias.py").unlink()
    (repo / "alias.py").symlink_to("b.py")


def _scn_symlink_to_file(repo: Path) -> None:
    (repo / "alias.py").symlink_to("a.py")
    commit_all(repo)
    (repo / "alias.py").unlink()
    (repo / "alias.py").write_text("a.py", encoding="utf-8")


def _scn_extra_in_index(repo: Path) -> None:
    (repo / "extra.py").write_text("y = 1\n", encoding="utf-8")
    _git(repo, "add", "extra.py")


def _scn_deleted(repo: Path) -> None:
    (repo / "a.py").unlink()


def _scn_mode(repo: Path) -> None:
    (repo / "a.py").chmod(0o755)


def _scn_exec_dropped(repo: Path) -> None:
    (repo / "run.sh").write_text("echo hi\n", encoding="utf-8")
    (repo / "run.sh").chmod(0o755)
    commit_all(repo)
    (repo / "run.sh").chmod(0o644)


def _scn_content(repo: Path) -> None:
    (repo / "a.py").write_text("x = 2\n", encoding="utf-8")


def _scn_dir_symlink(repo: Path) -> None:
    (repo / "pkg").mkdir()
    (repo / "pkg" / "m.py").write_text("y = 1\n", encoding="utf-8")
    commit_all(repo)
    other = repo.parent / "elsewhere-dir"
    other.mkdir()
    (other / "m.py").write_text("y = 1\n", encoding="utf-8")
    (repo / "pkg" / "m.py").unlink()
    (repo / "pkg").rmdir()
    (repo / "pkg").symlink_to(other)


def _scn_gitlink(repo: Path) -> None:
    nested = repo / "vendor"
    nested.mkdir()
    _git(nested, "init", "-q")
    (nested / "m.py").write_text("y = 1\n", encoding="utf-8")
    commit_all(nested)
    commit_all(repo)


@pytest.mark.parametrize(
    "scenario",
    [
        _scn_symlink_retarget,
        _scn_symlink_to_file,
        _scn_extra_in_index,
        _scn_deleted,
        _scn_mode,
        _scn_exec_dropped,
        _scn_content,
        _scn_dir_symlink,
        _scn_gitlink,
    ],
)
def test_verification_alone_refuses(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scenario: Any) -> None:
    repo = clean_repo(tmp_path)
    scenario(repo)
    monkeypatch.setattr(rc, "_modified", lambda *a, **k: 0)  # as if git status, ls-files -v and the diff were clean
    gate = rc.content_gate(repo, env_for(tmp_path), ls_remote=local_tips(repo))
    assert gate.modified >= 1
    assert gate.refusal() is not None


def test_verification_alone_passes_a_clean_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = clean_repo(tmp_path)
    (repo / "alias.py").symlink_to("a.py")
    (repo / "run.sh").write_text("echo hi\n", encoding="utf-8")
    (repo / "run.sh").chmod(0o755)
    commit_all(repo)
    monkeypatch.setattr(rc, "_modified", lambda *a, **k: 0)
    assert rc.content_gate(repo, env_for(tmp_path), ls_remote=local_tips(repo)).refusal() is None


# ---- round 6: publication is proved against the public remote, never against local metadata ----------------------

NOT_PUBLISHED = "keep local: cannot tell: could not verify that HEAD is published"
PROOF_URL = "https://github.com/chiefgyk3d/demo.git"


def assert_unpublished(code: int, out: str, klass: str | None = None) -> None:
    assert code == 0
    assert NOT_PUBLISHED in out
    assert "ra-remote" not in out
    if klass:
        assert f"{NOT_PUBLISHED} ({klass})" in out


def commit(repo: Path, name: str, text: str = "x\n") -> str:
    (repo / name).write_text(text, encoding="utf-8")
    commit_all(repo, publish=False)
    return _git_out(repo, "rev-parse", "HEAD").decode("ascii").strip()


def listing(*oids: str) -> Callable[[str], list[str]]:
    return lambda url: list(oids)


def failing(klass: str) -> Callable[[str], list[str]]:
    def fake(url: str) -> list[str]:
        raise rc.ProofError(klass)

    return fake


def proof(
    tmp_path: Path, repo: Path, ls_remote: Callable[[str], list[str]], command: str = "pytest"
) -> tuple[int, str]:
    code, out, _ = run(
        ["--strict", "--repo", str(repo), "--command", command], env_for(tmp_path, **PUBLIC), ls_remote=ls_remote
    )
    return code, out


def head_of(repo: Path) -> str:
    return _git_out(repo, "rev-parse", "HEAD").decode("ascii").strip()


def test_local_commit_not_on_the_public_remote_is_refused(tmp_path: Path) -> None:
    # reviewer reproduction: a clean local commit holding private material, never pushed
    repo = clean_repo(tmp_path)
    public_tip = head_of(repo)
    commit(repo, "private-plan.txt", "secret plans\n")
    code, out = proof(tmp_path, repo, listing(public_tip))
    assert_unpublished(code, out, "not-ancestor")
    assert "private-plan" not in out
    assert "secret" not in out


def test_head_equal_to_a_listed_tip_passes(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    code, out = proof(tmp_path, repo, listing(head_of(repo)))
    assert code == 1
    assert "-> ra-remote --plan" in out


def test_head_ancestor_of_a_listed_tip_passes(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    old = head_of(repo)
    tip = commit(repo, "b.py", "y = 2\n")
    _git(repo, "reset", "-q", "--hard", old)  # HEAD is an ancestor of the listed tip, which still exists locally
    code, out = proof(tmp_path, repo, listing(tip))
    assert code == 1
    assert "-> ra-remote --plan" in out


def test_listed_tip_that_is_an_ancestor_of_head_does_not_pass(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    base = head_of(repo)
    commit(repo, "b.py", "y = 2\n")
    assert_unpublished(*proof(tmp_path, repo, listing(base)), "not-ancestor")


def test_listed_tips_missing_locally_are_not_proof(tmp_path: Path) -> None:
    # reviewer reproduction 1: a clone of a private source whose origin URL was changed to the public one
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    src = scratch / "src"
    src.mkdir()
    _git(src, "init", "-q")
    (src / "payload.txt").write_text("not public bytes\n", encoding="utf-8")
    commit_all(src, publish=False)
    bare = scratch / "private.git"
    _git(scratch, "clone", "-q", "--bare", str(src), str(bare))
    repo = tmp_path / "home" / ".local" / "share" / "reach-around-dev" / "repo"
    repo.parent.mkdir(parents=True)
    _git(scratch, "clone", "-q", str(bare), str(repo))
    _git(repo, "remote", "set-url", "origin", REPO_URL)
    public_only_tip = "1" * 40  # the real public listing names commits this repository has never seen
    code, out = proof(tmp_path, repo, listing(public_only_tip))
    assert_unpublished(code, out, "no-local-tip")
    assert "payload" not in out


def test_too_many_existing_tips_are_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = clean_repo(tmp_path)
    first = head_of(repo)
    second = commit(repo, "b.py")
    monkeypatch.setattr(rc, "LOCAL_TIP_LIMIT", 1)
    assert_unpublished(*proof(tmp_path, repo, listing(first, second)), "too-many-tips")


def test_an_empty_listing_is_refused(tmp_path: Path) -> None:
    assert_unpublished(*proof(tmp_path, clean_repo(tmp_path), listing()), "no-local-tip")


def test_unborn_head_is_refused(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, REPO_URL, fetched=False)
    code, out = proof(tmp_path, repo, listing("4b825dc642cb6eb9a060e54bf8d69288fbee4904"))
    assert code == 0
    assert "ra-remote" not in out


@pytest.mark.parametrize("klass", ["network", "timeout", "unparseable"])
def test_every_listing_failure_is_refused_with_only_the_class(tmp_path: Path, klass: str) -> None:
    repo = clean_repo(tmp_path)
    code, out = proof(tmp_path, repo, failing(klass))
    assert_unpublished(code, out, klass)
    assert "github.com/chiefgyk3d/demo" not in out
    assert "http" not in out.split("keep local: cannot tell: could not verify")[1]


def test_the_proof_url_is_built_from_validated_components_only(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, "https://user:tok3n@github.com/ChiefGyk3D/Demo.git/", fetched=False)
    commit(repo, "a.py")
    _git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    calls: list[str] = []
    code, out, err = run(
        ["--strict", "--repo", str(repo), "--command", "pytest"],
        env_for(tmp_path, **PUBLIC),
        ls_remote=local_tips(repo, calls),
    )
    assert code == 1
    assert calls == [PROOF_URL]
    assert "tok3n" not in out + err
    rows = (tmp_path / "state" / "safo" / "runner-check.jsonl").read_text(encoding="utf-8")
    assert "tok3n" not in rows


def test_remotes_naming_different_repos_refuse(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, REPO_URL, extra=(("up", "https://github.com/ChiefGyk3D/other"),))
    calls: list[str] = []
    gate = rc.content_gate(repo, env_for(tmp_path, **PUBLIC), ls_remote=local_tips(repo, calls))
    assert gate.refusal() is not None
    assert f"{NOT_PUBLISHED} (remote-identity)" in (gate.refusal() or "")
    assert calls == []


def test_the_same_repo_under_several_remotes_still_proves(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, REPO_URL, extra=(("up", "git@github.com:ChiefGyk3D/demo.git"),))
    calls: list[str] = []
    assert rc.content_gate(repo, env_for(tmp_path, **PUBLIC), ls_remote=local_tips(repo, calls)).refusal() is None
    assert calls == [PROOF_URL]


def test_the_proof_runs_only_when_a_command_would_be_suggested(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    calls: list[str] = []
    for command in ("pytest tests/test_a.py", "ls"):
        code, _, _ = run(
            ["--strict", "--repo", str(repo), "--command", command],
            env_for(tmp_path, **PUBLIC),
            ls_remote=local_tips(repo, calls),
        )
        assert code == 0
    assert calls == []
    run(
        ["--strict", "--repo", str(repo), "--command", "pytest"],
        env_for(tmp_path, **PUBLIC),
        ls_remote=local_tips(repo, calls),
    )
    assert calls == [PROOF_URL]  # one network call per invocation, no cache


def test_the_proof_runs_once_per_invocation(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    calls: list[str] = []
    run(
        ["--strict", "--repo", str(repo), "--command", "pytest\nmutmut run"],
        env_for(tmp_path, **PUBLIC),
        ls_remote=local_tips(repo, calls),
    )
    assert len(calls) <= 1


def test_publish_check_ignores_repository_config_and_caller_git_env(tmp_path: Path) -> None:
    repo = clean_repo(tmp_path)
    _git(repo, "config", "core.hooksPath", str(tmp_path / "nowhere"))
    _git(repo, "config", "core.fsmonitor", "false")
    code, out = strict(tmp_path, repo, GIT_NAMESPACE="other")  # unisolated git would look under another namespace
    assert code == 1
    assert "-> ra-remote --plan" in out
    tip = head_of(repo)
    commit(repo, "c.py", "z = 3\n")
    assert_unpublished(*proof(tmp_path, repo, listing(tip)))


# ---- replace refs, grafts and commit graphs must not forge the ancestry -------------------------------------------


def private_head_over_public_tip(tmp_path: Path) -> tuple[Path, str, str]:
    """A repo whose HEAD is a private commit on top of the one listed public tip; both exist locally."""
    repo = clean_repo(tmp_path)
    tip = head_of(repo)
    commit(repo, "payload.txt", "private bytes\n")
    return repo, head_of(repo), tip


def test_replace_refs_cannot_forge_the_ancestry(tmp_path: Path) -> None:
    # reviewer reproduction 2: the public tip is replaced by a synthetic commit that descends from the private HEAD
    repo, private, tip = private_head_over_public_tip(tmp_path)
    tree = _git_out(repo, "rev-parse", "HEAD^{tree}").decode("ascii").strip()
    synthetic = (
        _git_out(
            repo,
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.com",
            "-c",
            "commit.gpgsign=false",
            "commit-tree",
            tree,
            "-p",
            private,
            "-m",
            "synthetic",
        )
        .decode("ascii")
        .strip()
    )
    _git(repo, "replace", tip, synthetic)
    # plain git is fooled (the premise of the attack), the helper is not
    fooled = subprocess.run(  # noqa: S603 - test fixture
        ["git", "-C", str(repo), "merge-base", "--is-ancestor", "HEAD", tip],  # noqa: S607 - test fixture
        capture_output=True,
        check=False,
    )
    assert fooled.returncode == 0
    assert_unpublished(*proof(tmp_path, repo, listing(tip)), "not-ancestor")


def test_a_graft_file_cannot_forge_the_ancestry(tmp_path: Path) -> None:
    repo, private, tip = private_head_over_public_tip(tmp_path)
    (repo / ".git" / "info").mkdir(exist_ok=True)
    (repo / ".git" / "info" / "grafts").write_text(f"{tip} {private}\n", encoding="ascii")  # tip "descends" from HEAD
    assert_unpublished(*proof(tmp_path, repo, listing(tip)), "not-ancestor")


def test_a_commit_graph_is_not_trusted(tmp_path: Path) -> None:
    repo, _, tip = private_head_over_public_tip(tmp_path)
    _git(repo, "commit-graph", "write", "--reachable")
    assert_unpublished(*proof(tmp_path, repo, listing(tip)), "not-ancestor")


def test_every_gate_git_call_carries_the_history_isolation_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = clean_repo(tmp_path)
    calls: list[tuple[list[str], dict[str, str]]] = []
    real = subprocess.run

    def spy(argv: list[str], **kwargs: Any) -> Any:
        if argv[0] != "git":  # the fake listing's own calls use the bare name; the gate resolves the path
            calls.append((list(argv), dict(kwargs.get("env") or {})))
        return real(argv, **kwargs)

    monkeypatch.setattr(subprocess, "run", spy)
    rc.content_gate(repo, env_for(tmp_path, **PUBLIC), ls_remote=local_tips(repo))
    assert calls
    for argv, env in calls:
        for flag in ("--no-replace-objects", "core.useReplaceRefs=false", "core.commitGraph=false"):
            assert flag in argv, (flag, argv)
        assert "core.alternateRefsCommand=" in argv
        assert "advice.graftFileDeprecated=false" in argv
        assert env["GIT_NO_REPLACE_OBJECTS"] == "1"
        assert env["GIT_GRAFT_FILE"] == "/dev/null"


# ---- the real listing: isolation, strict parsing and bounds (subprocess.run is patched, nothing executes) ----------

OID = "a" * 40


class Done:
    def __init__(self, stdout: bytes = b"", returncode: int = 0) -> None:
        self.stdout = stdout
        self.returncode = returncode


class FakeProc:
    """A stand-in for Popen: stdout is a real file holding the bytes, so the bounded read loop runs for real."""

    def __init__(self, result: Done) -> None:
        fd, name = tempfile.mkstemp(prefix="safo-fake-")
        os.unlink(name)
        self.stdout = os.fdopen(fd, "w+b")
        self.stdout.write(result.stdout)
        self.stdout.seek(0)
        self.returncode = result.returncode
        self.pid = 2**22 + 12345  # never a live group

    def wait(self, timeout: float | None = None) -> int:
        return self.returncode


def patched_run(monkeypatch: pytest.MonkeyPatch, result: Any) -> list[dict[str, Any]]:
    recorded: list[dict[str, Any]] = []

    def fake(argv: list[str], **kwargs: Any) -> Any:
        recorded.append({"argv": list(argv), **kwargs})
        if isinstance(result, BaseException):
            raise result
        return FakeProc(result)

    monkeypatch.setattr(subprocess, "Popen", fake)
    monkeypatch.setattr(rc, "_ls_remote", _REAL_LS_REMOTE)
    return recorded


_REAL_LS_REMOTE = rc._ls_remote


def test_real_listing_command_is_fully_isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("http_proxy", "HTTPS_PROXY", "all_proxy", "NO_PROXY", "GIT_DIR", "GIT_SSH_COMMAND"):
        monkeypatch.setenv(var, "http://proxy.invalid:3128")
    recorded = patched_run(monkeypatch, Done(f"{OID}\trefs/heads/main\n".encode()))
    assert rc._ls_remote(PROOF_URL) == [OID]
    (call,) = recorded
    argv, env = call["argv"], call["env"]
    assert argv[-4:] == ["ls-remote", "--heads", "--tags", PROOF_URL]
    for pair in (
        "protocol.allow=never",
        "protocol.https.allow=always",
        "credential.helper=",
        "http.proxy=",
        "core.askpass=",
    ):
        assert argv[argv.index(pair) - 1] == "-c"
    assert call["start_new_session"] is True
    assert rc.LISTING_SECONDS == 20
    assert call["stdin"] == subprocess.DEVNULL
    assert set(env) == {
        "PATH",
        "HOME",
        "GIT_TERMINAL_PROMPT",
        "GIT_ASKPASS",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_CONFIG_COUNT",
    }
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["GIT_ASKPASS"] == "/bin/false"
    assert env["GIT_CONFIG_GLOBAL"] == "/dev/null"
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["GIT_CONFIG_COUNT"] == "0"
    assert not any("proxy" in k.lower() for k in env)
    assert env["HOME"] != os.environ.get("HOME")
    assert call["cwd"] != os.getcwd()  # never discovers the caller's repository


def test_real_listing_parses_strictly_and_keeps_only_heads_and_tags(monkeypatch: pytest.MonkeyPatch) -> None:
    long_oid = "b" * 64
    text = f"{OID}\trefs/heads/main\n{long_oid}\trefs/tags/v1\n{OID}\trefs/tags/v1^{{}}\n{OID}\trefs/pull/1/head\n"
    patched_run(monkeypatch, Done(text.encode()))
    assert rc._ls_remote(PROOF_URL) == [OID, long_oid, OID]


@pytest.mark.parametrize(
    "text",
    [
        "not an oid\trefs/heads/main\n",
        f"{OID[:-1]}\trefs/heads/main\n",
        f"{OID.upper()}\trefs/heads/main\n",
        f"{OID}\n",
        f"{OID}\trefs/heads/main\ngarbage\n",
    ],
)
def test_real_listing_unparseable_output_is_refused(monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    patched_run(monkeypatch, Done(text.encode()))
    with pytest.raises(rc.ProofError) as info:
        rc._ls_remote(PROOF_URL)
    assert info.value.klass == "unparseable"


def test_real_listing_size_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    patched_run(monkeypatch, Done(b"x" * (rc.LISTING_BYTES + 1)))
    with pytest.raises(rc.ProofError) as info:
        rc._ls_remote(PROOF_URL)
    assert info.value.klass == "unparseable"


def test_real_listing_line_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rc, "LISTING_BYTES", 10**9)  # isolate the line cap from the byte cap
    line = f"{OID}\trefs/heads/b\n"
    patched_run(monkeypatch, Done((line * (rc.LISTING_REFS + 1)).encode()))
    with pytest.raises(rc.ProofError) as info:
        rc._ls_remote(PROOF_URL)
    assert info.value.klass == "unparseable"
    patched_run(monkeypatch, Done((line * rc.LISTING_REFS).encode()))
    assert len(rc._ls_remote(PROOF_URL)) == rc.LISTING_REFS


@pytest.mark.parametrize(
    ("result", "klass"),
    [
        (OSError("boom"), "network"),
        (Done(b"", 128), "network"),
    ],
)
def test_real_listing_failures_map_to_fixed_classes(monkeypatch: pytest.MonkeyPatch, result: Any, klass: str) -> None:
    patched_run(monkeypatch, result)
    with pytest.raises(rc.ProofError) as info:
        rc._ls_remote(PROOF_URL)
    assert info.value.klass == klass
    assert PROOF_URL not in str(info.value)


# ---- the listing process group and the injected listing's failures ------------------------------------------------


def _fake_git(tmp_path: Path, body: str) -> tuple[Path, Path]:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    pidfile = tmp_path / "pid"
    fake = bindir / "git"
    fake.write_text(body.format(pidfile=pidfile), encoding="utf-8")
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    return bindir, pidfile


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def _gone_soon(pidfile: Path) -> bool:
    pid = int(pidfile.read_text(encoding="utf-8"))
    for _ in range(50):
        if not _alive(pid):
            return True
        time.sleep(0.1)
    os.kill(pid, 9)  # do not leave the helper behind when the assertion fails
    return False


def test_timeout_kills_the_whole_listing_process_group(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # reviewer reproduction: a transport child that outlives the killed git process
    bindir, pidfile = _fake_git(tmp_path, "#!/bin/sh\nsleep 30 &\necho $! > {pidfile}\nwait\n")
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(rc, "LISTING_SECONDS", 0.5)
    with pytest.raises(rc.ProofError) as info:
        _REAL_LS_REMOTE(PROOF_URL)
    assert info.value.klass == "timeout"
    assert _gone_soon(pidfile)


def test_byte_cap_is_enforced_while_reading_and_kills_the_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bindir, pidfile = _fake_git(tmp_path, "#!/bin/sh\nsleep 30 &\necho $! > {pidfile}\nyes\n")
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    with pytest.raises(rc.ProofError) as info:
        _REAL_LS_REMOTE(PROOF_URL)
    assert info.value.klass == "unparseable"
    assert _gone_soon(pidfile)


def raising(exc: BaseException) -> Callable[[str], list[str]]:
    def fake(url: str) -> list[str]:
        raise exc

    return fake


def returning(value: Any) -> Callable[[str], list[str]]:
    return lambda url: value


@pytest.mark.parametrize(
    ("fake", "klass"),
    [
        (raising(OSError("boom /secret")), "git"),
        (raising(subprocess.SubprocessError("x")), "git"),
        (raising(ValueError("bad")), "unparseable"),
        (raising(UnicodeDecodeError("ascii", bytes([255]), 0, 1, "bad")), "unparseable"),
        (raising(TypeError("t")), "unparseable"),
        (raising(RuntimeError("r")), "git"),
        (returning(None), "unparseable"),
        (returning([1, 2]), "unparseable"),
        (returning(["not-an-oid"]), "unparseable"),
        (returning("a" * 40), "unparseable"),
    ],
)
def test_injected_listing_failures_refuse_with_a_fixed_class(tmp_path: Path, fake: Any, klass: str) -> None:
    repo = clean_repo(tmp_path)
    code, out = proof(tmp_path, repo, fake)
    assert f"({klass})" in out
    assert "Traceback" not in out
    assert "secret" not in out
    assert code == proof(tmp_path, repo, failing("network"))[0]


@pytest.mark.parametrize("exc", [KeyboardInterrupt(), MemoryError(), RecursionError()])
def test_listing_fatal_exceptions_propagate(tmp_path: Path, exc: BaseException) -> None:
    repo = clean_repo(tmp_path)
    with pytest.raises(type(exc)):
        proof(tmp_path, repo, raising(exc))


def test_extra_dev_folders_require_explicit_names(tmp_path: Path) -> None:
    env = {"HOME": str(tmp_path)}
    share = tmp_path / ".local" / "share"
    configured = {**env, "SAFO_EXTRA_DEV_FOLDERS": "sample-dev, demo-dev, ../outside-dev, *-dev"}
    for folder in ("sample-dev", "demo-dev"):
        root = share / folder
        wt = root / "wt-1"
        wt.mkdir(parents=True)
        assert not rc.worktree_allowed(wt, env)
        assert rc.worktree_allowed(wt, configured)
        assert not rc.worktree_allowed(root, configured)
    assert not rc.worktree_allowed(share / "other-dev" / "wt-1", configured)
    assert not rc.worktree_allowed(share.parent / "outside-dev" / "wt-1", configured)


def test_safo_suite_remote_is_wrapped_and_local_is_not() -> None:
    remote_hits = rc.classify("safo-suite . -- pytest")
    assert len(remote_hits) == 1 and remote_hits[0].wrapped is True
    local_hits = rc.classify("safo-suite --local . -- pytest")
    assert len(local_hits) == 1 and local_hits[0].klass == rc.FULL and not local_hits[0].wrapped
    for cfg_cmd in ("safo-suite --config local.yaml . -- pytest", "safo-suite --config=local.yaml -- pytest"):
        cfg_hits = rc.classify(cfg_cmd)
        assert len(cfg_hits) == 1 and cfg_hits[0].klass == rc.FULL and not cfg_hits[0].wrapped, cfg_cmd
    assert rc.classify("safo-suite --local -- pytest tests/test_one.py") == []
    assert rc.classify("echo $(echo pytest)") == []
    assert rc.classify('echo "$(echo pytest)"') == []
    assert [hit.klass for hit in rc.classify('echo "$(pytest)"')] == [rc.FULL]
    assert [hit.klass for hit in rc.classify('echo "`pytest`"')] == [rc.FULL]
    export_hits = rc.classify("export SAFO_HEAVY_CONFIG=local.yaml; safo-suite . -- pytest")
    assert len(export_hits) == 1 and export_hits[0].klass == rc.FULL and not export_hits[0].wrapped
    assert [hit.klass for hit in rc.classify("$(printf mutmut)")] == [rc.MUTATION]


@pytest.mark.parametrize("enforce", [False, True])
@pytest.mark.parametrize(
    "raw",
    [
        pytest.param(None, id="closed-stream"),
        "",
        '{"sensitive":',
        '["sensitive"]',
        "{}",
        '{"tool_name":"Bash","tool_input":[]}',
        '{"tool_name":"Bash","tool_input":{"command":" "}}',
        pytest.param("oversized", id="too-large"),
    ],
)
def test_hook_invalid_input_is_visible(raw: str | None, enforce: bool) -> None:
    if raw == "oversized":
        from safo import bounded

        raw = json.dumps({"tool_name": "Read", "value": "é" * (bounded.MAX_BYTES // 2)}, ensure_ascii=False)
    stream = io.StringIO(raw or "")
    if raw is None:
        stream.close()
    out, err = io.StringIO(), io.StringIO()
    argv = ["--hook", "--enforce"] if enforce else ["--hook"]
    code = rc.main(argv, env={}, out=out, err=err, stdin=stream)
    assert code == (2 if enforce else 0)
    assert "hook input" in err.getvalue()
    assert "sensitive" not in out.getvalue() + err.getvalue()
    response = json.loads(out.getvalue())["hookSpecificOutput"]
    assert response["hookEventName"] == "PreToolUse"
    if enforce:
        assert response["permissionDecision"] == "deny"
        assert response["permissionDecisionReason"] == err.getvalue().strip()
    else:
        assert "permissionDecision" not in response
        assert response["additionalContext"] == err.getvalue().strip()


def test_hook_ignores_other_tools() -> None:
    assert run(["--hook", "--enforce"], {}, stdin='{"tool_name":"Read"}') == (0, "", "")


def test_hook_mode_warns_and_enforces_on_public_dev_worktree(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    be_dir = home / ".config" / "ra-remote" / "backends"
    be_dir.mkdir(parents=True, mode=0o700)
    (home / ".config").chmod(0o700)
    (home / ".config" / "ra-remote").chmod(0o700)
    order = be_dir / "order"
    order.write_text("laptop\n", encoding="utf-8")
    order.chmod(0o600)

    wt = home / ".local" / "share" / "sample-dev" / "wt-test"
    wt.mkdir(parents=True)
    _git(wt, "init", "-q")
    _git(wt, "remote", "add", "origin", "https://github.com/example-org/sample.git")
    env = {
        "HOME": str(home),
        "PATH": os.environ["PATH"],
        "SAFO_PUBLIC_OWNERS": "example-org",
        "SAFO_EXTRA_DEV_FOLDERS": "sample-dev",
    }
    event = json.dumps({"tool_name": "Bash", "cwd": str(wt), "tool_input": {"command": "pytest"}})

    out_warn, err_warn = io.StringIO(), io.StringIO()
    code_w = rc.main(["--hook"], env=env, out=out_warn, err=err_warn, stdin=io.StringIO(event))
    assert code_w == 0
    warn_data = json.loads(out_warn.getvalue())
    assert "Bladerunner offload" in warn_data["hookSpecificOutput"]["additionalContext"]
    assert "permissionDecision" not in warn_data["hookSpecificOutput"]

    for command in (
        "pytest",
        "safo-suite --local -- pytest",
        "safo-suite --config local.yaml . -- pytest",
        "$(echo pytest)",
        "`echo pytest`",
        '"$(echo vitest)"',
    ):
        event = json.dumps({"tool_name": "Bash", "cwd": str(wt), "tool_input": {"command": command}})
        out_deny, err_deny = io.StringIO(), io.StringIO()
        code_d = rc.main(["--hook", "--enforce"], env=env, out=out_deny, err=err_deny, stdin=io.StringIO(event))
        assert code_d == 2 and out_deny.getvalue(), command
        deny_data = json.loads(out_deny.getvalue())
        assert deny_data["hookSpecificOutput"]["permissionDecision"] == "deny", command

    # Already wrapped or targeted commands stay silent.
    for ok_cmd in ("safo-suite . -- pytest", "pytest tests/test_one.py"):
        ok_ev = json.dumps({"tool_name": "Bash", "cwd": str(wt), "tool_input": {"command": ok_cmd}})
        buf = io.StringIO()
        assert rc.main(["--hook", "--enforce"], env=env, out=buf, err=io.StringIO(), stdin=io.StringIO(ok_ev)) == 0
        assert buf.getvalue() == ""


def test_hook_stdin_timeout_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    r_fd, w_fd = os.pipe()
    os.write(w_fd, b'{"tool_name": "Ba')
    monkeypatch.setattr(rc, "HOOK_STDIN_TIMEOUT", 0.05)
    out, err = io.StringIO(), io.StringIO()
    try:
        with os.fdopen(r_fd, "r", encoding="utf-8") as reader:
            code = rc.main(["--hook", "--enforce"], env={}, out=out, err=err, stdin=reader)
    finally:
        os.close(w_fd)
    assert code == 2
    assert "hook input" in err.getvalue()
    assert json.loads(out.getvalue())["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_hook_requires_complete_runner_configuration(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    be_dir = home / ".config" / "ra-remote" / "backends"
    be_dir.mkdir(parents=True, mode=0o700)
    (home / ".config").chmod(0o700)
    (home / ".config" / "ra-remote").chmod(0o700)
    order = be_dir / "order"
    order.write_text("# comment only\n\n", encoding="utf-8")
    order.chmod(0o600)

    assert not rc._runner_configured({"HOME": str(home)})
    assert not rc._runner_configured({"HOME": str(home), "RA_RUNNER_HOST": "runner"})
    assert not rc._runner_configured({"HOME": str(home), "SAFO_RUNNER_STATUS": "true"})
    assert rc._runner_configured(
        {"HOME": str(home), "RA_RUNNER_HOST": "runner", "RA_RUNNER_KEY": "/k", "RA_RUNNER_USER": "u"}
    )
    order.write_text("# comment\nlaptop\n", encoding="utf-8")
    assert rc._runner_configured({"HOME": str(home)})

    # Complete heavy.yaml ra_remote config also counts as configured (when enabled and not placeholders).
    order.unlink()
    safo_cfg = home / ".config" / "safo"
    safo_cfg.mkdir(parents=True, mode=0o700)
    heavy_yaml = safo_cfg / "heavy.yaml"
    heavy_yaml.write_text(
        "version: 1\nheavy_work:\n  enabled: true\n  target: runner-ra-remote\n"
        "  ra_remote:\n    host: runner\n    key: /opt/runner.key\n    user: runner\n",
        encoding="utf-8",
    )
    heavy_yaml.chmod(0o600)
    assert rc._runner_configured({"HOME": str(home)})
    heavy_yaml.write_text(
        "version: 1\nheavy_work:\n  enabled: true\n  target: runner-ra-remote\n"
        "  ra_remote:\n    host: REPLACE-host\n    key: /opt/runner.key\n    user: runner\n",
        encoding="utf-8",
    )
    assert not rc._runner_configured({"HOME": str(home)})


def test_hook_catches_public_worktree_via_cd_or_explicit_repo_and_respects_content_gate(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    be_dir = home / ".config" / "ra-remote" / "backends"
    be_dir.mkdir(parents=True, mode=0o700)
    (home / ".config").chmod(0o700)
    (home / ".config" / "ra-remote").chmod(0o700)
    order = be_dir / "order"
    order.write_text("laptop\n", encoding="utf-8")
    order.chmod(0o600)

    private_wt = tmp_path / "private-repo"
    private_wt.mkdir()
    _git(private_wt, "init", "-q")
    _git(private_wt, "remote", "add", "origin", "https://github.com/other-org/secret.git")

    pub_wt = home / ".local" / "share" / "sample-dev" / "wt-pub"
    pub_wt.mkdir(parents=True)
    _git(pub_wt, "init", "-q")
    _git(pub_wt, "remote", "add", "origin", "https://github.com/example-org/sample.git")

    env = {
        "HOME": str(home),
        "PATH": os.environ["PATH"],
        "SAFO_PUBLIC_OWNERS": "example-org",
        "SAFO_EXTRA_DEV_FOLDERS": "sample-dev",
    }

    for cmd in (
        f"cd {pub_wt} && pytest",
        f"(cd {pub_wt} && pytest)",
        f"{{ cd {pub_wt}; pytest; }}",
        f'PUBLIC_REPO={pub_wt}; cd "$PUBLIC_REPO" && pytest',
        f"env -C {pub_wt} pytest",
        f"nice env -C {pub_wt} pytest",
        f"cd {pub_wt} || true; pytest",
        f"bash -c 'cd {pub_wt} && pytest'",
    ):
        ev = json.dumps({"tool_name": "Bash", "cwd": str(private_wt), "tool_input": {"command": cmd}})
        out = io.StringIO()
        code = rc.main(["--hook", "--enforce"], env=env, out=out, err=io.StringIO(), stdin=io.StringIO(ev))
        assert code == 2, cmd
        assert json.loads(out.getvalue())["hookSpecificOutput"]["permissionDecision"] == "deny", cmd

    # Environment variable expansion in `cd "$PUBLIC_REPO" && pytest`.
    env_with_var = {**env, "PUBLIC_REPO": str(pub_wt)}
    ev_var = json.dumps(
        {"tool_name": "Bash", "cwd": str(private_wt), "tool_input": {"command": 'cd "$PUBLIC_REPO" && pytest'}}
    )
    out_var = io.StringIO()
    code_var = rc.main(
        ["--hook", "--enforce"],
        env=env_with_var,
        out=out_var,
        err=io.StringIO(),
        stdin=io.StringIO(ev_var),
    )
    assert code_var == 2
    assert json.loads(out_var.getvalue())["hookSpecificOutput"]["permissionDecision"] == "deny"

    # Explicit --repo overrides untrusted event cwd.
    ev_spoof = json.dumps({"tool_name": "Bash", "cwd": str(private_wt), "tool_input": {"command": "pytest"}})
    out_spoof = io.StringIO()
    code_spoof = rc.main(
        ["--hook", "--enforce", "--repo", str(pub_wt)],
        env=env,
        out=out_spoof,
        err=io.StringIO(),
        stdin=io.StringIO(ev_spoof),
    )
    assert code_spoof == 2
    assert json.loads(out_spoof.getvalue())["hookSpecificOutput"]["permissionDecision"] == "deny"

    # Untracked/private file trips content_gate, keeping the worktree local even with --enforce.
    (pub_wt / "draft.txt").write_text("private draft\n", encoding="utf-8")
    ev_dirty = json.dumps({"tool_name": "Bash", "cwd": str(pub_wt), "tool_input": {"command": "pytest"}})
    out_dirty = io.StringIO()
    code_dirty = rc.main(
        ["--hook", "--enforce"],
        env=env,
        out=out_dirty,
        err=io.StringIO(),
        stdin=io.StringIO(ev_dirty),
    )
    assert code_dirty == 0
    assert out_dirty.getvalue() == ""


def test_hook_rejects_local_heavy_config_subshell_cd_and_pytest_rootdir(tmp_path: Path) -> None:
    tmp_path.chmod(0o700)
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    be_dir = home / ".config" / "ra-remote" / "backends"
    be_dir.mkdir(parents=True, mode=0o700)
    (home / ".config").chmod(0o700)
    (home / ".config" / "ra-remote").chmod(0o700)
    order = be_dir / "order"
    order.write_text("laptop\n", encoding="utf-8")
    order.chmod(0o600)

    private_wt = tmp_path / "private-repo"
    private_wt.mkdir()
    _git(private_wt, "init", "-q")
    _git(private_wt, "remote", "add", "origin", "https://github.com/other-org/secret.git")

    pub_wt = home / ".local" / "share" / "sample-dev" / "wt-pub"
    pub_wt.mkdir(parents=True)
    _git(pub_wt, "init", "-q")
    _git(pub_wt, "remote", "add", "origin", "https://github.com/example-org/sample.git")

    env = {
        "HOME": str(home),
        "PATH": os.environ["PATH"],
        "SAFO_PUBLIC_OWNERS": "example-org",
        "SAFO_EXTRA_DEV_FOLDERS": "sample-dev",
    }

    # R10a: subshell, command-substitution, pipeline, or || cd to private does not hide top-level pytest in pub_wt.
    # R10b: pytest --rootdir /private still runs in pub_wt and must be denied.
    for cmd in (
        f"(cd {private_wt} && true); pytest",
        f"$(cd {private_wt} && true); pytest",
        f"cd {private_wt}; pytest",
        f"cd {private_wt}\npytest",
        f"cd {private_wt} || pytest",
        f"cd {private_wt} | pytest",
        f"pytest --rootdir {private_wt}",
        f"pytest --rootdir={private_wt}",
        'echo "$(pytest)"',
        "export SAFO_HEAVY_CONFIG=local.yaml; safo-suite . -- pytest",
    ):
        ev = json.dumps({"tool_name": "Bash", "cwd": str(pub_wt), "tool_input": {"command": cmd}})
        out = io.StringIO()
        code = rc.main(["--hook", "--enforce"], env=env, out=out, err=io.StringIO(), stdin=io.StringIO(ev))
        assert code == 2, cmd
        assert json.loads(out.getvalue())["hookSpecificOutput"]["permissionDecision"] == "deny", cmd

    # R3a (changed by #1356): a trusted default heavy.yaml that disables offload or selects target: local marks this
    # machine as local-only, so `safo-suite` is not an unwrapped local run to flag and nothing is denied. A malformed
    # file is never read as local: it stays fail-closed (still denied) below.
    safo_cfg_dir = home / ".config" / "safo"
    safo_cfg_dir.mkdir(parents=True, mode=0o700)
    heavy_cfg = safo_cfg_dir / "heavy.yaml"
    for body in (
        "version: 1\nheavy_work:\n  enabled: false\n",
        "version: 1\nheavy_work:\n  enabled: true\n  target: local\n",
    ):
        heavy_cfg.write_text(body, encoding="utf-8")
        heavy_cfg.chmod(0o600)
        ev = json.dumps({"tool_name": "Bash", "cwd": str(pub_wt), "tool_input": {"command": "safo-suite . -- pytest"}})
        out = io.StringIO()
        code = rc.main(["--hook", "--enforce"], env=env, out=out, err=io.StringIO(), stdin=io.StringIO(ev))
        assert code == 0, body
        assert out.getvalue() == "", body
    for body in (
        "version: 1\nheavy_work:\n  enabled: [false\n",
        "version: 1\nheavy_work:\n  enabled: false\n  bogus: 1\n",
    ):
        heavy_cfg.write_text(body, encoding="utf-8")
        heavy_cfg.chmod(0o600)
        ev = json.dumps({"tool_name": "Bash", "cwd": str(pub_wt), "tool_input": {"command": "pytest"}})
        out = io.StringIO()
        code = rc.main(["--hook", "--enforce"], env=env, out=out, err=io.StringIO(), stdin=io.StringIO(ev))
        assert code == 2, body
        assert json.loads(out.getvalue())["hookSpecificOutput"]["permissionDecision"] == "deny", body


def test_keep_local_message_distinguishes_ordinary_private_from_denylisted_and_unknown(tmp_path: Path) -> None:
    # Ordinary private repo (unlisted owner, not denylisted): mentions runner allow list option.
    ordinary = make_repo(tmp_path, "https://github.com/OtherOwner/demo-app", "ordinary")
    code, out, _ = run(["--repo", str(ordinary), "--command", "pytest"], env_for(tmp_path, **PUBLIC))
    assert code == 0
    assert "ordinary private repos may offload when explicitly permitted on the runner's allow list" in out
    assert "ra-remote" not in out

    # Denylisted repo: explicitly says never runs on the runner and must NOT suggest allow-list offload.
    denied = make_repo(tmp_path, "https://github.com/ChiefGyk3D/dotfiles", "denied")
    code, out, _ = run(["--repo", str(denied), "--command", "pytest"], env_for(tmp_path, **PUBLIC))
    assert code == 0
    assert "denylisted repository never runs on the runner" in out
    assert "may offload" not in out and "ra-remote" not in out

    # Unknown repo (no remote): keeps local and must NOT suggest allow-list offload.
    unknown = make_repo(tmp_path, None, "unknown")
    code, out, _ = run(["--repo", str(unknown), "--command", "pytest"], env_for(tmp_path, **PUBLIC))
    assert code == 0
    assert "repository status could not be proven; keep local" in out
    assert "may offload" not in out and "ra-remote" not in out


# -- the per-machine mode (#1356) ---------------------------------------------------------------------------------


def _machine_heavy(tmp_path: Path, body: str, mode: int = 0o600) -> Path:
    folder = tmp_path / "home" / ".config" / "safo"
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = folder / "heavy.yaml"
    path.write_text(body, encoding="utf-8")
    path.chmod(mode)
    return path


def _backends_order(home: Path) -> None:
    be_dir = home / ".config" / "ra-remote" / "backends"
    be_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    (home / ".config").chmod(0o700)
    (home / ".config" / "ra-remote").chmod(0o700)
    order = be_dir / "order"
    order.write_text("laptop\n", encoding="utf-8")
    order.chmod(0o600)


@pytest.mark.parametrize(
    "body", ["version: 1\nheavy_work:\n  enabled: false\n", "version: 1\nheavy_work:\n  target: local\n"]
)
def test_local_machine_keeps_public_suites_local_with_no_advice_and_no_strict_failure(
    tmp_path: Path, body: str
) -> None:
    repo = make_repo(tmp_path, "https://github.com/ChiefGyk3D/demo.git")
    _machine_heavy(tmp_path, body)
    code, out, _ = run(["--strict", "--repo", str(repo), "--command", "pytest -q"], env_for(tmp_path, **PUBLIC))
    assert code == 0
    assert "keep local: this machine is configured for local heavy work" in out
    assert "ra-remote" not in out and "INVALID" not in out


def test_env_override_local_is_the_same_as_a_local_file(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, "https://github.com/ChiefGyk3D/demo.git")
    code, out, _ = run(
        ["--strict", "--repo", str(repo), "--command", "pytest -q"],
        env_for(tmp_path, SAFO_HEAVY_MODE="local", **PUBLIC),
    )
    assert code == 0 and "configured for local heavy work" in out and "ra-remote" not in out


def test_an_untrusted_heavy_yaml_is_noted_and_never_read_as_local(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, "https://github.com/ChiefGyk3D/demo.git")
    _machine_heavy(tmp_path, "version: 1\nheavy_work:\n  enabled: false\n", mode=0o666)
    code, out, _ = run(["--strict", "--repo", str(repo), "--command", "pytest -q"], env_for(tmp_path, **PUBLIC))
    assert code == 1
    assert "note: heavy-work config is INVALID" in out and "local mode is not applied" in out
    assert f"ra-remote --plan {repo} -- pytest -q" in out
    assert "configured for local heavy work" not in out


def test_local_machine_never_changes_private_repo_decisions(tmp_path: Path) -> None:
    _machine_heavy(tmp_path, "version: 1\nheavy_work:\n  enabled: false\n")
    ordinary = make_repo(tmp_path, "https://github.com/OtherOwner/demo-app", "ordinary")
    code, out, _ = run(["--repo", str(ordinary), "--command", "pytest"], env_for(tmp_path, **PUBLIC))
    assert code == 0
    assert "ordinary private repos may offload when explicitly permitted" in out
    assert "configured for local heavy work" not in out
    denied = make_repo(tmp_path, "https://github.com/ChiefGyk3D/dotfiles", "denied")
    _, out, _ = run(["--repo", str(denied), "--command", "pytest"], env_for(tmp_path, **PUBLIC))
    assert "denylisted repository never runs on the runner" in out


def test_runner_configured_and_routes_remote_follow_the_machine_mode(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    _backends_order(home)
    ra_env = {"RA_RUNNER_HOST": "runner", "RA_RUNNER_KEY": "/k", "RA_RUNNER_USER": "u"}
    base = {"HOME": str(home)}
    assert rc._runner_configured(base) and rc._runner_configured({**base, **ra_env})
    assert rc._safo_suite_routes_remote(base)
    _machine_heavy(tmp_path, "version: 1\nheavy_work:\n  enabled: false\n")
    assert not rc._runner_configured(base) and not rc._runner_configured({**base, **ra_env})
    assert not rc._safo_suite_routes_remote(base)
    assert rc._runner_configured({**base, "SAFO_HEAVY_MODE": "remote"})
    assert rc._safo_suite_routes_remote({**base, "SAFO_HEAVY_MODE": "remote"})
    assert not rc._runner_configured({**base, "SAFO_HEAVY_MODE": "local"})
    _machine_heavy(tmp_path, "version: 1\nheavy_work:\n  enabled: [false\n")
    assert rc._runner_configured(base), "a malformed file is never read as local"
    assert not rc._safo_suite_routes_remote(base)


_MODE_PREFIXED = (
    "SAFO_HEAVY_MODE=local safo-suite . -- pytest",
    "env SAFO_HEAVY_MODE=local safo-suite . -- pytest",
    "env SAFO_HEAVY_MODE=remote safo-suite . -- pytest",
    "export SAFO_HEAVY_MODE=local; safo-suite . -- pytest",
    "bash -c 'SAFO_HEAVY_MODE=local safo-suite . -- pytest'",
)


def test_an_inline_heavy_mode_override_is_never_counted_as_remote_routed() -> None:
    plain = rc.classify("safo-suite . -- pytest")
    assert len(plain) == 1 and plain[0].wrapped is True
    for command in _MODE_PREFIXED:
        hits = rc.classify(command)
        assert len(hits) == 1 and hits[0].klass == rc.FULL and not hits[0].wrapped, command


def test_hook_denies_an_inline_heavy_mode_override_on_a_remote_machine_like_local(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    _backends_order(home)
    wt = home / ".local" / "share" / "sample-dev" / "wt-test"
    wt.mkdir(parents=True)
    _git(wt, "init", "-q")
    _git(wt, "remote", "add", "origin", "https://github.com/example-org/sample.git")
    env = {
        "HOME": str(home),
        "PATH": os.environ["PATH"],
        "SAFO_PUBLIC_OWNERS": "example-org",
        "SAFO_EXTRA_DEV_FOLDERS": "sample-dev",
    }
    assert rc._safo_suite_routes_remote(env)
    for command in ("safo-suite --local -- pytest", *_MODE_PREFIXED):
        event = json.dumps({"tool_name": "Bash", "cwd": str(wt), "tool_input": {"command": command}})
        out = io.StringIO()
        code = rc.main(["--hook", "--enforce"], env=env, out=out, err=io.StringIO(), stdin=io.StringIO(event))
        assert code == 2, command
        assert json.loads(out.getvalue())["hookSpecificOutput"]["permissionDecision"] == "deny", command
    event = json.dumps({"tool_name": "Bash", "cwd": str(wt), "tool_input": {"command": "safo-suite . -- pytest"}})
    quiet = io.StringIO()
    assert rc.main(["--hook", "--enforce"], env=env, out=quiet, err=io.StringIO(), stdin=io.StringIO(event)) == 0
    assert quiet.getvalue() == ""
