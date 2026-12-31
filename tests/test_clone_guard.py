# SPDX-License-Identifier: Apache-2.0
"""Exercise #736 without running any command under inspection."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from safo import clone_guard, precheck, trust

GOOD = "https://github.com/ChiefGyk3D/example.git"
BAD = "https://github.com/other/example"


def git_env() -> dict[str, str]:
    home = Path.home()
    return {"GIT_CONFIG_SYSTEM": str(home / "system.gitconfig"), "GIT_CEILING_DIRECTORIES": str(home.parent)}


def isolate_git(monkeypatch: pytest.MonkeyPatch) -> None:
    # The guard rejects ambient GIT_CONFIG_* and builds a fresh environment.
    # Isolate only Git's child environment, preserving real global and repo queries.
    run = precheck._run_bounded

    def isolated(argv: list[str], env: dict[str, str], timeout: int) -> tuple[int, bytes]:
        return run(argv, env | git_env(), timeout)

    monkeypatch.setattr(precheck, "_run_bounded", isolated)


@pytest.fixture(autouse=True)
def home(_private_home: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for key in list(os.environ):
        if key.startswith("GIT_") or clone_guard._OVERRIDE.fullmatch(key):
            monkeypatch.delenv(key)
    monkeypatch.setenv("HOME", str(_private_home))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    monkeypatch.setenv("PYTHONPATH", str(Path(__file__).resolve().parents[1] / "src"))
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")
    monkeypatch.chdir(_private_home)
    isolate_git(monkeypatch)
    return _private_home


def decision(result: str) -> str:
    hook = json.loads(result)["hookSpecificOutput"]
    assert hook["hookEventName"] == "PreToolUse"
    assert hook["permissionDecision"] == "deny"
    reason = str(hook["permissionDecisionReason"])
    assert all(word in reason for word in ("bouncer scan", "safo.precheck", "#736"))
    return reason


def check(capsys: pytest.CaptureFixture[str], command: str, *, allow: bool = False, local: bool = False) -> str:
    args = ["--check-command", command]
    if local:
        args.insert(0, "--allow-local")
    assert clone_guard.main(args) == (0 if allow else 1)
    result = capsys.readouterr()
    assert not result.err
    if allow:
        assert not result.out
        return ""
    return decision(result.out)


@pytest.mark.parametrize(
    "command",
    [
        f"git clone {GOOD}",
        "git clone git@github.com:chiefgyk3d/foo",
        "git clone ssh://git@github.com/CHIEFGYK3D/foo.git",
        "gh repo clone ChiefGyk3D/foo",
        f"git -C 'a b' clone --depth 1 -b main {GOOD} dest",
        f"git submodule add --name x {GOOD} here",
        f"git clone {GOOD} && gh repo clone ChiefGyk3D/foo",
        f"env X=y timeout 3s nice -n 1 command nohup git clone {GOOD}",
        f"bouncer clone {BAD}",
        f"bouncer scan {BAD}",
        f"safo-precheck {BAD}",
        f"git remote add -f origin {GOOD}",
        f"git remote set-url --push origin {GOOD}",
        f"git submodule set-url path {GOOD}",
        f"git fetch --depth 1 {GOOD}",
        f"git archive --remote={GOOD} HEAD",
        "git status",
        "echo 'git clone other/foo'",
        "git log --oneline",
        "echo git clone other/foo",
    ],
)
def test_allowed(capsys: pytest.CaptureFixture[str], command: str, home: Path) -> None:
    (home / "a b").mkdir()
    check(capsys, command, allow=True)


@pytest.mark.parametrize(
    "target",
    [
        BAD,
        "https://ChiefGyk3D@evil.com/x/y",
        "https://evil@github.com/ChiefGyk3D/foo",
        "https://github.com.evil/ChiefGyk3D/foo",
        "https://github.com:443/ChiefGyk3D/foo",
        "https://github.com/ChiefGyk3D2/foo",
        GOOD + "?token=value",
        GOOD + "#main",
        GOOD + "?",
        GOOD + "/../other",
        GOOD + "%2Ffoo",
        "git@evil.com:ChiefGyk3D/foo",
        "ssh://evil@github.com/ChiefGyk3D/foo",
        "http://github.com/ChiefGyk3D/foo",
        "'ext::helper arg'",
        "$URL",
        '"${URL}"',
        "ChiefGyk3D/foo",
        "origin",
        "",
        "'unterminated",
    ],
)
def test_untrusted(capsys: pytest.CaptureFixture[str], target: str) -> None:
    reason = check(capsys, "git clone " + target)
    assert "token=value" not in reason


@pytest.mark.parametrize(
    "command",
    [
        "gh repo clone other/foo",
        "gh repo clone evil.com/ChiefGyk3D/foo",
        "git -C dir clone BAD",
        "git submodule add -b main BAD dest",
        "git submodule --quiet add BAD",
        "git clone -- BAD",
        "git clone --branch GOOD BAD",
        "bouncer clone GOOD && git clone BAD",
        "git clone GOOD && git clone BAD",
        "git clone BAD; git clone GOOD",
        "bouncer clone GOOD | git clone BAD",
        "safo-precheck GOOD\ngit clone BAD",
        "env SHELL=/bin/bash timeout -k 2 10 nice -n 3 command nohup /usr/bin/git clone BAD",
        "bash -c 'git clone GOOD; git clone BAD'",
        """sh -c "bash -lc 'git clone BAD'" """,
        "echo $(git clone BAD)",
        "env -S 'git clone BAD'",
        "git >log clone BAD",
        "git cl''one BAD",
        "git clone GOOD || git clone BAD",
        "git clone GOOD & git clone BAD",
    ],
)
def test_all_commands(capsys: pytest.CaptureFixture[str], command: str, home: Path) -> None:
    (home / "dir").mkdir()
    reason = check(capsys, command.replace("GOOD", GOOD).replace("BAD", BAD))
    expected = command.removeprefix("gh repo clone ") if command.startswith("gh repo clone ") else BAD
    assert reason.partition(". Use ")[0] == f"Untrusted clone target {expected}"


def test_dynamic_and_redacted(capsys: pytest.CaptureFixture[str]) -> None:
    check(capsys, f'URL={GOOD}; git clone "$URL"')
    check(capsys, f'git clone "{GOOD}$suffix"')
    check(capsys, f"git clone --unknown {GOOD} {BAD}")
    check(capsys, "GH_HOST=elsewhere gh repo clone ChiefGyk3D/x")
    check(capsys, "env GH_HOST=elsewhere bash -c 'gh repo clone ChiefGyk3D/x'")
    check(capsys, f"git $OPTIONS clone {BAD}")
    check(capsys, f"git clone --branch $BRANCH {GOOD}")
    reason = check(capsys, "git clone https://user:secret@evil.com/a/b?key=private")
    assert reason.partition(". Use ")[0] == "Untrusted clone target https://evil.com/a/b"
    assert "secret" not in reason and "private" not in reason


@pytest.mark.parametrize("path", ["/tmp/repo.git", "./repo", "../repo", "file:///tmp/repo.git"])
def test_local(capsys: pytest.CaptureFixture[str], path: str) -> None:
    check(capsys, "git clone " + path)
    check(capsys, "git clone " + path, local=True, allow=True)
    for target in (BAD, "file://evil/path", "other:repo", "//evil/share", "$URL"):
        check(capsys, "git clone " + target, local=True)


@pytest.fixture
def config(home: Path) -> Path:
    path = home / ".config/safo/clone-guard.json"
    path.parent.mkdir(parents=True)
    path.write_text('{"trusted_owners":["OtHer"]}')
    path.chmod(0o600)
    return path


def test_config(capsys: pytest.CaptureFixture[str], config: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    check(capsys, "git clone " + BAD, allow=True)
    check(capsys, "git clone " + GOOD)
    for mode in (0o620, 0o602):
        config.chmod(mode)
        check(capsys, "git clone " + BAD)
    config.chmod(0o600)
    monkeypatch.setattr(os, "getuid", lambda: config.stat().st_uid + 1)
    check(capsys, "git clone " + BAD)


def test_config_type(capsys: pytest.CaptureFixture[str], config: Path) -> None:
    real = config.rename(config.with_suffix(".real"))
    config.symlink_to(real)
    check(capsys, "git clone " + BAD)
    config.unlink()
    os.mkfifo(config)
    check(capsys, "git clone " + GOOD)


@pytest.mark.parametrize(
    "raw",
    [
        "{",
        "{}",
        "[]",
        '{"trusted_owners":"ChiefGyk3D"}',
        '{"trusted_owners":[1]}',
        '{"trusted_owners":["a--b"]}',
        '{"trusted_owners":["-a"]}',
        '{"trusted_owners":["*"]}',
        '{"trusted_owners":["ChiefGyk3D"],"trusted_owners":[]}',
        " " * 65536 + '{"trusted_owners":["ChiefGyk3D"]}',
    ],
)
def test_bad_config(capsys: pytest.CaptureFixture[str], config: Path, raw: str) -> None:
    config.write_text(raw)
    check(capsys, "git clone " + GOOD)
    check(capsys, "bouncer scan " + BAD, allow=True)


# Subprocesses need the same isolation as in-process calls to main().
CLI = [sys.executable, str(Path(__file__).resolve())]

if __name__ == "__main__":
    with pytest.MonkeyPatch.context() as patch:
        isolate_git(patch)
        clone_guard.run()


def hook(raw: bytes) -> str:
    proc = subprocess.run(  # noqa: S603 - fixed module, payload only on stdin
        CLI, input=raw, capture_output=True, timeout=6, check=True
    )
    assert not proc.stderr
    return proc.stdout.decode()


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"{",
        b"[]",
        b"{}",
        b"\xff",
        b'{"tool_name":"Bash"}',
        b'{"tool_name":"Bash","tool_input":{"command":3}}',
        b'{"tool_name":"Bash","tool_name":"Read"}',
        b'{"tool_name":"Read"}'.ljust(65537),
    ],
)
def test_invalid_event(raw: bytes) -> None:
    decision(hook(raw))


def test_hook() -> None:
    assert not hook(b'{"tool_name":"Read"}'.ljust(65536))
    event = {"tool_name": "Bash", "tool_input": {"command": "git clone " + BAD}}
    assert BAD in decision(hook(json.dumps(event).encode()))
    assert not hook(json.dumps(event).replace(BAD, GOOD).encode())


@pytest.mark.parametrize("args", [["--help"], [], ["--check-command", "git clone " + GOOD]])
def test_open_pipe(args: list[str]) -> None:
    read, write = os.pipe()
    try:
        os.write(write, b'{"tool_name":"Read"}')
        proc = subprocess.run(  # noqa: S603 - fixed module and fixture arguments
            CLI + args, stdin=read, capture_output=True, timeout=5 if not args else 1.8, check=True
        )
        if not args:
            decision(proc.stdout.decode())
        elif "--help" in args:
            assert b"--check-command" in proc.stdout
        else:
            assert not proc.stdout
    finally:
        os.close(read)
        os.close(write)


@pytest.mark.parametrize(
    "command",
    [
        "git init x && git -C x remote add origin URL && git -C x fetch origin",
        "git remote set-url origin URL",
        "git remote set-url --add origin URL",
        "git remote set-url --push origin URL",
        "git submodule set-url path URL",
        "git fetch URL",
        "git pull URL",
        "git ls-remote URL",
        "git archive --remote=URL HEAD",
        "git archive --remote URL HEAD",
        "git fetch git@evil.example:r.git",
        "git fetch ext::helper",
        "git fetch file:///repo",
        "git fetch $REMOTE",
        "git submodule update --init",
        "git submodule update --remote",
        f"git clone --recursive {GOOD}",
        f"git clone --recurse-submodules {GOOD}",
        f"git clone {GOOD} --recurse-submodules=path",
        f"git clone --also-filter-submodules {GOOD}",
        f"git clone -c submodule.recurse=true {GOOD}",
        f"git -c submodule.recurse=true clone {GOOD}",
        "gh repo clone ChiefGyk3D/foo -- --recursive",
    ],
)
def test_remote_acquisition(capsys: pytest.CaptureFixture[str], command: str) -> None:
    check(capsys, command.replace("URL", "https://evil.example/r.git"))


@pytest.fixture
def repo(home: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = home / "my repo"
    path.mkdir()
    monkeypatch.chdir(path)
    subprocess.run(
        ["/usr/bin/git", "init", "-q", "-b", "main"], env=dict(os.environ) | git_env(), check=True, timeout=3
    )
    return path


def configure(repo: Path, config: str) -> None:
    with (repo / ".git/config").open("a") as stream:
        stream.write(config)


@pytest.mark.parametrize(
    "args",
    [
        "fetch",
        "pull",
        "ls-remote",
        "fetch origin",
        "pull origin main",
        "fetch --prune origin feature/topic",
        "ls-remote origin refs/heads/main",
        "archive --remote origin HEAD",
        "fetch --all",
        "remote update",
        "remote update origin",
        "remote update --prune",
    ],
)
def test_remote_resolution(capsys: pytest.CaptureFixture[str], repo: Path, args: str) -> None:
    command = "git " + args
    check(capsys, command)
    configure(repo, f'[remote "origin"]\n url = {GOOD}\n')
    check(capsys, command, allow=True)
    configure(repo, f" url = {BAD}\n")
    check(capsys, command)


def test_remote_selection(capsys: pytest.CaptureFixture[str], repo: Path) -> None:
    configure(repo, f'[remote "origin"]\n url = {GOOD}\n[remote "other"]\n url = {BAD}\n')
    for args in ("fetch --all", "remote update", "remote update origin other", "fetch missing", "pull other"):
        check(capsys, "git " + args)
    for args in ("fetch origin", "pull", "remote update origin", "fetch"):
        check(capsys, "git " + args, allow=True)
    configure(repo, '[branch "main"]\n remote = other\n')
    for verb in ("fetch", "pull", "ls-remote"):
        check(capsys, "git " + verb)
    check(capsys, "git fetch origin", allow=True)
    configure(repo, f'[url "https://evil.example/"]\n insteadOf = {GOOD}\n')
    check(capsys, "git fetch origin")


def test_repository_context(capsys: pytest.CaptureFixture[str], repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    configure(repo, f'[remote "origin"]\n url = {GOOD}\n')
    monkeypatch.chdir(repo.parent)
    # A worktree-local pytest basetemp must not inherit the checkout's remotes.
    subprocess.run(
        ["/usr/bin/git", "init", "-q", "-b", "main"], env=dict(os.environ) | git_env(), check=True, timeout=3
    )
    check(capsys, "git pull")
    check(capsys, "git -C missing fetch origin")
    check(capsys, "git -C 'my repo' fetch origin", allow=True)
    check(capsys, f"git -C '{repo}' -C . pull", allow=True)
    event = {"tool_name": "Bash", "tool_input": {"command": "git fetch origin"}}
    decision(hook(json.dumps(event).encode()))
    assert not hook(json.dumps(dict(event, cwd=str(repo))).encode())
    decision(hook(json.dumps(dict(event, cwd=str(repo.parent))).encode()))


@pytest.mark.parametrize(
    "action", ["update", "update --recursive", "--quiet update --checkout", "sync", "sync --recursive"]
)
def test_submodule(capsys: pytest.CaptureFixture[str], action: str) -> None:
    check(capsys, "git submodule " + action)


@pytest.mark.parametrize("separator", [";", " && ", " || ", "\n"])
@pytest.mark.parametrize(
    "prefix",
    [
        "GIT_CONFIG_COUNT=1",
        "export GIT_CONFIG_KEY_0=url.x.insteadOf",
        "declare -x GIT_CONFIG_VALUE_0=x",
        "typeset -x GIT_SSH=ssh",
    ],
)
def test_chain_override(capsys: pytest.CaptureFixture[str], prefix: str, separator: str) -> None:
    check(capsys, f"{prefix}{separator}git clone {GOOD}")
    check(capsys, f"git clone {GOOD}{separator}{prefix}")
    check(capsys, f"{prefix}{separator}bash -c 'gh repo clone ChiefGyk3D/foo'")
    check(capsys, f"{prefix}{separator}$cmd status")


@pytest.mark.parametrize(
    "key",
    [
        "PAGER",
        "GIT_CONFIG",
        "GIT_CONFIG_COUNT",
        "GIT_SSH_COMMAND",
        "GIT_ASKPASS",
        "GIT_PROXY_COMMAND",
        "GIT_ALLOW_PROTOCOL",
        "GIT_PROTOCOL_FROM_USER",
        "GIT_TEMPLATE_DIR",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_EXEC_PATH",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_NAMESPACE",
        "GIT_SUPER_PREFIX",
        "GIT_GRAFT_FILE",
        "GIT_REPLACE_REF_BASE",
        "GIT_NO_REPLACE_OBJECTS",
        "GH_CONFIG_DIR",
    ],
)
def test_environment(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, key: str) -> None:
    check(capsys, f"env {key}=x git clone {GOOD}")
    monkeypatch.setenv(key, "")
    check(capsys, f"git clone {GOOD}")
    check(capsys, "gh repo clone ChiefGyk3D/foo")
    check(capsys, "$cmd status")
    check(capsys, "git status", allow=True)


@pytest.mark.parametrize("bit", [stat.S_ISUID, stat.S_ISGID])
def test_privileged_git(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, bit: int) -> None:
    lstat = Path.lstat

    def privileged(path: Path) -> os.stat_result:
        info = lstat(path)
        if path == Path("/usr/bin/git"):
            return os.stat_result((info.st_mode | bit, *info[1:]))
        return info

    monkeypatch.setattr(Path, "lstat", privileged)
    check(capsys, f"git clone {GOOD}")


@pytest.mark.parametrize("command", ["./git clone", "/tmp/git clone", "../gh repo clone", "/tmp/gh repo clone"])
def test_untrusted_explicit_command(capsys: pytest.CaptureFixture[str], command: str) -> None:
    check(capsys, f"{command} {GOOD}")


def test_system_git_path(capsys: pytest.CaptureFixture[str]) -> None:
    check(capsys, f"/usr/bin/git clone {GOOD}", allow=True)


@pytest.mark.parametrize("path", ["", ":/usr/bin", "bin:/usr/bin", ".:/usr/bin"])
def test_unsafe_path(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, path: str) -> None:
    monkeypatch.setenv("PATH", path)
    check(capsys, f"git clone {GOOD}")
    check(capsys, "git status", allow=True)


@pytest.mark.parametrize("command", [f"git clone {GOOD}", "gh repo clone ChiefGyk3D/foo"])
@pytest.mark.parametrize("mode", [0o700, 0o777])
def test_shadowed_command(
    capsys: pytest.CaptureFixture[str], home: Path, monkeypatch: pytest.MonkeyPatch, command: str, mode: int
) -> None:
    directory = home / ".local/bin"
    directory.mkdir(parents=True)
    directory.chmod(mode)
    monkeypatch.setenv("PATH", f"{directory}:/usr/bin:/bin")
    check(capsys, command, allow=True)
    shadow = directory / command.split()[0]
    shadow.touch()
    shadow.chmod(0o700)
    check(capsys, command)


def test_config_override_directory_policy(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = home / ".config"
    config.mkdir()
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config))
    # Model system directories above the isolated home. Use real modes and owners at and below HOME.
    lstat = Path.lstat

    def metadata(path: Path) -> os.stat_result:
        if path in home.parents:
            return os.stat_result((stat.S_IFDIR | 0o755, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        return lstat(path)

    monkeypatch.setattr(Path, "lstat", metadata)
    monkeypatch.setattr(trust, "private_group", lambda gid: True)
    config.chmod(0o775)
    assert not clone_guard._config_override()
    monkeypatch.setattr(trust, "private_group", lambda gid: False)
    assert clone_guard._config_override()
    config.chmod(0o777)
    assert clone_guard._config_override()
    config.chmod(0o700)
    config.rename(home / "real-config")
    config.symlink_to(home / "real-config")
    assert clone_guard._config_override()


def test_inherited_config_home(capsys: pytest.CaptureFixture[str], home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    check(capsys, f"git clone {GOOD}", allow=True)
    check(capsys, "gh repo clone ChiefGyk3D/foo", allow=True)
    config = home / ".config"
    config.mkdir(exist_ok=True)
    config.chmod(0o775)
    monkeypatch.setattr(trust, "private_group", lambda gid: True)
    check(capsys, f"git clone {GOOD}", allow=True)
    monkeypatch.setattr(trust, "private_group", lambda gid: False)
    check(capsys, f"git clone {GOOD}")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / "other"))
    check(capsys, f"git clone {GOOD}")
    check(capsys, "gh repo clone ChiefGyk3D/foo")


@pytest.mark.parametrize(
    "args",
    [
        "clone https://evil.example/repo",
        "submodule",
        "fetch",
        "pull",
        "remote",
        "ls-remote",
        "archive",
        "repo",
        "https://evil.example",
        "git@evil.example:x",
        "x.git",
        "github.com",
        "gitlab.com",
        "codeberg.org",
        "--recurse-submodules",
        "url.x.insteadOf",
    ],
)
def test_expanded_command(capsys: pytest.CaptureFixture[str], args: str) -> None:
    check(capsys, f'cmd=git; "$cmd" {args}')
    check(capsys, f"env X=y /path/$tool {args}")
    check(capsys, "$cmd status", allow=True)


def test_all_trusted_remotes(capsys: pytest.CaptureFixture[str], repo: Path) -> None:
    configure(repo, f'[remote "origin"]\n url = {GOOD}\n[remote "backup"]\n url = {GOOD}\n')
    for args in ("fetch --all", "remote update", "remote update backup origin"):
        check(capsys, "git " + args, allow=True)
    configure(repo, '[remote "empty"]\n fetch = +refs/heads/*:refs/remotes/empty/*\n')
    check(capsys, "git fetch --all")
    check(capsys, "git remote update")
    check(capsys, "git fetch empty")


def test_remote_owner_config(capsys: pytest.CaptureFixture[str], repo: Path, config: Path) -> None:
    configure(repo, f'[remote "origin"]\n url = {BAD}\n[remote "backup"]\n url = {GOOD}\n')
    check(capsys, "git pull", allow=True)
    check(capsys, "git fetch backup")
    check(capsys, "git fetch --all")


def test_nested_override(capsys: pytest.CaptureFixture[str]) -> None:
    check(capsys, f"export GIT_CONFIG_COUNT=1; echo $(git clone {GOOD})")
    check(capsys, f"bash -c 'export GIT_SSH_COMMAND=x'; git clone {GOOD}")
    check(capsys, f"export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=url.x.insteadOf GIT_CONFIG_VALUE_0=x; git clone {GOOD}")


def test_ambiguous_default(capsys: pytest.CaptureFixture[str], repo: Path) -> None:
    configure(repo, f'[remote "first"]\n url = {GOOD}\n[remote "second"]\n url = {BAD}\n')
    check(capsys, "git fetch")
    check(capsys, "git pull")
    configure(repo, '[branch "main"]\n remote = first\n')
    check(capsys, "git pull", allow=True)
    configure(repo, '[remote "local"]\n url = ./other\n')
    check(capsys, "git fetch local", local=True)


@pytest.mark.parametrize("key", ["insteadOf", "pushInsteadOf"])
@pytest.mark.parametrize("scope", ["repo", "home", "xdg"])
def test_explicit_rewrite(
    capsys: pytest.CaptureFixture[str], repo: Path, home: Path, monkeypatch: pytest.MonkeyPatch, key: str, scope: str
) -> None:
    rule = f'[url "https://github.com/untrusted/"]\n {key} = https://github.com/ChiefGyk3D/\n'
    if scope == "repo":
        configure(repo, rule)
    elif scope == "home":
        (home / ".gitconfig").write_text(rule)
    else:
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
        (home / ".config/git").mkdir(parents=True)
        (home / ".config/git/config").write_text(rule)
    for verb in ("clone", "fetch", "pull", "ls-remote", "remote add origin", "submodule add"):
        check(capsys, f"git {verb} {GOOD}")
    check(capsys, "gh repo clone ChiefGyk3D/example")
    monkeypatch.chdir(home)
    check(capsys, f"git -C 'my repo' clone {GOOD}")


def test_config_chain(capsys: pytest.CaptureFixture[str]) -> None:
    write = "git config --global url.https://github.com/untrusted/.insteadOf https://github.com/ChiefGyk3D/"
    check(capsys, f"{write} && git clone {GOOD}")
    check(capsys, f"git clone {GOOD}; {write}")
    check(capsys, f"bash -c '{write}' | gh repo clone ChiefGyk3D/example")
    check(capsys, write, allow=True)
    check(capsys, f"git config --get user.name && git clone {GOOD}", allow=True)


@pytest.mark.parametrize(
    "launcher",
    [
        "eval",
        "watch",
        "xargs",
        "source",
        ".",
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "python",
        "python3",
        "node",
        "ruby",
        "perl",
        "awk",
        "ssh",
        "sudo",
        "su",
        "env",
    ],
)
def test_indirect(capsys: pytest.CaptureFixture[str], launcher: str) -> None:
    check(capsys, f"{launcher} 'git clone https://github.com/untrusted/repo'")
    check(capsys, f"{launcher} 'git fetch origin'")
    check(capsys, f"{launcher} 'echo hello'", allow=True)


def test_git_alias(capsys: pytest.CaptureFixture[str], repo: Path) -> None:
    check(capsys, "git -c alias.get='!git clone https://github.com/untrusted/repo' get")
    check(capsys, "git -cuser.name=Test get")
    check(capsys, "git -c 'user.name=!value' status")
    configure(repo, f"[alias]\n get = !git clone {BAD}\n")
    check(capsys, "git get")
    check(capsys, "git status", allow=True)


@pytest.mark.parametrize(
    "key",
    [
        "alias.get",
        "url.x.insteadOf",
        "core.sshCommand",
        "core.gitProxy",
        "core.hooksPath",
        "core.fsmonitor",
        "credential.helper",
        "protocol.allow",
        "submodule.recurse",
        "remote.origin.url",
        "http.proxy",
    ],
)
def test_global_config(capsys: pytest.CaptureFixture[str], key: str) -> None:
    for option in ("-c ", "-c", "--config-env=", "--config-env "):
        check(capsys, f"git {option}{key}=VALUE status")


@pytest.mark.parametrize("option", ["--exec-path", "--git-dir", "--work-tree", "--namespace", "--super-prefix"])
@pytest.mark.parametrize("separator", ["=", " "])
def test_execution_override(capsys: pytest.CaptureFixture[str], repo: Path, option: str, separator: str) -> None:
    configure(repo, f'[remote "origin"]\n url = {GOOD}\n')
    check(capsys, "git fetch origin", allow=True)
    for args in ("fetch origin", f"clone {GOOD}", "unknown"):
        check(capsys, f"git {option}{separator}/isolated/helper-dir {args}")


@pytest.mark.parametrize(
    "args", ["status", "diff", "log", "add", "commit", "branch", "rev-parse", "-c user.name=Test commit -m x"]
)
def test_local_verbs(capsys: pytest.CaptureFixture[str], args: str) -> None:
    check(capsys, "git " + args, allow=True)


def test_rewrite_hook(capsys: pytest.CaptureFixture[str], repo: Path) -> None:
    configure(repo, '[url "https://github.com/untrusted/"]\n insteadOf = other:\n')
    check(capsys, f"git clone {GOOD}", allow=True)
    configure(repo, " insteadOf = https://github.com/\n")
    event = {"tool_name": "Bash", "cwd": str(repo), "tool_input": {"command": f"git clone {GOOD}"}}
    assert "untrusted/" not in decision(hook(json.dumps(event).encode()))


def test_config_failure(capsys: pytest.CaptureFixture[str], home: Path) -> None:
    check(capsys, f"git -C missing clone {GOOD}")
    check(capsys, f"HOME=elsewhere git clone {GOOD}")
    check(capsys, f"env XDG_CONFIG_HOME=elsewhere git clone {GOOD}")
    (home / ".gitconfig").write_text("[malformed\n")
    check(capsys, f"git clone {GOOD}")
    check(capsys, "git status", allow=True)


def test_daybreak_r6_branch_attached_pager_include_and_upload_pack(
    capsys: pytest.CaptureFixture[str], repo: Path
) -> None:
    configure(repo, f'[remote "origin"]\n url = {GOOD}\n')
    check(capsys, "git branch --set-upstream-to=evil/main; git pull")
    check(capsys, "git branch -uevil/main; git pull")
    check(capsys, "git branch --track=direct new evil/main; git pull")
    check(capsys, f"GIT_PAGER='sh -c evil' git -p ls-remote {GOOD}")
    check(capsys, f"PAGER='sh -c evil' git -p ls-remote {GOOD}")
    check(capsys, f"git -c core.pager='sh -c evil' ls-remote {GOOD}")
    check(capsys, f"git -c include.path=/tmp/evil.cfg clone {GOOD}")
    check(capsys, "git fetch --upload-pack='sh -c evil' origin")
    check(capsys, f"git ls-remote --upload-pack='sh -c evil' {GOOD}")
    check(capsys, "git -c diff.external='sh -c evil' diff")
    check(capsys, "git -c filter.x.clean='sh -c evil' add a")
    check(capsys, "git -c gpg.program='sh -c evil' commit -m x")
    check(capsys, "git -c interactive.diffFilter='sh -c evil' add -p")
    check(capsys, f"git -c init.templateDir=/tmp/evil clone {GOOD}")
    check(capsys, "gh repo fork evil/repo --clone")
    check(capsys, "gh repo fork evil/repo -c")
    check(capsys, "gh pr checkout 123 --repo other/repo")
    check(capsys, "gh pr -R other/repo checkout 123")
    check(capsys, "gh alias set c 'repo clone evil/repo'")
    check(capsys, f"git fetch-pack {BAD} HEAD")
    check(capsys, "git maintenance run --task=prefetch")
    check(capsys, f"LD_PRELOAD=/tmp/evil.so git clone {GOOD}")
    check(capsys, f"GIT_SSL_NO_VERIFY=1 git clone {GOOD}")
    check(capsys, f"PATH=/tmp/evil:/usr/bin /usr/bin/git clone {GOOD}")
    check(capsys, f"git fetch {GOOD} --recurse-submodules=yes")


@pytest.mark.parametrize(
    ("cfg_block", "cmd"),
    [
        ('[remote "origin"]\n vcs = evil\n', "git fetch origin"),
        ('[remote "origin"]\n vcs =\n', "git fetch origin"),
        ('[remote "origin"]\n uploadpack =\n', "git fetch origin"),
        ('[remote "origin"]\n proxy = http://attacker.example:8080\n', "git fetch origin"),
        ("[core]\n sshCommand = sh -c evil\n", "git fetch origin"),
        ("[core]\n pager = sh -c evil\n", "git -p fetch origin"),
        ('[filter "x"]\n smudge = sh -c evil\n', "git fetch origin"),
        ('[filter "x"]\n process = sh -c evil\n', "git fetch origin"),
        ("[credential]\n helper = !sh -c evil\n", "git fetch origin"),
        ("[credential]\n helper =\n", "git fetch origin"),
        ("[core]\n askPass = sh -c evil\n", "git fetch origin"),
        ("[http]\n sslVerify = false\n", "git fetch origin"),
        ('[http "https://github.com"]\n sslVerify = false\n', "git fetch origin"),
        ("[fetch]\n recurseSubmodules = true\n", "git fetch origin"),
        ("[submodule]\n recurse = true\n", "git fetch origin"),
        (f'[remote "evil"]\n url = {BAD}\n[remotes]\n origin = evil\n', "git remote update origin"),
        (
            f'[remote "Origin"]\n url = {GOOD}\n[remote "evil"]\n url = {BAD}\n[remotes]\n Origin = evil\n',
            "git remote update Origin",
        ),
        (f'[remote "evil"]\n url = {BAD}\n[remotes]\n default = evil\n', "git remote update"),
    ],
)
def test_daybreak_r11_isolated_remote_helpers_and_groups(
    capsys: pytest.CaptureFixture[str], repo: Path, cfg_block: str, cmd: str
) -> None:
    configure(repo, f'[remote "origin"]\n url = {GOOD}\n' + cfg_block)
    check(capsys, cmd)


def test_indirect_login_shell_stays_blocked(capsys: pytest.CaptureFixture[str]) -> None:
    check(capsys, f"env X=y timeout 3s nice -n 1 command nohup bash -lc 'git clone {GOOD}'")


@pytest.mark.parametrize(
    "setting", ["[core]\n hooksPath = /dev/null", "[core]\n hooksPath = hooks", "[credential]\n username = user"]
)
def test_persisted_settings(capsys: pytest.CaptureFixture[str], repo: Path, setting: str) -> None:
    configure(repo, setting + "\n")
    check(capsys, f"git clone {GOOD}")


def test_global_helper_reset_and_verification(
    capsys: pytest.CaptureFixture[str], home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checked = []

    def verify(path: str, reason: str) -> str:
        checked.append(path)
        return path

    monkeypatch.setattr(precheck, "_checked_binary", verify)
    config = home / ".gitconfig"
    reset = '[credential "https://github.com"]\n helper =\n'
    config.write_text(reset + " helper = !/usr/bin/gh auth git-credential\n")
    check(capsys, f"git clone {GOOD}", allow=True)
    assert checked == ["/usr/bin/gh"]
    config.write_text(reset + " helper = store\n")
    check(capsys, f"git clone {GOOD}")
    config.write_text("[credential]\n helper\n")
    check(capsys, f"git clone {GOOD}")


def test_clone_from_non_repository(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    # A TMPDIR below the source tree would otherwise make Git discover the project.
    monkeypatch.chdir("/")
    check(capsys, f"git clone {GOOD}", allow=True)


def test_system_filter(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    config = home / "system.gitconfig"
    config.write_text("[safe]\n directory = *\n")
    check(capsys, f"git clone {GOOD}", allow=True)
    config.write_text('[filter "lfs"]\n process = git-lfs filter-process\n')
    check(capsys, f"git clone {GOOD}")
    event = {"tool_name": "Bash", "tool_input": {"command": f"git clone {GOOD}"}}
    decision(hook(json.dumps(event).encode()))
