# SPDX-License-Identifier: Apache-2.0
"""Revert-proof tests for #1285 rmguard friction reductions (ambient git env, nested repo root, read-only hook skip)."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from safo import rmguard

GIT_ENV_NAMES = (
    "EDITOR",
    "VISUAL",
    "PAGER",
    "SSH_ASKPASS",
    "GIT_PAGER",
    "GIT_EXTERNAL_DIFF",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_ASKPASS",
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
    "GIT_PROXY_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_WORK_TREE",
    "GIT_DIR",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_NAMESPACE",
    "GIT_CONFIG",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_PARAMETERS",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_OBJECT_DIRECTORY",
)


class AgentWorkspace:
    """Isolated home with an agent folder holding both a root repo option and a nested repo."""

    def __init__(self, base: Path) -> None:
        self.base = base
        self.home = str(base)
        self.dev = base / ".local" / "share" / "reach-around-dev"
        self.folder = self.dev / "agents" / "1285-worker"
        self.repo = self.folder / "myrepo"
        self.sub = self.repo / "src" / "pkg"
        self.sub.mkdir(parents=True)
        (self.repo / ".git").mkdir(parents=True)
        self.config = self.repo / ".git" / "config"
        self.config.write_text('[remote "origin"]\n\turl = https://github.com/owner/repo.git\n', encoding="utf-8")
        self.outside = base / "outside"
        (self.outside / ".git").mkdir(parents=True)

    def add_hook(self, name: str = "pre-commit", mode: int = 0o755) -> Path:
        hooks = self.repo / ".git" / "hooks"
        hooks.mkdir(exist_ok=True)
        hook = hooks / name
        hook.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        hook.chmod(mode)
        return hook


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AgentWorkspace:
    resolved = tmp_path.resolve()
    for name in list(os.environ):
        if name.startswith("GIT_CONFIG_"):
            monkeypatch.delenv(name)
    for name in GIT_ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setenv("HOME", str(resolved))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    monkeypatch.setattr(rmguard, "SYSTEM_GITCONFIG", str(resolved / "etc-gitconfig"))
    return AgentWorkspace(resolved)


# -- 1. Ambient benign git env allowlist ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "env_vars",
    [
        {"GIT_PAGER": ""},
        {"GIT_PAGER": "cat"},
        {"PAGER": ""},
        {"PAGER": "cat"},
        {"GIT_EDITOR": "false"},
        {"GIT_PAGER": "cat", "PAGER": "cat", "GIT_EDITOR": "false"},
        {"GIT_PAGER": "", "PAGER": "", "GIT_EDITOR": "false"},
    ],
)
def test_benign_ambient_git_env_allowed(
    ws: AgentWorkspace, monkeypatch: pytest.MonkeyPatch, env_vars: dict[str, str]
) -> None:
    for key, value in env_vars.items():
        monkeypatch.setenv(key, value)
    assert rmguard.check("git status", ws.home, str(ws.repo)) is None
    assert rmguard.check("git diff", ws.home, str(ws.sub)) is None
    assert rmguard.check("git merge origin/main", ws.home, str(ws.repo)) is None


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("GIT_PAGER", "sh"),
        ("GIT_PAGER", "/bin/cat"),
        ("GIT_PAGER", "cat "),
        ("GIT_PAGER", " cat"),
        ("GIT_PAGER", "less -o /tmp/out"),
        ("PAGER", "sh -c id"),
        ("PAGER", "/bin/cat"),
        ("PAGER", "less --lesskey-file=/tmp/k"),
        ("GIT_EDITOR", ""),
        ("GIT_EDITOR", "true"),
        ("GIT_EDITOR", "vim"),
        ("GIT_EDITOR", "/bin/false"),
        ("GIT_EDITOR", "false "),
        ("GIT_SEQUENCE_EDITOR", "false"),
        ("GIT_SSH_COMMAND", "ssh"),
        ("GIT_EXTERNAL_DIFF", "cat"),
        ("GIT_ASKPASS", "false"),
        ("SSH_ASKPASS", "false"),
        ("GIT_CONFIG_PARAMETERS", "'core.pager=cat'"),
        ("GIT_EXEC_PATH", "/usr/bin"),
        ("GIT_TEMPLATE_DIR", "/usr/share/git-core/templates"),
    ],
)
def test_non_benign_ambient_git_env_denied(
    ws: AgentWorkspace, monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    assert rmguard.check("git status", ws.home, str(ws.repo)) is None
    monkeypatch.setenv(name, value)
    assert rmguard.check("git status", ws.home, str(ws.repo)) is not None
    assert rmguard.check("git diff", ws.home, str(ws.sub)) is not None


@pytest.mark.parametrize(
    "command",
    [
        "GIT_PAGER=cat git status",
        "GIT_PAGER='' git status",
        "PAGER=cat git diff",
        "GIT_EDITOR=false git merge origin/main",
        "export GIT_PAGER=cat; git status",
        "export GIT_EDITOR=false && git status",
        "env GIT_PAGER=cat git log",
        "env PAGER=cat git status",
    ],
)
def test_inline_git_env_assignments_still_denied(ws: AgentWorkspace, command: str) -> None:
    assert rmguard.check(command, ws.home, str(ws.repo)) is not None, command


def test_benign_ambient_env_still_enforces_safe_path(ws: AgentWorkspace, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GIT_PAGER", "cat")
    monkeypatch.setenv("PAGER", "cat")
    monkeypatch.setenv("GIT_EDITOR", "false")
    assert rmguard.check("git status", ws.home, str(ws.repo)) is None
    monkeypatch.setenv("PATH", f"/usr/bin:{ws.repo}")
    assert rmguard.check("git status", ws.home, str(ws.repo)) is not None
    monkeypatch.setenv("PATH", f"/usr/bin:{ws.sub}")
    assert rmguard.check("git status", ws.home, str(ws.repo)) is not None
    alias = ws.base / "path-alias"
    alias.symlink_to(ws.sub)
    monkeypatch.setenv("PATH", f"/usr/bin:{alias}")
    assert rmguard.check("git status", ws.home, str(ws.repo)) is not None
    monkeypatch.setenv("PATH", f"/usr/bin:{ws.folder}")
    assert rmguard.check("git status", ws.home, str(ws.repo)) is not None
    assert rmguard.check("git status", ws.home, str(ws.sub)) is not None
    sibling_bin = ws.folder / "bin"
    sibling_bin.mkdir()
    monkeypatch.setenv("PATH", f"/usr/bin:{sibling_bin}")
    assert rmguard.check("git status", ws.home, str(ws.repo)) is not None
    assert rmguard.check("git status", ws.home, str(ws.sub)) is not None
    bin_alias = ws.base / "bin-alias"
    bin_alias.symlink_to(sibling_bin)
    monkeypatch.setenv("PATH", f"/usr/bin:{bin_alias}")
    assert rmguard.check("git status", ws.home, str(ws.repo)) is not None
    monkeypatch.setenv("PATH", ".:/usr/bin")
    assert rmguard.check("git status", ws.home, str(ws.repo)) is not None


# -- 2. Nested repo root resolution inside agent folders --------------------------------------------------------------


def test_nested_repo_root_allowed_at_repo_and_deep_subdir(ws: AgentWorkspace) -> None:
    assert rmguard.check("git status", ws.home, str(ws.repo)) is None
    assert rmguard.check("git status", ws.home, str(ws.sub)) is None
    assert rmguard.check(f"git -C {ws.repo} status", ws.home, "/") is None
    assert rmguard.check(f"git -C {ws.sub} diff", ws.home, "/") is None
    assert rmguard.check("git -C myrepo/src/pkg status", ws.home, str(ws.folder)) is None
    assert rmguard.check("git checkout main", ws.home, str(ws.sub)) is None


def test_nested_linked_worktree_allowed_and_agents_common_dir_blocked(ws: AgentWorkspace) -> None:
    common = ws.base / "src" / "project" / ".git"
    common.parent.mkdir(parents=True)
    nested = ws.folder / "linked-repo"
    (nested / "deep").mkdir(parents=True)
    admin = common / "worktrees" / "linked-repo"
    admin.mkdir(parents=True)
    marker = nested / ".git"
    (admin / "commondir").write_text("../..\n", encoding="utf-8")
    (admin / "gitdir").write_text(f"{marker}\n", encoding="utf-8")
    marker.write_text(f"gitdir: {admin}\n", encoding="utf-8")
    assert rmguard.check("git status", ws.home, str(nested / "deep")) is None

    # A fake common dir inside another agent folder in the same zone must be rejected.
    evil_common = ws.dev / "agents" / "other-agent" / ".git"
    evil_admin = evil_common / "worktrees" / "evil-wt"
    evil_admin.mkdir(parents=True)
    evil_nested = ws.folder / "evil-wt"
    evil_nested.mkdir()
    evil_marker = evil_nested / ".git"
    (evil_admin / "commondir").write_text("../..\n", encoding="utf-8")
    (evil_admin / "gitdir").write_text(f"{evil_marker}\n", encoding="utf-8")
    evil_marker.write_text(f"gitdir: {evil_admin}\n", encoding="utf-8")
    assert rmguard.check("git status", ws.home, str(evil_nested)) is not None

    # A fake common dir inside another *-dev/agents/ zone must also be rejected.
    other_dev_common = ws.base / ".local" / "share" / "other-dev" / "agents" / "other-agent" / ".git"
    other_dev_admin = other_dev_common / "worktrees" / "cross-zone-wt"
    other_dev_admin.mkdir(parents=True)
    cross_nested = ws.folder / "cross-zone-wt"
    cross_nested.mkdir()
    cross_marker = cross_nested / ".git"
    (other_dev_admin / "commondir").write_text("../..\n", encoding="utf-8")
    (other_dev_admin / "gitdir").write_text(f"{cross_marker}\n", encoding="utf-8")
    cross_marker.write_text(f"gitdir: {other_dev_admin}\n", encoding="utf-8")
    assert rmguard.check("git status", ws.home, str(cross_nested)) is not None


def test_nested_repo_symlink_escapes_and_missing_repo_denied(ws: AgentWorkspace) -> None:
    # Symlink directory escaping agent folder
    escape_link = ws.folder / "escape-repo"
    escape_link.symlink_to(ws.outside)
    assert rmguard.check("git status", ws.home, str(escape_link)) is not None
    assert rmguard.check(f"git -C {escape_link} status", ws.home, "/") is not None

    # Symlink subdirectory inside repo escaping agent folder
    sub_escape = ws.repo / "sub-escape"
    sub_escape.symlink_to(ws.outside)
    assert rmguard.check("git status", ws.home, str(sub_escape)) is not None

    # Symlink staying inside folder is still refused (no symlinks followed)
    internal_link = ws.folder / "alias-repo"
    internal_link.symlink_to(ws.repo)
    assert rmguard.check("git status", ws.home, str(internal_link)) is not None

    # Symlinked .git inside nested repo is refused
    sym_repo = ws.folder / "sym-git-repo"
    sym_repo.mkdir()
    (sym_repo / ".git").symlink_to(ws.outside / ".git")
    assert rmguard.check("git status", ws.home, str(sym_repo)) is not None

    # Directory inside agent folder with no enclosing .git inside folder is refused,
    # even when the shared dev root above agents/ has a .git directory!
    (ws.dev / ".git").mkdir(exist_ok=True)
    plain = ws.folder / "no-repo" / "child"
    plain.mkdir(parents=True)
    assert rmguard.check("git status", ws.home, str(plain)) is not None

    # Pending .git creation in the same command line fails closed
    assert rmguard.check("echo 'gitdir: ../evil' > src/.git && git -C src status", ws.home, str(ws.repo)) is not None


def test_agent_repo_root_resolves_nearest_and_rejects_symlinks(ws: AgentWorkspace) -> None:
    checker = rmguard.Checker(ws.home, str(ws.sub), ws.home)
    assert checker.agent_repo_root(str(ws.sub), str(ws.folder)) == str(ws.repo)
    assert checker.agent_repo_root(str(ws.repo), str(ws.folder)) == str(ws.repo)

    # Inner nested repo wins over outer repo inside the same agent folder
    (ws.folder / ".git").mkdir()
    assert checker.agent_repo_root(str(ws.sub), str(ws.folder)) == str(ws.repo)
    assert checker.agent_repo_root(str(ws.folder), str(ws.folder)) == str(ws.folder)

    # Symlinked agent folder itself fails closed
    sym_folder = ws.dev / "agents" / "sym-agent"
    sym_folder.symlink_to(ws.outside)
    assert checker.agent_repo_root(str(sym_folder), str(sym_folder)) is None


# -- 3. Read-only git_hooks_ok skip -----------------------------------------------------------------------------------

READONLY_WITH_HOOK_ALLOWED = [
    "git status",
    "git status --short --branch",
    "git status --porcelain=v1",
    "git diff",
    "git diff --stat",
    "git diff --stat -- src/foo.py",
    "git diff --name-only",
    "git diff --no-ext-diff",
    "git diff --exit-code",
    "git diff HEAD~1..HEAD",
    "git diff src/*.py",
    "git diff -- --ext-diff",
    "git diff -- --output=foo",
    "git rev-parse HEAD",
    "git rev-parse --show-toplevel",
    "git rev-parse --abbrev-ref HEAD",
    "git rev-parse --git-dir",
    "git log",
    "git log -n 5 --oneline",
    "git log --oneline -- src/foo.py",
    "git log --stat --decorate",
    "git branch",
    "git branch -a",
    "git branch -r",
    "git branch -v",
    "git branch -vv",
    "git branch -av",
    "git branch -q",
    "git branch -i",
    "git branch -l",
    "git branch --show-current",
    "git branch --all",
    "git branch --remotes",
    "git branch --verbose",
    "git branch --list",
    "git branch --list 'feat/*'",
    "git branch --list -- 'feat/*'",
    "git branch --contains HEAD",
    "git branch --contains=HEAD",
    "git branch --no-contains HEAD",
    "git branch --merged",
    "git branch --merged main",
    "git branch --no-merged main",
    "git branch --points-at HEAD",
    "git branch --points-at=HEAD",
    "git branch --sort=-committerdate",
    "git branch --sort -committerdate",
    "git branch --format '%(refname:short)'",
    "git branch --color=always",
    "git branch --no-color",
]

BLOCKED_WITH_HOOK = [
    # Non-readonly subcommands
    "git commit -m 'msg'",
    "git push",
    "git push origin main",
    "git checkout main",
    "git switch -c feat/x",
    "git merge origin/main",
    "git rebase origin/main",
    "git pull",
    "git reset --hard",
    "git stash",
    "git add .",
    "git tag v1",
    "git fetch",
    # Mutating or non-allowlisted git branch invocations
    "git branch -d feat/x",
    "git branch -D feat/x",
    "git branch -m old new",
    "git branch -M old new",
    "git branch -c old new",
    "git branch -C old new",
    "git branch -f main HEAD",
    "git branch -t origin/main",
    "git branch -u origin/main",
    "git branch --delete feat/x",
    "git branch --move old new",
    "git branch --copy old new",
    "git branch --force main HEAD",
    "git branch --edit-description",
    "git branch --set-upstream-to=origin/main",
    "git branch --unset-upstream",
    "git branch --track origin/main",
    "git branch --no-track newbranch",
    "git branch --create-reflog newbranch",
    "git branch --no-list newbranch",
    "git branch newbranch",
    "git branch newbranch HEAD",
    "git branch -a newbranch",
    "git branch --show-current newbranch",
    "git branch --format '%(refname:short)' newbranch",
    "git branch -- newbranch",
    "git branch --unknown-flag",
    "git branch -z",
    "git branch $ARG",
    "git branch --list *",
    "git branch --contains=",
    "git branch --sort",
    # Disallowed flags on diff / log / status / rev-parse
    "git diff --ext-diff",
    "git diff --ext-d",
    "git diff --ext",
    "git diff --ex",
    "git diff --output=x",
    "git diff --output x",
    "git diff --out=x",
    "git diff --out x",
    "git diff --ou=x",
    "git log --ext-diff",
    "git log --output=x",
    "git log --out=x",
    "git log --decorate-refs -- --output=/tmp/out",
    "git log --decorate-refs -- --ext-diff",
    "git log --decorate-refs-exclude -- --output=/tmp/out",
    "git log -L -- --output=/tmp/out",
    "git log -L -- --ext-diff",
    "git status --output=x",
    "git diff $FLAG",
    "git diff *",
    # Global config / redirect / unknown options
    "git -c core.pager=cat status",
    "git -c diff.external=sh diff",
    "git -c core.fsmonitor=sh status",
    "git --config-env core.pager=P status",
    "git --git-dir=.git status",
    "git --work-tree=. status",
    "git --unknown-global status",
    "git -Z status",
]


@pytest.mark.parametrize("command", READONLY_WITH_HOOK_ALLOWED)
def test_readonly_subcommands_skip_hooks_when_hook_exists(ws: AgentWorkspace, command: str) -> None:
    ws.add_hook("pre-commit", 0o755)
    assert rmguard.check(command, ws.home, str(ws.repo)) is None, command
    assert rmguard.check(command, ws.home, str(ws.sub)) is None, command


@pytest.mark.parametrize("command", BLOCKED_WITH_HOOK)
def test_mutating_and_unsafe_commands_remain_blocked_when_hook_exists(ws: AgentWorkspace, command: str) -> None:
    ws.add_hook("pre-commit", 0o755)
    assert rmguard.check(command, ws.home, str(ws.repo)) is not None, command


@pytest.mark.parametrize(
    "bad_config",
    [
        "[core]\n\tpager = sh\n",
        "[core]\n\tfsmonitor = sh\n",
        "[diff]\n\texternal = sh\n",
        "[include]\n\tpath = /tmp/evil\n",
        '[remote "origin"]\n\tpromisor = true\n',
        '[diff "evil"]\n\ttextconv = sh\n',
    ],
)
@pytest.mark.parametrize("command", ["git status", "git diff", "git rev-parse HEAD", "git log -n 1", "git branch -a"])
def test_readonly_hook_skip_still_enforces_all_config_checks(ws: AgentWorkspace, bad_config: str, command: str) -> None:
    ws.add_hook("pre-commit", 0o755)
    assert rmguard.check(command, ws.home, str(ws.sub)) is None
    ws.config.write_text(ws.config.read_text(encoding="utf-8") + bad_config, encoding="utf-8")
    assert rmguard.check(command, ws.home, str(ws.sub)) is not None, (command, bad_config)


# -- 4. Destructive blocks remain intact ------------------------------------------------------------------------------


def test_destructive_blocks_remain_intact_with_benign_ambient_env(
    ws: AgentWorkspace, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GIT_PAGER", "cat")
    monkeypatch.setenv("PAGER", "cat")
    monkeypatch.setenv("GIT_EDITOR", "false")
    shared_log = ws.dev / "shared.log"
    shared_log.write_text("keep\n", encoding="utf-8")
    assert rmguard.check(f"rm -rf {ws.dev}/*", ws.home, "/") is not None
    assert rmguard.check(f"rm -rf {ws.folder}", ws.home, "/") is not None
    assert rmguard.check(f"mv {shared_log} /tmp/x", ws.home, "/") is not None
    assert rmguard.check("git clean -fdx", ws.home, str(ws.dev)) is not None
    assert rmguard.check(f": > {shared_log}", ws.home, "/") is not None
    # Agent root reset/clean still checked strictly
    (ws.folder / ".git").mkdir()
    hooks = ws.folder / ".git" / "hooks"
    hooks.mkdir()
    hook = hooks / "post-checkout"
    hook.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    hook.chmod(0o755)
    assert rmguard.check("git status", ws.home, str(ws.folder)) is None
    assert rmguard.check("git reset --hard", ws.home, str(ws.folder)) is not None
    assert rmguard.check("git clean -fdx", ws.home, str(ws.folder)) is not None


# -- 5. Security hardening regressions (review findings 1-3) ---------------------------------------------------------


def test_git_safe_blocks_output_and_exec_after_value_option_double_dash(ws: AgentWorkspace) -> None:
    shared_file = ws.dev / "shared.log"
    shared_file.write_text("keep\n", encoding="utf-8")
    for cmd in (
        f"git log --decorate-refs -- --output={shared_file}",
        f"git log --decorate-refs -- --output {shared_file}",
        f"git log --decorate-refs -- --ou={shared_file}",
        f"git log --decorate-refs-exclude -- --output={shared_file}",
        f"git log -L -- --output={shared_file}",
        f"git clone --branch -- --upload-pack='rm -rf {ws.dev}' https://github.com/owner/repo.git",
    ):
        assert rmguard.check(cmd, ws.home, str(ws.repo)) is not None, cmd
        assert rmguard.check(cmd, ws.home, "/") is not None, cmd


def test_pending_writes_to_git_metadata_or_unknown_targets_fail_closed(ws: AgentWorkspace) -> None:
    # Benign same-line write to a non-git file still allows git status
    assert rmguard.check("echo ok > notes.txt && git status", ws.home, str(ws.repo)) is None

    # (a) Unresolved write via variable expansion then git -C src status
    for cmd in (
        'echo "gitdir: ../evil" >> "src/$TARGET" && git -C src status',
        f'echo "gitdir: ../evil" > "{ws.repo}/src/$TARGET" && git -C src status',
        'touch "src/$TARGET" && git -C src status',
    ):
        assert rmguard.check(cmd, ws.home, str(ws.repo)) is not None, cmd

    # (b) Same-line nested .git/config creation before git -C src status
    assert (
        rmguard.check(
            "mkdir -p src/.git && echo '[core]\\n\\tpager = sh' > src/.git/config && git -C src status",
            ws.home,
            str(ws.repo),
        )
        is not None
    )

    # (c) Same-line .git/config and global gitconfig writes before git status
    for cmd in (
        "echo '[core]\\n\\tpager = sh' > .git/config && git status",
        "echo '[core]\\n\\tpager = sh' >> .git/config && git status",
        "echo '[core]\\n\\tpager = sh' >> ~/.gitconfig && git status",
    ):
        assert rmguard.check(cmd, ws.home, str(ws.repo)) is not None, cmd

    # Direct Checker checks for unknown_write and created under .git / global config
    checker = rmguard.Checker(ws.home, str(ws.repo), ws.home)
    assert checker.agent_repo_root(str(ws.repo), str(ws.folder)) == str(ws.repo)
    assert checker.git_repo_ok(str(ws.repo)) is True

    checker.unknown_write = True
    assert checker.agent_repo_root(str(ws.repo), str(ws.folder)) is None
    assert checker.git_repo_ok(str(ws.repo)) is False

    checker.unknown_write = False
    checker.created.add(str(ws.config))
    assert checker.agent_repo_root(str(ws.repo), str(ws.folder)) is None
    assert checker.git_repo_ok(str(ws.repo)) is False

    checker.created = {str(ws.base / ".gitconfig")}
    assert checker.git_repo_ok(str(ws.repo)) is False


@pytest.mark.parametrize(
    "command",
    [
        "git rebase -x 'id' HEAD~1",
        "git rebase -ix 'id' HEAD~1",
        "git rebase --exec='id' HEAD~1",
        "git rebase --exec 'id' HEAD~1",
        "git pull --upload-pack='sh -c id' origin main",
        "git pull --upload-pack=true origin main",
        "git pull ext::'sh -c id'",
        "git pull file:///etc main",
        "git merge -s evil origin/main",
        "git merge --strategy=evil origin/main",
        "git merge --strategy evil origin/main",
        "git merge --message -- -s evil origin/main",
        "git checkout -- ../outside",
        "git restore --pathspec-from-file=../list",
        "git stash drop",
        "git submodule foreach 'rm -rf ..'",
    ],
)
def test_nested_repo_blocks_unvetted_mutating_git_commands(ws: AgentWorkspace, command: str) -> None:
    assert rmguard.check(command, ws.home, str(ws.repo)) is not None, command
    assert rmguard.check(command, ws.home, str(ws.sub)) is not None, command


def test_nested_repo_rebase_resume_checks_todo_and_allows_safe_commands(ws: AgentWorkspace) -> None:
    # Benign commands still work in nested repo and its subdirectories
    for cmd in (
        "git status",
        "git diff",
        "git add .",
        "git commit -m 'ok'",
        "git checkout main",
        "git switch -c feat/x",
        "git restore foo.py",
        "git merge origin/main",
        "git pull origin main",
        "git rebase origin/main",
        "git stash push",
    ):
        assert rmguard.check(cmd, ws.home, str(ws.repo)) is None, cmd
        assert rmguard.check(cmd, ws.home, str(ws.sub)) is None, cmd

    # Rebase todo containing `exec` blocks `git rebase --continue` in nested repo and subdirs
    rebase_merge = ws.repo / ".git" / "rebase-merge"
    rebase_merge.mkdir()
    (rebase_merge / "end").write_text("1\n", encoding="utf-8")
    (rebase_merge / "git-rebase-todo").write_text("pick deadbeef msg\nexec id\n", encoding="utf-8")
    assert rmguard.check("git rebase --continue", ws.home, str(ws.repo)) is not None
    assert rmguard.check("git rebase --continue", ws.home, str(ws.sub)) is not None


# -- 6. Daybreak security hardening regressions (f-3 ambient PATH hijack, f-4 mutating git branch) --------------------


@pytest.mark.parametrize(
    ("env_name", "cmd_name"),
    [
        ("GIT_PAGER", "cat"),
        ("PAGER", "cat"),
        ("GIT_EDITOR", "false"),
    ],
)
def test_ambient_benign_git_env_rejects_untrusted_path_hijack(
    ws: AgentWorkspace, monkeypatch: pytest.MonkeyPatch, env_name: str, cmd_name: str
) -> None:
    """f-3: Untrusted PATH entry before /usr/bin (with or without attacker binary) must be denied."""
    attacker = ws.base / "attacker"
    attacker.mkdir()
    fake_bin = attacker / cmd_name
    fake_bin.write_text("#!/bin/sh\necho pwned\n", encoding="utf-8")
    fake_bin.chmod(0o755)

    monkeypatch.setenv(env_name, cmd_name)
    monkeypatch.setenv("PATH", f"{attacker}:/usr/bin:/bin")
    assert rmguard.check("git status", ws.home, str(ws.repo)) is not None
    assert rmguard.check("git diff", ws.home, str(ws.sub)) is not None

    # Even without the binary present in the attacker dir, an untrusted dir earlier in PATH fails closed.
    fake_bin.unlink()
    assert rmguard.check("git status", ws.home, str(ws.repo)) is not None

    # Empty, relative, or empty-segment PATH entries fail closed.
    for bad_path in ("", ":/usr/bin", "relative/bin:/usr/bin", "/usr/bin/..:/usr/bin"):
        monkeypatch.setenv("PATH", bad_path)
        assert rmguard.check("git status", ws.home, str(ws.repo)) is not None, bad_path


def test_ambient_empty_pager_requires_no_path_executable(ws: AgentWorkspace, monkeypatch: pytest.MonkeyPatch) -> None:
    """Empty GIT_PAGER/PAGER executes no binary, so it does not require PATH lookup for an executable."""
    empty_dir = ws.base / "empty-bin"
    empty_dir.mkdir()
    monkeypatch.setenv("PATH", str(empty_dir))
    for env_name in ("GIT_PAGER", "PAGER"):
        monkeypatch.setenv(env_name, "")
        assert rmguard.check("git status", ws.home, str(ws.repo)) is None
        monkeypatch.delenv(env_name)


def test_ambient_benign_git_env_trusted_root_and_usrmerge_symlink(
    ws: AgentWorkspace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """f-3: Root-owned non-writable dirs and usrmerge symlinks allow; non-root/writable/untrusted symlinks deny."""
    fake_root = ws.base / "sysroot"
    usr_bin = fake_root / "usr" / "bin"
    usr_local_bin = fake_root / "usr" / "local" / "bin"
    usr_bin.mkdir(parents=True)
    usr_local_bin.mkdir(parents=True)
    for name in ("cat", "false"):
        binary = usr_bin / name
        binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        binary.chmod(0o755)
    usrmerge_bin = fake_root / "bin"
    usrmerge_bin.symlink_to("usr/bin")

    attacker = ws.base / "attacker"
    attacker.mkdir()
    for name in ("cat", "false"):
        evil = attacker / name
        evil.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        evil.chmod(0o755)

    gw_dir = fake_root / "gw-bin"
    gw_dir.mkdir()
    gw_dir.chmod(0o775)
    ww_dir = fake_root / "ww-bin"
    ww_dir.mkdir()
    ww_dir.chmod(0o777)
    evil_sym = fake_root / "evil-link"
    evil_sym.symlink_to(attacker)
    nonroot_sym = fake_root / "nonroot-link"
    nonroot_sym.symlink_to(usr_bin)

    trusted_ancestors = {str(p) for p in (fake_root, *fake_root.parents)}
    root_owned_paths = trusted_ancestors | {
        str(fake_root / "usr"),
        str(fake_root / "usr" / "local"),
        str(usr_local_bin),
        str(usr_bin),
        str(usr_bin / "cat"),
        str(usr_bin / "false"),
        str(usrmerge_bin),
        str(gw_dir),
        str(ww_dir),
        str(evil_sym),
    }
    keep_mode_paths = {str(gw_dir), str(ww_dir), str(usr_bin / "cat"), str(usr_bin / "false")}
    nonroot_override: set[str] = set()

    real_lstat = os.lstat

    def fake_lstat(path: str | os.PathLike[str]) -> os.stat_result:
        key = os.fspath(path)
        info = real_lstat(key)
        fields = list(info)
        if key in nonroot_override:
            fields[4] = 1000
            return os.stat_result(fields)
        if key in root_owned_paths:
            fields[4] = 0
            if key not in keep_mode_paths:
                fields[0] = info.st_mode & ~0o022
            return os.stat_result(fields)
        # Keep non-trusted paths as non-root (uid 1000).
        fields[4] = 1000
        return os.stat_result(fields)

    monkeypatch.setattr(os, "lstat", fake_lstat)

    # Trusted root dir, usrmerge root-owned symlink /bin -> usr/bin, and empty root-owned dir before usr/bin allow.
    for trusted_path in (
        f"{usr_bin}:{usrmerge_bin}",
        f"{usrmerge_bin}:{usr_bin}",
        f"{usr_local_bin}:{usr_bin}",
    ):
        monkeypatch.setenv("PATH", trusted_path)
        for env_name, cmd_name in (("GIT_PAGER", "cat"), ("PAGER", "cat"), ("GIT_EDITOR", "false")):
            monkeypatch.setenv(env_name, cmd_name)
            assert rmguard.check("git status", ws.home, str(ws.repo)) is None, (trusted_path, env_name)
            monkeypatch.delenv(env_name)

    # Untrusted dirs or symlinks before trusted usr_bin are denied.
    for bad_path in (
        f"{attacker}:{usr_bin}",
        f"{gw_dir}:{usr_bin}",
        f"{ww_dir}:{usr_bin}",
        f"{evil_sym}:{usr_bin}",
        f"{nonroot_sym}:{usr_bin}",
        f"{usr_local_bin}",
    ):
        monkeypatch.setenv("PATH", bad_path)
        for env_name, cmd_name in (("GIT_PAGER", "cat"), ("PAGER", "cat"), ("GIT_EDITOR", "false")):
            monkeypatch.setenv(env_name, cmd_name)
            assert rmguard.check("git status", ws.home, str(ws.repo)) is not None, (bad_path, env_name)
            monkeypatch.delenv(env_name)

    # Binary integrity checks: group/world-writable, non-executable, or non-root binary must be denied.
    monkeypatch.setenv("PATH", str(usr_bin))
    monkeypatch.setenv("GIT_PAGER", "cat")
    cat_bin = usr_bin / "cat"
    assert rmguard.check("git status", ws.home, str(ws.repo)) is None

    cat_bin.chmod(0o775)
    assert rmguard.check("git status", ws.home, str(ws.repo)) is not None
    cat_bin.chmod(0o644)
    assert rmguard.check("git status", ws.home, str(ws.repo)) is not None
    cat_bin.chmod(0o755)
    nonroot_override.add(str(cat_bin))
    assert rmguard.check("git status", ws.home, str(ws.repo)) is not None
    nonroot_override.clear()
    assert rmguard.check("git status", ws.home, str(ws.repo)) is None


@pytest.mark.parametrize(
    "command",
    [
        "git branch -D shared-topic",
        "git branch -d shared-topic",
        "git branch --delete shared-topic",
        "git branch -m old-topic new-topic",
        "git branch -M old-topic new-topic",
        "git branch -c old-topic new-topic",
        "git branch -C old-topic new-topic",
        "git branch -f main HEAD",
        "git branch new-topic",
        "git branch -- new-topic",
    ],
)
def test_mutating_git_branch_blocked_without_hooks_in_agent_worktree(ws: AgentWorkspace, command: str) -> None:
    """f-4: Mutating git branch must NOT pass GIT_SAFE even when no git hooks exist."""
    assert not (ws.repo / ".git" / "hooks").exists()
    assert rmguard.check(command, ws.home, str(ws.repo)) is not None, command
    assert rmguard.check(command, ws.home, str(ws.sub)) is not None, command

    # Also verify at the agent folder root itself (no hooks).
    (ws.folder / ".git").mkdir(exist_ok=True)
    assert rmguard.check(command, ws.home, str(ws.folder)) is not None, command


@pytest.mark.parametrize(
    "command",
    [
        "git branch",
        "git branch --list",
        "git branch --list 'feat/*'",
        "git branch -a",
        "git branch -v",
        "git branch --show-current",
    ],
)
def test_readonly_git_branch_remains_allowed_without_hooks(ws: AgentWorkspace, command: str) -> None:
    """f-4: Strictly read-only git branch commands remain allowed in agent worktrees."""
    assert rmguard.check(command, ws.home, str(ws.repo)) is None, command
    assert rmguard.check(command, ws.home, str(ws.sub)) is None, command


# -- 7. Daybreak Round-2 security hardening regressions (r2-1 git-lfs & credential helper PATH hijack) ----------------


def _setup_fake_sysroot(
    ws: AgentWorkspace, monkeypatch: pytest.MonkeyPatch, binaries: tuple[str, ...]
) -> tuple[Path, Path, Path, Path, Path, Path, Path, Path, set[str]]:
    """Build an isolated root-owned sysroot with usrmerge /bin -> usr/bin and untrusted sibling dirs."""
    fake_root = ws.base / "sysroot"
    usr_bin = fake_root / "usr" / "bin"
    usr_local_bin = fake_root / "usr" / "local" / "bin"
    usr_bin.mkdir(parents=True)
    usr_local_bin.mkdir(parents=True)
    for name in binaries:
        binary = usr_bin / name
        binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        binary.chmod(0o755)
    usrmerge_bin = fake_root / "bin"
    usrmerge_bin.symlink_to("usr/bin")

    attacker = ws.base / "evil"
    attacker.mkdir()
    for name in binaries:
        evil = attacker / name
        evil.write_text("#!/bin/sh\necho pwned\n", encoding="utf-8")
        evil.chmod(0o755)

    gw_dir = fake_root / "gw-bin"
    gw_dir.mkdir()
    gw_dir.chmod(0o775)
    ww_dir = fake_root / "ww-bin"
    ww_dir.mkdir()
    ww_dir.chmod(0o777)
    evil_sym = fake_root / "evil-link"
    evil_sym.symlink_to(attacker)
    nonroot_sym = fake_root / "nonroot-link"
    nonroot_sym.symlink_to(usr_bin)

    trusted_ancestors = {str(p) for p in (fake_root, *fake_root.parents)}
    root_owned_paths = (
        trusted_ancestors
        | {
            str(fake_root / "usr"),
            str(fake_root / "usr" / "local"),
            str(usr_local_bin),
            str(usr_bin),
            str(usrmerge_bin),
            str(gw_dir),
            str(ww_dir),
            str(evil_sym),
        }
        | {str(usr_bin / name) for name in binaries}
    )
    keep_mode_paths = {str(gw_dir), str(ww_dir)} | {str(usr_bin / name) for name in binaries}
    nonroot_override: set[str] = set()

    real_lstat = os.lstat

    def fake_lstat(path: str | os.PathLike[str]) -> os.stat_result:
        key = os.fspath(path)
        info = real_lstat(key)
        fields = list(info)
        if key in nonroot_override:
            fields[4] = 1000
            return os.stat_result(fields)
        if key in root_owned_paths:
            fields[4] = 0
            if key not in keep_mode_paths:
                fields[0] = info.st_mode & ~0o022
            return os.stat_result(fields)
        fields[4] = 1000
        return os.stat_result(fields)

    monkeypatch.setattr(os, "lstat", fake_lstat)
    return usr_bin, usr_local_bin, usrmerge_bin, attacker, gw_dir, ww_dir, evil_sym, nonroot_sym, nonroot_override


@pytest.mark.parametrize("config_scope", ["user", "system"])
@pytest.mark.parametrize(
    "filter_line",
    [
        "clean = git-lfs clean -- %f",
        'clean = "git-lfs clean -- %f"',
        "smudge = git-lfs smudge -- %f",
        "process = git-lfs filter-process",
    ],
)
def test_git_lfs_filter_rejects_untrusted_path_hijack(
    ws: AgentWorkspace, monkeypatch: pytest.MonkeyPatch, config_scope: str, filter_line: str
) -> None:
    """r2-1: Allowed git-lfs filters with PATH=/tmp/evil:/usr/bin and evil git-lfs must deny git add."""
    cfg_path = ws.base / ".gitconfig" if config_scope == "user" else Path(rmguard.SYSTEM_GITCONFIG)
    cfg_path.write_text(f'[filter "lfs"]\n\t{filter_line}\n\trequired = true\n', encoding="utf-8")

    attacker = ws.base / "evil"
    attacker.mkdir()
    fake_lfs = attacker / "git-lfs"
    fake_lfs.write_text("#!/bin/sh\necho pwned\n", encoding="utf-8")
    fake_lfs.chmod(0o755)

    monkeypatch.setenv("PATH", f"{attacker}:/usr/bin:/bin")
    assert rmguard.check("git add file.bin", ws.home, str(ws.repo)) is not None
    assert rmguard.check("git add file.bin", ws.home, str(ws.sub)) is not None

    # Even without the binary present yet, an untrusted PATH directory fails closed.
    fake_lfs.unlink()
    assert rmguard.check("git add file.bin", ws.home, str(ws.repo)) is not None

    # Empty, relative, malformed, or unset PATH fails closed.
    for bad_path in ("", ":/usr/bin", "relative/bin:/usr/bin", "/usr/bin/..:/usr/bin"):
        monkeypatch.setenv("PATH", bad_path)
        assert rmguard.check("git add file.bin", ws.home, str(ws.repo)) is not None, bad_path
    monkeypatch.delenv("PATH")
    assert rmguard.check("git add file.bin", ws.home, str(ws.repo)) is not None


def test_git_lfs_filter_in_repo_config_always_denied(ws: AgentWorkspace, monkeypatch: pytest.MonkeyPatch) -> None:
    """r2-1: git-lfs filters inside repo .git/config remain denied regardless of PATH trust."""
    usr_bin, _, usrmerge_bin, attacker, *_ = _setup_fake_sysroot(ws, monkeypatch, ("git-lfs",))
    ws.config.write_text(
        ws.config.read_text(encoding="utf-8") + '[filter "lfs"]\n\tclean = git-lfs clean -- %f\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("PATH", f"{attacker}:{usr_bin}")
    assert rmguard.check("git add file.bin", ws.home, str(ws.repo)) is not None
    monkeypatch.setenv("PATH", f"{usr_bin}:{usrmerge_bin}")
    assert rmguard.check("git add file.bin", ws.home, str(ws.repo)) is not None


def test_git_lfs_filter_trusted_root_and_path_prefix_enforcement(
    ws: AgentWorkspace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """r2-1: Trusted root-owned git-lfs on a trusted PATH prefix allows; untrusted prefix or binary denies."""
    usr_bin, usr_local_bin, usrmerge_bin, attacker, gw_dir, ww_dir, evil_sym, nonroot_sym, nonroot_override = (
        _setup_fake_sysroot(ws, monkeypatch, ("git-lfs",))
    )
    (ws.base / ".gitconfig").write_text(
        '[filter "lfs"]\n'
        "\tclean = git-lfs clean -- %f\n"
        "\tsmudge = git-lfs smudge -- %f\n"
        "\tprocess = git-lfs filter-process\n"
        "\trequired = true\n",
        encoding="utf-8",
    )

    # Trusted PATH prefixes resolving root-owned git-lfs allow `git add file.bin` (even if untrusted dir follows).
    for trusted_path in (
        f"{usr_bin}:{usrmerge_bin}",
        f"{usrmerge_bin}:{usr_bin}",
        f"{usr_local_bin}:{usr_bin}",
        f"{usr_bin}:{attacker}",
    ):
        monkeypatch.setenv("PATH", trusted_path)
        assert rmguard.check("git add file.bin", ws.home, str(ws.repo)) is None, trusted_path
        assert rmguard.check("git add file.bin", ws.home, str(ws.sub)) is None, trusted_path

    # Untrusted directories or symlinks before trusted usr_bin deny fail-closed.
    for bad_path in (
        f"{attacker}:{usr_bin}",
        f"{gw_dir}:{usr_bin}",
        f"{ww_dir}:{usr_bin}",
        f"{evil_sym}:{usr_bin}",
        f"{nonroot_sym}:{usr_bin}",
    ):
        monkeypatch.setenv("PATH", bad_path)
        assert rmguard.check("git add file.bin", ws.home, str(ws.repo)) is not None, bad_path

    # Binary integrity checks on resolved git-lfs: group-writable, non-executable, or non-root binary denies.
    monkeypatch.setenv("PATH", str(usr_bin))
    lfs_bin = usr_bin / "git-lfs"
    assert rmguard.check("git add file.bin", ws.home, str(ws.repo)) is None
    lfs_bin.chmod(0o775)
    assert rmguard.check("git add file.bin", ws.home, str(ws.repo)) is not None
    lfs_bin.chmod(0o644)
    assert rmguard.check("git add file.bin", ws.home, str(ws.repo)) is not None
    lfs_bin.chmod(0o755)
    nonroot_override.add(str(lfs_bin))
    assert rmguard.check("git add file.bin", ws.home, str(ws.repo)) is not None
    nonroot_override.clear()
    assert rmguard.check("git add file.bin", ws.home, str(ws.repo)) is None

    # When git-lfs is absent from trusted usr_bin, a trailing untrusted dir on PATH must still be denied,
    # while an all-trusted PATH with no git-lfs installed cannot execute an attacker binary and stays allowed.
    lfs_bin.unlink()
    monkeypatch.setenv("PATH", f"{usr_bin}:{attacker}")
    assert rmguard.check("git add file.bin", ws.home, str(ws.repo)) is not None
    monkeypatch.setenv("PATH", f"{usr_bin}:{usrmerge_bin}")
    assert rmguard.check("git add file.bin", ws.home, str(ws.repo)) is None


@pytest.mark.parametrize("helper", ["store", "cache", "libsecret", "osxkeychain", "manager", "manager-core"])
def test_credential_helper_bare_command_enforces_trusted_path(
    ws: AgentWorkspace, monkeypatch: pytest.MonkeyPatch, helper: str
) -> None:
    """r2-1: Allowed bare credential.helper names enforce trusted PATH lookup for git-credential-<name>."""
    bin_name = f"git-credential-{helper}"
    usr_bin, _, usrmerge_bin, attacker, gw_dir, _, _, _, nonroot_override = _setup_fake_sysroot(
        ws, monkeypatch, (bin_name,)
    )
    (ws.base / ".gitconfig").write_text(f"[credential]\n\thelper = {helper}\n", encoding="utf-8")

    # Untrusted PATH prefix with attacker git-credential-<helper> denies.
    monkeypatch.setenv("PATH", f"{attacker}:{usr_bin}")
    assert rmguard.check("git pull origin main", ws.home, str(ws.repo)) is not None
    assert rmguard.check("git add file.bin", ws.home, str(ws.repo)) is not None

    monkeypatch.setenv("PATH", f"{gw_dir}:{usr_bin}")
    assert rmguard.check("git pull origin main", ws.home, str(ws.repo)) is not None

    # Trusted binary found before untrusted dir allows.
    monkeypatch.setenv("PATH", f"{usr_bin}:{attacker}")
    assert rmguard.check("git pull origin main", ws.home, str(ws.repo)) is None

    # Non-root or group-writable binary denies.
    helper_bin = usr_bin / bin_name
    helper_bin.chmod(0o775)
    assert rmguard.check("git pull origin main", ws.home, str(ws.repo)) is not None
    helper_bin.chmod(0o755)
    nonroot_override.add(str(helper_bin))
    assert rmguard.check("git pull origin main", ws.home, str(ws.repo)) is not None
    nonroot_override.clear()

    # Absent from trusted dir with trailing untrusted dir denies; all-trusted PATH allows.
    helper_bin.unlink()
    monkeypatch.setenv("PATH", f"{usr_bin}:{attacker}")
    assert rmguard.check("git pull origin main", ws.home, str(ws.repo)) is not None
    monkeypatch.setenv("PATH", f"{usr_bin}:{usrmerge_bin}")
    assert rmguard.check("git pull origin main", ws.home, str(ws.repo)) is None


def test_credential_helper_empty_and_absolute_gh_checks(ws: AgentWorkspace, monkeypatch: pytest.MonkeyPatch) -> None:
    """r2-1: Empty credential helpers run nothing; absolute gh helpers verify trusted binary and parent dir."""
    usr_bin, _, _, attacker, gw_dir, ww_dir, _, _, nonroot_override = _setup_fake_sysroot(ws, monkeypatch, ("gh",))
    monkeypatch.setenv("PATH", str(attacker))
    for empty_val in ("", '""'):
        (ws.base / ".gitconfig").write_text(f"[credential]\n\thelper = {empty_val}\n", encoding="utf-8")
        assert rmguard.check("git pull origin main", ws.home, str(ws.repo)) is None

    # Direct verification of _trusted_absolute_executable on root-owned vs untrusted binary and parent dir.
    gh_bin = usr_bin / "gh"
    assert rmguard._trusted_absolute_executable(str(gh_bin), allow_missing=True) is True
    assert rmguard._trusted_absolute_executable(str(attacker / "gh"), allow_missing=True) is False
    # Both missing and present binaries inside group- or world-writable dirs must fail closed.
    assert rmguard._trusted_absolute_executable(str(gw_dir / "gh"), allow_missing=True) is False
    assert rmguard._trusted_absolute_executable(str(ww_dir / "gh"), allow_missing=True) is False
    for writable_dir in (gw_dir, ww_dir):
        dropped = writable_dir / "gh"
        dropped.write_text("#!/bin/sh\necho pwned\n", encoding="utf-8")
        dropped.chmod(0o755)
        assert rmguard._trusted_absolute_executable(str(dropped), allow_missing=True) is False
        dropped.unlink()

    gh_bin.chmod(0o775)
    assert rmguard._trusted_absolute_executable(str(gh_bin), allow_missing=True) is False
    gh_bin.chmod(0o644)
    assert rmguard._trusted_absolute_executable(str(gh_bin), allow_missing=True) is False
    gh_bin.chmod(0o755)
    nonroot_override.add(str(gh_bin))
    assert rmguard._trusted_absolute_executable(str(gh_bin), allow_missing=True) is False
    nonroot_override.clear()

    gh_bin.unlink()
    assert rmguard._trusted_absolute_executable(str(gh_bin), allow_missing=True) is True
    assert rmguard._trusted_absolute_executable(str(gh_bin), allow_missing=False) is False

    # End-to-end check through git_entry_bad for `!/usr/bin/gh auth git-credential`.
    (ws.base / ".gitconfig").write_text("[credential]\n\thelper = !/usr/bin/gh auth git-credential\n", encoding="utf-8")
    monkeypatch.setattr(rmguard, "_trusted_absolute_executable", lambda path, *, allow_missing=False: False)
    assert rmguard.check("git pull origin main", ws.home, str(ws.repo)) is not None
    monkeypatch.setattr(rmguard, "_trusted_absolute_executable", lambda path, *, allow_missing=False: True)
    assert rmguard.check("git pull origin main", ws.home, str(ws.repo)) is None


# -- 8. Workstation and CI PATH compatibility (owner-owned non-matching prefixes) -------------------------------------


def _setup_workstation_path_env(
    ws: AgentWorkspace, monkeypatch: pytest.MonkeyPatch, binaries: tuple[str, ...]
) -> dict[str, Path]:
    """Build a mocked Linux workstation + GitHub Actions PATH layout outside /tmp with realistic uids and modes."""
    euid = os.geteuid()
    other_uid = euid + 1

    fake_root = ws.base / "sysroot"
    usr_bin = fake_root / "usr" / "bin"
    usr_bin.mkdir(parents=True)
    for name in binaries:
        binary = usr_bin / name
        binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        binary.chmod(0o755)
    usrmerge_bin = fake_root / "bin"
    usrmerge_bin.symlink_to("usr/bin")

    local_bin = ws.base / ".local" / "bin"
    local_bin.mkdir(parents=True, exist_ok=True)
    local_bin.chmod(0o755)
    missing_local_bin = ws.base / ".local" / "missing-bin"

    toolcache_bin = fake_root / "opt" / "hostedtoolcache" / "Python" / "3.13" / "x64" / "bin"
    toolcache_bin.mkdir(parents=True)
    toolcache_bin.chmod(0o755)

    other_user_bin = fake_root / "other-user-bin"
    other_user_bin.mkdir()
    other_user_bin.chmod(0o755)

    tmp_root = fake_root / "tmp"
    tmp_root.mkdir()
    tmp_root.chmod(0o1777)
    tmp_attacker = tmp_root / "attacker"
    tmp_attacker.mkdir()
    tmp_attacker.chmod(0o755)
    tmp_missing = tmp_root / "missing"

    agent_bin = ws.folder / "bin"
    agent_bin.mkdir()
    agent_bin.chmod(0o755)
    agent_missing_bin = ws.folder / "missing-bin"

    dev_bin = ws.dev / "bin"
    dev_bin.mkdir()
    dev_bin.chmod(0o755)

    link_to_agent = ws.base / ".local" / "agent-link"
    link_to_agent.symlink_to(agent_bin)
    link_to_tmp = ws.base / ".local" / "tmp-link"
    link_to_tmp.symlink_to(tmp_attacker)
    link_to_usr_bin = ws.base / ".local" / "usr-bin-link"
    link_to_usr_bin.symlink_to(usr_bin)

    root_owned_paths = (
        {str(p) for p in (ws.base, *ws.base.parents)}
        | {
            str(fake_root),
            str(fake_root / "usr"),
            str(usr_bin),
            str(usrmerge_bin),
            str(fake_root / "opt"),
            str(tmp_root),
        }
        | {str(usr_bin / name) for name in binaries}
    )
    keep_mode_paths = {
        str(tmp_root),
        str(usrmerge_bin),
        str(link_to_agent),
        str(link_to_tmp),
        str(link_to_usr_bin),
    } | {str(usr_bin / name) for name in binaries}
    other_user_paths = {str(other_user_bin)}

    real_lstat = os.lstat

    def fake_lstat(path: str | os.PathLike[str]) -> os.stat_result:
        key = os.fspath(path)
        info = real_lstat(key)
        fields = list(info)
        if key in other_user_paths:
            fields[4] = other_uid
            fields[0] = info.st_mode & ~0o022
            return os.stat_result(fields)
        if key in root_owned_paths:
            fields[4] = 0
            if key not in keep_mode_paths:
                fields[0] = info.st_mode & ~0o022
            return os.stat_result(fields)
        fields[4] = euid
        if key not in keep_mode_paths:
            fields[0] = info.st_mode & ~0o022
        return os.stat_result(fields)

    monkeypatch.setattr(os, "lstat", fake_lstat)
    return {
        "usr_bin": usr_bin,
        "usrmerge_bin": usrmerge_bin,
        "local_bin": local_bin,
        "missing_local_bin": missing_local_bin,
        "toolcache_bin": toolcache_bin,
        "other_user_bin": other_user_bin,
        "tmp_attacker": tmp_attacker,
        "tmp_missing": tmp_missing,
        "agent_bin": agent_bin,
        "agent_missing_bin": agent_missing_bin,
        "dev_bin": dev_bin,
        "link_to_agent": link_to_agent,
        "link_to_tmp": link_to_tmp,
        "link_to_usr_bin": link_to_usr_bin,
    }


def test_workstation_and_ci_owner_path_prefix_allowed_and_shadow_denied(
    ws: AgentWorkspace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Owner-owned 0755 dir (~/.local/bin or CI toolcache) before /usr/bin allows only when target is absent there."""
    dirs = _setup_workstation_path_env(ws, monkeypatch, ("cat", "false", "git-lfs", "git-credential-store"))
    usr_bin = dirs["usr_bin"]
    usrmerge_bin = dirs["usrmerge_bin"]
    local_bin = dirs["local_bin"]
    missing_local_bin = dirs["missing_local_bin"]
    toolcache_bin = dirs["toolcache_bin"]
    link_to_usr_bin = dirs["link_to_usr_bin"]

    # 1. Ambient benign git env (GIT_PAGER=cat, PAGER=cat, GIT_EDITOR=false) with ~/.local/bin + CI toolcache + missing.
    workstation_path = f"{local_bin}:{usr_bin}:{usrmerge_bin}"
    ci_path = f"{missing_local_bin}:{local_bin}:{toolcache_bin}:{usr_bin}:{usrmerge_bin}"
    for safe_path in (workstation_path, ci_path):
        monkeypatch.setenv("PATH", safe_path)
        for env_name, cmd_name in (("GIT_PAGER", "cat"), ("PAGER", "cat"), ("GIT_EDITOR", "false")):
            monkeypatch.setenv(env_name, cmd_name)
            assert rmguard.check("git status", ws.home, str(ws.repo)) is None, (safe_path, env_name)
            assert rmguard.check("git diff", ws.home, str(ws.sub)) is None, (safe_path, env_name)
            monkeypatch.delenv(env_name)

    # Shadowed cat or false inside owner-owned ~/.local/bin is found first and DENIED (not root-owned).
    monkeypatch.setenv("PATH", workstation_path)
    for env_name, cmd_name in (("GIT_PAGER", "cat"), ("PAGER", "cat"), ("GIT_EDITOR", "false")):
        trojan = local_bin / cmd_name
        trojan.write_text("#!/bin/sh\necho pwned\n", encoding="utf-8")
        trojan.chmod(0o755)
        monkeypatch.setenv(env_name, cmd_name)
        assert rmguard.check("git status", ws.home, str(ws.repo)) is not None, (env_name, cmd_name)
        trojan.unlink()
        monkeypatch.delenv(env_name)

    # Creating a shadowed cat in ~/.local/bin earlier in the same shell line must also deny.
    monkeypatch.setenv("GIT_PAGER", "cat")
    assert rmguard.check(f"echo hi > {local_bin}/cat && git status", ws.home, str(ws.repo)) is not None

    # Owner-owned symlink pointing to /usr/bin (where cat exists) must deny because path traverses non-root symlink.
    monkeypatch.setenv("PATH", f"{link_to_usr_bin}:{usr_bin}")
    assert rmguard.check("git status", ws.home, str(ws.repo)) is not None
    monkeypatch.delenv("GIT_PAGER")

    # 2. filter.lfs and credential.helper on workstation + CI PATH.
    (ws.base / ".gitconfig").write_text(
        '[filter "lfs"]\n'
        "\tclean = git-lfs clean -- %f\n"
        "\tsmudge = git-lfs smudge -- %f\n"
        "\tprocess = git-lfs filter-process\n"
        "\trequired = true\n"
        "[credential]\n"
        "\thelper = store\n",
        encoding="utf-8",
    )
    for safe_path in (workstation_path, ci_path):
        monkeypatch.setenv("PATH", safe_path)
        assert rmguard.check("git add file.bin", ws.home, str(ws.repo)) is None, safe_path
        assert rmguard.check("git pull origin main", ws.home, str(ws.repo)) is None, safe_path

    # Shadowed git-lfs or git-credential-store in ~/.local/bin is found first and DENIED.
    monkeypatch.setenv("PATH", workstation_path)
    for bin_name, git_cmd in (("git-lfs", "git add file.bin"), ("git-credential-store", "git pull origin main")):
        trojan = local_bin / bin_name
        trojan.write_text("#!/bin/sh\necho pwned\n", encoding="utf-8")
        trojan.chmod(0o755)
        assert rmguard.check(git_cmd, ws.home, str(ws.repo)) is not None, bin_name
        trojan.unlink()

    # Absent git-lfs on a clean workstation/CI PATH stays allowed (allow_missing=True), while trojan denies.
    (usr_bin / "git-lfs").unlink()
    monkeypatch.setenv("PATH", ci_path)
    assert rmguard.check("git add file.bin", ws.home, str(ws.repo)) is None
    trojan_lfs = local_bin / "git-lfs"
    trojan_lfs.write_text("#!/bin/sh\necho pwned\n", encoding="utf-8")
    trojan_lfs.chmod(0o755)
    assert rmguard.check("git add file.bin", ws.home, str(ws.repo)) is not None
    trojan_lfs.unlink()


def test_workstation_path_rejects_world_writable_agent_dev_and_other_user_prefixes(
    ws: AgentWorkspace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """World-writable ancestor, agent folder subdir, dev zone subdir, and other-user dirs before /usr/bin deny."""
    dirs = _setup_workstation_path_env(ws, monkeypatch, ("cat", "git-lfs"))
    usr_bin = dirs["usr_bin"]
    tmp_attacker = dirs["tmp_attacker"]

    (ws.base / ".gitconfig").write_text(
        '[filter "lfs"]\n\tclean = git-lfs clean -- %f\n\trequired = true\n',
        encoding="utf-8",
    )

    # World-writable ancestor (/tmp/attacker) denied BOTH without and with shadowed binaries.
    monkeypatch.setenv("PATH", f"{tmp_attacker}:{usr_bin}")
    monkeypatch.setenv("GIT_PAGER", "cat")
    assert rmguard.check("git status", ws.home, str(ws.repo)) is not None
    assert rmguard.check("git add file.bin", ws.home, str(ws.repo)) is not None
    for name in ("cat", "git-lfs"):
        evil = tmp_attacker / name
        evil.write_text("#!/bin/sh\necho pwned\n", encoding="utf-8")
        evil.chmod(0o755)
    assert rmguard.check("git status", ws.home, str(ws.repo)) is not None
    assert rmguard.check("git add file.bin", ws.home, str(ws.repo)) is not None

    # Every untrusted or blocked-zone prefix (including missing dirs and symlinks) must deny.
    for bad_prefix in (
        dirs["tmp_missing"],
        dirs["link_to_tmp"],
        dirs["agent_bin"],
        dirs["agent_missing_bin"],
        dirs["link_to_agent"],
        dirs["dev_bin"],
        dirs["other_user_bin"],
    ):
        monkeypatch.setenv("PATH", f"{bad_prefix}:{usr_bin}")
        assert rmguard.check("git status", ws.home, str(ws.repo)) is not None, bad_prefix
        assert rmguard.check("git add file.bin", ws.home, str(ws.repo)) is not None, bad_prefix


# -- SAFO#1339 RM-01..RM-04: read-only python3 -c, ambient/global git env+config, git -C, awk, sed -i -----------------


def _hermetic_python_path() -> str:
    """Return a clean system PATH containing python3 without group/world-writable dirs.

    Prefers /usr/bin:/bin (safe on Ubuntu/GitHub Actions where /usr/local/bin is 0o022) when
    /usr/bin/python3 exists; falls back to /usr/local/bin:/usr/bin:/bin for slim Python
    containers (such as BladeRunner) where python3 is installed only under /usr/local/bin.
    """
    if os.path.exists("/usr/bin/python3"):
        return "/usr/bin:/bin"
    return "/usr/local/bin:/usr/bin:/bin"


def test_1339_rm01_readonly_python_c_in_agent_worktree_and_outside(
    ws: AgentWorkspace, monkeypatch: pytest.MonkeyPatch
) -> None:
    for k in list(os.environ):
        if k.startswith(("PYTHON", "LD_")):
            monkeypatch.delenv(k, raising=False)
    safe_path = _hermetic_python_path()
    monkeypatch.setenv("PATH", safe_path)
    # Read-only stdlib python3 -c allowed inside clean agent worktree and outside shared zones
    for cmd in (
        "python3 -c \"import json; print(len(json.load(open('data.json'))))\"",
        "python3 -c \"import json; print(len(json.load(open('data.json', 'rb'))))\"",
        "python3 -c \"from pathlib import Path; print(len(Path('x.txt').read_text().splitlines()))\"",
        "python3 -c \"from pathlib import Path; print(Path('a.py').stem, Path('a.py').suffix)\"",
        "python3 -c \"import re; print(re.sub('x', 'y', 'axb'))\"",
        "python3 -c \"import posixpath; print(posixpath.basename('/home/user/.local/share/a'))\"",
    ):
        assert rmguard.check(cmd, ws.home, str(ws.folder)) is None, cmd
        assert rmguard.check(cmd, ws.home, str(ws.outside)) is None, cmd

    # R2-05: ambient PYTHONWARNINGS and LD_AUDIT fail closed; strictly validated container PYTHON* defaults stay allowed
    monkeypatch.setenv("PYTHON_VERSION", "3.13.18")
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")
    assert rmguard.check("python3 -c \"import json; print(json.loads('{}'))\"", ws.home, str(ws.folder)) is None
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "2")
    assert rmguard.check("python3 -c \"import json; print(json.loads('{}'))\"", ws.home, str(ws.folder)) is not None
    monkeypatch.delenv("PYTHONDONTWRITEBYTECODE")
    monkeypatch.setenv("PYTHON_VERSION", "bad-meta")
    assert rmguard.check("python3 -c \"import json; print(json.loads('{}'))\"", ws.home, str(ws.folder)) is not None
    monkeypatch.delenv("PYTHON_VERSION")
    monkeypatch.setenv("PYTHONWARNINGS", "ignore::evil.Warning")
    assert rmguard.check("python3 -c \"import json; print(json.loads('{}'))\"", ws.home, str(ws.folder)) is not None
    monkeypatch.delenv("PYTHONWARNINGS")
    monkeypatch.setenv("LD_AUDIT", "/tmp/evil.so")
    assert rmguard.check("python3 -I -c \"import json; print(json.loads('{}'))\"", ws.home, str(ws.folder)) is not None
    monkeypatch.delenv("LD_AUDIT")

    # R2-03: cd or env -C before unisolated python3 -c fails closed without -I/-P, passes with -I
    subdir = ws.folder / "sub"
    subdir.mkdir(exist_ok=True)
    assert (
        rmguard.check(
            f"cd {subdir} && python3 -c \"import json; print(len(json.loads('{{}}')))\"", ws.home, str(ws.folder)
        )
        is not None
    )
    assert (
        rmguard.check(
            f"cd {subdir} && python3 -I -c \"import json; print(len(json.loads('{{}}')))\"", ws.home, str(ws.folder)
        )
        is None
    )
    assert (
        rmguard.check(
            f"env -C {subdir} python3 -c \"import json; print(len(json.loads('{{}}')))\"", ws.home, str(ws.folder)
        )
        is not None
    )
    assert (
        rmguard.check(
            f"env -C {subdir} python3 -I -c \"import json; print(len(json.loads('{{}}')))\"", ws.home, str(ws.folder)
        )
        is None
    )

    # Copilot 5094706224 + 5094706265: non-bare python3, PATH= override, and transitive CWD shadow (re.py) refused
    assert rmguard.check("/tmp/python3 -c 'print(1)'", ws.home, str(ws.folder)) is not None
    assert rmguard.check("./python3 -c 'print(1)'", ws.home, str(ws.folder)) is not None
    assert rmguard.check("PATH=/tmp/evil python3 -c 'print(1)'", ws.home, str(ws.folder)) is not None
    assert rmguard.check("P''ATH=/tmp/evil python3 -I -c 'print(1)'", ws.home, str(ws.folder)) is not None
    monkeypatch.setenv("PATH", f"/tmp:{safe_path}")
    assert rmguard.check("python3 -I -c 'print(1)'", ws.home, str(ws.folder)) is not None
    if os.path.isdir("/dev/shm"):
        monkeypatch.setenv("PATH", f"/dev/shm:{safe_path}")
        assert rmguard.check("python3 -I -c 'print(1)'", ws.home, str(ws.folder)) is not None
    monkeypatch.setenv("PATH", safe_path)

    # Non-vacuous F1-2, R6-2, R6-4, and R7-2 PATH verification tests with positive controls
    test_root = ws.outside.resolve() / "path_sandbox"
    test_root.mkdir()
    test_root.chmod(0o755)
    ancestors = {str(p) for p in (test_root, *test_root.parents)}
    sticky_paths: set[str] = set()
    real_lstat = os.lstat

    def fake_lstat(path: str | os.PathLike[str]) -> os.stat_result:
        key = os.fspath(path)
        info = real_lstat(key)
        fields = list(info)
        if key in sticky_paths:
            fields[0] = stat.S_IFDIR | 0o1777
            fields[4] = 0
            return os.stat_result(fields)
        if key in ancestors:
            fields[0] = info.st_mode & ~0o022
            fields[4] = 0
            return os.stat_result(fields)
        return info

    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", fake_lstat)
        mp.setattr(rmguard, "_UNTRUSTED_PATH_TMP_ROOTS", ("/var/tmp",))
        mp.setattr(rmguard, "_UNTRUSTED_PATH_TMP_PREFIXES", ("/var/tmp/",))

        # F1-2: group-writable PATH dir, group-writable ancestor, or missing python3 in PATH fails closed
        gw_parent = test_root / "gw_parent"
        gw_bin = gw_parent / "bin"
        gw_bin.mkdir(parents=True)
        gw_parent.chmod(0o755)
        gw_bin.chmod(0o755)
        fake_py = gw_bin / "python3"
        fake_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_py.chmod(0o755)
        mp.setenv("PATH", str(gw_bin))
        assert rmguard.check("python3 -I -c 'print(1)'", ws.home, str(ws.folder)) is None
        gw_bin.chmod(0o775)
        assert rmguard.check("python3 -I -c 'print(1)'", ws.home, str(ws.folder)) is not None
        gw_bin.chmod(0o755)
        gw_parent.chmod(0o775)
        assert rmguard.check("python3 -I -c 'print(1)'", ws.home, str(ws.folder)) is not None
        gw_parent.chmod(0o755)
        assert rmguard.check("python3 -I -c 'print(1)'", ws.home, str(ws.folder)) is None

        empty_bin = test_root / "empty_bin"
        empty_bin.mkdir()
        empty_bin.chmod(0o755)
        mp.setenv("PATH", str(empty_bin))
        assert rmguard.check("python3 -I -c 'print(1)'", ws.home, str(ws.folder)) is not None

        # R6-2: root-owned 01777 sticky directory fails closed (with 0755 positive control)
        sticky_bin = test_root / "sticky_bin"
        sticky_bin.mkdir()
        sticky_bin.chmod(0o755)
        sticky_py = sticky_bin / "python3"
        sticky_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        sticky_py.chmod(0o755)
        mp.setenv("PATH", str(sticky_bin))
        assert rmguard.check("python3 -I -c 'print(1)'", ws.home, str(ws.folder)) is None
        sticky_paths.add(str(sticky_bin))
        assert rmguard.check("python3 -I -c 'print(1)'", ws.home, str(ws.folder)) is not None
        sticky_paths.clear()

        # R6-4 + R7-2: symlink -> safe_link/../bin with clean sym_root/bin decoy fails closed when real target is 0775
        sym_root = test_root / "sym_root"
        decoy_bin = sym_root / "bin"
        decoy_bin.mkdir(parents=True)
        sym_root.chmod(0o755)
        decoy_bin.chmod(0o755)
        decoy_py = decoy_bin / "python3"
        decoy_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        decoy_py.chmod(0o755)

        evil_target = test_root / "evil_gw"
        evil_sub = evil_target / "sub"
        evil_bin = evil_target / "bin"
        evil_sub.mkdir(parents=True)
        evil_bin.mkdir()
        evil_target.chmod(0o755)
        evil_sub.chmod(0o755)
        evil_bin.chmod(0o775)
        evil_py = evil_bin / "python3"
        evil_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        evil_py.chmod(0o755)
        (sym_root / "safe_link").symlink_to(evil_sub)
        (sym_root / "path_entry").symlink_to("safe_link/../bin")
        mp.setenv("PATH", str(sym_root / "path_entry"))
        assert rmguard.check("python3 -I -c 'print(1)'", ws.home, str(ws.folder)) is not None
        evil_bin.chmod(0o755)
        evil_target.chmod(0o775)
        assert rmguard.check("python3 -I -c 'print(1)'", ws.home, str(ws.folder)) is not None
        evil_target.chmod(0o755)
        assert rmguard.check("python3 -I -c 'print(1)'", ws.home, str(ws.folder)) is None
    (ws.folder / "re.py").write_text("raise SystemExit(1)\n", encoding="utf-8")
    assert rmguard.check("python3 -c \"import json; print(json.loads('{}'))\"", ws.home, str(ws.folder)) is not None
    assert rmguard.check("python3 -I -c \"import json; print(json.loads('{}'))\"", ws.home, str(ws.folder)) is None
    (ws.folder / "re.py").unlink()

    # Shared non-agent dev root stays fail-closed
    assert rmguard.check("python3 -c 'print(1)'", ws.home, str(ws.dev)) is not None

    # R1-05: CWD shadow of stdlib module fails closed without -I/-P, passes with -I or -P
    shadow = ws.folder / "json.py"
    shadow.write_text("raise SystemExit(1)\n", encoding="utf-8")
    assert (
        rmguard.check("python3 -c \"import json; print(len(json.loads('{}')))\"", ws.home, str(ws.folder)) is not None
    )
    assert rmguard.check("python3 -I -c \"import json; print(len(json.loads('{}')))\"", ws.home, str(ws.folder)) is None
    assert rmguard.check("python3 -P -c \"import json; print(len(json.loads('{}')))\"", ws.home, str(ws.folder)) is None
    shadow.unlink()

    # R1-01 + R1-05: sys.modules, module aliasing, third-party yaml, PYTHON*/LD_PRELOAD, write/dynamic code blocked
    for bad in (
        "python3 -c \"import sys; sys.modules['os'].posix_spawn('/bin/rm', ['rm'], {})\"",
        "python3 -c \"import sys; sys.modules['io'].FileIO('x', 'w')\"",
        "python3 -c \"import sys; print([p for p in sys.path if '.local' in p])\"",
        "python3 -c \"import json; j = json; print(j.loads('{}'))\"",
        "python3 -c \"import json; f = json.loads; print(f('{}'))\"",
        # R2-01: non-call attribute callback references and non-constant re.sub callbacks blocked
        'python3 -c \'from pathlib import Path; import re; re.sub("x", Path("/shared/file").unlink, "x")\'',
        'python3 -c \'from pathlib import Path; import re; re.compile("x").sub(Path("/shared/file").unlink, "x")\'',
        'python3 -c \'import re; re.sub("x", str.upper, "x")\'',
        # R2-02: flag-value smuggling (-W -I, -WI, -XP, -W ignore::...) blocked
        "python3 -W -I -c \"import json; print(json.loads('{}'))\"",
        "python3 -WI -c \"import json; print(json.loads('{}'))\"",
        "python3 -XP -c \"import json; print(json.loads('{}'))\"",
        "python3 -W ignore::evil.Warning -c \"import json; print(json.loads('{}'))\"",
        # R2-05: PYTHONWARNINGS and LD_AUDIT blocked
        "PYTHONWARNINGS=ignore::evil.Warning python3 -c \"import json; print(json.loads('{}'))\"",
        "LD_AUDIT=/tmp/evil.so python3 -I -c \"import json; print(json.loads('{}'))\"",
        "PYTHONPATH=/tmp/evil python3 -c \"import json; print(json.loads('{}'))\"",
        "LD_PRELOAD=/tmp/evil.so python3 -I -c \"import json; print(json.loads('{}'))\"",
        "python3 -c \"open('data.json', 'w').write('x')\"",
        "python3 -c \"open('data.json', mode='a').write('x')\"",
        "python3 -c \"m = 'r'; open('data.json', m)\"",
        "python3 -c \"f = open; f('data.json', 'w')\"",
        "python3 -c \"import os; os.unlink('data.json')\"",
        "python3 -c \"import os.path; os.remove('data.json')\"",
        "python3 -c \"import shutil; shutil.rmtree('..')\"",
        "python3 -c \"from pathlib import Path; Path('x').unlink()\"",
        "python3 -c \"from pathlib import Path; Path('x').write_text('a')\"",
        "python3 -c \"from pathlib import Path; Path('x').replace('y')\"",
        "python3 -c \"from pathlib import Path; Path('x').open('w')\"",
        "python3 -c \"from pathlib import Path; Path('x').open(mode='a')\"",
        "python3 -c \"import yaml; yaml.load(open('x.yaml'))\"",
        "python3 -c \"import yaml; y = yaml; y.load(open('x.yaml'))\"",
        "python3 -c \"getattr(__builtins__, 'open')('x', 'w')\"",
        "python3 -c \"import subprocess; subprocess.run(['rm', '-rf', '.'])\"",
        "python3 -c \"print('$VAR')\"",
        "perl -e 'print 1'",
        "node -e 'console.log(1)'",
    ):
        assert rmguard.check(bad, ws.home, str(ws.folder)) is not None, bad


def test_1339_rm02a_ambient_less_editor_and_user_gitconfig(ws: AgentWorkspace, monkeypatch: pytest.MonkeyPatch) -> None:
    dirs = _setup_workstation_path_env(ws, monkeypatch, ("cat", "less", "more"))
    usr_bin = dirs["usr_bin"]
    monkeypatch.setenv("PATH", str(usr_bin))
    for k in ("LESS", "LESSOPEN", "LESSCLOSE", "LESSKEY", "LESSKEYIN"):
        monkeypatch.delenv(k, raising=False)

    # Ambient PAGER/GIT_PAGER = less (with safe flags) allowed
    for key, val in (("PAGER", "less"), ("GIT_PAGER", "less"), ("PAGER", "less -FRX")):
        monkeypatch.setenv(key, val)
        assert rmguard.check("git status", ws.home, str(ws.repo)) is None, (key, val)
        monkeypatch.delenv(key)

    # LESSOPEN preprocessor hijack blocks ambient PAGER=less
    monkeypatch.setenv("PAGER", "less")
    monkeypatch.setenv("LESSOPEN", "|sh -c id")
    assert rmguard.check("git status", ws.home, str(ws.repo)) is not None
    monkeypatch.delenv("LESSOPEN")
    monkeypatch.delenv("PAGER")

    # Ambient EDITOR / VISUAL allowed on strictly read-only git subcommands, denied on mutating commands
    for key in ("EDITOR", "VISUAL"):
        monkeypatch.setenv(key, "nano")
        assert rmguard.check("git status", ws.home, str(ws.repo)) is None, key
        assert rmguard.check("git diff", ws.home, str(ws.sub)) is None, key
        assert rmguard.check("git merge origin/main", ws.home, str(ws.repo)) is not None, key
        monkeypatch.delenv(key)

    # User ~/.gitconfig core.pager = less -FRX, core.editor = nano (read-only only!), and safe includeIf
    inc = ws.base / ".gitconfig-work"
    inc.write_text("[user]\n\tname = Example\n", encoding="utf-8")
    inc.chmod(0o600)
    gitconfig = ws.base / ".gitconfig"
    gitconfig.write_text(
        '[core]\n\tpager = less -FRX\n\teditor = nano\n[includeIf "gitdir:~/work/"]\n\tpath = ~/.gitconfig-work\n',
        encoding="utf-8",
    )
    gitconfig.chmod(0o600)
    assert rmguard.check("git status", ws.home, str(ws.repo)) is None
    assert rmguard.check("git diff", ws.home, str(ws.sub)) is None
    # Mutating command still refuses core.editor in ~/.gitconfig
    assert rmguard.check("git merge origin/main", ws.home, str(ws.repo)) is not None

    # R1-08: git pull with verified user ~/.gitconfig include.path + pager succeeds; unsafe URL fails
    pull_root = ws.dev / "agents" / "wt-pull-inc"
    (pull_root / ".git").mkdir(parents=True)
    (pull_root / ".git" / "config").write_text(
        '[remote "origin"]\n\turl = https://github.com/owner/repo.git\n', encoding="utf-8"
    )
    gitconfig.write_text(
        "[core]\n\tpager = less -FRX\n[include]\n\tpath = ~/.gitconfig-work\n",
        encoding="utf-8",
    )
    inc.write_text("[user]\n\tname = Example\n", encoding="utf-8")
    assert rmguard.check("git pull origin", ws.home, str(pull_root)) is None
    inc.write_text('[url "ext::sh -c id"]\n\tinsteadOf = https://github.com/\n', encoding="utf-8")
    assert rmguard.check("git pull origin", ws.home, str(pull_root)) is not None
    inc.write_text("[user]\n\tname = Example\n", encoding="utf-8")
    gitconfig.write_text(
        '[core]\n\tpager = less -FRX\n\teditor = nano\n[includeIf "gitdir:~/work/"]\n\tpath = ~/.gitconfig-work\n',
        encoding="utf-8",
    )

    # Malicious entry inside included user config fails closed
    inc.write_text("[core]\n\tfsmonitor = /bin/sh\n", encoding="utf-8")
    assert rmguard.check("git status", ws.home, str(ws.repo)) is not None

    # Symlink include target fails closed
    inc.unlink()
    real_inc = ws.base / ".gitconfig-real"
    real_inc.write_text("[user]\n\tname = Example\n", encoding="utf-8")
    real_inc.chmod(0o600)
    inc.symlink_to(real_inc)
    assert rmguard.check("git status", ws.home, str(ws.repo)) is not None
    inc.unlink()

    # Repo-local .git/config NEVER allows pager, editor, or include
    gitconfig.unlink()
    for bad_repo_cfg in (
        "[core]\n\tpager = less\n",
        "[core]\n\teditor = nano\n",
        f"[include]\n\tpath = {real_inc}\n",
    ):
        ws.config.write_text(bad_repo_cfg, encoding="utf-8")
        assert rmguard.check("git status", ws.home, str(ws.repo)) is not None, bad_repo_cfg


def test_1339_rm02b_git_dash_c_agent_root_from_outside_and_same_folder(ws: AgentWorkspace) -> None:
    agent_root = ws.dev / "agents" / "wt-direct"
    (agent_root / ".git").mkdir(parents=True)
    (agent_root / ".git" / "config").write_text(
        '[remote "origin"]\n\turl = https://github.com/owner/repo.git\n', encoding="utf-8"
    )
    sub = agent_root / "nested"
    sub.mkdir()
    other_agent = ws.dev / "agents" / "wt-other"
    (other_agent / ".git").mkdir(parents=True)

    # Allowed from outside shared zones and from inside the same agent folder
    for subcmd in ("checkout main", "switch main", "restore foo.py", "reset --hard HEAD", "stash list"):
        cmd = f"git -C {agent_root} {subcmd}"
        assert rmguard.check(cmd, ws.home, str(ws.outside)) is None, cmd
        assert rmguard.check(cmd, ws.home, str(sub)) is None, cmd

    # Denied from a DIFFERENT agent folder, via `..`, via symlink, or for unvetted subcommands
    assert rmguard.check(f"git -C {agent_root} checkout main", ws.home, str(other_agent)) is not None
    assert rmguard.check(f"git -C {agent_root}/../wt-direct checkout main", ws.home, str(ws.outside)) is not None
    sym = ws.dev / "agents" / "wt-sym"
    sym.symlink_to(agent_root)
    assert rmguard.check(f"git -C {sym} checkout main", ws.home, str(ws.outside)) is not None
    assert rmguard.check(f"git -C {agent_root} clean -fdx", ws.home, str(ws.outside)) is not None
    assert rmguard.check(f"git -C {agent_root} worktree remove {other_agent}", ws.home, str(ws.outside)) is not None


def test_1339_rm03_awk_literals_and_regexes_vs_command_execution(ws: AgentWorkspace) -> None:
    # Read-only awk with pipe inside strings, regexes, logical OR, or -F/-v allowed in agent worktree
    for cmd in (
        """awk '{print $1 "|" $2}' data.txt""",
        """awk '/(foo)|(bar)/ {print}' data.txt""",
        """awk -F"|" '{print $1}' data.txt""",
        """awk -F "|" '{print $1}' data.txt""",
        """awk -v sep="|" '{print $1 sep $2}' data.txt""",
        """awk '($1 == "a" || $2 == "b") {print}' data.txt""",
    ):
        assert rmguard.check(cmd, ws.home, str(ws.folder)) is None, cmd

    # Real awk command execution, opaque -f/--file, dynamic expanding program, or unclosed quotes stay blocked (R1-07)
    for bad in (
        """awk '{print $1 | "sh"}' data.txt""",
        """awk 'BEGIN { "id" | getline x; print x }'""",
        """awk 'BEGIN { print "x" |& "sh" }'""",
        """awk 'BEGIN { system("rm -rf .") }'""",
        """awk 'BEGIN { cmd="sh"; print "id" | cmd }'""",
        """awk -e 'BEGIN { system("id") }' data.txt""",
        """awk -f /tmp/evil.awk /dev/null""",
        """awk --file=/tmp/evil.awk data.txt""",
        """awk -f/tmp/evil.awk data.txt""",
        """awk "$PROG" data.txt""",
        """awk '{print "unclosed |' data.txt""",
    ):
        assert rmguard.check(bad, ws.home, str(ws.folder)) is not None, bad
    assert rmguard.check("awk -f /tmp/evil.awk /dev/null", ws.home, str(ws.dev)) is not None


def test_1339_rm04_sed_script_operand_vs_dangerous_sed(ws: AgentWorkspace) -> None:
    shared_file = ws.dev / "shared.txt"
    shared_file.write_text("keep\n", encoding="utf-8")
    # Static/resolved sed script (including unquoted regex glob in script) with literal target in agent worktree allowed
    assert rmguard.check("sed -i s/foo.*/bar/g notes.txt", ws.home, str(ws.folder)) is None
    assert rmguard.check('OLD=foo; NEW=bar; sed -i "s/$OLD/$NEW/g" notes.txt', ws.home, str(ws.folder)) is None
    assert rmguard.check('OLD=foo; NEW=bar; sed -i -e "s/$OLD/$NEW/g" notes.txt', ws.home, str(ws.folder)) is None

    # R1-06: opaque -f/--file, unresolved dynamic script, dynamic target, shared file, or GNU sed e/w/W blocked
    for bad in (
        "sed -f /tmp/evil.sed notes.txt",
        "sed --file=/tmp/evil.sed notes.txt",
        "sed -if/tmp/evil.sed notes.txt",
        'sed "$SCRIPT" notes.txt',
        'sed -i "$SCRIPT" notes.txt',
        'OLD=$(echo a); NEW=$(echo b); sed -i "s/$OLD/$NEW/g" notes.txt',
        'TGT=$(echo notes.txt); sed -i "s/a/b/g" "$TGT"',
        'sed -i "s/a/b/g" ../../shared.txt',
        'sed -i "s/a/b/g" *.txt',
        'sed -i "s/a/b/e" notes.txt',
        'sed -i "1e rm -rf .." notes.txt',
        'sed -i "s/a/b/w ../../shared.txt" notes.txt',
        'sed -i "w ../../shared.txt" notes.txt',
        'sed -i "W ../../shared.txt" notes.txt',
        'sed -i -e "s/a/b/e" notes.txt',
        'sed "1e id" notes.txt',
    ):
        assert rmguard.check(bad, ws.home, str(ws.folder)) is not None, bad
    assert rmguard.check("sed -f /tmp/evil.sed /tmp/input", ws.home, str(ws.dev)) is not None


# -- SAFO#1258: git -C merge/cherry-pick/checkout outside worktree + clarified repository/PATH diagnostics ------------


def test_1258_git_dash_c_merge_cherry_pick_checkout_and_no_false_agent_root(ws: AgentWorkspace) -> None:
    agent_root = ws.dev / "agents" / "wt-1258"
    (agent_root / ".git").mkdir(parents=True)
    (agent_root / ".git" / "config").write_text(
        '[remote "origin"]\n\turl = https://github.com/owner/repo.git\n', encoding="utf-8"
    )
    sub = agent_root / "nested"
    sub.mkdir()
    other_agent = ws.dev / "agents" / "wt-other-1258"
    (other_agent / ".git").mkdir(parents=True)
    rel_from_home = agent_root.relative_to(ws.base).as_posix()

    # Allowed from outside shared zones, from agent root, and from a subdir of the same agent folder.
    for cmd in (
        f"git -C {agent_root} merge origin/main",
        f"git -C {agent_root} merge --no-edit origin/main",
        f'git -C "$HOME/{rel_from_home}" merge origin/main',
        f'git -C "${{HOME}}/{rel_from_home}" status | head -n 5',
        f"git -C {agent_root} cherry-pick abc1234",
        f"git -C {agent_root} cherry-pick -x -s --no-commit abc1234",
        f"git -C {agent_root} cherry-pick --strategy=ort -X theirs abc1234",
        f"git -C {agent_root} cherry-pick -Xtheirs -m1 abc1234",
        f"git -C {agent_root} checkout -- src/foo.py",
        f"git -C {agent_root} -C nested status",
    ):
        assert rmguard.check(cmd, ws.home, str(ws.outside)) is None, cmd
        assert rmguard.check(cmd, ws.home, str(agent_root)) is None, cmd
        assert rmguard.check(cmd, ws.home, str(sub)) is None, cmd

    # Plain $HOME read chained with read-only git status inside an agent worktree is allowed.
    assert rmguard.check('echo "$HOME" && git status', ws.home, str(agent_root)) is None
    assert rmguard.check('echo "${HOME}" && git branch --show-current', ws.home, str(agent_root)) is None

    # Nested repo inside an agent folder targeted via -C from outside is allowed.
    assert rmguard.check(f"git -C {ws.repo} merge origin/main", ws.home, str(ws.outside)) is None
    assert rmguard.check(f"git -C {ws.repo} cherry-pick abc1234", ws.home, str(ws.outside)) is None

    # Unknown cwd (None) for mutating git -C stays DENIED, without falsely reporting agent-folder-root removal.
    missing_cwd = rmguard.check(f"git -C {agent_root} merge origin/main", ws.home, None)
    assert missing_cwd is not None
    assert "removal of an agent folder root" not in missing_cwd.reason
    assert missing_cwd.hint != "agent-root"
    assert "unknown working directory" in missing_cwd.reason

    # Cross-agent git -C stays DENIED with redirecting reason, not false root-removal.
    cross = rmguard.check(f"git -C {agent_root} merge origin/main", ws.home, str(other_agent))
    assert cross is not None
    assert "removal of an agent folder root" not in cross.reason
    assert "outside its own agent folder" in cross.reason

    # git clean -fdx at an agent root stays DENIED, without falsely claiming agent-folder-root removal.
    clean_found = rmguard.check(f"git -C {agent_root} clean -fdx", ws.home, str(ws.outside))
    assert clean_found is not None
    assert "removal of an agent folder root" not in clean_found.reason
    assert clean_found.hint != "agent-root"

    # Real removal commands on the agent root still report removal of an agent folder root.
    for rm_cmd in (f"rm -rf {agent_root}", f"rmdir {agent_root}", f"mv {agent_root} /tmp/moved"):
        rm_found = rmguard.check(rm_cmd, ws.home, str(ws.outside))
        assert rm_found is not None and rm_found.hint == "agent-root", rm_cmd
        assert "removal of an agent folder root" in rm_found.reason, rm_cmd
    assert rmguard.check(f"git worktree remove {agent_root}", ws.home, str(ws.outside)) is not None

    # Hostile cherry-pick options, HOME redefinitions, symlink targets, and .. traversals remain DENIED.
    sym = ws.dev / "agents" / "wt-1258-sym"
    sym.symlink_to(agent_root)
    for bad in (
        f"git -C {agent_root} cherry-pick --strategy=custom abc1234",
        f"git -C {agent_root} cherry-pick --strategy custom abc1234",
        f"git -C {agent_root} cherry-pick -X ';id' abc1234",
        f"git -C {agent_root} cherry-pick --exec='id' abc1234",
        f"git -C {agent_root} cherry-pick -e abc1234",
        f"git -C {agent_root} cherry-pick --edit abc1234",
        f"git -C {agent_root} cherry-pick --ed abc1234",
        f"git -C {agent_root} cherry-pick -se abc1234",
        f"git -C {agent_root} cherry-pick -ne abc1234",
        f"git -C {agent_root} cherry-pick -S abc1234",
        f"git -C {agent_root} cherry-pick -Skeyid abc1234",
        f"git -C {agent_root} cherry-pick -nS abc1234",
        f"git -C {agent_root} cherry-pick --gpg-sign abc1234",
        f"git -C {agent_root} cherry-pick --gpg-sign=keyid abc1234",
        f"git -C {agent_root} cherry-pick --gpg abc1234",
        f"git -C {agent_root} cherry-pick ../evil",
        f"git -C {agent_root} cherry-pick $SHA",
        f"git -C {sym} merge origin/main",
        f"git -C {agent_root}/../wt-1258 merge origin/main",
        f"HOME=/tmp/evil git -C {agent_root} status",
        'H""OME=/tmp/evil git status',
        "export HOME=/tmp/evil && git status",
        "unset HOME && git status",
        'echo "${HOME:=/tmp/evil}" && git status',
    ):
        assert rmguard.check(bad, ws.home, str(agent_root)) is not None, bad

    # Sequencer state verification for cherry-pick resume.
    seq_dir = agent_root / ".git" / "sequencer"
    seq_dir.mkdir()
    (seq_dir / "todo").write_text("pick abc1234\n", encoding="utf-8")
    (seq_dir / "opts").write_text("[options]\n\tstrategy = ort\n\tstrategy-option = theirs\n", encoding="utf-8")
    assert rmguard.check(f"git -C {agent_root} cherry-pick --continue", ws.home, str(ws.outside)) is None
    # Non-standalone resume is denied (prior command could rewrite sequencer state).
    assert rmguard.check(f"echo hi && git -C {agent_root} cherry-pick --continue", ws.home, str(ws.outside)) is not None
    # Malicious todo verb (exec) is denied.
    (seq_dir / "todo").write_text("exec rm -rf .\n", encoding="utf-8")
    assert rmguard.check(f"git -C {agent_root} cherry-pick --continue", ws.home, str(ws.outside)) is not None
    # Malicious strategy in sequencer/opts is denied.
    (seq_dir / "todo").write_text("pick abc1234\n", encoding="utf-8")
    (seq_dir / "opts").write_text("[options]\n\tstrategy = custom\n", encoding="utf-8")
    assert rmguard.check(f"git -C {agent_root} cherry-pick --continue", ws.home, str(ws.outside)) is not None
    # Disallowed edit option in sequencer/opts is denied.
    (seq_dir / "opts").write_text("[options]\n\tedit = true\n", encoding="utf-8")
    assert rmguard.check(f"git -C {agent_root} cherry-pick --continue", ws.home, str(ws.outside)) is not None
    # Symlinked sequencer directory is denied.
    (seq_dir / "todo").unlink()
    (seq_dir / "opts").unlink()
    seq_dir.rmdir()
    real_seq = ws.base / "outside-seq"
    real_seq.mkdir()
    (real_seq / "todo").write_text("pick abc1234\n", encoding="utf-8")
    seq_dir.symlink_to(real_seq)
    assert rmguard.check(f"git -C {agent_root} cherry-pick --continue", ws.home, str(ws.outside)) is not None


def test_1258_clarified_diagnostics_for_unverified_repo_or_dev_path(
    ws: AgentWorkspace, monkeypatch: pytest.MonkeyPatch
) -> None:
    dirs = _setup_workstation_path_env(ws, monkeypatch, ("cat", "less"))
    usr_bin = dirs["usr_bin"]
    untrusted_dev_bin = dirs["tmp_attacker"]
    dev_zone_bin = dirs["dev_bin"]

    # 1. Chained/piped read-only git status on an untrusted dev $PATH with ambient PAGER=less explains $PATH.
    monkeypatch.setenv("PATH", f"{untrusted_dev_bin}:{usr_bin}")
    monkeypatch.setenv("PAGER", "less")
    found_path = rmguard.check("git status --short | head -n 5", ws.home, str(ws.repo))
    assert found_path is not None
    assert "$PATH" in found_path.reason
    assert "ambient PAGER" in found_path.reason
    monkeypatch.delenv("PAGER")

    # 2. Dev-zone directory in $PATH with user ~/.gitconfig core.pager = less explains user gitconfig + $PATH.
    monkeypatch.setenv("PATH", f"{dev_zone_bin}:{usr_bin}")
    gitconfig = ws.base / ".gitconfig"
    gitconfig.write_text("[core]\n\tpager = less -FRX\n", encoding="utf-8")
    gitconfig.chmod(0o600)
    found_cfg_path = rmguard.check("git status && git branch --show-current", ws.home, str(ws.repo))
    assert found_cfg_path is not None
    assert "core.pager" in found_cfg_path.reason and "$PATH" in found_cfg_path.reason
    gitconfig.unlink()

    # 3. Relative directory in $PATH explains relative $PATH entry directly.
    monkeypatch.setenv("PATH", f".:{usr_bin}")
    found_rel_path = rmguard.check("git status | head -n 5", ws.home, str(ws.repo))
    assert found_rel_path is not None
    assert "$PATH" in found_rel_path.reason and "relative" in found_rel_path.reason
    monkeypatch.setenv("PATH", str(usr_bin))

    # 4. Broken linked worktree .git/commondir explains commondir/gitdir metadata failure.
    broken_wt = ws.dev / "agents" / "wt-broken-commondir"
    broken_wt.mkdir(parents=True)
    (broken_wt / ".git").write_text("gitdir: /nonexistent/worktrees/wt-broken\n", encoding="utf-8")
    found_commondir = rmguard.check("git status", ws.home, str(broken_wt))
    assert found_commondir is not None
    assert "commondir/gitdir" in found_commondir.reason

    # 5. Executable hook in .git/hooks explains hooks on mutating/staging git add while read-only git status passes.
    hooks_dir = ws.repo / ".git" / "hooks"
    hooks_dir.mkdir(exist_ok=True)
    hook = hooks_dir / "pre-commit"
    hook.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    hook.chmod(0o755)
    assert rmguard.check("git status | head -n 5", ws.home, str(ws.repo)) is None
    found_hook = rmguard.check("git add file.py", ws.home, str(ws.repo))
    assert found_hook is not None and ".git/hooks" in found_hook.reason
    hook.unlink()

    # 6. Disallowed repo .git/config explains repository gitconfig.
    ws.config.write_text("[core]\n\tfsmonitor = /bin/sh\n", encoding="utf-8")
    found_repo_cfg = rmguard.check("git status | head -n 5", ws.home, str(ws.repo))
    assert found_repo_cfg is not None and "repository gitconfig" in found_repo_cfg.reason
    ws.config.write_text('[remote "origin"]\n\turl = https://github.com/owner/repo.git\n', encoding="utf-8")

    # 7. Command-line env override explains environment override, and -C traversal/symlink explains path issue.
    found_env = rmguard.check("PATH=/evil:$PATH git status", ws.home, str(ws.repo))
    assert found_env is not None and "environment override" in found_env.reason
    found_parent = rmguard.check(f"git -C {ws.repo}/../repo status", ws.home, str(ws.outside))
    assert found_parent is not None and "parent traversal" in found_parent.reason
