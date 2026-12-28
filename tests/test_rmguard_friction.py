# SPDX-License-Identifier: Apache-2.0
"""Revert-proof tests for #1285 rmguard friction reductions (ambient git env, nested repo root, read-only hook skip)."""

from __future__ import annotations

import os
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
        ("GIT_PAGER", "less"),
        ("GIT_PAGER", "/bin/cat"),
        ("GIT_PAGER", "cat "),
        ("GIT_PAGER", " cat"),
        ("PAGER", "less"),
        ("PAGER", "sh -c id"),
        ("PAGER", "/bin/cat"),
        ("GIT_EDITOR", ""),
        ("GIT_EDITOR", "true"),
        ("GIT_EDITOR", "vim"),
        ("GIT_EDITOR", "/bin/false"),
        ("GIT_EDITOR", "false "),
        ("EDITOR", "false"),
        ("VISUAL", "false"),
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
