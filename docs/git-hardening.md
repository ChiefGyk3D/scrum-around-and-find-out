<!-- SPDX-License-Identifier: Apache-2.0 -->
# Running git on a checkout you do not trust (the safegit module)

Issue #1024. Every caller that runs git on a fork head, an agent worktree or a review export goes through
`src/safo/safegit.py`. The module docstring lists the protections; this page records the decisions that cost something.

## ssh: an empty config, the agent, your known_hosts

The child always runs the pinned ssh (resolved from `/usr/local/bin`, `/usr/bin`, `/bin` with the same ownership and
link checks as git) as:

    ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=no -o UserKnownHostsFile=<file>

- `-F /dev/null`: your `~/.ssh/config` is never read, and so are none of the files it `Include`s. A config can run a
  program (`Match exec`, `ProxyCommand`, `LocalCommand`), and an included file or a symbolic link can point into the
  checkout, so no check on the main file is enough. This is the secure default, not a preference.
- `SSH_AUTH_SOCK` stays in the child's environment, so a key held by your agent works.
- `UserKnownHostsFile` is `~/.ssh/known_hosts` only when it is a regular file you own, not writable by group or others,
  neither it nor its resolved path is in the checkout, and every directory above the resolved file and above the link
  (up to your home, or to the root when the file lives outside it) is owned by you or root and closed to group and
  others. A sticky bit does not excuse a writable directory: another user could still replace your file in it.
  Otherwise it is `/dev/null`, and ssh in batch mode then refuses an unknown host (it fails closed).
- The `sshCommand` setting (core section) from your git config, from the repository, or from `GIT_SSH_COMMAND` in the caller's environment is
  never used. The same goes for credential helpers and signing programs: nothing program-valued from your global config
  reaches the child. Only `user.name` and `user.email` are read from it (with includes off).

What you lose: ssh `Host` aliases, `ProxyJump`, `ProxyCommand` and per-host `IdentityFile` lines from your ssh config no
longer apply to ship's push or fetch. Remotes must be plain host URLs (`git@host:owner/name`) with the agent holding
the key. A key that is not in the agent, or a host that is not in a safe `known_hosts`, fails with a visible ssh error.
HTTPS remotes also have no credential helper in the child; give the caller an explicit, absolute helper if you need one.

## git and ssh themselves

`git_path` and `ssh_path` use one helper (`_trusted_binary`). The binary is looked up in `/usr/local/bin`, `/usr/bin` and
`/bin`, and it is accepted only when the real path (links resolved) sits directly in the real form of one of those
directories, is a regular executable owned by root and closed to group and others, and every link and parent directory
on the way is owned by root and closed to group and others. A link in a trusted directory that points anywhere else,
a checkout included, is refused. (`/usr/local/bin` is often group-writable, which also refuses it; git then comes from
`/usr/bin`.)

## Remote urls: one url, and a push goes where the url says

`gitconfig.check_config_keys` refuses, with the remote's name in the message:

- a remote with more than one `url`, or more than one `pushurl`;
- a `pushurl` with no `url`;
- a `pushurl` that is not the same string as the `url`. Only ONE trailing slash, then one trailing `.git`, and the case
  of the host may differ (`.../o/r///` is not `.../o/r`). Nothing else is normalized: `git@host:o/r` is not equated with `ssh://git@host/o/r` (git sends `o/r`,
  relative to the home, for one and `/o/r` for the other), the user part is part of the identity (another account on
  the same host is another target), and a trailing-dot host, another port or an ipv6 form is a different url.

`url.<base>.insteadOf` and `pushInsteadOf` are not on the inert list at all, so any repository that sets them is refused
as an unknown key before this check.

## A push or fetch goes only to the repository you asked for

A repository's own config can name any host as `origin`. So `prepare` in the safegit module (and `recheck`, the last step before the
exec) refuses `push`, `fetch`, `pull`, `ls-remote`, `remote`, `submodule`, `maintenance`, `fetch-pack` and `send-pack`
unless the caller names the repository (`expect_repo`, `owner/name`) and EVERY `url` and `pushurl` of EVERY remote is
exactly that repository on the GitHub host (`github.com`, or the `GH_HOST` the caller has): https, `ssh://` or scp-like
ssh, no port, host compared case-insensitively, owner and name compared exactly, one optional `.git`. The repository
operand of the command must be a configured remote, never a url. A local path, another host, another owner, another
repository or an unknown repository is refused with the remote's name, before any network call.

Submodules have remotes of their own (`.gitmodules`, `submodule.<n>.url`, the remotes inside each submodule's git
directory), and a fetch, pull or push that recurses would reach them. Chasing those urls is a losing game, so the
recursion is removed by construction: the child always carries `recurseSubmodules` set to false in the fetch section, `recurse` set to false in the
submodule section and `recurseSubmodules` set to no in the push section (and the file protocol set to never allowed on a
checked network command); `git submodule` is refused
with the reason "submodule operations are not allowed through safegit"; so is any `--recurse-submodules` or
`--recurse-submodules=...` argument on fetch, pull or push, and so is a caller `-c` that turns recursion back on.
only the exact `--no-recurse-submodules` is accepted, because git takes any unambiguous abbreviation of a long option and so the whole `--rec...` and `--no-rec...` families are refused. These refusals apply wherever the network check is active, which is everywhere except
the named remerge opt-out below; the forced overrides apply to every call.

Call sites that reach another machine through git:

- `ship.open_pr` pushes the branch through `Gh.git_call("push", ..., repo=repo)`. This is the only push in the code.
  `Gh.git_call` always passes the selected repository and `GH_HOST`, so a caller that forgets `repo` is refused.
- `remerge._transaction` runs `git fetch origin`. `safo-remerge` has no repository to name unless it is given
  `--repo owner/name`, so by default its remote is **not checked** (`allow_unchecked_remote`, the one named opt-out,
  set only there). A worktree whose `origin` was changed by untrusted code can therefore be fetched from and merged
  until `--repo` is passed; use it. This is stated as a residual, not as fixed.
- `heavy` and `action_trust` start no network command; if one is added, the default refuses it.
- Other modules that run git for their own purposes (the runner check's anonymous `ls-remote` of a fixed URL) do not
  use `safegit` and are not covered here.

## Residual risks, stated plainly

- **Check and use are separate reads.** `prepare` validates the repository's config and `run` (and `Gh.git_call` in
  ship) validates it again as the last step before the child is started, which makes the window small. It does not
  remove it: git reads the config itself a moment later. A process that can write the checkout's `.git/config` in that
  window, as the same user, could add a program-running key (a `filter.<name>.clean` named by a tracked
  `.gitattributes`, for example) that the check did not see. This matters only where something untrusted runs in the
  same worktree at the same time as safegit; a writer with that access can usually run code as you anyway, but this
  module does not stop it, and it is not claimed to. No git option was found that forces every filter driver inert at
  execution time for names that appear only in tracked attribute files.
- `pager.<cmd>` is neutralised but cannot be shown to fire (output is a pipe).
- Nothing here makes it safe to run the repository's own code afterwards.
