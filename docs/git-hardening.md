<!-- SPDX-License-Identifier: Apache-2.0 -->
# Running git on a checkout you do not trust (`safo.safegit`)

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
  and neither it nor its resolved path is in the checkout. Otherwise it is `/dev/null`, and ssh in batch mode then
  refuses an unknown host (it fails closed).
- `core.sshCommand` from your git config, from the repository, or from `GIT_SSH_COMMAND` in the caller's environment is
  never used. The same goes for credential helpers and signing programs: nothing program-valued from your global config
  reaches the child. Only `user.name` and `user.email` are read from it (with includes off).

What you lose: ssh `Host` aliases, `ProxyJump`, `ProxyCommand` and per-host `IdentityFile` lines from your ssh config no
longer apply to ship's push or fetch. Remotes must be plain host URLs (`git@host:owner/repo.git`) with the agent holding
the key. A key that is not in the agent, or a host that is not in a safe `known_hosts`, fails with a visible ssh error.
HTTPS remotes also have no credential helper in the child; give the caller an explicit, absolute helper if you need one.

## Remote urls: one url, and a push goes where the url says

`gitconfig.check_config_keys` refuses, with the remote's name in the message:

- a remote with more than one `url`, or more than one `pushurl`;
- a `pushurl` with no `url`;
- a `pushurl` that is not the same target as the `url`. Two spellings of one target compare equal
  (`git@host:o/r.git` and `ssh://git@host/o/r`); another host, port, path or transport does not.

`url.<base>.insteadOf` and `pushInsteadOf` are not on the inert list at all, so any repository that sets them is refused
as an unknown key before this check.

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
