# Private agent worktrees

From the main checkout root, run

```sh
safo worktree add --project example --branch topic/123 job-123
```

This creates the branch `topic/123` from `HEAD` and prints the new checkout path,
`~/.local/share/example-dev/agents/job-123`. Use `--repo PATH` to specify a
different main checkout. The source must be a user-owned checkout with its own
`.git` directory. A linked checkout cannot serve as the source.

Use 1 to 128 ASCII letters, digits, underscores or hyphens for each project and
agent name. Start both with a letter or digit. Branch names may contain slash-separated
components and internal periods. Parent traversal, flag-like names, symlinks in
the directory chain and existing destinations are refused.

## Why a 0775 parent can hold a 0700 worktree

The [hook](hooks.md) and worktree directory checks share the user-private group (UPG)
rule. An ancestor with mode `0775` is allowed when you own it and its group is your
same-name primary and effective group. No other account can have that primary
group or appear on its member list. SAFO refuses group write access if it
cannot verify membership. The new agent directory still has to be `0700`.

SAFO also checks the source checkout, its `.git/HEAD` file and any existing
`.git/worktrees` directory. If a guard later reports `git-context`, run
[`safo doctor` in the affected checkout](hooks.md#reading-a-denial) to check
Git configuration and worktree registration.

- **Confidentiality.** SAFO reserves the directory with mode `0700` before
  `git worktree add`, including under umasks `0000` and `0002`. The Git child uses umask `0077`
  to keep new checkout metadata private. The parent process keeps its own umask.
- **Integrity.** SAFO checks directory ownership, validates the repository root
  and verifies the same directory and mode after Git returns.
- **Availability.** Git has a 120-second checkout limit. If creation fails,
  inspect the destination and branch before retrying. SAFO never recursively
  removes a partial checkout or resets a branch.
- **Hardening level.** The local account and root are trusted. A process running
  under the same account can still change the checkout.
