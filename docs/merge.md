# safo merge

`safo merge` is the lead's head-pinned merge for development work (#762). One command merges one pull request, squash,
and only when every gate holds on the exact commit the caller pinned. A repository the owner has not marked as
development refuses at once. The command never uses `--admin` or `--auto`, and `--delete-branch` only when you pass it.

```
safo merge PR --repo OWNER/NAME --head SHA [--wait SECONDS] [--delete-branch] [--json]
```

`--head` is the full 40-character lower-case commit sha. A short or upper-case sha is a usage error (exit 2).

## The stage setting

The marker is a per-repo setting in `agents.yaml` (shared with the review run and the owner-ask lint of #767):

```yaml
repos:
  owner/dev-repo:
    stage: development        # the lead may merge with `safo merge`
    gate: CI green            # optional: the check run required on the head; default `CI green`
    gate_app_id: 15368        # optional: the GitHub App that must report the gate (15368 is GitHub Actions)
  owner/live-repo:
    stage: production         # explicit; same as not being listed
```

- `stage` is `development` or `production`, nothing else. The loader and `safo validate` reject any other value, any
  other key, a repo name that is not `owner/name`, and the same repo listed twice (names match without regard to case).
- A repository that is not listed is production. Production refuses with `REFUSED production` and exit 10, before the
  command reads a token or any network. The owner merges production work, and moves a repo to production by saying it
  is live.
- With no agents file at all, every repo is production.
- `gate` is matched exactly (case and all) against the check run name.
- `gate_app_id` pins the gate to the app that reports it. Any app that can write checks can post a run called
  `CI green`; with the pin, only a run reported by that app id counts. A same-named run from another app does not
  satisfy the gate (`gate-missing`), a run with no app information is treated the same way (fail closed), and a failing
  same-named run from any app still refuses (`gate-failed`). The value must be a positive whole number: text, zero,
  negative numbers, booleans and floats are rejected by the loader. When it is not set, the gate is matched by name and
  head only, and `safo merge` prints one warning line on stderr (not in the `--json` result) that the gate name is not
  app-pinned. Set it for every development repo.
- Where the policy is read from is fixed, because an agent that could choose the file could mark a production repo as
  development. `safo merge` reads only `~/.config/safo/agents.yaml` and the overlay `agents.local.yaml` beside it, with
  the home taken from the password database. It loads them with the trusted loader: each file must be a regular file
  owned by you, not writable by its group or by others, reached without a symbolic link, with no group- or
  other-writable directory above it. Any failure is an error (exit 2), never a default. A missing `agents.yaml` means
  production.
- `--agents`, `--agents-local`, `$SAFO_AGENTS` and `$SAFO_AGENTS_LOCAL` are refused, not ignored (`policy-override`,
  exit 24), even when empty, and so is a `$HOME` that is not the account's home directory. `$XDG_CONFIG_HOME` is not
  consulted. These refusals come before anything is read.

## The gates

Before any gate runs, an override (see above) or a production or unlisted repo refuses at once: that happens before the
command reads a token or touches the network. For a development repo the gates run in this order, and the first that
does not hold refuses with its own reason and exit code: pull request open, head equals the pin, base is the repo's
default branch, head is in the same repository, not a draft, no conflict, not behind, the named gate on the pinned head
(and from the pinned app, if set), GitHub's merge state is exactly `clean`, and no unresolved review thread. One line
is printed, or one JSON object with `--json` (`result`, `reason`, `repo`, `pr`, `head`, `stage`, `gate`, `gate_app_id`,
`merge_commit`, `detail`, `exit`).

| Exit | Reason | What it means |
| --- | --- | --- |
| 0 | merged | merged, and read back as merged with a merge commit sha |
| 10 | `production` | the repo is production or not listed: an owner merge is needed |
| 11 | `pr-closed` | not open (closed, or already merged) |
| 12 | `head-moved` | the head is not the pinned commit |
| 13 | `gate-missing` | no check run with the gate name on that commit |
| 15 | `gate-failed` | the gate ran and did not conclude `success` (every run of that name must) |
| 16 | `pending` | the gate is queued or running, or GitHub has not computed mergeability yet (`unknown` or no answer) |
| 17 | `threads` | at least one unresolved review thread (outdated ones count); all pages are read |
| 18 | `behind` | the branch is behind its base |
| 19 | `conflicting` | GitHub reports a conflict (`mergeable` false or state `dirty`) |
| 20 | `draft` | a draft is never merged (the draft flag or state `draft`) |
| 21 | `cannot-tell` | a read failed or came back in a shape this code does not know |
| 22 | `merge-failed` | `gh pr merge` refused and the PR is not merged |
| 23 | `readback` | the merge call was accepted, but the PR does not read back as merged with a merge commit |
| 24 | `policy-override` | an option, an environment variable or `$HOME` tried to choose where the stage policy is read from |
| 25 | `base-branch` | the PR does not target the repository's default branch |
| 26 | `fork-head` | the head branch is in another repository (a fork), or that repository no longer exists |
| 27 | `blocked` | GitHub reports the merge state `blocked` (a required review or rule is not met) |
| 28 | `unstable` | GitHub reports the merge state `unstable` (a check that is not the gate has failed) |
| 29 | `merge-state` | any other merge state than `clean` (for example `has_hooks`, or one this code does not know) |
| 30 | `deadline` | the reads did not finish within the hard deadline (`--wait` plus 60 seconds) |

Exit 2 is the command line's own: a usage or configuration error, no token, or `gh` missing. Anything unreadable
refuses; nothing is guessed.

All mutable gates are read again immediately before the merge call. This narrows the race window; repository branch protection requiring checks and conversation resolution closes it server-side. Without that protection, a residual window remains. The check-runs endpoint is scoped to the pinned commit, so a gate only on another commit is reported as `gate-missing`.

The merge call is `gh pr merge N -R REPO --squash --match-head-commit SHA`, so GitHub itself refuses if the head moves
between the check and the merge. Only the exact merge state `clean` passes: `blocked` and `unstable` have their own
refusals, `unknown` or no answer is `pending`, and everything else, including a missing value, is `merge-state` or
`cannot-tell`. The merge state is judged after the gate, because GitHub reports `blocked` while a required check is
still running. The result is then read back: state closed, merged, and a 40-character merge commit.

## What the policy file check does not do

The checks on `agents.yaml` and `agents.local.yaml` (a regular file, owned by you, not writable by group or others, no
symbolic link, safe directories above it, opened once and read as one stable snapshot: the descriptor's identity, size,
mode, owner and change times must be the same before and after the read, and the bytes read must match the size) detect
accidental races and writers that are not you. Nothing more. They cannot tell you from an agent that runs under your
own user id: both pass every owner and mode check, and either can edit the file. The protection against an agent
editing the policy is outside this command: the lead's guard files must deny writes to `~/.config/safo/agents.yaml`
and `~/.config/safo/agents.local.yaml` (the Edit and Write tools and shell redirects), and you review every change to
those two files. Until that denial is in place, `stage: development` is only as trustworthy as the account it is read
from.

## `--wait`

`--wait N` (0 to 3600 seconds, default 0) re-reads every 15 seconds while the answer is `pending` (the gate running, or
mergeability `unknown`) or the gate has not appeared yet. Nothing else is retried: a `blocked` or `unstable` state is
final at once. It stops after N seconds or after N/15 re-reads, whichever is first, and then refuses with the last
reason. Every other refusal (failed gate, moved head, thread, behind, conflict) is final at once. A read is one pull request request, one or more check-run pages, and
(only once everything else holds) the review-thread pages. There is a hard deadline of N plus 60 seconds for all the
reads of one command: every `gh` call gets a timeout of at most 60 seconds and at most the time left, no call starts
after the deadline, and a read that runs into it refuses with `deadline`. The merge call and its read-back are outside
that deadline and get a 60-second timeout each. There is no unbounded loop.

## Credential

Before reading a credential, merge resolves `gh` only in `/usr/local/bin`, `/usr/bin`, then `/bin`. The resolved executable must be root-owned and executable, and every directory from `/` to its parent must be root-owned; none may be writable by group or others, including sticky directories. Symlinks are checked at their real destination. Install a self-contained static native `gh` executable owned by root in a root-owned directory chain, for example `/usr/local/bin/gh`. Dynamic executables and scripts are refused on purpose because their interpreter or dependencies could be caller-writable and receive the credential. This control excludes the same-user caller and trusts root. Setuid and setgid executables are also refused. A user-installed copy in the home directory is refused on purpose because an agent running as that user could replace it and receive the credential. The child PATH is fixed to those directories, regardless of the caller’s PATH.

The credential is the one the rest of `safo` uses: `SAFO_TOKEN`, else the caller's `gh auth token`. It goes to `gh`
only through `GH_TOKEN` in the child's environment, never in an argument and never in a message. The child receives only `PATH`, the account database home, `LANG`, `LC_*`, `TMPDIR` when present, `GH_TOKEN`, and `GH_PROMPT_DISABLED=1` to disable interactive prompts.

## What stays with the owner

Production repositories, guard files and policy blocks. When the command refuses for a reason the lead cannot fix
(`production`, or a guard-file change), the owner merges by hand; the `production` refusal says an owner merge is
needed.

## Port note for SHIT

Port as configurable settings only: the stage per repo, the gate name, the squash method, the thread rule. The default
is production (refuse), so nothing changes until an operator opts a repo in.
