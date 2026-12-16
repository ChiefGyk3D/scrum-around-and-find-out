# safo-agy-run

`safo-agy-run` runs one headless Antigravity (`agy -p`) worker. It is client-neutral: a Claude, Codex or Antigravity
lead can use it to spread worker load over Antigravity's two quota pools. The Gemini models share `gemini-weekly`.
The third-party Sonnet models share `3p-weekly`.

```
safo-agy-run --class <cls> --prompt-file FILE [--worktree DIR] [--allow-dirty PATH ...] [--timeout SECONDS]
             [--parent-run-id HEX32] [--task-id SLUG] [--attempt N]
```

No flag chooses a model, a mode or a sandbox. `--model`, `--mode`, `--dangerously-skip-permissions` and any other
unknown option are refused and nothing runs.

## Classes

| class | model | provider | mode | role | root |
|---|---|---|---|---|---|
| `implementer-sonnet` | `claude-sonnet-5-5-medium` | anthropic | accept-edits | worker | worktree, clean tree |
| `review-sonnet` | `claude-sonnet-5-5-medium` | anthropic | plan | reviewer | worktree |
| `implementer-gemini` | `gemini-4-neon-high` | google | accept-edits | worker | worktree, clean tree |
| `review-gemini` | `gemini-4-neon-high` | google | plan | reviewer | worktree |
| `fast-gemini` | `gemini-4-hydrogen-medium` | google | accept-edits | worker | worktree, clean tree |
| `research` | `gemini-4-carbon-medium` | google | plan | worker | empty private folder, no `--worktree` |

The client is always `antigravity-cli`. `SAFO_PROVIDER` is the model vendor, never the client. Opus, Fable and the
cyber tier are never reachable.

## Checks (first refusal wins, exit 2, no agy call)

1. Prompt file: opened `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, regular, ours, not group or world writable, one link, 1
   byte to 512 KiB, valid UTF-8, below `~/.local/share/<name>-dev/`, `/tmp/claude-<uid>/` or
   `~/.gemini/antigravity-cli/brain/`. Secret shapes and entries of `~/.config/safo/agy-deny.txt` are refused. The deny
   list is opened `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and must be a regular, private, single-link file (at most 64
   KiB) of strict UTF-8 with no NUL bytes; blank lines and `#` comments (including indented ones) are ignored, and
   malformed UTF-8 or a FIFO/symlink is refused with exit 2. Because agy takes the prompt as the value of `-p`, a
   prompt over 120000 bytes is refused (kernel argument limit).
2. Brief: a valid `issue:` line and a `local-llm:` line (`safo local run`, `llm-local` or `n/a - <reason>`).
3. Worktree: the same linked-worktree and git hardening checks as `safo-codex-run`; clean tree for implementer and fast
   classes (except `--allow-dirty` paths); re-checked by device and inode before the start.
4. agy is found only through `~/.config/safo/agy-run.json`, `{"agy": "/abs/path/to/agy"}`, opened
   `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` as a regular, private, single-link file (at most 4 KiB). The config, the
   binary, its real path and every folder above must be ours or root's and not group or world writable. `PATH` is never
   searched.
5. Child environment from an allow-list: fixed `PATH` plus agy's folder, `HOME` from the account database, a fixed
   UTF-8 locale, a private `TMPDIR`, and `SAFO_ENVELOPE_VERSION=1`, `SAFO_ROLE`, `SAFO_PROVIDER`, `SAFO_MODEL`,
   `SAFO_RUN_ID`, plus validated `SAFO_PARENT_RUN_ID`, `SAFO_TASK_ID`, `SAFO_ATTEMPT`. No `GH_*`, `*_API_KEY` or tokens.
6. agy starts as `agy --model M --mode MODE --sandbox --output-format text --print-timeout Ns -p PROMPT`, no shell,
   own process group, stdin `/dev/null`. Default timeout 1800 s, maximum 3600 s. On a timeout (exit 124) or `SIGTERM`
   (exit 143), the whole process group is killed with `SIGKILL` and reaped, the closing `finished` ledger row is
   written (`agy_exit=null`), and scratch folders are cleaned up (with best-effort `chmod 0700` before removal). For
   `research`, post-run inspection of the empty working folder uses a bounded directory scan that stops at the
   first entry and never raises on `OSError` (recording `wrote_empty_cwd: true` or `empty_cwd_unreadable: true` on the
   `finished` row).
7. Ledger `~/.local/state/safo/agy-runs.jsonl` (0600, no group or world permissions, opened
   `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, regular private single-link file): acquires a bounded non-blocking
   `flock(LOCK_EX | LOCK_NB)` with a 5 s timeout, `fsync`s each row, and truncates back to the pre-write size on a
   short write or `OSError`. Writes a `started` row before agy and a `finished` row after, with run, class, model,
   client, provider, role, mode, exit, agy_exit, seconds, prompt_bytes and prompt_sha256. Never prompt or output text.
   If `Popen` fails to start agy (`OSError`), the empty result file is unlinked, a `finished` row with `exit=2` and
   `agy_exit=null` is written, and the wrapper exits 2. agy's standard output goes to
   `~/.local/state/safo/agy-runs/<run>.txt` (0600); summary line counting is bounded at 8 MiB (`lines=capped` above
   that to avoid scanning huge sparse files).

## Exit codes

0 done; 2 refused or could not start; 30 agy failed; 50 ran but the closing ledger row failed; 60 incomplete (empty
or did-not-start result); 124 timed out; 143 terminated by `SIGTERM`.

## Residual risk

agy's `--sandbox` is only as strong as agy. The worker is not read-confined: it can read what the account can. A
same-user process can race the worktree between the checks and the start; the re-check narrows that window.

## Portable edition (SHIT)

Per `AGENTS.md`, the hardened wrapper pattern (non-blocking private-file opens, flag-based `SIGTERM` group cleanup,
bounded `flock` and partial-write ledger rollback, bounded empty-cwd and line-count scans, and client-neutral SAFO
envelope) belongs in the portable edition (`Strategic-Herding-of-IT-Tasks`) once the class/model table, quota pool
names and config paths are made configurable. The fixed Antigravity class table, `gemini-weekly` / `3p-weekly` pool
split and `~/.config/safo/agy-run.json` paths here are SAFO-specific.
