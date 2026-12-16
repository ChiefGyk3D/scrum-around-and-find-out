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

1. Prompt file: opened without following a link, regular, ours, not group or world writable, one link, 1 byte to 512
   KiB, valid UTF-8, below `~/.local/share/<name>-dev/`, `/tmp/claude-<uid>/` or `~/.gemini/antigravity-cli/brain/`.
   Secret shapes and entries of `~/.config/safo/agy-deny.txt` are refused. Because agy takes the prompt as the value of
   `-p`, a prompt over 120000 bytes is refused (kernel argument limit).
2. Brief: a valid `issue:` line and a `local-llm:` line (`safo local run`, `llm-local` or `n/a - <reason>`).
3. Worktree: the same linked-worktree and git hardening checks as `safo-codex-run`; clean tree for implementer and fast
   classes (except `--allow-dirty` paths); re-checked by device and inode before the start.
4. agy is found only through `~/.config/safo/agy-run.json`, `{"agy": "/abs/path/to/agy"}`. The config, the binary,
   its real path and every folder above must be ours or root's and not group or world writable. `PATH` is never searched.
5. Child environment from an allow-list: fixed `PATH` plus agy's folder, `HOME` from the account database, `C.UTF-8`
   locale, a private `TMPDIR`, and `SAFO_ENVELOPE_VERSION=1`, `SAFO_ROLE`, `SAFO_PROVIDER`, `SAFO_MODEL`,
   `SAFO_RUN_ID`, plus validated `SAFO_PARENT_RUN_ID`, `SAFO_TASK_ID`, `SAFO_ATTEMPT`. No `GH_*`, `*_API_KEY` or tokens.
6. agy starts as `agy --model M --mode MODE --sandbox --output-format text --print-timeout Ns -p PROMPT`, no shell,
   own process group, stdin `/dev/null`. Default timeout 1800 s, maximum 3600 s; a timeout kills the whole group
   (exit 124).
7. Ledger `~/.local/state/safo/agy-runs.jsonl` (0600, locked): a `started` row before agy and a `finished` row after,
   with run, class, model, client, provider, role, mode, exit, agy_exit, seconds, prompt_bytes and prompt_sha256. Never
   prompt or output text. agy's standard output goes to `~/.local/state/safo/agy-runs/<run>.txt` (0600).

## Exit codes

0 done; 2 refused or could not start; 30 agy failed; 50 ran but the closing ledger row failed; 60 incomplete (empty
or did-not-start result); 124 timed out.

## Residual risk

agy's `--sandbox` is only as strong as agy. The worker is not read-confined: it can read what the account can. A
same-user process can race the worktree between the checks and the start; the re-check narrows that window.
