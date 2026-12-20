# safo-claude-run

`safo-claude-run` is a standalone, client-neutral runner for headless Claude Code (`claude -p`) workers. It lets an Antigravity or Codex lead dispatch Claude Sonnet and Haiku workers on the user's Claude plan alongside Antigravity subagents and `safo-codex-run`, with model selection, permission mode, brief discipline, weekly pace, worktree safety, environment hygiene, and ledger logging enforced in code.

## Usage

Put the full brief in a prompt file inside an allowed folder, then invoke `safo-claude-run`:

```sh
safo-claude-run --class implementer --prompt-file prompt.txt --worktree /path/to/worktree
safo-claude-run --class transcriber --prompt-file prompt.txt --worktree /path/to/worktree
safo-claude-run --class review --prompt-file prompt.txt --worktree /path/to/worktree
safo-claude-run --class research --prompt-file prompt.txt
```

Optional flags:

- `--allow-dirty PATH` (repeatable): allowed uncommitted paths for `implementer` and `transcriber` only. Refused for `review` and `research`.
- `--timeout SECONDS`: hard timeout from `1` to `3600` seconds (default `1800`). On timeout the entire child process group is killed and the wrapper exits `124`.
- `--parent-run-id HEX32`: optional 32-lowercase-hex parent run id, exported as `SAFO_PARENT_RUN_ID`.
- `--task-id SLUG`: optional lowercase slug (`[a-z0-9][a-z0-9-]{0,63}`), exported as `SAFO_TASK_ID`.
- `--attempt N`: optional positive integer, exported as `SAFO_ATTEMPT`.

Any unknown option (including `--model`, `--permission-mode`, `--dangerously-skip-permissions`, or a positional prompt string) is refused with exit `2` and runs nothing.

## Classes

Every class pins its model, permission mode, envelope role, working root, and clean-tree rule in code:

| Class | Model | Permission mode | Role | Working root | Clean tree |
| --- | --- | --- | --- | --- | --- |
| `implementer` | `claude-sonnet-5-5` | `acceptEdits` | `worker` | `--worktree` | Required (except `--allow-dirty`) |
| `transcriber` | `claude-haiku-5-5` | `acceptEdits` | `worker` | `--worktree` | Required (except `--allow-dirty`) |
| `review` | `claude-sonnet-5-5` | `plan` | `reviewer` | `--worktree` | Optional |
| `research` | `claude-sonnet-5-5` | `plan` | `worker` | Empty temp dir (refuses `--worktree`) | Not applicable |

Claude is always launched with fixed flags (verified against Claude Code 2.1.348):

```sh
claude -p --model <model> --permission-mode <mode> --permission-prompts none --output-format text --no-session-persistence --
```

`--permission-prompts none` (verified against Claude Code 2.1.348) ensures any action that would prompt for approval is denied automatically instead of hanging an unattended worker. `--dangerously-skip-permissions`, `--allow-dangerously-skip-permissions`, and `--permission-mode bypassPermissions` are never passed. Opus, Fable, and cyber-tier models or flags are never allowed here.

## Configuration

`safo-claude-run` never searches the caller's `PATH`. Configure the Claude binary in the private file `~/.config/safo/claude-run.json` (mode `0600`, owned by the current user):

```json
{
  "claude": "/abs/path/to/claude",
  "claude_config_dir": "/abs/path/to/private/claude-config"
}
```

- `"claude"` (required): normalized absolute path to the `claude` executable. The binary, its real path, and every parent directory above both must be owned by the current user or root and must not be group or world writable (sticky directories owned by root or the user pass).
- `"claude_config_dir"` (optional): normalized absolute path to a real, existing, private directory owned by the current user (no symlinks), exported to the child as `CLAUDE_CONFIG_DIR`.
- Any other key in `claude-run.json` is refused (models and permission modes stay pinned in code).

Optional private deny list: `~/.config/safo/claude-deny.txt` (mode `0600`, one literal per line; `#` comments, including indented comments, are ignored). A match refuses the run with exit `2` and names only the entry number.

## Security boundaries

Pre-flight checks stop at the first refusal with exit `2` and make no `claude` call:

1. **Prompt file**: opened once with `O_NOFOLLOW | O_NONBLOCK`, verified via `fstat` and `/proc/self/fd` to be a regular file, owned by the current user, not group or world writable, single hard link, 1 byte to 512 KiB, valid UTF-8 with no NUL bytes, and inside `~/.local/share/<name>-dev/...`, `/tmp/claude-<uid>/...`, or `~/.gemini/antigravity-cli/brain/...`. Scanned for secret shapes and `~/.config/safo/claude-deny.txt` entries. A private copy of the exact scanned bytes is fed to `claude` on stdin.
2. **Brief discipline, dispatch check, and weekly pace**: requires a standalone `issue: owner/repo#N` or `issue: KEY-N` line, and either a local-LLM step (`safo local run` / `llm-local`) or a `local-llm: n/a - <reason>` line with an alphanumeric reason. Then runs the `safo dispatch-check` library (`dispatchcheck.check_brief`) fail-closed (client `"claude"`, the class's pinned model, and the verified brief text) using only the account `HOME` and fixed `SAFE_PATH` so caller `PATH`, `SAFO_AGENTS`, and `GH_*` variables cannot affect the check (matching `safo-codex-run`); any denial or error exits `2` before opening the ledger or launching `claude`. Reads the local Claude weekly pace cache (`~/.cache/safo/claude-usage.json`, read-only, no network):
   - Fresh valid non-lockdown modes (`normal`, `shift`, `lean`, `hard` with `reason == "ok"`) proceed and record `pace_mode` in the ledger.
   - A genuinely absent cache (`reason == "no-cache"` with no file at the cache path) records `pace_mode="unknown"` and proceeds so hosts without Claude pace tracking are usable.
   - `lockdown`, `stale-lower-bound`, any corrupt, unreadable, untrusted, oversize, invalid, stale, or rolled-over cache, or any reader exception fails closed with exit `2`.
   Refuses cyber-tier environment overrides via `safo.cyber_tier.refuse_env_override`.
3. **Worktree checks**: for `implementer`, `transcriber`, and `review`, reuses `safo-codex-run`'s linked git worktree, `.git` pointer, path-chain, repository/submodule `gitconfig` allowlist, and (for `implementer` and `transcriber`) sealed clean-tree checks. Re-verifies `(st_dev, st_ino)` of the worktree, `.git`, and git directory right before launch.
4. **Allowlisted environment**: builds the child environment from scratch with a sanitized `PATH` (Claude binary directory plus `/usr/local/bin:/usr/bin:/bin`), `HOME` from the passwd database, optional `CLAUDE_CONFIG_DIR`, UTF-8 C locale for `LANG` and `LC_ALL`, private `TMPDIR`, hardened `GIT_CONFIG_*` settings, and SAFO envelope variables (`SAFO_ENVELOPE_VERSION=1`, `SAFO_ROLE`, `SAFO_PROVIDER=anthropic`, `SAFO_MODEL`, `SAFO_RUN_ID`, plus optional validated `SAFO_PARENT_RUN_ID`, `SAFO_TASK_ID`, `SAFO_ATTEMPT`). Caller credentials (`GH_*`, `*_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, secret-manager variables) and caller `SAFO_ROLE` are never forwarded.
5. **Ledger, signals, and results**: opens `~/.local/state/safo/claude-runs.jsonl` (mode `0600`) with `O_NOFOLLOW | O_NONBLOCK`, verifies regular file ownership, owner-only permissions (`0600`, rejecting group/world access), and `st_nlink == 1`, acquires a bounded non-blocking `flock` (5 s timeout), rolls back partial writes via `ftruncate` + `fsync`, and appends a `started` JSONL row before starting Claude (no row, no run). Captures stdout directly to `~/.local/state/safo/claude-runs/<run>.txt` (mode `0600`), unlinks the empty result file if `Popen` fails, checks for empty, missing, unreadable, or short did-not-start notices, caps line counting at 8 MiB (`lines=capped` above the cap to guard against huge or sparse files), records `wrote_empty_cwd` on `research` `finished` rows, and handles `SIGTERM` by killing the worker process group, closing the ledger with exit `143`, and cleaning up scratch directories.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Completed with a non-empty result that is not a short did-not-start notice. |
| `2` | Refused before launch or failed to start (nothing ran). |
| `30` | Claude exited nonzero (its exact code is recorded in `claude_exit` in the ledger). |
| `50` | Claude ran, but the closing ledger row could not be written. |
| `60` | Incomplete: Claude exited `0`, but the result is empty, missing, unreadable, or a short (600 bytes or less) did-not-start notice. |
| `124` | Timed out; the child process group was killed with `SIGKILL`. |
| `143` | Terminated by `SIGTERM`; the child process group was killed with `SIGKILL` and the `finished` ledger row was written. |

## Residuals

- `safo-claude-run` does not wrap Claude Code in a bubblewrap mount namespace. Even for `research` (which starts in an empty temporary folder with `--permission-mode plan`) and `review` (which uses `--permission-mode plan`), read isolation depends on Claude Code's own permission mode and user-account file permissions; a worker can read files readable by the account if Claude permits read tools.
- The worktree identity check narrows, but does not eliminate, a same-user race between pre-flight checks and child execution, and repository config modified while Claude is running is not blocked by `GIT_CONFIG_*` defaults for arbitrary `filter.*` or `diff.*.textconv` keys (same residual as [safo-codex-run](codex-run.md)).
- The dispatch check verifies the brief against `~/.config/safo/agents.yaml` and checks that GitHub issues are open via `gh` on `SAFE_PATH`, but does not probe Ollama (treating it as reachable, the strict reading of `safo dispatch-check`).
- The wrapper checks for empty or short did-not-start output (exit `60`), not whether an `implementer` or `transcriber` actually modified files or passed tests. The lead must still inspect diffs and run verification gates.

## Portable edition note

The sister project (Strategic-Herding-of-IT-Tasks, SHIT) can adopt this runner as a configurable port: make the model names per class, allowed prompt/worktree roots, and weekly pace policy configurable rather than pinning SAFO's `claude-sonnet-5-5` / `claude-haiku-5-5` models and Antigravity CLI scratch path.
