# Retired worker route (`safo-claude-run`)

SAFO retired Claude Code from active dispatch. The package still exposes
`safo-claude-run` for compatibility. See [Dispatch](dispatch.md) for current routes.

## Reading an existing run

The wrapper read a prompt file, checked the brief and weekly pace, pinned the
model and permission mode by class, and passed an allowlisted environment.
It recorded runs in `~/.local/state/safo/claude-runs.jsonl`. The wrapper refused
unknown classes, model overrides and permission overrides before launch.
The legacy settings lived in `~/.config/safo/claude-run.json`, with a separate
optional `~/.config/safo/claude-deny.txt` for literal exclusions.

## Classes

Every class pins its model, permission mode, envelope role, working root, and clean-tree rule in code:

| Class | Model | Permission mode | Role | Working root | Clean tree |
| --- | --- | --- | --- | --- | --- |
| `implementer` | `claude-sonnet-5-5` | `acceptEdits` | `worker` | `--worktree` | Required (except `--allow-dirty`) |
| `transcriber` | `claude-haiku-5-5` | `acceptEdits` | `worker` | `--worktree` | Required (except `--allow-dirty`) |
| `review` | `claude-sonnet-5-5` | `plan` | `reviewer` | `--worktree` | Optional |
| `research` | `claude-sonnet-5-5` | `plan` | `worker` | Empty temp dir (refuses `--worktree`) | Not applicable |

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
