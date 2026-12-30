# Swarm budgets, stdout DLP, and shared context index

Gaps 27, 28, and 29 (#1305) add three deterministic Tier-0 swarm resilience controls (100% offline, Python standard
library only, zero GPU assumption):

1. `safo budgets` (`src/safo/budgets.py`, `src/safo/modes/budgets.py`): per-task and per-swarm budget circuit breakers
   for OWASP ASI08 and ASI10.
2. Streaming stdout and artifact DLP redactor (`src/safo/stdout_dlp.py`): real-time sliding-window redaction of secrets
   and private terms across chunked worker output and artifacts.
3. `safo context-index` (`src/safo/context_index.py`, `src/safo/modes/context_index.py`): per-swarm read-only SHA-256
   content-addressed shared context bundles.

Scope note: this release delivers the standalone Tier-0 library primitives and CLI commands (`safo budgets`,
`src/safo/stdout_dlp.py`, and `safo context-index`). Automatic enforcement inside the existing worker wrappers
(`safo-codex-run`, `safo-agy-run`, `safo-claude-run`) is tracked as a separate follow-up integration step so each
runner boundary can be wired and tested independently.

## `safo budgets` (Gap 27)

Tracks hard ceilings for `max_tokens`, `max_wall_seconds`, `max_tool_calls`, `max_subagents`, `max_retries`, and
optional `max_turns` per `task` or `swarm` scope, with a configurable `soft_warn_pct` (1 to 99, default 75).

```
safo budgets init   --scope task|swarm --id ID [--max-tokens N] [--max-wall-seconds N]
                    [--max-tool-calls N] [--max-subagents N] [--max-retries N]
                    [--max-turns N] [--soft-warn-pct N] [--overwrite --reason TEXT]
                    [--state-dir DIR] [--json]
safo budgets record --scope task|swarm --id ID [--tokens N] [--wall-seconds N]
                    [--tool-calls N] [--subagents N] [--retries N] [--turns N]
                    [--swarm-id SID] [--state-dir DIR] [--json]
safo budgets check  --scope task|swarm --id ID [--swarm-id SID] [--state-dir DIR] [--json]
safo budgets status --scope task|swarm --id ID [--swarm-id SID] [--state-dir DIR] [--json]
safo budgets reset  --scope task|swarm --id ID --reason TEXT [--state-dir DIR] [--json]
```

### Integrity and fail-closed rules

- State lives in an owner-only `0700` directory verified component-by-component with `O_NOFOLLOW`, serialized under an
  advisory `flock` lock file (`0600`, `O_NOFOLLOW | O_NONBLOCK`).
- Each state file is written atomically via `O_CREAT | O_EXCL | O_NOFOLLOW` temp file, `fchmod(0600)`, `fsync`, and
  atomic rename, carrying an embedded canonical `state_sha256`.
- Symlinks, FIFOs, multi-link hardlinks, non-`0600` modes, duplicate JSON keys, invalid types, file swaps, or tampered
  hashes fail closed with exit 2 (`BudgetTamperError`).
- Passing `--swarm-id` on a `task` `record` validates both task and swarm state files before staging both temp files,
  replaces swarm first (with rollback if the second replace fails) so the swarm ceiling can never be under-counted,
  and trips when either budget reaches 100%.
- `--overwrite` on an existing budget verifies the prior state file first (failing closed on tamper), refuses tripped
  budgets, requires `--reason TEXT`, and increments `reset_count`.
- Once tripped, a budget remains tripped until an auditable `reset --reason TEXT` clears it and increments
  `reset_count`.

### Exit codes (`safo budgets`)

| Exit | Verdict | Meaning |
| --- | --- | --- |
| 0 | `ok` or `warn` | Below 100% of every configured limit (`warn` when at or above `soft_warn_pct`) |
| 1 | `trip` | One or more limits reached 100% (or parent swarm tripped); pause and escalate |
| 2 | error | Config/usage error, lock timeout, or tampered/symlinked/untrusted budget state |

## Streaming stdout and artifact DLP (`src/safo/stdout_dlp.py`, Gap 28)

`StreamRedactor` redacts worker output incrementally using a bounded sliding overlap window (default 256 characters,
configurable 64 to 4096) so secrets split across arbitrary chunk boundaries are caught and replaced with deterministic
placeholders `[REDACTED:<class>]`.

- Covers SAFO secret shapes (code-host tokens, cloud access keys, JWTs, Bearer/Basic/Authorization headers, URL
  credentials, high-entropy secret assignments), multi-line PEM private key blocks collapsed with bounded memory,
  operator-configured deny terms (`SAFO_DRAFT_DENY`, `SAFO_DRAFT_DENY_FILE`, or `deny_terms`, failing closed when a
  configured deny file is missing or untrusted or when a non-empty term has NFKC length `< 3` or `> 200` characters),
  and private network/host/identifier shapes while preserving the approved placeholders `N0CALL`, `N0TST`, and `FN31pr`.
- Measures overlap over visible characters, bounds consecutive invisible-character padding, holds open partial
  multi-anchor prefixes (PEM, URL credentials, token prefixes, and linear-time open `eyJ` JWT tails up to
  `MAX_ANCHOR_LOOKBACK` = 4096 visible characters; open `eyJ` tails exceeding 4096 characters fail closed by emitting
  `[REDACTED:jwt]` and draining remaining continuation characters with bounded memory), and runs detection on both raw
  text and an NFKC + invisible-character-stripped view mapped back to raw offsets.
- `RedactionSummary` and errors report only redaction classes and counts, never raw secret text.
- `redact_file` opens the source with `O_NOFOLLOW | O_NONBLOCK`, checks `S_ISREG` on the descriptor, caps read size,
  and writes the redacted artifact atomically with mode `0600`.

## `safo context-index` (Gap 29)

Builds a shared read-only context bundle once per swarm so parallel workers read verified files and deterministic
symbol outlines (Python AST classes/functions/methods, Markdown headings, shell functions) instead of re-reading and
re-grepping the repository independently.

```
safo context-index build  --swarm-id ID [--repo DIR] --out DIR
                          [--data-class public|internal|private|sensitive]
                          [--include PATH ...] [--private-path GLOB ...]
                          [--sensitive-path GLOB ...] [--issues-json FILE]
                          [--max-files N] [--max-file-bytes N] [--world-readable] [--json]
safo context-index verify --bundle DIR [--json]
safo context-index show   --bundle DIR (--path RELPATH | --symbol QUERY | --manifest) [--json]
```

### Confinement and immutability rules

- Every indexed repository file passes repo-relative confinement (`..`, absolute/home paths, backslashes, non-NFKC
  lookalikes, `.git`/`.env`/`.ssh`/`secrets`/`credentials`, symlinks, FIFOs, and multi-link hardlinks are refused or
  skipped).
- Every indexed repository file, its relative filename, the repository basename, and optional `--issues-json` entries
  are scanned via `src/safo/stdout_dlp.py`; any match is skipped cleanly and logged in `skipped_dlp` by class only
  (with secret-bearing filenames replaced by hashed labels so raw secrets never enter `manifest.json`).
- Blobs (`blobs/<sha256>`) and `manifest.json` (with embedded `manifest_sha256`) are written atomically as read-only
  `0400` files inside an exact `0700` bundle directory (`0444` inside exact `0755` directories is allowed only with
  `--world-readable` on `--data-class public` when scoped by `--include` or a configured path policy, and refuses
  `--issues-json`). Partial builds clean up on error.
- `verify` and `show` both validate the full bundle (manifest SHA-256, read-only modes, and all blobs) and fail closed
  (exit 1) on tampered bytes, mismatched SHA-256 digests, writable permissions, symlinks, hardlinks, missing blobs, or
  unexpected extra files.

### Exit codes (`safo context-index`)

| Exit | Meaning |
| --- | --- |
| 0 | Bundle built, verified, or read cleanly |
| 1 | Integrity verification failed (tampered hash, writable mode, symlink, or missing/extra blob) |
| 2 | Config, confinement, or usage error |

## CIA triad summary

- **Confidentiality:** Streaming stdout/artifact DLP redacts ambient secrets and private terms before logs or reports
  are stored; context bundles default to `data_class=private`, skip DLP hits without echoing secrets, and write `0400`
  read-only blobs.
- **Integrity:** Budget state files (`0600`) and context manifests (`0400`) carry canonical SHA-256 digests and fail
  closed on tampering, symlinks, hardlinks, or writable-mode drift.
- **Availability:** Hard budget circuit breakers stop runaway loops before quota exhaustion, while shared read-only
  context bundles eliminate duplicate swarm reads and grepping.

## Port note for SHIT

Tracked in `SHIT#434`. All three modules are pure Tier-0 Python stdlib code with zero hardcoded hostnames, boards,
machine paths, or local GPU assumptions, ready to port as configurable enterprise controls.
