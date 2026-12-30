# Local-first observability and benchmark diffs

SAFO provides a 100% offline, hardware-agnostic Tier-0 observability toolkit over local JSONL ledgers (`hooks/log.jsonl`,
`codex-runs.jsonl`, `agy-runs.jsonl`, `claude-runs.jsonl`, `outcomes.jsonl`, `egress-audit.jsonl`, and
`hooks/contextrot/*.json`), plus deterministic side-by-side `safo-eval` experiment diffs. All counting, grouping,
threshold detection, SQL querying, and score comparison run strictly in code with zero GPU or network assumptions.

## Commands

| Command | What it does |
|---|---|
| `safo trace [--since WINDOW] [--issue REF] [--session ID] [--limit N] [--json]` | Stitches local JSONL ledgers by `parent_run_id`, `run_id`, `session_id`, and `issue` into one deterministic hierarchical execution tree (runs, guard decisions, retries, egress events, outcomes, latency, and tokens). |
| `safo hooks status [--since WINDOW] [--client auto\|claude\|antigravity\|codex] [--repo OWNER/NAME] [--rule RULE] [--json]` | Filters retained dispatch guard rows by time window, client, repository, and rule, and emits human lines or the uniform `--json` contract. Note: `--since` and `--rule` match all retained rows; `--client` and `--repo` match rows carrying those metadata fields. |
| `safo query "SELECT ..." [--since WINDOW] [--limit N] [--timeout S] [--json]` | Runs a single read-only SQLite `SELECT` (or non-recursive `WITH`) query over local JSONL ledgers loaded into an ephemeral in-memory database. Pass `--tables` to inspect schemas. |
| `safo digest --anomalies [--since WINDOW] [--prose] [--on-unavailable degrade_to_deterministic\|fail] [--fail-on-anomalies] [--json]` | Computes deterministic threshold alerts in code (client lockouts, daily rule denial spikes, repeated retry loops, pace override spikes, rework round spikes, context bloat, degraded guard health) and maps recurring friction back to SAFO rules and docs. |
| `safo-eval snapshot --runs DIR/runs.jsonl --out SNAP.json [--model M] [--quant Q] [--context-length N] [--overwrite] [--json]` | Seals a `runs.jsonl` benchmark into an immutable `0600` `safo-eval-snapshot-1` JSON document with a required SHA-256 integrity digest (refuses to overwrite existing snapshots unless `--overwrite` is explicitly passed). |
| `safo-eval diff BASELINE CANDIDATE [--model-a M] [--model-b M] [--fail-on-regression] [--out FILE] [--json]` | Compares two immutable `safo-eval` snapshots (or `runs.jsonl` files) side-by-side: pass-rate delta, mean recall delta, median latency delta, tok/s delta, context window delta, cost delta, per-task deltas, and per-fixture regressions, improvements, and `inconclusive` (`busy`) cases. |

## Uniform `--json` contract

Every observability and diff CLI with `--json` emits one ASCII-encoded JSON line with a consistent envelope:

- `schema_version`: `1`
- `command`: canonical command name (for example `"safo trace"`, `"safo hooks status"`, `"safo query"`, `"safo digest"`, `"safo-eval diff"`)
- `generated_at`: UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`)
- `ok`: boolean status
- Command-specific fields (`summary`, `roots`, `rows`, `anomalies`, `attributions`, `deltas`, `regressions`, `improvements`)

Double-colon sequences (`::`) are encoded as `:\u003a` so JSON output remains valid while preventing GitHub Actions
workflow command injection through the output module.

## Hardware-agnostic Tier-0 baseline and 6-state availability

- **Tier-0 deterministic baseline:** `safo trace`, `safo query`, windowed `safo hooks status`, `safo digest --anomalies`,
  and `safo-eval diff` run completely offline without a local GPU, external server, or cloud API.
- **Optional prose availability:** `safo digest --anomalies` reports an explicit 6-state `prose_state`
  (`disabled`, `unconfigured`, `ready`, `busy`, `unavailable`, `unknown`) and explicit `on_unavailable` policy
  (`degrade_to_deterministic` by default, or `fail`). Private local logs are never silently routed to cloud endpoints.

## Security and CIA triad invariants

- **Confidentiality:** All ledgers and sealed snapshots are local-only (`0600` on write); `safo query` loads ledgers
  into an ephemeral `:memory:` SQLite database and never writes temporary database files to disk.
- **Integrity:** Every JSONL and snapshot file is opened via component-by-component `O_NOFOLLOW | O_NONBLOCK` traversal
  and descriptor `fstat` checks (regular file, owner-matched, not group/world writable, strict byte cap). Tampered
  `snapshot_sha256` digests fail closed. `safo query` enforces `PRAGMA query_only = ON`, `enable_load_extension(False)`,
  SQLite C-level `setlimit` caps (0 attached DBs, 0 triggers, bounded cell length and LIKE patterns), a strict allowlist
  `set_authorizer` (denying writes, `ATTACH`, `PRAGMA`, `DROP`, `sqlite_master`, `WITH RECURSIVE`, `load_extension`,
  `zeroblob`, and `randomblob`), and a wall-clock + VM-step progress handler.
- **Availability:** Deterministic anomaly alerts catch client lockouts, retry loops, and guard degradation without
  external dependencies, and bounded reads/queries prevent oversized ledgers or runaway SQL from hanging the CLI.
