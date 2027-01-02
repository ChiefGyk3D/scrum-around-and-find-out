# Parent-to-Child Trace and Cost Rollup (`schema_version: 1`)

`safo.trace_rollup` is a read-only, offline, counts-only aggregator that correlates SAFO's multi-runner JSONL ledgers into parent-to-child trace trees and session/issue rollups. It is designed for direct consumption by read-only dashboards (such as FAFO) and portable editions (such as SHIT).

## Correlated Ledger Inputs

| Runner key | Default ledger file | Correlation fields |
| --- | --- | --- |
| `antigravity` | `agy-runs.jsonl` | `run` / `run_id`, `parent_run_id`, `session_id`, `issue` / `task_id` |
| `codex` | `codex-runs.jsonl` | `run` / `run_id`, `parent_run_id`, `session_id`, `issue` / `task_id` |
| `llm_local` | `calls.jsonl` | `id` / `run_id`, `parent_run_id`, `session_id`, `issue` / `brief` |

Rows sharing `(runner, run_id)` are deduplicated: paired `started` and `finished` rows merge into one run record without double-counting tokens. Wall time prefers the terminal `seconds` / `duration_s` / `duration_ms` field and falls back to `ts_end - ts_start` when timestamps are paired.

## Strict Privacy Guarantees

The aggregator emits **counts, opaque IDs, runner names, and normalized `owner/repo#N` issue references only**:

- `run_id`, `parent_run_id`, and `session_id` must match `^[a-z0-9][a-z0-9_:-]{0,63}$` (lowercase opaque tokens only; no paths, dots, URLs, uppercase secret strings, or whitespace).
- `issue` values are normalized strictly to `owner/repo#N` (GitHub issue/PR URLs are normalized to `owner/repo#N`; free text is dropped).
- Prompt text, file paths, working directories, hostnames, commands, stdout/stderr, and titles are never copied into any output structure or refusal diagnostic.
- Refused ledger files report only closed-set reason codes (`refused:symlink`, `refused:not_regular_file`, `refused:oversized_file`, `refused:unreadable`).

## Safe Ingestion and Fail-Closed Accounting

Every ledger file is opened with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, verified as a regular file via `S_ISREG` on the open descriptor, bounded by file byte cap (`8 MiB`), line byte cap (`64 KiB`), and line count cap (`50,000`), and parsed through the duplicate-key-safe JSON loader in `bounded.py` (rejecting duplicate JSON keys, non-finite numbers, and excessive nesting depth).

Accounting anomalies are always surfaced explicitly and never silently dropped or zero-filled:

- **`orphans` / `orphan_count`**: Child runs whose `parent_run_id` does not match any ingested run (`missing_parent`), is malformed (`invalid_parent_id`), forms a self-loop or cycle (`cycle`), descends from an orphan/cycle (`orphan_ancestor`), or exceeds the tree depth cap of 64 (`max_depth_exceeded`).
- **`incomplete_runs` / `incomplete_count`**: Runs with a `started` row and no matching terminal (`finished`) row.
- **`skipped_lines`**: Malformed JSON, duplicate-key JSON, non-object rows, oversize lines, invalid IDs, or lines past the row cap.
- **`refused_files`**: Input ledgers rejected because they are symlinks, FIFOs/directories/devices, oversized, or unreadable.

## Export Schema (`export_fafo_rollup_json`)

```json
{
  "schema_version": 1,
  "weights": {
    "input": 1.0,
    "output": 5.0,
    "cache_read": 0.1,
    "cache_write": 1.25
  },
  "sources": {
    "antigravity": {"status": "ok", "rows_read": 4, "skipped_lines": 0, "truncated": false},
    "codex": {"status": "ok", "rows_read": 2, "skipped_lines": 0, "truncated": false},
    "llm_local": {"status": "ok", "rows_read": 1, "skipped_lines": 0, "truncated": false}
  },
  "totals": {
    "weighted_tokens": 1234.5,
    "input_tokens": 500,
    "cache_read_tokens": 200,
    "cache_write_tokens": 0,
    "output_tokens": 142,
    "wall_seconds": 48.2,
    "worker_counts_by_runner": {"antigravity": 2, "codex": 1, "llm_local": 1},
    "run_count": 4,
    "orphan_count": 0,
    "incomplete_count": 0,
    "skipped_lines": 0,
    "refused_files": 0
  },
  "trees": [
    {
      "run_id": "root-run-01",
      "parent_run_id": "",
      "session_id": "sess-01",
      "issue": "ChiefGyk3D/scrum-around-and-find-out#1283",
      "runner": "antigravity",
      "incomplete": false,
      "wall_seconds": 12.0,
      "weighted_tokens": 600.0,
      "input_tokens": 100,
      "cache_read_tokens": 0,
      "cache_write_tokens": 0,
      "output_tokens": 100,
      "subtree_metrics": { "...": "same metric shape as totals without skipped_lines/refused_files" },
      "children": []
    }
  ],
  "by_session": {
    "sess-01": { "...": "rollup metrics + root_run_ids" }
  },
  "by_issue": {
    "ChiefGyk3D/scrum-around-and-find-out#1283": { "...": "rollup metrics + session_ids" }
  },
  "orphans": [],
  "incomplete_runs": []
}
```

## Portable Parity

`src/safo/trace_rollup.py` has zero external dependencies and no hardcoded paths, hostnames, or account names. Both the schema and pure aggregator can be ported directly to SHIT (configurable ledger paths), while live dashboard rendering belongs in FAFO.
