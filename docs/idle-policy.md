# Idle policy

`safo ready` is the single machine-readable ready-work view. Plain output is one `owner/repo#N` per line and `--json`
also returns titles, the running-worker count and a stable state hash. Ready items have a configured ready status
(`Next` by default), no `Blocked by` line, no Blocked status, no running-agent assignment and no entry in the
owner-blocked file. Ordering is priority, issue number, then id. The production adapter uses bounded REST reads and the
persisted item map. It never lists the project through GraphQL. `SAFO_READY_FILE` selects the local-file adapter used by
tests. An unreadable source exits 2.

The owner-blocked file is UTF-8 text with one `owner/repo#N` per line. Blank lines and lines beginning with `#` are
ignored. Configure it with `SAFO_OWNER_BLOCKED_FILE`.

At a Stop event, idle means `running workers < idle.cap` and at least one ready item. The modes are `off`, `warn`, and
`block`; `warn` is the default. A block is suppressed when the state hash equals the preceding idle state, the previous
block is newer than the minimum gap, the hourly cap was reached, or the hook cannot prove that the owner's latest
message has already been answered. Suppression warns without blocking. Internal failures allow the stop and emit at
most one degraded notice per hour. Logs contain counts only.

| JSON key | environment | default |
|---|---|---|
| `idle.mode` | `SAFO_IDLE_MODE` | `warn` |
| `idle.cap` | `SAFO_IDLE_CAP` | `6` |
| `idle.min_gap_seconds` | `SAFO_IDLE_MIN_GAP_SECONDS` | `300` |
| `idle.max_blocks_per_hour` | `SAFO_IDLE_MAX_BLOCKS_PER_HOUR` | `3` |
| ready statuses | `SAFO_READY_STATUSES` | `Next` |

Run warn mode cleanly for one week, review counts and degraded events, then ask the owner to approve changing the mode
to `block`. No settings file is changed by SAFO. If the Stop hook entry is absent, the exact line for the owner to add
inside the Stop hook's `hooks` array is:

```json
{"type":"command","command":"safo-idle-check"}
```

The lead follows the same rule: before ending a turn it dispatches ready work when capacity is free, unless the owner
has the last unanswered message.
