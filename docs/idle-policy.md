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

The hook message holds only the ready count and the first issue key (`owner/repo#N`) plus fixed words; titles and card
text never reach it. `safo ready` skips a row whose id is not an `owner/repo#N` key, treats any card with an `Agent`
value as assigned whatever its status, reads a `SAFO_READY_FILE` through a 1 MiB bounded reader, and prints through the
log sanitizer (`--json` writes `::` as an escaped colon, still valid JSON).

State lives in `idle-policy.json` beside the idle log (`SAFO_IDLE_LOG`). A missing state directory is created owner-only;
an existing one is never chmodded, and one that is a symlink or belongs to another user is not used (the hook then only
warns). Updates run under a lock file (`idle-policy.lock`, tried for 2 seconds) and replace the state file atomically,
so two Stop events cannot lose each other's block count; an event that cannot take the lock only warns. The owner-message
check reads the last 1 MiB of the transcript, drops a first line the window cut, and answers "not answered" (warn only)
when the newest row is malformed, repeats a key or is not an object, or when no owner or assistant row is in the window.

Which input runs: there is one policy and `SAFO_IDLE_QUEUE` only selects where it reads ready work from. With
`SAFO_READY_FILE`, or with no `SAFO_IDLE_QUEUE`, the input is the ready view above. Setting `SAFO_IDLE_QUEUE` (and no
`SAFO_READY_FILE`) selects the older queue-file source of `docs/idle-check.md` instead: the queue files and open pull
requests it always read, with the same ready items, behind `QueueSourceAdapter` in `src/safo/ready.py`. Workers still
come from the subagent registry and the process table. The same policy then decides and emits: the owner-answered guard,
debounce, gap and hourly cap, mode `off`, `warn` (the default) or `block`, private state and the hourly degraded notice.
The queue source adds no mode of its own: `SAFO_IDLE_MODE` unset is `warn` here too (it used to be `block`). The cap is
`idle.cap`; when it is unset the older `SAFO_IDLE_FLOOR` is used, and when both are set the cap wins. The message is the
policy's one line (count, first reference such as `queue file QUEUE.md line 4` or `owner/repo#7 (failing)`, fixed words)
plus one `DEGRADED:` note per unreadable source; the list of items is no longer printed. If the running workers cannot be
read, nothing is decided and only the degraded notice is sent.

Run warn mode cleanly for one week, review counts and degraded events, then ask the owner to approve changing the mode
to `block`. No settings file is changed by SAFO. If the Stop hook entry is absent, the exact line for the owner to add
inside the Stop hook's `hooks` array is:

```json
{"type":"command","command":"safo-idle-check"}
```

The lead follows the same rule: before ending a turn it dispatches ready work when capacity is free, unless the owner
has the last unanswered message.

### Mechanism 1: detached launches

The `safo-detachguard` Bash PreToolUse hook denies when both a detach construct and a configured long-job word or sequence occur anywhere in the command, unless `run_in_background` is true. Order and shell command boundaries do not matter: pipelines, groups, substitutions and wrapper prefixes are included. A detach construct is a whole shell word whose cooked basename is `nohup` or `setsid`, whose cooked value is `disown`, the unquoted word `coproc`, or an unquoted `&` other than `&&`, `&>`, `>&`, `<&`, `|&` or `&>>`. Quote removal and escapes, including backslash-newline joins, are applied to whole words; text inside a larger quoted word is not a separate word. Quoted or escaped `coproc` is a plain word because quoting disables keyword recognition. Comments and heredoc bodies do not count. A `#` starts a comment only at a new word; empty quotes already start a word. Substitutions are scanned even inside double quotes; here-strings are recognized; arithmetic operators are ignored while command and backtick substitutions inside arithmetic expansions are scanned. Heredoc terminators may end at EOF. Long-job words can be quoted and are matched by basename; sequences must be consecutive words without a command boundary. A simple unquoted literal assignment alone on a command segment contributes its assigned long-job word or detach word to co-occurrence. The guard does not evaluate shell variables or aliases; a launch built from variables is not detected unless this literal-assignment rule or another co-occurrence catches it. This is not a complete shell parser and does not interpret shell execution semantics.

This secure default can deny harmless co-occurrences such as `grep nohup pytest`. After a denial, use a foreground command that avoids the co-occurrence, or relaunch the job itself as a Bash call with `run_in_background` true. A computed denial is emitted before logging, so a logging failure cannot erase it. Denials are recorded as `detached-launch` in the existing hooks JSONL log, timestamped for the daily measure; the log contains identifiers, not command text. The hook must be registered separately by the operator.

The defaults are in `LONG_JOBS`; set `long_jobs` in `~/.config/safo/idle-check.json` (top level or `idle`), or set `SAFO_DETACH_LONG_JOBS` to a JSON array, to replace them. Entries contain one to eight nonempty words separated by single spaces, at most 128 characters per entry and 128 entries. The user-owned regular config file is read without following a final symlink, with a 1 MiB limit. Missing or empty `HOME`, or unsafe or invalid configuration, records `detached-config` and uses defaults.

The scanner has limits of 65,536 UTF-8 command bytes, 32,768 units of scanning work, 4,096 words and 16 levels of group or substitution nesting. Each scanner invocation charges one unit per character in its input, including text skipped by that invocation; arithmetic and substitution extraction share that counter and charge characters they traverse, including heredoc bodies, on each helper pass. Nested scans charge their input again. Heredoc bodies inside substitutions are skipped through their terminators. If scanning fails or exceeds a limit, the guard checks raw text for both a detach marker and a configured long-job entry at word boundaries. When both are present it emits a denial saying parsing failed, then attempts to record a `detached-launch` denial with diagnostic `detached-parse-conservative`; otherwise it allows and records `detached-parse`. Both diagnostics are accepted by the log's identifier allowlist. A logging failure cannot erase the denial. This fallback can deny text that shell parsing would have excluded. Warning records contain identifiers only. Measure: detached launches per day = 0.
