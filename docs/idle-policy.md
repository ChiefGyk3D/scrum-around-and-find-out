# Idle policy

`safo ready` is the single machine-readable ready-work view. Plain output is one `owner/repo#N` per line and `--json`
also returns titles, the running-worker count and a stable state hash. Ready items have a configured ready status
(`Next` by default), no `Blocked by` line, no Blocked status, no running-agent assignment and no entry in the
owner-blocked file. Ordering is priority, issue number, then id. The production adapter uses bounded REST reads and the
persisted item map. It never lists the project through GraphQL. `SAFO_READY_FILE` selects the local-file adapter used by
tests. An unreadable or incomplete source exits 2 without printing a partial result.

The owner-blocked file is UTF-8 text with one `owner/repo#N` per line. Blank lines and lines beginning with `#` are
ignored. Configure it with `SAFO_OWNER_BLOCKED_FILE`.

At a Stop event, idle means `running workers < idle.cap` and at least one ready item. The modes are `off`, `warn`, and
`block`; `warn` is the default. A block is suppressed when the state hash equals the preceding idle state, the previous
block is newer than the minimum gap, the hourly cap was reached, or the hook cannot prove that the owner's latest
message has already been answered. Suppression warns without blocking. Internal failures allow the stop and emit at
most one degraded notice per hour. Logs contain counts only.
A registry entry without a pid cannot be confirmed on its own; it is reported as degraded and not counted unless a matching process confirms it.

| JSON key | environment | default |
|---|---|---|
| `idle.mode` | `SAFO_IDLE_MODE` | `warn` |
| `idle.cap` | `SAFO_IDLE_CAP` | `6` |
| `idle.min_gap_seconds` | `SAFO_IDLE_MIN_GAP_SECONDS` | `300` |
| `idle.max_blocks_per_hour` | `SAFO_IDLE_MAX_BLOCKS_PER_HOUR` | `3` |
| ready statuses | `SAFO_READY_STATUSES` | `Next` |

The hook message holds only the ready count and the first issue key (`owner/repo#N`) plus fixed words; titles and card
text never reach it. `safo ready` rejects a row whose id is not an `owner/repo#N` key, treats any card with an `Agent`
value as assigned whatever its status, reads a `SAFO_READY_FILE` through a 1 MiB bounded reader, and prints through the
log sanitizer (`--json` writes `::` as an escaped colon, still valid JSON).

State lives in `idle-policy.json` beside the idle log (`SAFO_IDLE_LOG`). A missing state directory is created owner-only;
an existing one is never chmodded, and one that is a symlink, belongs to another user, or is group- or world-writable is refused (the hook then only
warns). State, lock, degraded-notice and log operations use one retained descriptor for the validated directory, including opens, creates, renames, unlinks and directory fsync. A detected pathname substitution degrades the operation. Updates run under a lock file (`idle-policy.lock`, tried for at most 0.5 seconds, shortened by the time remaining before the output reserve) and replace the state file atomically,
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

## Mechanism 6: out-of-session alarm

The service uses an absolute command path and pins its system PATH and state directory. Replace the template's
`ExecStart` path with the installed absolute path before enabling the timer. Its oneshot startup is bounded by
`TimeoutStartSec=45`. The user timer checks every five minutes. The transcript directory has no default; when unset,
the alarm degrades silently. `SAFO_IDLEALARM_MINUTES` sets the idle threshold from 5 to 240 (default 20).
The unit pins the state directory to a dedicated directory under the user's local state directory and permits writes there. If changing
`SAFO_IDLEALARM_STATE_DIR`, update `ReadWritePaths` in the copied unit too. There is no environment file because
its values could override the pinned PATH and state directory. Configure the threshold and transcript directory
with an owner-managed service drop-in instead. The alarm logs counts only and uses `notify-send` from `/usr/bin` or `/bin` when available. The notification receives only display and session settings and a fixed system PATH. Errors are silent and return zero. Diagnostics share one hourly limit when valid state can be written; the alarm fallback is separate. The startup deadline exits silently; global help and version requests do not arm it. State with duplicate JSON keys or an invalid status is moved to quarantine and the check continues with empty state. Quarantine uses timestamped names and retains at most three matching regular files, removing the oldest when needed; directories, symbolic links, other entries, and unrelated files are left alone. Pruning errors do not prevent recovery and produce at most one rate-limited diagnostic.
`safo idlealarm status` and `safo idlealarm check --dry-run` print the current decision without creating, locking, logging, or publishing state. State files and their final directory must be private to the user. State publication and log rotation sync the file before renaming and the directory afterward; quarantine moves the state in one rename. The log rotates at 64 KiB to `idlealarm.log.1`.
Transcript scans stop after 20,000 entries, eight directory levels, or five seconds of the check; exhaustion is recorded as a count and produces no alarm. Zero timestamps and timestamps over five minutes in the future are unavailable. A backward wall-clock step re-arms alerted and notify-failed records. A claimed record stays already alerted while the Ready identity and transcript stamp are unchanged.
State uses a versioned schema; invalid records are quarantined before the alarm recovers.

The first detection writes a counts-only line to `idlealarm.log` as a fallback when notifications fail. Failed notifications retry no more than once per 15 minutes, up to six attempts; a changed Ready set or transcript re-arms the alarm.
The service retains network access for board queries and session notification access; it does not set `PrivateNetwork=yes`.
The CLI has a 25-second deadline. Python cannot bound a process in uninterruptible filesystem sleep; only systemd’s kill bounds it, with service limits of 45 seconds.
The measure is idle gaps over 20 minutes with Ready cards and a durable alarm log line. The five-minute schedule and
unavailable board, notifier, or transcript data limit what this mechanism can observe.

From the repository root, the owner can install the templates, replace the command path in the copied service,
and create a drop-in before enabling the timer:

```sh
mkdir -p ~/.config/systemd/user ~/.local/state/safo/idlealarm
cp packaging/idlealarm/safo-idlealarm.{service,timer} ~/.config/systemd/user/
# Edit the copied service and set ExecStart to the installed absolute command path.
systemctl --user edit safo-idlealarm'.'service
```

Enter these lines in the drop-in, replacing the transcript path with the owner's absolute directory:

```ini
[Service]
Environment=SAFO_IDLEALARM_TRANSCRIPTS=/absolute/path/to/transcripts
Environment=SAFO_IDLEALARM_MINUTES=20
```

```sh
systemctl --user daemon-reload
systemctl --user enable --now safo-idlealarm'.'timer
```

### Mechanism 1: detached launches

The `safo-detachguard` Bash PreToolUse hook denies when both a detach construct and a configured long-job word or sequence occur anywhere in the command, unless `run_in_background` is true. Order and shell command boundaries do not matter: pipelines, groups, substitutions and wrapper prefixes are included. A detach construct is a whole shell word whose cooked basename is `nohup` or `setsid`, whose cooked value is `disown`, the unquoted word `coproc`, or an unquoted `&` other than `&&`, `&>`, `>&`, `<&`, `|&` or `&>>`. Quote removal and escapes, including backslash-newline joins, are applied to whole words; text inside a larger quoted word is not a separate word. Quoted or escaped `coproc` is a plain word because quoting disables keyword recognition. Comments and heredoc bodies do not count. A `#` starts a comment only at a new word; empty quotes already start a word. Substitutions are scanned even inside double quotes; here-strings are recognized; arithmetic operators are ignored while command and backtick substitutions inside arithmetic expansions are scanned. Heredoc terminators may end at EOF. Long-job words can be quoted and are matched by basename; sequences must be consecutive words without a command boundary. A simple unquoted literal assignment alone on a command segment contributes its assigned long-job word or detach word to co-occurrence. The guard does not evaluate shell variables or aliases; a launch built from variables is not detected unless this literal-assignment rule or another co-occurrence catches it. This is not a complete shell parser and does not interpret shell execution semantics.

This secure default can deny harmless co-occurrences such as `grep nohup pytest`. After a denial, use a foreground command that avoids the co-occurrence, or relaunch the job itself as a Bash call with `run_in_background` true. A computed denial is emitted before logging, so a logging failure cannot erase it. Denials are recorded as `detached-launch` in the existing hooks JSONL log, timestamped for the daily measure; the log contains identifiers, not command text. The hook must be registered separately by the operator.

The defaults are in `LONG_JOBS`; set `long_jobs` in `~/.config/safo/idle-check.json` (top level or `idle`), or set `SAFO_DETACH_LONG_JOBS` to a JSON array, to replace them. Entries contain one to eight nonempty words separated by single spaces, at most 128 characters per entry and 128 entries. The user-owned regular config file is read without following a final symlink, with a 1 MiB limit. Missing or empty `HOME`, or unsafe or invalid configuration, records `detached-config` and uses defaults.

The scanner has limits of 65,536 UTF-8 command bytes, 32,768 units of scanning work, 4,096 words and 16 levels of group or substitution nesting. Each scanner invocation charges one unit per character in its input, including text skipped by that invocation; arithmetic and substitution extraction share that counter and charge characters they traverse, including heredoc bodies, on each helper pass. Nested scans charge their input again. Heredoc bodies inside substitutions are skipped through their terminators. If scanning fails or exceeds a limit, the guard checks raw text for both a detach marker and a configured long-job entry at word boundaries. When both are present it emits a denial saying parsing failed, then attempts to record a `detached-launch` denial with diagnostic `detached-parse-conservative`; otherwise it allows and records `detached-parse`. Both diagnostics are accepted by the log's identifier allowlist. A logging failure cannot erase the denial. This fallback can deny text that shell parsing would have excluded. Warning records contain identifiers only. Measure: detached launches per day = 0.

An unreadable card or a truncated card read makes the readiness result incomplete, so the hook only emits a degraded notice. The hook uses the board adapter once per process. A blocked read leaves at most one daemon thread per adapter, and a repeated read while it remains blocked returns an incomplete snapshot. The card read has a 6 second budget; configuration, card, queue, pull-request and worker reads share an 8 second deadline, and the worker count comes from the subagent registry and the process table.

## Known limits

Worker detection matches flattened command lines, which can misidentify arguments.
A body line such as `Blocked by:` excludes a card from ready work.

PR scans use daemon workers and share the remaining read deadline; real `gh` children run in their own process groups and are killed on timeout; pipe cleanup and child reaping are bounded even if a descendant leaves the process group. The hook writes output through a nonblocking descriptor with the remaining deadline and exits without waiting for abandoned workers. State and log rotation check the open file against the directory entry immediately before a descriptor-relative rename. The lock file is capped at 64 KiB; a state temporary file is exclusively created and capped at 1 MiB. A failed check degrades to a warning.

Descriptor-relative operations remove the check-to-rename window for the directory itself. The state and log publication checks have an accepted residual at the final rename entry: POSIX rename leaves a window between the directory-entry identity check and the rename, even in owner-only directories. A process running as the same user can already write or replace these files directly. Group- or world-writable directories are refused.

Policy state, degraded notices and log writes run in daemon workers within the remaining deadline. A stalled or failed state publication produces a degraded warning, never a block; the hook exits without waiting for stalled persistence.

The owner-message transcript check shares the remaining deadline. It opens only a regular file without following a symlink and reads at most the last 1 MiB plus one boundary byte. Unsafe, unreadable or timed-out transcripts produce a degraded warning and no block on both board and queue paths.

F9/F12 (#848): A timed-out persistence worker is cancelled before its final rename or write if it has not entered that syscall. A syscall already in progress may finish after the caller returns; the worker then closes its descriptors and releases any policy lock. A late state publication cannot change the timed-out hook’s warning into a block or hold that hook open. A reader ignores state with a decision time later than its own start and warns. F13 (#848): A late record can suppress an unchanged state only for the configured minimum gap measured from the original hook start; suppressed hooks do not extend that window. Gap and hourly-cap suppression retain their configured limits.

F10 (#848): Retain the validated owner-controlled, non-group- or world-writable directory descriptor for state and log operations; detect a substitution at validation and degrade.

F11 (#848): Any source read failure, timeout or truncation produces a degraded warning and never a block, even when another source found ready work. Unknown note kinds also fail open.

F13 hard links (#848): State, temporary state, lock and log opens reject files with more than one hard link and degrade to a warning without writing to the linked file.

Local-file worker metadata is ignored by the Stop hook; it records an ignored-count note and uses the registry and process table, including for the policy state hash. Unavailable worker observations permit warnings only. (#848)

F13 log ordering (#848): A block is logged before its policy state is published. If the log is unsafe or unavailable, the hook warns without recording a block, so the next eligible event can block.

Board cards with missing, empty, non-string or over-300-character titles, or invalid required fields, count as unreadable and cannot cause a block.

Before notification, the alarm durably records an attempt with a unique identifier. An interrupted claim suppresses repeat notifications until the Ready set or transcript changes. A process death between claim and send can lose a notification; the durable alarm log line is written before the claim. Malformed, truncated, invalidly encoded, or overly nested state is quarantined and replaced.

The shared board reader rejects GraphQL and non-read requests before transport.

Incomplete ready reads exit non-zero and identify the unreadable or truncated result. Alarm check failures also exit non-zero and record a diagnostic.

The ready reader uses filtered REST listings with a 12-call cap and a six-second deadline. It uses no GraphQL budget.

The board reader requests pages of 25 using `status:Next` and `status:"In progress" has:agent`.
The second query excludes stale progress cards without an Agent; the alarm does not depend on those cards.
Incomplete page diagnostics classify failures as `too-large`, `malformed`, `http-error`, `shape` or `internal`.

Board reads list each configured ready status and count distinct non-empty agent names on in-progress cards. Pull request cards are eligible like issues; draft and unsupported cards are reported unreadable. Status names accept letters, digits, spaces, dashes and underscores; double dashes and other characters are refused. The read has a shared twelve-call limit and a five-page limit per query.

Descriptor leak checks compare test-owned targets and allow a bounded settling period after a timed-out write.
