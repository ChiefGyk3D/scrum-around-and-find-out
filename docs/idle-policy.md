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

## Mechanism 6: out-of-session alarm

The service uses an absolute command path and pins its system PATH and state directory. Replace the template's
`ExecStart` path with the installed absolute path before enabling the timer. Its oneshot startup is bounded by
`TimeoutStartSec=45`. The user timer checks every five minutes. The transcript directory has no default; when unset,
the alarm degrades silently. `SAFO_IDLEALARM_MINUTES` sets the idle threshold from 5 to 240 (default 20).
The unit pins the state directory to the user's local state directory and permits writes there. If changing
`SAFO_IDLEALARM_STATE_DIR`, update `ReadWritePaths` in the copied unit too. There is no environment file because
its values could override the pinned PATH and state directory. Configure the threshold and transcript directory
with an owner-managed service drop-in instead. The alarm logs counts only and uses `notify-send` from `/usr/bin` or `/bin` when available. The notification receives only display and session settings and a fixed system PATH. Errors are silent and return zero. Diagnostics share one hourly limit when valid state can be written; the alarm fallback is separate. The startup deadline exits silently; global help and version requests do not arm it. State with duplicate JSON keys or an invalid status is moved to quarantine and the check continues with empty state. Obstructing entries are removed safely when possible; otherwise a bounded numbered quarantine is used, replacing the oldest safe entry when full. If all 100 numbered entries are obstructed, the alarm degrades silently; an attacker able to create them in the owner-only state directory already has the owner’s permissions.
`safo idlealarm status` and `safo idlealarm check --dry-run` print the current decision without creating, locking, logging, or publishing state. State files and their final directory must be private to the user. State publication, quarantine, and log rotation sync the file before renaming and the directory afterward. The log rotates at 64 KiB to `idlealarm.log.1`.
Transcript scans stop after 20,000 entries, eight directory levels, or five seconds of the check; exhaustion is recorded as a count and produces no alarm. Zero timestamps and timestamps over five minutes in the future are unavailable. A backward wall-clock step re-arms the alarm.
State uses a versioned schema; invalid records are quarantined before the alarm recovers.

The first detection writes a counts-only line to `idlealarm.log` as a fallback when notifications fail. Failed notifications retry no more than once per 15 minutes, up to six attempts; a changed Ready set or transcript re-arms the alarm.
The service retains network access for board queries and session notification access; it does not set `PrivateNetwork=yes`.
The CLI has a 25-second deadline. Python cannot bound a process in uninterruptible filesystem sleep; only systemd’s kill bounds it, with service limits of 45 seconds.
The measure is idle gaps over 20 minutes with Ready cards = 0 notifications missed. The five-minute schedule and
unavailable board, notifier, or transcript data limit what this mechanism can observe.

From the repository root, the owner can install the templates, replace the command path in the copied service,
and create a drop-in before enabling the timer:

```sh
mkdir -p ~/.config/systemd/user ~/.local/state/safo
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
