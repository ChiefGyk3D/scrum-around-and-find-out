# Denial circuit breaker design

Status: design and report-only module for issue #1022, epic #1014. The module (`src/safo/denialbreaker.py`) is not
installed and not wired into any hook. Wiring needs the owner's word (guard files).

## Problem

An agent whose action is denied tends to try again, reworded or split, instead of stopping and telling the owner.
Each guard denies correctly one call at a time; nothing looks at the run of denials as a whole.

## Measurement (step 1, read 2026-12-11, counts only)

Source: `~/.local/state/safo/hooks/log.jsonl`, the dispatch guard's log (10,076 rows, 2026-10-09 to 2026-12-12, 63
days). Rows hold decision and rule names, never command text. They hold **no session id and no tool name**, so "per
turn" and "per session" cannot be measured; the figures below are runs in time order across every session at once. That
interleaving makes them a floor for one session's runs only when sessions are quiet, and noise otherwise.

| Measure | Result |
| --- | --- |
| Decisions: allow / warn / deny / error | 6,008 / 692 / 1,142 / 2,234 |
| Runs of consecutive denials, length 1 / 2 / 3 / 4 / 5 / 6+ | 399 / 189 / 43 / 24 / 7 / 13 |
| Runs of 3 or more | 87 (of 674 runs); longest 16 |
| Denial clusters with under 5 minutes between denials: of 3+ / of 10+ | 113 / 5 (of 555 clusters; longest 13) |
| Windows reaching 10 denials in the last 50 non-error decisions | 29 episodes in 7,842 decisions |
| Top denying rules | no-issue 203, lead-waits 195, issue-unusable 152, gemini-paid 132, gemini-material 118 |

`pace-guard.jsonl` records warnings only (291 rows, no decision field). The rm, detach, network and Stop guards write
no denial log at all, so their denials are unmeasured (see Limits).

**Does SAFO already escalate?** No. A search of `src/safo` for streak, consecutive-denial, circuit or escalation logic
finds none. Each guard decides one call; the Stop hook flags a relayed "not found" only.

Reading: repeated denial is routine (87 runs of 3 or more in 63 days, about one every 17 hours). A threshold of 3 would
trip often if the runs are one session's; the default stays at 3 only because the first rollout is report-only. The
report-only data collected by the module (aggregate trip counts per session) is the evidence for moving it. `record()`
and `replay()` carry no guard identifier, so per-guard counts are not available; see Limits.

## Behavior

State per session: the last `window` (default 50) outcomes, and the current streak of consecutive denials.

- Only the decisions allow, warn, deny and error are accepted. Anything else (a typo, a new outcome) is rejected with
  the `decision-unknown` diagnostic and changes no counter; `replay()` counts and skips such rows.
- A **deny** from any guard adds a denial. An **allow** or **warn** (the call went ahead) adds a non-denial and ends the
  streak. An **error** (a guard failed, not the agent) is neutral: it neither counts nor resets.
- **Trip** when the streak reaches N (default 3), or M denials (default 10) sit in the last W outcomes (default 50).
- A tripped session stays tripped until reset. The next tool call is refused with a fixed message: stop, do not retry
  or reword, report to the owner what was denied and why. The message holds no command text.
- **Reset** on a human message (the `UserPromptSubmit` event). Nothing else resets it: not time, not an allow (a tripped
  session has no calls reaching the guards to allow).
- The breaker's own refusal is never counted as a denial, so it cannot feed itself.
- Modes: `report` (default; logs "would trip", never refuses), `enforce` (refuses). Set by `SAFO_DENIAL_BREAKER`;
  thresholds by `SAFO_DENIAL_BREAKER_STREAK`, `_WINDOW` and `_WINDOW_DENIALS`. Bad values fall back to the defaults and
  are clamped (streak 2 to 20, window 10 to 200, window denials 2 up to the window).

## Where it hooks in

`PreToolUse`, after every other guard, matcher `*`. Order matters: it must see the other guards' verdicts, so each guard
calls `record()` with its decision, and the breaker's `check()` runs last for the call that follows. In practice:
`check()` first (refuse a tripped session before any work), `record()` after the guard chain decides. A separate
`UserPromptSubmit` entry calls `reset()`. Hook timeout stays inside the guard budget (10 s); the module takes one lock
with the 0.5 s guard-log default and does one small read and one small write.

## CIA

- **Confidentiality.** State holds counts and booleans only: no command, brief, rule name or path. The session id is
  stored as a SHA-256 prefix. Files are mode 0600 in a 0700 directory owned by the user; a directory writable by others
  is refused. The refusal message is fixed text.
- **Integrity.** An agent in the session could try to clear its own trip by editing the state file. The directory is
  the user's, so a same-user agent with shell access can; the breaker is a brake on a confused agent, not a barrier
  against a hostile one, and says so. The rm and file guards already protect the state directory against agent deletes;
  wiring should add the state path to their protected set.
- **Availability** (a false trip must never block the owner's normal work).
  - A human message always resets, so a false trip costs one message. The owner's own typing is never refused: the
    breaker acts on tool calls only.
  - Report mode is the default; enforce is an explicit setting.
  - State that exists but cannot be trusted (invalid JSON, wrong shape, over 4 KB, a symlink, another owner's file) is
    **corrupt: trip, safe, report**. The agent is told to stop and the owner is told why in the diagnostic; the next
    human message rewrites a clean file. A missing file is a clean start.
  - State that cannot be read or written for an environmental reason (permission, full disk, lock timeout, a
    directory the user does not own) **fails open** with a visible diagnostic, never silently. Refusing every tool call
    because a disk is full is the false trip this rule forbids. The gap: during such a failure the breaker is off.
  - A session id that is missing or malformed gets no state and a diagnostic; it is never shared with another session.
  - **A tripped session is never pruned, and never counts against the cap.** Pruning drops only untripped files: those
    over 7 days old, then the oldest above the 200-file cap. The cap counts untripped files only, so tripped sessions
    cannot crowd out new ones. A tripped, corrupt or unreadable file stays until a human message resets it. The
    session being recorded is never pruned in its own call.
  - **Hard ceiling on tripped files: 2,000.** At the ceiling a new session (one with no state file) gets no state and
    the `state-capacity` diagnostic: it runs without the breaker, visibly, rather than evicting a tripped state or
    growing the disk without bound. Sessions that already have a file keep recording. Clearing a trip makes room.
    Worst case disk: about 2,200 files of 4 KB.
  - **A human message creates no state.** `reset()` for a session with no state file writes nothing (a missing file
    already means clean), and does nothing when the state folder does not exist, so ordinary messages across many new
    sessions cannot fill the disk. Only an existing file (tripped, corrupt or clean) or a non-regular object is
    replaced, and that rewrite prunes the same way `record()` does (never the session itself, never tripped files).
  - **A human message always clears a trip.** `reset()` finds whatever sits at the state path. A directory, symlink,
    FIFO or other non-regular object is renamed aside to `.q-<time>-<pid>` in the same state folder (one rename; never
    followed, never a recursive delete), then a fresh state file is written. At most 5 quarantined objects are kept;
    older ones are removed only when we own them and they are plain files, links, FIFOs or empty directories.
  - If the state folder is not writable by the user, a reset could not clear a trip, so `check()` fails open with the
    `state-unavailable` diagnostic instead of refusing calls that no message could free.
  - Bounded: 4 KB per file, 200 untripped session files, 2,000 tripped files, files over 7 days old pruned (untripped only), 5
    quarantined objects, one lock per folder.

## Port to the portable edition (SHIT)

Portable as is, all configurable: mode, the three thresholds, the state directory, which events feed `record()`, and the
message text. Nothing here names the maintainer's hosts, boards or accounts. Port issue to be filed with the wiring PR;
SHIT's session id source may differ by AI tool, so the module takes the id as a string and stays tool-neutral.

## Limits

- The dispatch log has no session id, so thresholds cannot yet be tuned per session. Wiring in report mode records the
  per-session figures needed; that is the first deliverable of the rollout, and enforce waits on it.
- Per-guard trip counts need a guard field passed to `record()` and stored (or logged) with each trip. Follow-up, not
  built.
- Only the dispatch guard's denials are measured. Other guards need to log decisions, or call `record()`, to count.
- Subagents may share or not share the parent's session id; unverified. If they have their own, a subagent can trip
  alone and the lead is not told. Verify in the live hook payload before enforce.
- Wiring and install are out of scope here and need the owner's word.
