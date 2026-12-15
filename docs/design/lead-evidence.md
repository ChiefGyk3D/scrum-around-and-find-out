# Lead evidence that does not depend on Claude transcripts

Status: design, 2026-12-15. Issue: ChiefGyk3D/scrum-around-and-find-out#1106. Epic: #1100. Control map: #1099.
Nothing here was run against Codex or Antigravity. Every client cell is VERIFIED (a file or document read, with the date) or INFERRED (with the reason).

## 1. Problem

Three lead checks read Claude-only data. Under a Codex or Antigravity lead each one either warns on every post, blocks forever, or turns itself off without saying so. They must prove the same thing from data the lead's client does not own.

Where the code lives:
- SAFO (public, ports to SHIT as configurable): `src/safo/` (idlecheck, idlealarm, localusage, meters, modes/leadcurve, codexrun).
- Private dotfiles tools (SAFO-owner only, do not port): `~/dotfiles/claude/tools/lead-text-guard`, `stop-idle-guard`, `llm-local`. File:line below for these is from the 2026-12-15 working copy.

The port rule: SAFO ports to SHIT only the record schema, the reader library and the idle verdict. The private tools stay private. SHIT has its own local client and must write the same schema.

## 2. Inventory: checks that read a Claude transcript or need a Claude-only event

| # | Check (file:line) | Claude-only input | What it proves | How it is fooled today |
|---|---|---|---|---|
| 1 | lead-text-guard `llm_local_this_turn` (private, :624) with `is_human_turn_start` (:561) | `transcript_path` in the hook payload; JSONL rows with `type:user`, `origin`, `isMeta`, `tool_use`, `tool_result` | An llm-local call that succeeded ran earlier in the same human turn | Any successful call counts, whatever its text was (an unrelated one-word call clears a 4,000-character post). Reusing a result id from an earlier turn is blocked only by the turn walk. The lead can write the transcript itself (the guard header admits this, SAFO #294). Transcript unreadable gives allow (:1158-1162), so a missing path passes |
| 2 | `successful_call` (private, :589) | Reads the call id from the tool result text with `CALL_ID_RE` (:577), then looks it up in calls.jsonl, 4 MiB tail only | The id is a real row with status ok | The id is only required to exist. Rotation (llm-local `MAX_LOG_BYTES` 8 MiB, one `.1` generation) drops evidence the guard cannot see. Output text is printed by the lead, so an id printed by an old call can be reused in a new result string |
| 3 | `verbatim_verified` (private, :697) | Owner messages from the Claude transcript | A `local-llm: n/a - verbatim owner text` claim quotes a real owner message | Not a llm-local check, but the same transcript dependency. Out of scope here. It needs a different owner-message source: file as a follow-up, see step 8 |
| 4 | lead-text-guard decision log (private, :1290-1297) | `transcript_path` hash as the session key; `sidechain` = `"/subagents/" in tp` | Separates lead writes from worker writes for the count in `localusage` | The path convention is Claude's. Under another client every write is "lead" or the key is empty |
| 5 | `localusage._call` (SAFO `src/safo/localusage.py:128-142`) | `caller == "lead"` from `LLM_LOCAL_CALLER`, joined with the guard log's `sidechain` | Daily lead text writes versus lead llm-local calls (the LOCALFIRST drift line) | `caller` is a self-declared string. A client that does not set it counts as unattributed and the day is skipped (a silent skip, line 175-ish `skipped`). It reports a skip note, so visible, but not a failure |
| 6 | stop-idle-guard `count_background_agents` (private, :261, called :739) | Transcript scan for async agent launches without a completion envelope | Number of in-session workers running | Under another client it returns 0, so "nothing running" is asserted when workers do run. Only the pump files and the process table exist as other sources |
| 7 | stop-idle-guard `owner_question_ends_turn` (:400) and `last_assistant_text` (:362) | Last assistant text in the transcript | The lead stopped to ask the owner, so idling is allowed | Same transcript dependency. Fail-open on read error |
| 8 | stop-idle-guard Stop event (`parse_input` :86, `stop_hook_active`) | The Claude Stop hook payload | When to run at all | No Stop event means the check never runs. The Codex and Antigravity matrices on #1100 list PreToolUse only; a Stop-equivalent is undocumented (INFERRED: none) |
| 9 | stop-idle-guard `has_fresh_marker` (private, :418-446, age test :431) | QUEUE-BLOCKED mtime, `MARKER_MAX_AGE_SECONDS` 30 min | The lead declared a reason it cannot start work | A marker older than 30 minutes returns False, the same as no marker. The caller cannot tell "never written" from "expired". Also `touch` on the file renews it with no reason change |
| 10 | SAFO `idlecheck.count_subagents` (`src/safo/idlecheck.py:588`), `transcript_tail` (:398), owner-turn check (:422) | `<transcript dir>/<session>/subagents/agent-*.jsonl` | Running subagents; an assistant turn followed the last owner turn | Claude folder layout. The process-table half (`JOB` regex :56, `count_processes` :623) is client-neutral but names only `codex exec` and `daybreak-run` |
| 11 | SAFO `idlealarm` (`src/safo/idlealarm.py:407`, `SAFO_IDLEALARM_TRANSCRIPTS`) | Newest transcript mtime as the lead-activity clock | The lead has been quiet N minutes while ready work exists | Without a Claude transcript folder the stamp is 0 and `OSError("invalid transcript timestamp")` is raised (:408-409). All failures are silent by design (module docstring), so the alarm goes quiet |
| 12 | SAFO `modes/leadcurve.py` (`read_session` :91, `scan` :141, `run` :297-309) and `meters/claude.py` | `~/.claude/projects/**/*.jsonl`, Claude `usage` fields, `isSidechain`/`agent` entries, "handoff" in the first user message | Lead cost by turn position | Section 6 |

Also read, not Claude-specific: `safo::codexrun` writes `~/.local/state/safo/codex-runs.jsonl` with `started` and `finished` rows, `run`, `prompt_sha256`, `exit`. That is the model for the run record below. Its prompt hash is already client-neutral.

## 3. Run record: llm-local call record bound to the posted text

### 3.1 Principle

The evidence is a record the local client writes, not a transcript the lead's client writes. The check reads the record by a hash of the text being posted. Any lead (Claude, Codex, Antigravity, a human at a shell) satisfies it the same way.

### 3.2 Where it lives

Reuse the existing store. `llm-local` already appends one JSON row per call to `~/.local/share/llm-local/calls.jsonl` (private tools, `llm-local:175`, `write_row` :563-590, mode 0600, directory 0700, flock, `O_APPEND`, `O_NOFOLLOW`). Do not add a second file. Extend the `kind:"call"` row with additive fields, so older readers (localusage, guard, `localeval`) keep working.

New fields on every call row (existing: `id`, `ts`, `model`, `task`, `project`, `caller`, `dispatch`, `status`, `exit_code`, `reason`, `seconds`, `prompt_tokens`, `eval_tokens`, `material_bytes`):

| Field | Meaning |
|---|---|
| `schema` | integer, 2 for the new rows. A reader treats a row with no `schema` as legacy: valid for the old check, not valid for a body-bound check |
| `epoch` | UTC seconds (integer). Today `ts` is a naive local time (`now_ts`, `llm-local:~595`), which `localusage._local_day` converts through the host zone. A DST change or a zone move misorders records. `ts` stays for compatibility |
| `input_sha256` | SHA-256 of the exact prompt-plus-stdin bytes sent |
| `input_sketch` | the same MinHash as `sketch`, over the prompt-plus-stdin bytes (empty list when shorter than five words). Required on schema 2 rows; the anti-echo check reads it |
| `echo` | boolean, set by the writer when the normalized answer contains the normalized input (same lower-casing and whitespace collapse as `sketch`) |
| `output_sha256` | SHA-256 of the exact answer bytes as printed (after `.strip()`, the form `gh` receives). Absent when the call did not return an answer |
| `output_bytes` | integer |
| `sketch` | list of up to 32 integers: a MinHash over 5-word shingles of the lower-cased, whitespace-collapsed answer. Used only for the derived match in 3.4 |
| `client` | the lead's client name, from `LLM_LOCAL_CLIENT` or `--client` (`claude`, `codex`, `antigravity`, `manual`, unset). Informational and spoofable; never used to grant anything |
| `session` | optional lead session id, from `LLM_LOCAL_SESSION`. Informational |
| `chain` | optional, step 7: hash chain, section 3.7 |

Never logged: the prompt, the answer, the sketch's source words. Hashes and a 32-value sketch are all that is stored. The sketch can confirm a guessed answer text, which is acceptable inside a 0600 user-owned file and is stated as a residual risk.

### 3.3 Binding a record to the text being posted

The guard already resolves the body it measures (`found`, `body_len`, `extra` at lead-text-guard `~1140-1146`: `--body`, `--body-file`, `gh api` body field, `--input`). Compute these from the exact bytes it measured:

- `body_sha256` of the body after the same `.strip()` llm-local applies.
- `body_sketch` as in 3.2.

A record binds when it passes all of:
1. `status == "ok"`, `kind == "call"`, `schema >= 2`.
2. `epoch` within `window` of now (default 4 hours, config key `lead_evidence.window_s`, hard cap 24 hours). A call is not a turn, so the human-turn walk goes away.
3. Match, strongest first:
   - EXACT: `output_sha256 == body_sha256`.
   - DERIVED: estimated Jaccard of `sketch` and `body_sketch` is at least 0.50 and `output_bytes` is at least 40 percent of the body length. This covers the real flow where the lead trims or appends to the draft (`llm-local --outcome ID rewritten`). DERIVED is reported as such in the log (`evidence: llm-local-derived`), EXACT as `llm-local-exact`.
4. Anti-echo: reject the record when any holds: `input_sha256 == output_sha256`; `echo` is true (the normalized output contains the normalized input, so a prefix or suffix padded copy is caught by the writer, which has both texts); or the estimated Jaccard of `input_sketch` and `sketch` reaches the same 0.50 threshold as DERIVED (the reader's check, which needs no text). A row without a valid `input_sketch` is not eligible. The record's `task` must also be non-empty (already required by llm-local).
5. For the first match, the record's `caller` is `lead` or unset; a record with a different `caller` still counts (a worker's draft may be posted by the lead) but is logged as `evidence: llm-local-other-caller`.

An unrelated call fails 3: its output hash and sketch do not match the body. A call made with the body itself as prompt ("repeat this") is caught by 4 when the model repeats it exactly, repeats it with padding, or returns text that overlaps the prompt by the derived threshold; a heavier paraphrase of the lead's own text passes. That is a stated limit: the record proves a local model produced text that the post resembles, not who wrote the idea. It is a speed bump, like the transcript check it replaces.

What the guard stops doing: reading `transcript_path`, `CALL_ID_RE`, `is_human_turn_start`, and the Claude tool-result walk (:561-695). `invokes_llm_local(current)` (:545) no longer grants evidence. A command that both calls llm-local and posts (`gh ... --body "$(llm-local ...)"`) has no record yet when the guard runs, so it is not proven: the guard requires a record whose output matches the body (exact or derived). The lead splits the flow: run llm-local first so the record exists, then post the draft. There is no pre-record exception and no `llm-local-same-command-unrecorded` label.

### 3.4 How the checks read it

One reader library in SAFO: `src/safo/runrecord.py` (new, portable to SHIT):

```
find_record(body: bytes, *, now: float, window: int, store: Path) -> Verdict
Verdict::kind in {"exact", "derived", "absent", "store-missing", "store-unsafe", "store-unreadable", "store-corrupt"}
Verdict.call_id, Verdict.age_s, Verdict::note   # counts and labels only, never text
```

Rules: open with `O_NOFOLLOW|O_NONBLOCK`, require a regular file owned by the current user with no group or world write (the check in `localusage._safe_user_entry` and `_read`, `src/safo/localusage.py:40-110`, is the pattern to reuse via `safo::bounded`). Read the current file and the `.1` and `.2` generations, the same set retention keeps in 3.5 (rotation must not erase evidence inside the window). Tail-read newest first, stop at `now - window`. Bound: 8 MiB per file, 2 s deadline, one malformed line skipped and counted, more than 5 percent malformed gives `store-corrupt`.

Callers:
- lead-text-guard (private) shells to `safo hooks lead-evidence` (a new thin entry) or imports the same module through its existing loader. It receives the body bytes and returns the Verdict.
- `localusage` reuses the same store and the new `epoch` field to count by UTC day.
- `localdraft` and `safo-draft` already know the call id; they additionally print `body_sha256` so a manual `gh` post can be checked.

### 3.5 Retention and size caps

- Current file cap 8 MiB (existing), one `.1` generation (existing). Raise to two generations (`.1`, `.2`) so a day of heavy use cannot rotate the window out; total 24 MiB, still bounded.
- Row cap `MAX_ROW` (existing). New fields add about 400 bytes (sketch of 32 integers is the bulk); keep it, and cap `sketch` to 32 values in code.
- Rows older than 30 days are dropped at rotation, never edited in place. No compaction, no rewrite of live rows.
- The reader never reads past 8 MiB per file and never holds more than one line over 64 KiB.

### 3.6 Missing or unwritable store: fails visibly

Today `write_row` is best effort: a log problem prints `llm-local: could not write the calls log (...)` to stderr and the call still returns the answer (`llm-local:~570`). That is acceptable for the call but the consequence must be visible downstream. Rules:

1. llm-local: when the row cannot be written, keep printing the answer, print the existing stderr line, and also exit 0 only if `LLM_LOCAL_RECORD` is not `required`. With `LLM_LOCAL_RECORD=required` (config key `record = "required"`), exit 6 after printing, so a scripted lead flow sees the failure. Default stays `best-effort` so a log fault never blocks the owner's normal work.
2. Guard: the Verdict kinds `store-missing`, `store-unsafe`, `store-unreadable`, `store-corrupt` are never "no evidence needed". They produce, in warn mode, a `systemMessage` "evidence store DEGRADED (<kind>): the post is allowed, not proven"; the decision log row carries `evidence: store-<kind>` and `degraded`. In block mode the existing fail-open policy for an unreadable source is kept (a hook that traps the lead is worse; guard header says "Fail open"), but the allow is logged `degraded`, counted by `safo audit` as a DEGRADED line, and cannot be mistaken for `llm-local` evidence.
3. `safo audit` gains one line: `lead-evidence: store ok | missing | unsafe | corrupt` plus the count of `store-*` allows in the last 7 days. A day count above zero is a failing audit line, not a note.
4. An absent record with a healthy store is `absent` and follows the existing marker and warn/deny path.

### 3.7 Append-only, tamper evidence (optional, last step)

`O_APPEND` and the user-owned 0600 file stop accidents and other users, not a same-user process (the guard header already states SAFO #294: a protected component is the real fix). Optional hardening, each an owner decision:
- `chain`: each row carries `sha256(prev_chain || canonical_row_json)`. A reader detects edits and deletions in the middle. Truncation of the tail is detected only if the newest `chain` is also echoed by llm-local to stderr and noted by the guard in its own log; this is partial.
- `chattr +a` on the log needs root and a human step. Option only; blast radius: rotation (`os::replace`) fails on an append-only file, so llm-local would need a different rotation. Rollback: `chattr -a`.

## 4. Idle detection without a Stop event

### 4.1 Problem in the current checks

- The Stop hook is the trigger (item 8). No Stop event means no check.
- The worker count includes a transcript scan (items 6, 10).
- The 30-minute marker is read as absent when expired (item 9).
- stop-idle-guard (private) never sees Codex runs: only the pump files, the transcript scan and the wake-armed test feed it. SAFO `idlecheck` sees `codex exec` and `daybreak-run` in `/proc`, but not `safo-codex-run` itself, and its process-table regex would not see `agy -p`, `agy acp` or `claude -p`.

### 4.2 Design: a timer check over three sources, each either a count or UNKNOWN

A new entry `safo idle-tick` (SAFO, `src/safo/idletick.py`), run by a systemd user timer (or `cron`, or the client's own scheduler; the check does not care) every 5 minutes. It makes no assumption about who the lead is. It is read-only, writes one state file `~/.local/state/safo/idle-state.json` (0600, atomic replace) and prints one line. The Claude Stop hook becomes a fast path that calls the same function and reads the same state; nothing else changes for Claude.

Source A: queue.
- `QUEUE.md` (default `~/.local/share/agent-box-dev/QUEUE.md`): NEXT/READY items, using the existing `safo::ready` adapters, cap 64 KiB for the file as the guard does today. Over cap is `UNKNOWN: queue too large`, not "no backlog" (a project-specific note in stop-idle-guard :723 already shows that this exact failure silently allowed every stop).
- `QUEUE-BLOCKED`: a three-state read, not two. See 4.3.

Source B: run list (the "running" count). Sum of sources, each returning `n` or `UNKNOWN(reason)`:
1. Process table: command lines matching `codex exec`, `safo-codex-run`, `daybreak-run`, `agy -p`, `agy acp`, `claude -p` (regex list in config, one place; the SAFO `idlecheck::JOB` is the base). Wrapper chains counted once (existing logic). Unreadable `/proc` is UNKNOWN.
2. `~/.local/state/safo/codex-runs.jsonl`: a `started` row with no `finished` row for the same `run`, younger than `timeout + 120 s` (the run's hard cap is at most 3600 s, `codexrun` docstring), counts as running. An older `started` with no `finished` is reported as `orphan` (a run that did not end cleanly, per `codexrun` ledger_row docstring), listed in the line and not counted as running. The ledger `prompt_sha256` is not on the process command line, so no process-table match by prompt hash is possible. Liveness comes from a registration instead: the launcher writes a run file keyed by run id (`~/.local/state/safo/runs/<run id>.json`, 0600, atomic replace) holding its PID and the process start time (field 22 of `/proc/<pid>/stat`, in clock ticks since boot). A run is alive when that PID exists and its current start time equals the recorded one; a missing PID, a different start time (PID reuse) or an unreadable `/proc` is orphan (unreadable `/proc` is UNKNOWN for the source). A `started` row without a run file is orphan after its age bound. This reads data the run itself writes, so it is not guessable.
3. Pump dirs `agent-box-dev/pump/running` and `pump/queue/*.job` (already read by stop-idle-guard :737). Missing directory is UNKNOWN if the pump is configured, 0 if not configured (config says which).
4. In-session background agents: the per-client adapter. Claude: the existing subagent registry scan (kept, mtime window). Codex and Antigravity: no verified source; return `UNKNOWN(no adapter)` unless the lead's launcher registered the run in the neutral list (4.4). This is the key rule: an unavailable source can never be read as zero.

Dedup before counting: one worker can appear in the run record, the pump and the process table. Each entry gets a key: the run id when present, else `pid:<PID>:<start time>`. Entries merge by key with precedence run record over pump entry over process table (the higher source supplies the fields; a pump entry or process that carries a PID adds it to the run record's key so both collapse to one). The running count is the number of distinct keys, never the sum of sources. A source that is UNKNOWN adds no keys and still makes the state `unknown` unless the merged count already proves `busy`.

Output state, one of:
- `busy`: running >= floor.
- `idle-backlog`: running < floor, backlog present, no fresh block marker. This is the alarm case.
- `idle-empty`: running < floor, backlog source read definitely empty, every run source definite. The only state that may say "nothing to do".
- `blocked-fresh`, `blocked-stale` (see 4.3).
- `unknown`: any source UNKNOWN and the others do not already prove `busy`. Printed as `UNKNOWN: <source>=<reason>`; it never prints "nothing running". Raising the alarm threshold on unknown is an owner decision (question 2).

False "nothing running" is prevented by construction: `idle-empty` requires every run source to be a definite 0. A source with no client adapter is UNKNOWN, so under a Codex lead with only `agy` workers the state is `unknown`, and the line says which source to fix.

### 4.3 Marker: missing versus stale versus invalid

`has_fresh_marker` (:418) collapses four cases to a bool. Replace with a function returning a state and the age:
- `absent`: file not found.
- `fresh(age)`: regular, owned by the current user, age within 30 min (existing bound), non-empty UTF-8 reason of at most 4 KiB.
- `stale(age)`: same file but older than 30 min. Message: `QUEUE-BLOCKED is stale (written 47 min ago, limit 30); it no longer excuses idle` (no reason text, only the age).
- `invalid(why)`: not regular, wrong owner, too large, empty, not UTF-8, future by more than the 60 s skew (the existing skew bound).
A stale marker never counts as a block. It also never reads as "no marker": the idle line carries `marker=stale(47m)` so the lead sees it was written and expired, not forgotten. A marker renewed by `touch` with identical content is detected: the content hash is stored in the state file, and a fresh mtime with an unchanged content hash for more than 2 renewals is `renewed-unchanged` and shown (a visible flag, not a block).

### 4.4 Neutral run registration (small, optional, step 6)

A launcher that starts a non-process-table job (a Codex app-server thread, an Antigravity conversation) calls `safo run-register start --id ID --client NAME --kind worker` and `... end`, writing rows to `~/.local/state/safo/lead-runs.jsonl` with the same started/finished pairing and orphan rule as codex-runs. This is the only way a lead with no process-visible workers can turn UNKNOWN into a count. `codexrun` already writes its own pair; it needs no change.

### 4.5 Delivery without a Stop event

`idle-state.json` is read by (a) the Claude Stop hook as today, (b) a SessionStart/first-prompt hook where the client has one (Codex hooks are PreToolUse only on the #1100 matrix; so none assumed), (c) `safo audit` and `safo status` (every status report starts with a fresh `safo audit` per the global rules), (d) a desktop or Matrix notification when the state is `idle-backlog` for two consecutive ticks (reusing the `idlealarm` alert path, but replacing its Claude transcript mtime with the idle-state lead-activity file).

Lead-activity clock for `idlealarm`: replace `SAFO_IDLEALARM_TRANSCRIPTS` (idlealarm.py:407) with a per-client adapter, same shape as section 5: Claude, newest transcript mtime; Codex, newest `~/.codex/sessions/**/*.jsonl` mtime (VERIFIED present 2026-12-15); Antigravity, none verified, so `UNKNOWN` and the alarm falls back to a `last_lead_activity` timestamp stored in `idle-state.json`, updated only when a lead or queue observation changes (a new `QUEUE.md` mtime or content hash seen, a lead-side `run-register` row, a client adapter reading newer activity), never by `idle-tick` itself. The file's own mtime is not used because `idle-tick` rewrites it every 5 minutes. Using the `QUEUE.md` source mtime directly is the equivalent option. The heartbeat limit stays 45 min. An unreadable clock must print a line; `idlealarm` currently stays silent on every failure by design. Keep that for the alarm delivery, but write the failure into `idle-state.json` so the audit shows it.

## 5. Per-client sources for the lead usage curve

Interface (SAFO, `src/safo/usage_sources/`): `class UsageSource(Protocol): name: str; def sessions(self, root: Path, week: str, skips, clock) -> list[Session]`. `Session` and `Turn` stay as in `leadcurve.py:60-80`. `leadcurve::run` gets `--client claude|codex|antigravity|all` (default claude, so no behavior change in step 1) and a `--root` per client. A client with no verified source prints `lead-curve: <client>: no data (no source)` and exits 0; it never prints zeros.

| Client | Source | Turn definition | Fields to the existing `Turn` | Status |
|---|---|---|---|---|
| Claude | `~/.claude/projects/**/*.jsonl` (current code, `read_session` :91). Assistant rows with `usage` and `message::id` dedup | one deduplicated assistant message | `usage_of` (input, output, cache read, cache write) | VERIFIED: existing code and `meters/claude.py` docstring, read 2026-12-15 |
| Codex | `~/.codex/sessions/**/*.jsonl`. Rows `type:event_msg`, `payload::type:token_count`, `payload::info.last_token_usage` {input_tokens, cached_input_tokens, cache_write_input_tokens, output_tokens, reasoning_output_tokens, total_tokens} and `total_token_usage`; the first row is `session_meta` with `payload::id`, `cwd`, `originator`, `source`, `thread_source` | one `token_count` row whose `total_token_usage.total_tokens` differs from the previous row (repeats seen: 2 of 535 rows in a 40-file sample, 2026-12-15). Context = `input_tokens` of that turn | input = `input_tokens` minus `cached_input_tokens`, cache read = `cached_input_tokens`, cache write = `cache_write_input_tokens`, output = `output_tokens` (reasoning is already inside output on this account: INFERRED, see below) | Keys VERIFIED by reading 2026-12-15 on this host (counts only, no content). `input_tokens` includes the cached share: INFERRED from `total_tokens == input + output` in 513 of 535 rows (22 rows differ; cause unknown). The adapter must ship with a self-check that reports the mismatch count |
| Codex lead versus worker | `session_meta.payload.thread_source` is `user` for interactive and `exec` runs, `subagent` for spawned threads; `originator` `codex-tui`, `Codex Desktop`, `codex_exec` | a lead session is `thread_source == "user"` and `originator != "codex_exec"` | skip sessions where `thread_source == "subagent"` or `originator == "codex_exec"` (worker runs started by `safo-codex-run`) | VERIFIED value set on 40 recent files 2026-12-15; that this partition means lead is INFERRED (the rule is in the config, not code, so the owner can change it) |
| Antigravity | `agy usage --json` (quota and per-conversation usage per the #1100 matrix) and, if present, conversation files under its state directory | one conversation turn, if per-turn data exists; otherwise per-conversation totals only | unknown | INFERRED: #1100 matrix (docs read 2026-12-14) lists `agy usage --json`; no Antigravity install exists on this host (`agy` not found 2026-12-15) and the output schema is unread. Adapter is a stub returning `no data` until an approved, version-pinned install lets someone read a real sample. `~/.gemini` temp files on this host are not evidence of Antigravity (#1100 already notes Gemini process detection does not establish it) |

Handoff detection (the word "handoff" in the first user message, `HANDOFF_WORDS`, `leadcurve.py:57`): Claude only. For Codex use the first `user` `message` item of `response_item`, same word list (INFERRED: that message type holds the first prompt; the key is present in the sampled files). Where the first prompt cannot be read, handoff is `unknown` and excluded from the handoff cost lines, never counted as zero.

Every Codex-only constraint stays a counts-only output, same as today: no text, no path, no label.

## 6. Ordered steps (each independently mergeable; step 1 changes no behavior)

Each step names files, the failing test written first, and acceptance. Tests under `tests/`. "Private" means the dotfiles tools; those steps are separate issues in the private tracker and are not ported.

1. Schema and reader, no behavior change (SAFO, public).
   - Files: `docs/design/lead-evidence.md` (this file), new `src/safo/runrecord.py` (reader only), `tests/test_runrecord.py`. The module is not imported by any hook. It defines the Verdict kinds, the exact and derived matchers and the store-safety checks.
   - Failing tests first: (a) a store with a schema 2 ok row (including `input_sketch`) whose `output_sha256` equals the body hash returns `exact`; (b) an ok row for different text returns `absent` (the unrelated-call case); (c) a legacy row (no `schema`) returns `absent` for a body-bound check; (d) missing file returns `store-missing`, a symlink returns `store-unsafe`, a group-writable file returns `store-unsafe`, a non-regular file (FIFO) returns `store-unsafe` within 1 s, 6 percent malformed lines returns `store-corrupt`; (e) a row older than the window returns `absent`; (f) the same body in the `.1` generation is found; (g) a matching record only in the `.2` generation is found, and gone once removed; (h) a prefix-padded or suffix-padded copy of the prompt returned as the answer is `absent` (input sketch overlap), a row with `echo` true is `absent`, a row without `input_sketch` is `absent`, and a genuine answer with an unrelated input sketch is still `exact`.
   - Acceptance: `pytest tests/test_runrecord.py` passes; `git diff --stat` shows no change in `hooks.py`, `localusage.py`, `idlecheck.py` or any console script table; the module is unused by the shipped checks.
2. llm-local writes hashes (private tool, `~/dotfiles/claude/tools/llm-local`).
   - Files: `llm-local` (`write_row` callers at ~:900 and ~:1245), `tests/` for it. Add `schema`, `epoch`, `input_sha256`, `input_sketch`, `echo`, `output_sha256`, `output_bytes`, `sketch`, `client`, `session`, `LLM_LOCAL_RECORD=required` exit 6, two rotation generations, 30-day pruning at rotation.
   - Failing tests first: row after an ok call carries `output_sha256 == sha256(stdout::strip())`; an empty-stdin `--require-input` refusal writes no `output_sha256`; unwritable log with `LLM_LOCAL_RECORD=required` exits 6 after printing the answer, and exits 0 by default; the row never contains the prompt or answer text (grep the file for a canary string); `sketch` has at most 32 integers; rows still parse in `safo::localusage._call` and `localeval`.
   - Acceptance: live end-to-end: run `llm-local --task t "say one sentence"`, then `safo::runrecord.find_record` on that answer returns `exact` (quote the output); `safo audit` shows no new drift.
3. Guard reads the record (private, `lead-text-guard`).
   - Files: `lead-text-guard` (replace `llm_local_this_turn` and `successful_call` use at :1158; `invokes_llm_local` stays only to name the split-the-command advice in the message), its tests.
   - Failing tests first, including the issue #1106 validation: a legitimate issue comment after an llm-local run passes under a payload with no `transcript_path` (the non-Claude lead case); an unrelated llm-local run does not clear a long body (warn then deny in block mode); an edited draft with 70 percent overlap returns `derived` and passes; a body that is a prefix-padded copy of the prompt fails the anti-echo rule; a command containing an inline llm-local call with no earlier record is not accepted (the message says to run llm-local first); store missing yields a systemMessage and a `store-missing` log row, never `evidence: llm-local`; transcript present but record absent still follows the marker path.
   - Acceptance: run the guard in warn mode alongside the old path for 7 days (the log carries `old_verdict` and `new_verdict`); promote to the new path only when disagreements are explained. Rollback: set `LEAD_EVIDENCE=transcript` to select the old function; remove after one release.
4. Lead identity and sidechain key, without the transcript path (private guard plus SAFO `localusage`).
   - Files: `lead-text-guard` decision log (:1290-1297), `localusage._decision` and `_call`.
   - Failing tests first: a payload with `agent_id` and no transcript path logs `sidechain: true`; a payload with a Codex-style parent session id only and `caller: lead` counts as lead; an unattributed call counts under the unattributed rule (existing note remains).
   - Acceptance: the LOCALFIRST day count is identical to the old count on a fixture replay of one week of logs (`lead-text-guard-replay` exists).
5. Idle verdict states and the marker state (SAFO).
   - Files: new `src/safo/idletick.py` (pure function `verdict(sources, now) -> State`), `tests/test_idletick.py`; change `idlecheck.py` to call it only for the marker state (behavior unchanged for the block decision).
   - Failing tests first: marker 31 min old returns `blocked-stale` and the line says `stale`, never `absent`; a marker with identical content renewed three times returns `renewed-unchanged`; an unreadable `/proc` returns `unknown`, never `idle-empty`; a `started` ledger row 10 min old with no `finished` counts as running; a `started` row older than 3720 s is `orphan` and not running; an oversized QUEUE.md returns `unknown`; a Codex-only lead with no registered runs and no process matches returns `unknown(no adapter)` not `idle-empty`; one worker present in the run record, the pump and the process table counts once; a run file whose PID is alive with a different start time is `orphan`, and one with a matching start time is running.
   - Acceptance: `pytest tests/test_idletick.py` passes; the existing `idlecheck` tests are unchanged and green.
6. Timer entry and run registration (SAFO).
   - Files: `idletick.py` CLI (`safo idle-tick`), `safo run-register`, unit file text in `docs/` (not installed), `tests/test_idletick_cli.py`.
   - Failing tests first: two consecutive `idle-backlog` ticks emit one notification, a third does not repeat within the hourly cap (the idle policy's existing debounce, `docs/idle-policy.md`); `idle-tick` run alone repeatedly leaves `last_lead_activity` unchanged while the state file mtime advances, and a changed `QUEUE.md` mtime updates it; state file is written atomically with mode 0600 and a write failure exits non-zero with a message; `run-register` start without end becomes `orphan` after its limit.
   - Acceptance: live path: with the timer unit started by the owner (human step, option below), the state file updates every tick; kill the `safo` ledger path and see `unknown`, not a quiet pass.
7. Usage source adapters (SAFO).
   - Files: `src/safo/usage_sources/{__init__,claude,codex,antigravity}.py`, `modes/leadcurve.py` (`--client`), fixtures under `tests/fixtures/` (synthetic JSONL, no real session text), tests.
   - Failing tests first: the Claude adapter reproduces the current `lead-curve` output byte for byte on the existing fixture (this is the no-behavior-change proof for the refactor); the Codex adapter counts one turn per distinct `total_token_usage`, skips `thread_source: subagent` and `codex_exec`, reports the `total != input + output` mismatch count; Antigravity prints `no data (no source)` and exit 0; no output line contains text, path or label.
   - Acceptance: `safo lead-curve --client codex` on this host prints counts for the current week (quote the output), and `--client claude` output equals the pre-change output on the same input.
8. Optional hardening (each its own issue): hash chain `chain` field (section 3.7); owner-message source for `verbatim_verified` not read from a Claude transcript (for example a signed owner-message file written by the approval broker, `docs/design/approval-broker.md`); `chattr +a` option.

Order and dependencies: 1 then 2 then 3 are the llm-local path; 5 then 6 are the idle path; 7 is independent; 4 follows 3. Steps 1, 5 and 7 can start in parallel. Steps 2, 3, 4 touch the private dotfiles tools and need the owner's guard-file go-ahead where they alter guard files (the standing rule: guard and rule files change only on the owner's explicit instruction, with a backup and a diff).

## 7. CIA impact and rollback (before anything goes live)

- Confidentiality: record gains hashes and a 32-value sketch; no prompt or answer text. Residual: the sketch can confirm a guessed text. File stays 0600 in a 0700 folder.
- Integrity: a same-user process can still forge a row (SAFO #294). The check stays a speed bump. DERIVED matching can accept a paraphrase of lead-written text that a local model touched; EXACT cannot.
- Availability: every new reader failure is fail-open and visible, never a block on a guess. llm-local default stays best-effort; `required` is opt-in.
- Rollback per step: step 1 delete the module; steps 2 and 3 env switch back to the transcript path for one release; step 5 and 6 remove the timer unit; step 7 `--client` default stays claude.

## 8. Options for the human (none taken)

- Install the timer unit for `safo idle-tick` (systemd user timer, 5 minutes). Blast radius: one read-only process every 5 minutes, one 0600 state file. Rollback: `systemctl --user disable --now` the unit, delete the state file.
- Turn on `LLM_LOCAL_RECORD=required` for scripted leads. Blast radius: scripts fail with exit 6 when the log is unwritable. Rollback: unset.
- `chattr +a` on the calls log (needs root, see 3.7).

## 9. NOT COVERED

- No Codex or Antigravity client was run. Their hook failure behavior, Stop-equivalent events and exit codes stay UNTESTED per #1100.
- The Antigravity usage schema and conversation file layout were not read.
- The `safo-guard` brief gate, edit and write surface coverage, and identity gaps from the #1099 map are separate issues; this design covers only items 1 to 12 above.
- `docs/idle-policy.md` and `docs/idle-check.md` were read only in part; the debounce and hourly cap interaction with the new states needs a check in step 6.
- Timestamps in `calls.jsonl` are naive local time today, so rows before step 2 cannot be placed exactly across a DST change.

## 10. Port decision for SHIT

SAFO to SHIT, as configurable ports: `runrecord.py` and the record schema (the local client name, store path and window are config), `idletick.py` verdict states and the stale marker state, the `UsageSource` interface with the Claude and Codex adapters. Not ported: `llm-local`, `lead-text-guard`, `stop-idle-guard` (the owner's private tools), the owner's queue path, project-specific queue rules, and the fixed review tier. SHIT's local client must write the same schema (`schema: 2`) so the same reader works there.

## 11. Owner questions

1. Posted-text binding strength.
   a. (Recommended) EXACT and DERIVED (sketch overlap at least 0.50). It handles a trimmed or lightly edited draft, which is the normal flow, and logs which one matched.
   b. EXACT only. Stronger proof, but every edit after llm-local fails the check; the lead must post the draft unchanged or add a marker.
   c. Any recent ok call by the same caller (what the guard does now, minus the transcript). Weakest; no binding.
2. What the idle check does when a source is UNKNOWN (for example a Codex lead with only `agy` workers).
   a. (Recommended) Report `unknown` with the named source and alert only after 3 consecutive ticks, so a transient read fault does not page you.
   b. Alert on the first `unknown` tick (noisier, no gaps).
   c. Treat `unknown` like `busy` (quiet; recreates the false "nothing running" risk in reverse, a missed idle).
3. Order of work for the private tools (steps 2 to 4 alter guard files).
   a. (Recommended) Build steps 1, 5 and 7 first in SAFO, then do the llm-local and guard changes with your go-ahead, running old and new paths side by side for 7 days.
   b. Do the llm-local change (step 2) now so records start accumulating, and the guard later.
   c. Hold all private-tool changes until the Codex and Antigravity hook trial in #1100 finishes.
