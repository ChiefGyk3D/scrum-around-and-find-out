# Session compact/split suggestion design

Status: design for issue #688, epic #518. Documentation only; no behavior or configuration change is included.

## Intent and scope

A long lead session can remain one coherent job that needs compaction, or grow a distinct workstream that deserves its
own session. The lead should detect either condition without an owner prompt and offer the next step before context rot
reduces quality or wastes tokens.

- **COMPACT** means the same work continues but context pressure is high. Owner-facing example: `This is still one
  workstream, but its context is large; it is best to compact now.`
- **SPLIT** means one unambiguous issue has become a separate workstream. Owner-facing example: `This work has split
  off from the main tasks; it is best in its own session and I can give a handoff to start issue #688.`

The feature is advisory. It never blocks Stop, starts a session, runs compaction, creates an issue, or writes/posts a
handoff automatically. It must not invent a context size, use quota consumption as context size, send transcript text
to a model by default, or include repository names, paths, titles, transcript text, host data, or other private/free
text in a suggestion.

Goals are deterministic measurement, a reliable COMPACT/SPLIT distinction, bounded and private state, warn-first
rollout, debounced suggestions, a fresh authoritative handoff after acceptance, and measurable outcomes. Repeated
nagging, semantic guesses presented as measurements, duplicated idle-check mechanics, and Stop-path network calls are
anti-goals.

## Verified repository evidence

**VERIFIED (read 2026-11-28):** Stop events carry `transcript_path`. `src/safo/stophook.py` already bounds transcript
reads, refuses unsafe files, fails open with a fixed warning, and logs enums/counts only. On Stop,
the Stop output field for additional context makes Claude continue; `systemMessage` alone does not. The advice therefore
reaches the lead through that field, not through a blocking decision.

**VERIFIED on `feat/674-idle-policy` (read 2026-11-28):** `docs/idle-policy.md` and `src/safo/idlecheck.py` establish the
patterns to reuse: a separate Stop entry point, warn-first modes, bounded inputs, owner-only atomic per-session state,
debounce/caps, a fixed degraded notice, and counts-only logs. Implementation should extract or call those helpers, not
copy their safe-open, state, logging, or hook-output mechanics. Unlike idle policy, session advice has no block mode.

**VERIFIED:** real Claude assistant transcript rows may carry `usage.input_tokens`,
`cache_read_input_tokens`, and `cache_creation_input_tokens`; `src/safo/modes/spend.py` and `leadcurve.py` sum these as
turn context and de-duplicate message ids by retaining the row with the greatest output count. A lead turn is one valid
assistant usage message, not a JSONL line.

**VERIFIED:** SessionStart exposes `source=compact|resume|clear|fork` in existing tests. A compact event can increment
persisted state. **UNVERIFIED:** ordinary transcript rows contain a stable portable compaction marker, so text must not
be searched to guess compaction count.

**VERIFIED for current Codex fixtures:** the Codex `token_count` event payload holds cumulative token usage and plan rate
limits, not live context size. **UNVERIFIED:** the Codex harness exposes a separate status-line context value to hooks.
Until a documented field and fixture exist, the Codex adapter reports context unavailable and never substitutes quota
usage.

## Approaches

1. **Deterministic rules with optional model fallback (recommended).** Parse bounded structured events/transcripts,
   score measured features, and require hard identity evidence for SPLIT. It is cheap, replayable, and private. A future
   model may classify only a bounded redacted feature summary and cannot override missing identity evidence.
2. **Model-classify the conversation.** Better semantic sensitivity, but it costs tokens when context is already
   expensive, is difficult to replay, and creates a new privacy boundary. Keep off until deterministic warn-mode data
   proves a material ambiguous set.
3. **Context threshold only.** Sufficient for COMPACT, but cannot identify a separate issue/workstream. Retain it as a
   signal, not the full design.

## Signals and exact measurements

Every read is bounded and local. Missing data contributes no score, has an availability bit, and may cause the fixed
degraded behavior below; it is never guessed.

| Signal | Measurement | Classification |
| --- | --- | --- |
| Context size | Latest de-duplicated assistant usage row: `input + cache_read + cache_creation`. Compute a ratio only if a trusted adapter supplies a positive context-window size. | Cheap/code. Absolute Claude count VERIFIED; ratio/window UNVERIFIED. COMPACT only. |
| Turns since compaction | Count valid assistant usage messages after the persisted SessionStart `source=compact` checkpoint; without one, count from fresh session start. | Cheap/code. |
| Compaction count | Increment per validated session id on each verified SessionStart `source=compact`; never parse words such as “compacted.” | Cheap/code. |
| Issue drift | Parse canonical issue references only from owner messages and trusted SAFO state; compare with the immutable main issue set captured at fresh SessionStart. A new issue becomes stable after two distinct owner turns or a bound new worktree. | Cheap/code; required for SPLIT. |
| Repository drift | Compare normalized repository/worktree binding with the main set captured at SessionStart. Never infer identity from a path when the existing binding is unavailable. | Cheap/code; SPLIT support. |
| Worktree/epic drift | A newly bound worktree whose board issue belongs to another epic. If epic/card data are unavailable, this signal is unavailable, not “different.” | Deterministic cached state; strong SPLIT support. |
| Long idle gap | Timestamp difference between consecutive owner/assistant turns, never file mtime. | Cheap/code; weak support only and never sufficient alone. |
| Re-reading files | Successful structured `Read` calls for the same normalized regular file after its last observed change, at most once per turn. Do not interpret arbitrary shell strings; a later literal read-only allowlist is optional. | Cheap/code but deliberately incomplete; weak COMPACT support. |
| Topic drift | Proxy is stable new issue plus repository/worktree/epic evidence. A semantic classifier would need a model. | Proxy cheap; model optional/off. |

The SessionStart payload carries only `source`, `session_id`, and `cwd`, and the current hook binds only repository
identity, so SessionStart alone cannot supply issues or epic. The main set is therefore captured once per validated
session id, at the first evaluation after a fresh SessionStart, from trusted SAFO state (the bound issue and its board
epic, and the worktree binding). A session with no such state has no main set, SPLIT stays unavailable, and COMPACT
still works. Resume or compact does not redefine it. An explicit owner project-direction change may add to it and resets matching split evidence.

## Decision rule and configurable defaults

The evaluator computes independent scores; SPLIT wins only with exactly one validated issue. All defaults below are
**INFERRED**, not measured, until a warn-mode soak correlates them with accepted suggestions and `safo lead-curve`.

| Configuration | Default | Rule and rationale |
| --- | ---: | --- |
| `context_tokens` | 120,000 | +3 COMPACT; leaves room to prepare a handoff when window size is unknown. |
| `context_ratio` | 0.70 | +3 COMPACT, only with a verified window size. |
| `turns_since_compact` | 120 | +2 COMPACT; validate against existing lead-curve buckets. |
| `compactions` | 2 | +2 COMPACT; repeated compression indicates accumulated history. |
| `idle_gap_seconds` | 86,400 | +1 to an outcome already supported by another signal; idle alone does nothing. |
| `rereads_per_file` | 3 | +1 COMPACT only when at least two files cross it. |
| `new_issue_turns` | 2 | Establish stable issue drift (+2 SPLIT). |
| different bound repo/worktree/epic | n/a | +2 SPLIT; an unrelated-epic worktree is +3, still requiring the issue. |
| `compact_score` / `split_score` | 3 / 4 | One strong context measure can compact; a split needs issue plus structural drift. |
| `min_turn_gap` | 20 | No suggestion of either kind inside this window. |
| `same_kind_turn_gap` | 50 | No same-kind repeat unless the split issue changes. |
| `max_suggestions` | 3 | Per-session safety cap. |
| post-compact grace | 5 turns | Prevent immediate repeat after a compaction. |

Hard rules run first: `off` is silent; `warn` logs `would_compact|would_split` without lead continuation; `suggest`
injects advisory context and never blocks. `stop_hook_active=true` is silent. Ambiguous or absent issue identity forbids
SPLIT but may still permit COMPACT. Debounced results are counted. Acceptance resets both clocks; no action/rejection
retains the same-kind gap. The Stop critical path performs no network request.

## State, wiring, and output

Use the idle-policy private hook-state root and safe atomic update helpers, keyed by validated session id, for example
`session-advice/<session-id>.json`. A versioned schema holds only bounded numbers, booleans, enums, normalized repository
identities, and positive issue/epic numbers: main issue set, turn and compact checkpoints, compaction count, last
suggestion turn/kind, suggestion count, and action count. Cap state bytes/arrays/integers, transcript bytes/lines, and
wall time. Use the existing lock/update and pruning policies. A state race or unreadable state fails quiet.

Add a separate advisory command to the Stop hook list beside `safo-idle-check` and `safo hooks stop`. It shares safe
helpers, not decisions. In `suggest` mode it first persists debounce state, then emits a fixed instruction such as:

```json
{
  "hookSpecificOutput": {
    "hookEventName": "Stop",
    "additionalContext": "SAFO session advice: SPLIT issue #688. Tell the owner in one short line that this work is best in its own session and offer to write the handoff. Do not block, start a session, or expose paths."
  }
}
```

COMPACT substitutes its enum and omits the issue. The only variable output is a validated positive integer. There is no
`decision`. The lead converts this internal instruction to the one-line owner-facing suggestion plus offer. Persisting
before emission prevents continuation loops; if persistence fails, emit only the degraded `systemMessage` and do not
continue. `stop_hook_active` plus debounce supplies a second loop guard.

## Accepted offer: `safo handoff`

After explicit owner acceptance, the lead runs a staged command such as
`safo handoff assemble --issue 688 --session <validated-id>`. It writes a skeleton only to stdout or an explicitly
requested new file; it never posts or launches a session. Bounded adapters gather fresh:

1. board card fields for issue/epic, status, and blockers;
2. associated open PR numbers and current heads/check states;
3. running agent/job identities and fixed status enums, reusing existing worker/process readers;
4. ready/running QUEUE references by line/item identity, never raw free text; and
5. validated repository/worktree bindings.

The fixed skeleton has `Issue`, `Objective`, `Verified state`, `Open work`, `Running work`, `Decisions`, `Risks`, `Next
action`, and `Cleanup`. The model fills narrative, labels its inferences, and cannot erase `UNVERIFIED (<fixed source>)`
from an unreadable source or claim a size/state it did not read. A final privacy scan rejects forbidden host/private
data, credentials, raw QUEUE text, and transcript excerpts.

## Measurement

Append an owner-only bounded JSONL row only for suggest, would-suggest (warn mode: `would_compact` or `would_split`), suppress, act, or degrade outcomes. Fields are timestamp,
keyed local session digest (not raw id), mode, fixed outcome, fixed signal bitset, score/turn/compaction buckets,
issue-present boolean, and diagnostic enum. Do not log paths, repo names, issue numbers, text, or precise token counts.

`safo hooks status` reports COMPACT/SPLIT suggestions, warn-mode would-suggests, debounce suppressions, degraded reads
by fixed source, acted-on compactions/handoffs, and suggestions with no observed action by the next eligible window.
An action is measured only when `safo handoff assemble` consumes the matching pending SPLIT or a verified SessionStart
`source=compact` follows COMPACT; transcript wording is not proof.

Run warn mode for at least one measured week, then compare with `safo lead-curve`. Promotion to suggest mode is an
explicit guard/config change after the owner accepts the measured false-positive budget. Success means fewer very-long
lead turns and a useful acceptance rate, not many suggestions.

## Hostile cases and failure behavior

- A missing, symlinked, special, oversized, malformed, changing, or unreadable transcript yields no score/suggestion
  and a rate-limited fixed line: `SAFO session advice degraded: transcript metrics were not readable; nothing was
  suggested.` It never states token or turn counts.
- Invalid state, lock timeout, or failed pre-emission persistence has the same fail-quiet decision and names only
  `state`, never a path/exception.
- Assistant/tool text cannot establish issue drift. Strict owner references still need trusted binding/card evidence.
- Duplicate messages and huge repeated tool output cannot inflate scores: de-duplicate ids, cap reads, and count one
  file reread per turn.
- Forged paths/remotes/worktrees do not establish identity; reuse the SessionStart binding or mark unavailable.
- Multiple new issues produce no SPLIT. The hook never chooses project direction.
- Missing/changed window size permits absolute measured count only, never an invented percentage.
- Output is a fixed template plus an integer, so transcript/title/QUEUE injection cannot reach hook output.
- Board/GitHub failure cannot affect Stop. The later handoff marks sections unverified and exits nonzero rather than
  manufacturing facts.

## Test plan

Use synthetic fixtures only; never copy real transcripts into the repository.

1. Claude usage: duplicates, cache fields, absent/malformed/negative/huge counts, known/unknown window, threshold edges.
2. SessionStart: fresh/resume/compact/clear/fork; only compact increments; checkpoint survives resume.
3. Turns/time: exact thresholds, long gap, reversed/missing time, and post-compact grace.
4. Drift: owner issue once/twice, issue only in assistant/tool text, ambiguous issues, same/different bindings, unrelated
   epic worktree, missing card fields, and hostile titles/paths that never appear.
5. Rereads: structured Read repeats, same-turn duplicates, intervening change, relative aliases, special-file refusal,
   and arbitrary Bash text that is not interpreted.
6. Decisions: each signal/combination, SPLIT precedence and issue invariant, configuration, modes, gaps, cap, no action.
7. Hook: exact additionalContext, no decision, active-stop suppression, persist-before-emit, failed persistence, fixed
   degraded line, escaping, and no continuation on degradation.
8. State/log/status: ownership/no-follow/atomicity/concurrency/bounds/pruning, enum-only rows, counters/action attribution.
9. Handoff: deterministic fake board/PR/job/QUEUE, changing heads, caps/partial failure, privacy scan, unverified labels,
   no raw QUEUE text, and stdout/new-file rules.
10. Disposable integration smoke: warn records one would-suggest; suggest causes exactly one continuation/short offer;
    acceptance produces a skeleton through the real command path.

Regression includes existing Stop-hook, idle-policy, hooks-status, privacy, generated-wiki, and README-link tests.
Revert-prove threshold edge, SPLIT issue invariant, debounce, persist-before-emit, and private-text rejection.

## Staged implementation tasks

Each is issue-sized and needs its issue/card/epic/effort fields before work starts.

1. Bounded Claude measurement adapter, explicit unavailable Codex context adapter, and synthetic fixtures.
2. Shared safe state/debounce helpers extracted from idle policy, SessionStart checkpoints, concurrency, and pruning.
3. Main-set binding, strict owner issue parser, repo/worktree/epic evidence, reread counters, and hostile fixtures.
4. Configurable score/rule engine, inferred defaults, modes, grace, debounce, and decision-table tests.
5. Warn-only separate Stop entry point, degraded behavior, counts-only log, and hooks-status counters.
6. One-week warn soak and threshold decision against `safo lead-curve`.
7. Suggest-mode additionalContext, persist-before-emit, disposable live smoke, and explicit promotion decision.
8. Read-only handoff assembler for board, PR, job, and QUEUE state, fixed skeleton, and privacy scan.
9. Action attribution and aggregate outcome report.
10. Optional local-first semantic study only if deterministic measurement leaves material ambiguity, with a separate
    privacy/cost/evaluation decision before implementation.

SHIT port decision (SHIT issue #112; ledger row in `docs/port-ledger.md`): port the deterministic evaluator, debounce/state/log schema, fixed safe output, synthetic fixtures, and handoff skeleton as configurable options; replace SAFO-specific board, hook, transcript, worktree, job, and QUEUE adapters with tool-agnostic interfaces plus a no-model/manual metadata fallback when a host exposes no trusted token or session events.
