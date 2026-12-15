# Hook envelope: client, role and run identity

Status: design, 2026-12-15. Issue: ChiefGyk3D/scrum-around-and-find-out#1103, part of epic #1100. Written against origin/main 13092631. Implemented in later steps (see "Implementation steps"); nothing in this document is live.

## Problem

SAFO's hook controls read Claude Code hook fields directly. The clearest case is the lead-never-waits rule: it decides "this is the lead" because `agent_id` is missing (`src/safo/modes/hooks.py:1879`). Under Codex CLI the hook carries only the parent session id, and under Antigravity CLI only `rootConversationId` (vendor matrix on #1100, read 2026-12-14), so that rule either blocks every worker or goes silent. A `claude -p` worker has no `agent_id` either, so it is treated as a lead today.

The fix is one normalized object, the envelope, built per client by an adapter, and controls that read only the envelope.

## Terms

- Client: the application that runs the model and fires hooks (Claude Code, Codex CLI, Antigravity CLI).
- Provider: who serves the model (anthropic, openai, google, local). Not derived from the client: Antigravity's name does not say which provider or model a task uses.
- Role: what this run is for in the SAFO workflow.
- Run: one launched execution of a client. A restart or retry is a new run with the same task and a higher attempt.

## Envelope

The envelope is a frozen dataclass `Envelope` in `src/safo/envelope.py`. Every field has a "trust" value saying how the adapter learned it:

- `host`: read from the hook payload the client host produced. The model cannot edit it for the current event.
- `launcher`: read from the environment of the hook process, set by a SAFO launcher before the client started. The in-session model cannot change the environment of its own client process. Any process of the same user can start a client with any environment, so this is a speed bump against mistakes and a model drifting, not a boundary against a hostile same-user process.
- `inferred`: derived by the adapter from other fields (for example Claude `agent_id` present means worker).
- `unknown`: not available.

Text in a prompt, a tool input, a transcript or a ticket is never an envelope source. A brief that says "role: lead" is data.

| Field | Type | Who sets it | Trust | Notes |
|---|---|---|---|---|
| `schema_version` | int, 1 | adapter | n-a | Reject other values: role becomes unknown. |
| `client` | enum `claude-code`, `codex-cli`, `antigravity-cli`, `unknown` | adapter, from which hook entry point fired (one guard entry per client) | host | Not read from env, so a forged env cannot make a Codex event look like Claude. |
| `provider` | enum `anthropic`, `openai`, `google`, `local`, `unknown` | launcher env `SAFO_PROVIDER`; Claude adapter may default to `anthropic` only as `inferred` | launcher | Never derived from `client`. |
| `model` | string up to 128 chars or null | launcher env `SAFO_MODEL`; for a Claude Agent dispatch event, `tool_input.model` | launcher or host | The Claude common payload has no model (the guard says the parent's model "the hook cannot see", `src/safo/hooks.py:728`). Null is valid. |
| `role` | enum `lead`, `worker`, `reviewer`, `publisher`, `unknown` | launcher env `SAFO_ROLE`; Claude adapter may infer from `agent_id` | see below | The only field a control may use to grant a privilege. Unknown is a value, never a guess. |
| `agent_type` | string or null | Claude `agent_type` (INFERRED, #1100 matrix); launcher env `SAFO_AGENT_TYPE` elsewhere | host or launcher | The persona (implementer, analyst). Distinct from role. Replaces `subagent_type` for dispatch checks. |
| `session_id` | string, 1 to 256 chars, no control characters | the client host (Claude `session_id`, Codex parent `session_id`, Antigravity `rootConversationId`) | host | Same validation as `session_id()` at `src/safo/modes/hooks.py:480`. It names the whole conversation tree, not one worker. |
| `run_id` | string, 32 lowercase hex | launcher env `SAFO_RUN_ID`. When a SHIT lease exists it is the lease id (`LEASE_ID` in `shit/queue_records.py:20`); otherwise the launcher generates 128 random bits | launcher | Identifies one launched worker or lead. Unlike `session_id` it is distinct per worker under Codex and Antigravity. |
| `parent_run_id` | same pattern, or null | launcher env `SAFO_PARENT_RUN_ID` | launcher | Null for a lead started by a human. |
| `attempt` | int >= 1 | launcher env `SAFO_ATTEMPT`; SHIT's `started` record carries the same integer (`shit/queue_records.py:66`, check at :334) | launcher | 1 when there is no queue. |
| `task_id` | string slug or null | launcher env `SAFO_TASK_ID` (SHIT task_id is a slug) | launcher | Optional; added so FAFO can correlate with the queue without reading SHIT. |
| `generation` | int >= 1 or null | launcher env `SAFO_LEASE_GENERATION` | launcher | SHIT lease generation; present only when `run_id` is a lease id. |
| `envelope_source` | enum `launcher`, `host`, `inferred`, `none` | adapter | n-a | Strongest source that decided `role`. Logged with every denial. |

### SHIT id reuse

SHIT has no field named `claim_id`. A claim is the `claimed` queue record, identified by `lease_id` (32 lowercase hex) plus `generation`; an attempt is the `attempt` integer on the `started` record; the actor is `worker` plus `worker_kind` (`ai`, `script`, `human`) and optional `provider` (`shit/queue_records.py:59-66`, :223). The envelope therefore reuses: `lease_id` as `run_id`, `generation`, `attempt`, `task_id`, and `provider`. SHIT `worker_kind` is not a role and SHIT `step` (`draft`, `apply`, `review`) is not a role either; the launcher maps step `review` to role `reviewer`, `draft` and `apply` to `worker`. A lead is never a lease.

SAFO launchers with no SHIT queue (today `safo-codex-run`, whose run id is `secrets.token_hex(8)` at `src/safo/codexrun.py:1411`, 16 hex) change to 32 hex so both id spaces match one pattern. Old ledger rows keep their 16-hex ids; the ledger key `run` is unchanged.

### Environment variables (set by the launcher, read by the adapter)

`SAFO_ROLE`, `SAFO_PROVIDER`, `SAFO_MODEL`, `SAFO_AGENT_TYPE`, `SAFO_RUN_ID`, `SAFO_PARENT_RUN_ID`, `SAFO_ATTEMPT`, `SAFO_TASK_ID`, `SAFO_LEASE_GENERATION`, `SAFO_ENVELOPE_VERSION=1`. Any value that fails its pattern makes that field `unknown`; an invalid `SAFO_ROLE` makes role `unknown`. No variable holds a secret.

## Trust, forgery and fail-closed rules

What a forger can do. The hook process runs as the same user as the worker. The worker cannot change the environment of its own running client, but it can (a) start another client process with any `SAFO_*` values, (b) start a client with none, (c) write any file the user owns. So:

1. `role` from the environment is launcher-attested, not authenticated. No control may treat it as proof of approval, ownership or key possession. Approval stays with the signed key and token mechanisms, which do not read the envelope.
2. A forged environment can only matter in a session it starts itself. A hostile worker launching a nested client with `SAFO_ROLE=worker` gains, at most, a lead-wait exemption in that nested session. That is the accepted residual risk of a discipline rule (the rule is already documented as a speed bump).
3. Unknown never grants. Each control names its strict resolution of `role = unknown` and of any missing, invalid or conflicting field, and that resolution is the one that blocks or warns more:

| Control | role lead | role worker or reviewer | role unknown (strict path) |
|---|---|---|---|
| lead-never-waits | rule applies | exempt (a worker may watch CI) | rule applies (same as today's missing `agent_id`) |
| exemption-file write refusal | applies | applies | applies (it is role-independent) |
| dispatch brief gate (selected by `client == claude-code`; unknown client takes the strict path) | applies | applies | applies |
| pace advisory (Claude usage cache) | read the Claude cache only when `provider = anthropic`; otherwise the advisory says "unknown", never "normal" | same | same as worker |

4. Conflict resolution. `host` evidence can only lower privilege: Claude `agent_id` present with `SAFO_ROLE=lead` gives role `worker` (a sub-agent). Environment saying `worker` with no `agent_id` gives `worker` (a `claude -p` worker is a top-level session). Two launcher-level facts that disagree (for example run record role and env role, once Step 7 exists) give `unknown`.
5. Missing environment, Claude only: no `SAFO_ROLE` keeps today's behavior exactly (`agent_id` present is worker, absent is lead, `envelope_source = inferred`). Missing environment on Codex or Antigravity: role `unknown`, because those payloads carry no agent identity to infer from (INFERRED, #1100 matrix).
6. If the hook does not run, none of this applies. Claude fails open on hook timeout or crash unless `onFailure: block` is set, Antigravity user and workspace hooks fail open, and Codex behavior is not documented (all #1100 matrix, second-hand, UNTESTED). Where a hook fails open, every prevention rule here is detection. The envelope does not fix that; the failure-mode trial in #1099 does.
7. Every denial and warning log row gains `client`, `role`, `envelope_source`, `run_id` (never a secret, never the command text). A control that reads an envelope field it cannot validate logs `envelope=invalid` and takes its strict path; it never raises out of the hook.

## Adapters

One module per client under `src/safo/envelope_adapters/`, each exposing `build(payload: dict, env: Mapping[str, str]) -> Envelope` plus `action(payload) -> Action`. `Action` is the normalized event the controls read: `event` (`session_start`, `pre_action`, `stop`), `kind` (`shell`, `file_write`, `dispatch`, `read_only`, `unknown`), `command` (str or null), `paths` (tuple), `dispatch_prompt`, `dispatch_model`, `dispatch_agent_type` (all null unless `kind = dispatch`), `cwd`, `last_message` and `transcript_ref` (Stop only, both nullable). `read_only` is returned only for a tool in the adapter's explicit read-only allowlist. An adapter that cannot classify a tool returns `kind = unknown`, distinct from every known kind, and `unknown` takes each control's strict path: the exemption-file guard and the dispatch guard treat it as a possible write and deny it. An unmapped tool is never silently allowed; the gap is also recorded in the client's capability row, and it is closed only by adding the tool to the allowlist or to a classified kind.

Labels: VERIFIED means read in a file or document, with the date; INFERRED means second-hand or reasoned, with the reason.

### Claude Code adapter (`claude.py`)

| Payload field | Maps to | Label |
|---|---|---|
| `hook_event_name` (`PreToolUse`, `SessionStart`, `Stop`) | `Action::event` | VERIFIED: used at `src/safo/modes/hooks.py:1677`, `:1451`; `docs/hooks.md:165` read 2026-11-07 for Stop |
| `session_id` | `session_id` | VERIFIED: `src/safo/modes/hooks.py:480` |
| `tool_name` (`Bash`, `Edit`, `Write`, `MultiEdit`, `NotebookEdit`, `Agent`, `Task`) | `Action::kind` | VERIFIED: `src/safo/modes/hooks.py:56-57`, `src/safo/exemptions.py:760` |
| `tool_input.command`, `tool_input.run_in_background` | `Action::command`; background flag stays in the lead-wait check | VERIFIED: `src/safo/modes/hooks.py:1881-1885` |
| `tool_input.file_path`, `notebook_path`, `path` | `Action::paths` | VERIFIED: `src/safo/exemptions.py:845` |
| `tool_input.prompt`, `model`, `subagent_type` | `dispatch_prompt`, `dispatch_model`, `dispatch_agent_type` | VERIFIED: `src/safo/hooks.py:725-731`, `:816` |
| `agent_id` | present gives role `worker`, trust `host` | VERIFIED as read at `src/safo/modes/hooks.py:1879`; the comment there says the host adds it inside a sub-agent; not re-read in vendor docs by this design |
| `agent_type` | `agent_type` | INFERRED: #1100 matrix, 2026-12-14 (no SAFO code reads it today) |
| `cwd` | `Action::cwd` | VERIFIED: `src/safo/modes/hooks.py:1349`, `src/safo/rmguard.py:2444` |
| `source` (SessionStart) | stays in the probe | VERIFIED: `src/safo/modes/hooks.py:1353` |
| `transcript_path`, `last_assistant_message`, `stop_hook_active` (Stop) | `transcript_ref`, `last_message` | VERIFIED: `docs/hooks.md:165` read 2026-11-07; `src/safo/stophook.py:217-233` |
| `permission_mode` | not mapped | VERIFIED present (docs/hooks.md:165), unused |
| model | not in payload; from `SAFO_MODEL` or `dispatch_model` | VERIFIED absent: `src/safo/hooks.py:728` comment |
| Deny output | `hookSpecificOutput::permissionDecision` and exit 2 | VERIFIED: `docs/superpowers/plans/2026-10-07-safo-v0.1.0.md:19243` (marked not checked against current docs there) |

Note: that plan line says the PreToolUse shapes came from prototypes and "the first real session is the check". Treat the Claude `Agent`/`Task` name and `agent_id` semantics as VERIFIED in use, not VERIFIED against current vendor docs.

### Codex CLI adapter (`codex.py`)

All rows INFERRED from the #1100 matrix (vendor docs read 2026-12-14 by the #1100 author; not re-read here; UNTESTED). Step 0 replaces INFERRED with VERIFIED from captured fixtures before Step 4 starts.

| Payload field | Maps to | Label |
|---|---|---|
| PreToolUse event with deny support for "supported tools only" | `Action::event = pre_action` | INFERRED: #1100 matrix |
| parent `session_id` | `session_id` (names the tree, not the worker) | INFERRED: #1100 matrix |
| tool name and input field names | table in the adapter, empty until Step 0 | UNKNOWN: not documented in anything read; invent nothing |
| thread and parent thread ids (app-server only) | not available to a hook; the launcher records them in the run record | INFERRED: #1100 matrix |
| agent identity | none: role comes from `SAFO_ROLE` set by `safo-codex-run`; absent gives `unknown` | INFERRED: matrix says session id only |
| Hook crash or timeout behavior | not documented | UNKNOWN |

Launcher side: `child_env` in `src/safo/codexrun.py:863` builds an allow-list environment and never copies the caller's. Add the envelope variables there, so the worker gets exactly the launcher's values and nothing inherited.

### Antigravity CLI adapter (`antigravity.py`)

All rows INFERRED from the #1100 matrix; same Step 0 rule.

| Payload field | Maps to | Label |
|---|---|---|
| PreToolUse with JSON deny | `Action::event = pre_action` | INFERRED: #1100 matrix |
| `rootConversationId` | `session_id` | INFERRED: #1100 matrix; names the root conversation, shared by subagents |
| tool name and input field names | table in the adapter, empty until Step 0 | UNKNOWN |
| agent identity | none; role from `SAFO_ROLE` (set by the future launcher, using `agy -p` or `agy acp`) | INFERRED |
| Provider and model | never from the client name; `SAFO_PROVIDER` and `SAFO_MODEL` | INFERRED: #1100 handoff says the client name does not fix provider or model |
| Failure behavior | user and workspace hooks fail open; organization hooks fail closed | INFERRED: #1100 matrix, UNTESTED |

## Controls that read Claude fields today

Line numbers are origin/main 13092631.

| Control | Reads today (file:line) | Reads from the envelope instead |
|---|---|---|
| Guard entry and event shape | `src/safo/modes/hooks.py:1654` `tool_name`; `:1677` `hook_event_name`, `tool_input`; `:403` byte scan for `"tool_name"` in the fail-safe path | `Action::kind` and `Action::event`. The byte scan at :403 stays Claude-shaped because it runs before parsing; it gets a per-client key table in Step 6 and its failure still denies. |
| Tool-name constants | `src/safo/modes/hooks.py:56-57` `AGENT_TOOLS`, `BASH_TOOL`; `:1675`, `:1657` | `Action::kind` in (`dispatch`, `shell`) |
| Lead-never-waits | `src/safo/modes/hooks.py:1879` `agent_id`; `:1881-1887` `tool_input`, `hook_event_name` | `envelope::role` (exempt for worker and reviewer; applies for lead and unknown); `Action::command`; `Action::event` |
| Session state key | `src/safo/modes/hooks.py:480-485`, `:1335`, `:1496`, `:1679`, `:1898` `session_id` | `envelope.session_id`; state key adds `run_id` when present so two workers under one Codex session do not share state |
| Shell vendor check | `src/safo/modes/hooks.py:1449-1451` | `Action::command`, `Action::event` |
| Exemption-file write refusal | `src/safo/modes/hooks.py:1514`; `src/safo/exemptions.py:760`, `:843-851` (`WRITE_TOOLS`, `file_path`, `notebook_path`, `path`) | `Action::kind` in (`shell`, `file_write`, `unknown`) and `Action::paths`. Role independent. `unknown` is treated as a possible write and denied unless the adapter lists the tool as `read_only`. A client whose write tools the adapter cannot classify is denied on the strict path and recorded as a coverage gap. |
| Dispatch brief gate (model, subagent type, prompt) | `src/safo/modes/hooks.py:1556` `model`, `subagent_type`; `src/safo/hooks.py:725-731`, `:805`, `:816-836` `prompt`, `model`, `subagent_type`; `:574` `_claude_dispatch` | `Action.dispatch_prompt`, `dispatch_model`, `dispatch_agent_type`; `_claude_dispatch` becomes `envelope::client == claude-code`; provider and client are independent, so the branch never reads `provider`, and an unknown client takes the strict path (the gate applies, as to an unclassified action). Codex and Antigravity dispatch has no Agent tool: it is gated in the launcher (`safo-codex-run` already scans the prompt, `src/safo/codexrun.py:404`) and the same launcher writes the envelope. |
| Pace advisory (warning) | `src/safo/pace_guard.py:77` `tool_name != "Agent"` (misses `Task`); `:79-91` model and `subagent_type` | `Action::kind == dispatch`; model and agent type from the Action. Closes the `Task` miss as a side effect. |
| Pace mode source | `src/safo/hooks.py:569` `_pace_mode`; `src/safo/pace.py:218` `claude-usage.json` | Cache read only when the lead's `provider == anthropic`; any other lead reports mode `unknown` with a reason, never `normal`. Per-provider sources are a separate issue. |
| Merge hint | `src/safo/merge_hint.py:14-17` `tool_name`, `tool_input.command` | `Action::kind == shell`, `Action::command` |
| rm guard | `src/safo/rmguard.py:2435-2444` `tool_name`, `tool_input.command`, `cwd` | `Action::kind == shell`, `Action::command`, `Action::cwd`. Role independent. |
| Session start probe and repo binding | `src/safo/modes/hooks.py:1335`, `:1349`, `:1353` `session_id`, `cwd`, `source` | `envelope.session_id`, `Action::cwd`; `source` stays per client (Claude only until captured) |
| Stop checks (llm-local evidence, unsearched "not found") | `src/safo/stophook.py:217-233` `last_assistant_message`, `stop_hook_active`, `transcript_path` | `Action.last_message`, `Action.transcript_ref`; where an adapter gives no transcript the check reports `skipped: no transcript` visibly, as the control map already says it warns or fails open by design |
| No-weakening and commit checks | not found as hook-payload readers on origin/main (grep for `tool_name` and `tool_input` outside the files above) | Not mapped. The control map #1099 item 4 lists them; the author of Step 6 must locate the reader first. NOT VERIFIED. |

## Implementation steps

Each step is one PR, mergeable alone, with its own tests. Gate for all: the repository's targeted tests plus ruff and mypy as CI runs them. A "failing-first" test is written and shown red before the code.

### Step 0 (research, not code): capture real payloads

Brief for the `researcher`: with an owner-approved, version-pinned install of Codex CLI and Antigravity CLI, and a throwaway directory, record the raw PreToolUse, SessionStart and Stop payloads for a shell call, a file write and a sub-agent, and what a hook that exits non-zero, crashes or times out does. Check that the hook process sees a variable set before the client started. Output: sanitized fixtures `tests/fixtures/envelope/<client>/*.json` and a dated table replacing every INFERRED above. Acceptance: each fixture names the client version and capture date; no secret, host name or account in a fixture. Steps 4 and 5 do not start until it lands; Steps 1 to 3 do not need it.

### Step 1: envelope type and Claude adapter, no behavior change

Files: new `src/safo/envelope.py` (types, patterns, `Envelope`, `Action`, `unknown_envelope()`), new `src/safo/envelope_adapters/__init__.py` and `claude.py`; new `tests/test_envelope.py`, `tests/envelopedata.py`. No existing file changes; nothing imports the module yet.
Tests (failing-first because the module does not exist; each starts as an ImportError):
- `test_envelope_rejects_bad_run_id`: 31 hex, uppercase, 33 chars all give `run_id = None` and no exception.
- `test_envelope_invalid_role_is_unknown`: `SAFO_ROLE=Lead`, `SAFO_ROLE=root`, empty string, 10 KB string all give `role = unknown`.
- `test_claude_adapter_agent_id_present_is_worker_inferred_or_host`: payload from `tests/hooksdata.py` shape plus `agent_id` gives worker and `envelope_source = host`.
- `test_claude_adapter_no_agent_id_no_env_is_lead_inferred`: matches today's rule.
- `test_claude_adapter_env_worker_without_agent_id_is_worker`: the `claude -p` worker case.
- `test_claude_adapter_agent_id_beats_env_lead`: host lowers privilege.
- `test_claude_adapter_dispatch_fields`: `Agent` and `Task` both give `kind = dispatch` with prompt, model, subagent type carried; `Edit`, `Write`, `MultiEdit`, `NotebookEdit` give `file_write` with `paths`.
- `test_adapter_never_reads_prompt_for_identity`: a prompt containing `role: lead` and `SAFO_ROLE=lead` changes nothing.
- `test_unmapped_tool_is_unknown_not_read_only`: an unmapped tool name (and a non-string name) gives `kind = unknown`; only the allowlisted names give `read_only`.
- `test_envelope_build_never_raises`: fuzz of non-dict, nested, huge and non-string values; always returns an Envelope.
- `test_session_id_validation_matches_hooks_session_id`: same accept and reject set as `src/safo/modes/hooks.py:480` (control characters, 257 chars).
Acceptance: all green; `git diff --stat` shows only new files; `pytest -q` for the existing hook tests is unchanged; the module has no import of `safo.modes.hooks` (no cycle).

### Step 2: lead-wait reads the envelope, Claude parity

Files: `src/safo/modes/hooks.py` (`lead_wait`, one call to `envelope_adapters.claude::build`), `tests/test_envelope_leadwait.py`.
Tests: `test_leadwait_parity_matrix`: for each of (agent_id present, absent) x (command waits, does not, `run_in_background` true) the verdict equals the pre-change verdict, table recorded as the expected values before the edit (failing-first: the test calls `lead_wait` through the envelope path and fails on the missing import until wired). `test_leadwait_log_row_has_client_role_source`.
Acceptance: the existing lead-wait tests pass unmodified; no new behavior for Claude with no `SAFO_*` variables.

### Step 3: launcher writes the envelope; worker role honored under Claude

Files: `src/safo/codexrun.py` (`child_env`, `execute`: run id to 32 hex, `ledger_row` gains `client`, `provider`, `role`, `parent_run_id`, `attempt`), `src/safo/envelope.py` (`launcher_env(...)` helper), `tests/test_codexrun.py`, `tests/test_envelope_launcher.py`.
Tests (failing-first):
- `test_child_env_carries_envelope_and_nothing_inherited`: caller env has `SAFO_ROLE=lead`; child env has `SAFO_ROLE=worker` and the launcher's run id; no other caller variable appears.
- `test_run_id_is_32_hex_and_same_in_both_ledger_rows`.
- `test_ledger_row_has_envelope_fields_and_still_no_prompt`.
- `test_leadwait_claude_p_worker_allowed_ci_watch` and `test_leadwait_lead_denied_ci_watch`: Claude adapter, env role worker without `agent_id`, a `gh run watch` command: worker allowed, role lead and unset env denied. This is the first #1103 validation case (Claude).
Acceptance: old ledger rows still parse; a worker started by `safo-codex-run` is labeled `client = codex-cli`, `provider = openai`.

### Step 4: Codex adapter (needs Step 0)

Files: `src/safo/envelope_adapters/codex.py`, `src/safo/guard.py` (entry selects adapter by the hook entry point argument `--client codex`), `tests/test_envelope_codex.py`, fixtures from Step 0.
Tests: `test_codex_worker_ci_watch_allowed` (role worker via env) and `test_codex_lead_ci_watch_denied`, `test_codex_missing_env_is_unknown_and_strict` (unknown is denied the wait), `test_codex_session_id_only_never_gives_role`, `test_codex_unmapped_tool_is_unknown_and_denied_by_strict_path`.
Acceptance: the #1103 validation holds under Codex fixtures: worker running a CI watch allowed, lead denied, unknown denied. An unmapped Codex tool name gives `kind = unknown`, never `read_only`, unless the adapter allowlist names it.

### Step 5: Antigravity adapter (needs Step 0)

Files: `src/safo/envelope_adapters/antigravity.py`, tests and fixtures as Step 4.
Tests: same five cases with `rootConversationId` as `session_id`; `test_antigravity_provider_not_inferred_from_client`.
Acceptance: the #1103 validation holds under Antigravity fixtures.

### Step 6: remaining controls read the Action

Files: `src/safo/pace_guard.py`, `src/safo/merge_hint.py`, `src/safo/rmguard.py`, `src/safo/exemptions.py`, `src/safo/stophook.py`, `src/safo/hooks.py` (`_claude_dispatch`), byte scan at `src/safo/modes/hooks.py:403`. Tests: `test_pace_guard_task_tool_name_warns` (failing-first: the `Task` name is missed today, `src/safo/pace_guard.py:77`), `test_pace_mode_unknown_for_non_anthropic_lead`, `test_exemption_write_refused_via_codex_file_write_fixture`, `test_stop_check_reports_skipped_without_transcript`, `test_failsafe_scan_still_denies_on_unparseable_event_per_client`. One PR per control is acceptable.
Acceptance: Claude behavior byte-identical on the existing fixtures; each non-Claude gap is listed in the capability row, not silently allowed. Add `test_exemption_guard_denies_unknown_kind` and `test_dispatch_guard_denies_unknown_kind`: an unmapped tool name is denied by the strict path of each control, and an unknown client takes the dispatch guard's strict path.

### Step 7: run record and session binding (hardening)

Files: `src/safo/envelope_runs.py`; launcher writes `runs/<run_id>.json` (mode 0600, state folder, never in the repository) with role, client, started time; the hook checks the env against it and binds `session_id` to `run_id` on the first event.
Tests: `test_second_session_claiming_same_run_id_is_unknown`, `test_env_role_disagrees_with_record_is_unknown`, `test_missing_record_with_env_role_worker_is_unknown`. Acceptance: a conflict fails to the strict path and is logged; documented as raising the bar for mistakes, not a same-user boundary.

### Step 8: SHIT and FAFO alignment

A read-only lease cross-check (run_id is a live unexpired lease) and the FAFO field list (`run_id`, `parent_run_id`, `attempt`, `role`, `client`, `provider`, `model`) written to the guard log; no new store. Acceptance: one worker's rows in the guard log, the ledger and a SHIT queue record share the same `run_id`.

## Out of scope

Installing hooks for Codex and Antigravity; hook failure-mode hardening (`onFailure`, timeout alignment); per-provider usage and quota sources; a launcher for Antigravity workers; the memory, review-tier and local-routing work in #1100.

## Owner questions

Q1. Who may set `role = lead` in the environment?
  (a) Recommended: only a human-started client has no `SAFO_ROLE` and gets lead by inference on Claude and `unknown` elsewhere; launchers set only `worker`, `reviewer`, `publisher`. A lead on Codex or Antigravity then runs the strict path (the wait rule applies) with no env at all.
  (b) A `safo lead start` command sets `SAFO_ROLE=lead` and a run id so a lead is attributable in FAFO and the guard log.
  (c) Both: (a) now, (b) in Step 7.

Q2. Which id is the run id when a SHIT lease exists?
  (a) Recommended: the SHIT lease id (32 hex), so one id spans the queue, the ledger and the guard log.
  (b) A new SAFO id kept next to the lease id, so SAFO does not depend on SHIT's format.

Q3. When Step 0 shows a client's hook does not inherit the launch environment, what then?
  (a) Recommended: that client is marked "role unknown" in the capability matrix, its workers take the strict path, and a wrapper-written run record (Step 7) becomes the identity source for it.
  (b) That client may not be used as a worker until the gap closes.
  (c) Accept self-declared role for that client with a visible warning.
