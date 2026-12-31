# safo-agy-hook: fail-closed Antigravity CLI hook shim

`safo-agy-hook` translates between Antigravity CLI lifecycle hooks and Claude-protocol guards. The SAFO-only template checks tool use, dispatch pace, shell commands, and pool capacity. It runs `safo hooks probe` at session start and `safo hooks stop` before `safo-idle-check` at stop.

It pairs with the Antigravity envelope adapter (`src/safo/envelope_adapters/antigravity.py`), which normalizes Antigravity hook payloads into SAFO's client-neutral `Envelope` and `Action` types. See [safo hooks](hooks.md) for the guard rules.

## Why a shim is required (Antigravity CLI 1.5.31)

Live verification against Antigravity CLI 1.5.31 (2026-12-15) confirmed two protocol differences from Claude Code:

1. **User and workspace hooks fail open on errors.** A non-zero exit code (including exit 2), a timeout, a crash, or unrecognized JSON keys on stdout cause Antigravity to log the error and run the tool anyway.
2. **Strict camelCase protojson on stdin and stdout.** Antigravity sends camelCase payloads (`hookEventName`, `rootConversationId`, `conversationId`, `toolCall` fields `name` and `args`, `continuationActive`) and expects strict protojson responses:
   - `PreToolUse` deny: exit `0` with `{"decision": "deny", "reason": "..."}`.
   - `PreToolUse` allow: exit `0` with `{"decision": "allow"}` (and optional `"reason"` for warnings).
   - `SessionStart`: exit `0` with `{}` or `{"injectSteps": [{"systemMessage": {"systemMessage": "..."}}]}`.
   - `Stop`: exit `0` with `{}` (allow stop) or `{"decision": "continue", "reason": "..."}` (block stop).

Because of (1), `safo-agy-hook` **always exits `0` in hook mode**:

- On `pre-tool`, any inner guard crash, non-zero exit code, signal, timeout (including a stalled stdin pipe), missing binary, oversize stream, invalid or duplicate-key JSON, empty stdout without `--silent-allow`, malformed stdin event, ambiguous multi-path write, unmapped tool, or invalid hook CLI flags produces `{"decision": "deny", "reason": "safo-agy-hook fail-closed: ..."}` with exit `0`. When an inner guard exits `2`, only structured JSON denial text (`permissionDecisionReason` inside `hookSpecificOutput`, or `reason`) is forwarded; arbitrary stderr is never forwarded and falls back to `"safo-agy-hook: denied by guard"`.
- On `stop`, when the inner guard crashes, times out, exits non-zero (other than 2), emits invalid JSON, or exceeds output bounds, `safo-agy-hook` returns `{"decision": "continue", "reason": "safo-agy-hook fail-closed: stop guard failed (<category>)"}` (exit `0`) when `continuationActive` is not `true`, and `{}` (exit `0`) when `continuationActive` is `true` so a broken stop guard cannot trap the agent in an infinite continuation loop.

## Basic Memory MCP calls

The adapter matches the `name` field in `toolCall` against exact names of the form `mcp__basic-memory__<tool>`. When `name` is absent, it also accepts `mcp_server` set to `basic-memory` and `mcp_tool` set to one of the short names below. The hook shim still requires a named call. Other MCP servers and unlisted tools return `unknown` and the shim denies the call.

- `read_only` covers `bm_project_list`, `bm_list`, `bm_read`, `bm_search`, `bm_recent`, `bm_context`, `read_note`, `search_notes`, `recent_activity`, `list_directory`, `list_memory_projects`, `build_context`, `read_content`, and `view_note`.
- `file_write` covers `bm_write`, `bm_edit`, `bm_move`, `bm_delete`, `bm_canvas`, `canvas`, `write_note`, `edit_note`, `move_note`, `delete_note`, and `sync_changes`. The adapter collects all string values from `path`, `file_path`, `identifier`, `destination_path`, and `folder` in `args`. The shim denies missing or ambiguous targets, including moves with distinct source and destination paths. Even with a single target, it denies Basic Memory writes as `unmapped write tool` because it only translates native write payloads.

## Coordination policy

The adapter treats `update_steps`, `ask_question`, `manage_task` with `Action="list"` or `Action="status"`, and `manage_subagents` with `Action="list"` as `read_only`. All other actions for these two management tools, including `kill`, return `unknown`. The shim denies them along with `define_subagent`, `send_message`, and `schedule`. The separate [swarm rules](#swarm-actions) still apply.

## Identity and role rules

**Policy change.** The tool summary below includes the previous allowance for `manage_task` with `Action="kill"`. The [current policy](#coordination-policy) denies that call.

`src/safo/envelope_adapters/antigravity.py` builds the normalized envelope:

- `client` is fixed to `"antigravity-cli"` (never read from environment variables).
- `provider` is read only from `SAFO_PROVIDER` (`anthropic`, `openai`, `google`, `local`); it is never inferred from the client name.
- `session_id` is the validated `rootConversationId` (falling back to `conversationId` only when `rootConversationId` is absent).
- `role` checks `SAFO_ENVELOPE_VERSION` (default `"1"`; any other value yields `"unknown"`). When `SAFO_ROLE` is `"worker"`, `"reviewer"`, or `"publisher"`, the adapter accepts it with source `"launcher"`. `SAFO_ROLE=lead`, any invalid value, or an absent `SAFO_ROLE` yields `("unknown", "none")` so controls take their strict path; payload conversation IDs never grant `worker`.
- The adapter classifies `run_command` as `shell`, the five write tools as `file_write`, and `invoke_subagent` and valid `run_workflow` calls as `dispatch`. The `swarm` action determines its classification. Allowlisted coordination tools and `manage_task` actions `list`, `status`, and `kill` are `read_only`. Unmapped calls such as `manage_task` with `Action="send_input"` return `kind="unknown"`.

The shim supplies Claude-compatible identity fields to guards such as `lead-role-guard`. These fields leave the envelope role unchanged.

- For a launcher worker or reviewer, `agent_id` uses the validated run ID, then the validated conversation ID, then the role. `agent_type` uses `SAFO_AGENT_TYPE` or defaults to the role.
- For other roles, two valid, distinct `rootConversationId` and `conversationId` values identify a native Antigravity subagent. The shim sets `agent_id` to the conversation ID and `agent_type` to `SAFO_AGENT_TYPE` or `subagent`.
- If either ID is absent or invalid, or both IDs match, the shim omits both fields for these other roles. This keeps lead restrictions active.

## Payload translation

For `safo-pool-guard`, the pre-tool shim appends `--host-client antigravity-cli` after validating the guard command. It forwards validated `swarm` dispatches, model switches, and `run_workflow` calls with their native arguments. It also passes through `extra_models` on `invoke_subagent` for the pool check.

- `PreToolUse` + allowlisted `read_only` tools -> allowed immediately (`{"decision": "allow"}`, exit `0`) without spawning the inner guard.
  - `update_focus` requires an exact empty `{}` `args` object in `toolCall`. The adapter classifies any field, missing arguments, or a non-object value as `unknown`. The tool name must match exactly.
  - `search_web` and `read_url_content` are read-only. Native `web_fetch` and `curl` remain unmapped. A `curl` command in `run_command` goes through the shell guards.
- `PreToolUse` + `unknown` (unmapped) tools -> denied fail-closed immediately (`{"decision": "deny", "reason": "safo-agy-hook fail-closed: unmapped tool"}`, exit `0`).
- `PreToolUse` + `run_command` -> `Bash` with `tool_input.command` and `tool_input.run_in_background` (`true` only when `IsDaemon` is boolean `true` or `WaitMsBeforeAsync` is an integer in `0..500`, rejecting negative numbers and booleans).
- `PreToolUse` + `invoke_subagent` -> `Agent` with `tool_input.prompt`, `tool_input.model`, `tool_input.subagent_type`, and `tool_input.description` from `Role` when present.
- File writes require a single unambiguous non-empty path across `Path`, `TargetFile`, `path`, and `file_path`. All translated writes carry `tool_input.file_path`.
  - `write_file` requires `Content` and `write_to_file` requires `CodeContent`. The shim forwards the exact string as `Write` content and denies missing, non-string, or conflicting fields.
  - `edit_file` and `replace_file_content` become `Edit` with `old_string` and `new_string` from the target and replacement fields.
  - `edit_file` with `Edits` and `multi_replace_file_content` with `ReplacementChunks` become `MultiEdit` with a nonempty `edits` list. Each edit requires a string target and replacement. Mixing list and single-edit fields or including a malformed entry denies the whole request.
- `PreToolUse` also forwards `transcriptPath` as `transcript_path` when available.
- `SessionStart` -> `SessionStart` with `session_id` and `cwd`.
- `Stop` -> `Stop` with `session_id`, `cwd`, `transcript_path`, and `stop_hook_active` (`true` only when `continuationActive` is boolean `true`).

### Browser and research dispatches

SAFO waives the required issue reference and local-LLM step only for a trusted Antigravity `invoke_subagent` dispatch with a nonblank `Prompt`, an exact `TypeName` of `browser`, and an effective concrete Gemini model ID or display name. Antigravity `research` dispatches remain governed by the audited read-only issue marker rule (`issue: n/a - <reason>` outside fenced code blocks) and fail closed without an issue reference or audited marker. A missing `Model` or `inherit` resolves to the host model as described below. Unresolved `inherit`, Opus, Fable, cyber-tier targets, and unknown models do not qualify. A `Role` description, a workflow, or a swarm action cannot grant the exemption.

Use a concrete Gemini model ID or display name. The guard rejects extra internal whitespace and the unresolved aliases `pro`, `flash`, and `flash_lite`, including when inherited from the host.

Any `issue:` marker anywhere in a `browser` prompt triggers tracking validation, even inside a quote or list. A malformed reference cannot qualify as an omitted reference. SAFO still checks model approvals, pace, and material restrictions. Pool limits and independent external guards still apply.

Configure the external `agent-dispatch-guard` with an absolute path and no arguments. Use a version that accepts `--host-client`. For pre-tool dispatches and model switches, the shim appends `--host-client antigravity-cli` to verified `safo-guard` and `agent-dispatch-guard` commands (and to verified `safo-pool-guard` commands on pre-tool events). The resolved executable must have the same basename as the requested guard. Neither JSON nor environment variables supply this identity.

### Swarm actions

The shim allows `post_message`, `read_board`, and `swarm_wait` as `read_only`. For `swarm`, use the lowercase `action` field. Unknown actions are denied.

| Action | Guard behavior |
| --- | --- |
| `status`, `models` | Read-only. |
| `title`, `kill` | Treated as read-only for dispatch checks. Setting a title requires a nonblank `title`. Stopping a worker requires a nonblank `name`. |
| `add` | Dispatches as `Agent`. Requires nonblank `name` and `brief`. The shim appends each task to the brief on a separate line. |
| `model` | Translates to `SwarmModel` (`model_switch`). Supply a `model` and a nonblank worker `name`. An omitted name or a coordinator, lead, root, or self target requires explicit owner approval. The guard checks the model without requiring a brief. |

The only optional fields for `add` are `model`, `tasks` (1 to 32 nonblank strings), `n` (integer from 1 to 16), `fork` (nonblank string), and `workspace` (`inherit`, `share`, or `branch`). Omitting `model` or specifying `inherit` uses the lead model from `SAFO_MODEL` or, as a fallback, `modelName`. If the host model is missing, blank, or still `inherit`, the guard denies inherited dispatches even in warn mode with an empty approval policy. This also applies to `invoke_subagent` with `Model="inherit"` and to the lead model for `run_workflow`. An unrecognized Gemini name remains subject to the unknown-model check.

An owner can approve a coordinator switch through the trusted launcher environment by setting `SAFO_OWNER_COORDINATOR_MODEL` to the exact `<root-session-id>:<model-id>` pair for the session. A tool argument or brief cannot grant that approval. The normal model and quota checks still apply.

### Dispatch limits and lead advice

After the main guard allows a dispatch or model switch, the shim checks third-party quota and active workers. A missing or unreadable quota reading, weekly use at the configured ceiling (40% by default), or damped weekly pace at 1.0x or higher blocks third-party work. The default limit is two concurrent workers, dropping to one at 25% weekly use. Use a fresh reviewer for each PR. The shim refuses forked third-party reviews and reviews naming multiple distinct PR numbers.

Native dispatches and standalone `safo-agy-run` Sonnet launches share the same reservation lock, weekly ceiling (`router.third_party_weekly_pct`) and concurrency cap (`router.max_concurrent_3p`). The launcher checks the account's cached `3p-weekly` usage and counts native reservations and active launcher runs before recording its start under the lock. It exits 2 without starting a worker if a limit is reached or admission cannot be verified. A completed third-party child Stop releases one slot for its root session. Missing Stop events, including a later guard refusing a dispatch, can leave a conservative reservation for up to 61 minutes. A workflow counts literal model uses and implicit child calls statically. The hook denies third-party workflows when it cannot bound the number of workers.

The launcher may supply `SAFO_TASK_CLASS`, `SAFO_TASK_EFFORT`, comma-separated `SAFO_TASK_LABELS`, newline-separated `SAFO_TASK_PATHS`, `SAFO_TASK_FILE_COUNT` and `SAFO_TASK_DIFF_LINES`. Conflicting launcher and brief task classes block dispatch. Sensitive target paths require at least T2. T0 through T2 require proof for Neon High or Sonnet High. Only the launcher can attest `SAFO_ESCALATION_PROOF`. Round one requires `owner-override`. From `SAFO_ATTEMPT=2`, the router also recognizes `high-findings`, `repeated-test-failure` and `failed-revert-proof`. Sonnet normally uses Low or Medium.

Root SessionStart uses `SAFO_MODEL` or the host's `modelName` and fresh Gemini pace. It may suggest `/model` once per session and task change. Light work or pace at the configured threshold favors Neon Medium. Complex work below that threshold favors the Neon orchestrator. Other work uses `router.lead_model`. This advice never switches a model or denies a call. Missing signals or conflicting host model identifiers produce no hint.

Model switches and explicit model choices inside workflows require a concrete, allowlisted Gemini or supported third-party model. The guard denies `inherit`, cyber-tier models, models requiring approval under the policy or `agents.yaml`, and requests it cannot evaluate because the approval policy is invalid.

### Workflow dispatch

`run_workflow` requires exactly one of `Script` or `ScriptPath`. A null value counts as a supplied key and is invalid. The only other supported fields are `Description`, `Cwd`, `Args`, and `WaitMsBeforeAsync`.

- Supply nonblank UTF-8 Python source of at most 262,144 bytes. A `ScriptPath` must be a normalized absolute path to a regular file with one hard link. Root must own the file and every parent directory. Symlinks and group or other write permissions are forbidden throughout the path.
- The adapter accepts expression statements, plain assignments, `if`, `for`, and `pass`. It rejects imports and lambdas. The only permitted calls are direct calls to `agent`, `parallel`, `pipeline`, `invoke_subagent`, `swarm`, `print`, and `dict`. Assignment and loop targets must be plain names or flat tuples or lists of names. Scripts cannot rebind the primitives, mutate job fields, unpack arguments, or compute dictionary keys. The adapter rejects assignment expressions, comprehensions, generator expressions, and the `|` operator. Calls to `dict` accept only keyword arguments. Values for `model` and `Model` must be string literals.
- The shim sends the optional description and the source text to the dispatch guard as the `Agent` prompt. It checks the lead model for the dispatch and passes explicit inner models in `extra_models`. The adapter rejects references to Opus, Fable, GPT-6-Sol, or cyber-tier models in either the description or the source.

## CLI usage

Hook mode:

```text
safo-agy-hook --event pre-tool|session-start|stop [--timeout SECONDS] [--silent-allow] -- <guard argv...>
```

- `--event`: required; must match the incoming `hookEventName` (`PreToolUse`, `SessionStart`, or `Stop`).
- `--timeout SECONDS`: total hook budget in seconds covering both stdin reading and inner guard execution (default `10`, maximum `120`). Set this strictly lower than the outer `timeout` in `.agents/hooks.json` so the shim can abort a stalled stdin pipe or kill the guard's process group (`SIGKILL`) and return a fail-closed deny before Antigravity times out and fails open. For `--event pre-tool`, the shim also sets `SAFO_GUARD_TIMEOUT` in the child guard environment to `int(--timeout)` clamped to `1..60` (overwriting any ambient value), so `safo-guard` matches the hook timeout budget instead of cutting 15 s YubiKey touch prompts short at its legacy 10 s default.
- `--silent-allow`: treat exit `0` with empty stdout as `{"decision": "allow"}` (required for silent-on-allow guards such as `safo-guard`, `safo-rmguard`, `safo-detachguard`, and `safo-merge-hint`). Without `--silent-allow`, empty stdout fails closed on `pre-tool`.
- `-- <guard argv...>`: executed directly with no shell, bounded stdin/stdout/stderr, and its own session (`start_new_session=True`).

Each event accepts only its listed guard commands and arguments. Bare SAFO names resolve only beside the resolved Python interpreter. The shim ignores `PATH` for guard lookup. Every directory from the guard to the filesystem root, including the resolved target’s parents, must belong to root or the effective user and forbid group and other writes. This excludes guards under `/tmp`. External tools require absolute paths. The executable and resolved target must belong to the current user or root. The target must be a regular executable file with no group or other write permission.

## Generate a template

The generator prints JSON to stdout. The following options apply only to `--generate-config`.

- `--command-dir` sets the absolute directory containing the shim and SAFO executables. All generated commands use absolute paths. The default is the directory containing the resolved Python interpreter. If a virtual environment links to a system interpreter, specify the virtual environment’s bin directory explicitly.
- `--tools-dir` selects an absolute directory containing all seven parity tools. By default the generator checks `~/dotfiles/claude/tools`. The directory and each regular executable must belong to root or the effective user and forbid group and other writes. Symlinks are rejected. Missing or unsafe tools cause exit 2 with no JSON. The shim runs `llm-route-probe` before the session probe, `agent-dispatch-guard` before `safo-pace-guard` on dispatch, and both `no-weakening-guard` (5 seconds) and `lead-role-guard` (10 seconds) on all five file write tools and `run_command`. It runs `commit-check` and `lead-text-guard` before the shell-only SAFO guards and `stop-idle-guard` after `safo-idle-check`.
- `--without-tools-dir` explicitly generates a SAFO-only configuration and skips all seven parity tools. It conflicts with `--tools-dir`.
- `--include-review-gate` adds `safo-review-gate` only for `run_command`. Enable this separately when the executable is available in the selected SAFO bin directory.

The generator does not check installation. Check that the selected executables are available before using the template.

```bash
safo-agy-hook --generate-config
safo-agy-hook --generate-config --without-tools-dir --command-dir /opt/safo/bin
safo-agy-hook --generate-config --tools-dir /path/to/tools --include-review-gate
```

## Example `.agents/hooks.json`

`safo-agy-hook --generate-config --without-tools-dir --command-dir /opt/safo/bin` prints a complete `.agents/hooks.json` template matching Antigravity's schema (flat handler lists for `SessionStart` and `Stop`, `matcher: ".*"` on `safo-guard` so unmapped tools reach the shim, `"run_command"` on shell-only guards, and inner timeouts shorter than outer timeouts):

```json
{
  "safo": {
    "SessionStart": [
      {
        "type": "command",
        "command": "/opt/safo/bin/safo-agy-hook --event session-start --timeout 10 -- /opt/safo/bin/safo hooks probe",
        "timeout": 15
      }
    ],
    "PreToolUse": [
      {
        "matcher": ".*",
        "hooks": [
          {
            "type": "command",
            "command": "/opt/safo/bin/safo-agy-hook --event pre-tool --timeout 20 --silent-allow -- /opt/safo/bin/safo-guard",
            "timeout": 25
          }
        ]
      },
      {
        "matcher": "invoke_subagent|swarm|run_workflow|run_command",
        "hooks": [
          {
            "type": "command",
            "command": "/opt/safo/bin/safo-agy-hook --event pre-tool --timeout 10 --silent-allow -- /opt/safo/bin/safo-pool-guard",
            "timeout": 15
          }
        ]
      },
      {
        "matcher": "invoke_subagent",
        "hooks": [
          {
            "type": "command",
            "command": "/opt/safo/bin/safo-agy-hook --event pre-tool --timeout 10 --silent-allow -- /opt/safo/bin/safo-pace-guard",
            "timeout": 15
          }
        ]
      },
      {
        "matcher": "run_command",
        "hooks": [
          {
            "type": "command",
            "command": "/opt/safo/bin/safo-agy-hook --event pre-tool --timeout 10 --silent-allow -- /opt/safo/bin/safo-rmguard",
            "timeout": 15
          },
          {
            "type": "command",
            "command": "/opt/safo/bin/safo-agy-hook --event pre-tool --timeout 10 --silent-allow -- /opt/safo/bin/safo-clone-guard",
            "timeout": 15
          },
          {
            "type": "command",
            "command": "/opt/safo/bin/safo-agy-hook --event pre-tool --timeout 10 --silent-allow -- /opt/safo/bin/safo-detachguard",
            "timeout": 15
          },
          {
            "type": "command",
            "command": "/opt/safo/bin/safo-agy-hook --event pre-tool --timeout 10 --silent-allow -- /opt/safo/bin/safo-merge-hint",
            "timeout": 15
          }
        ]
      }
    ],
    "Stop": [
      {
        "type": "command",
        "command": "/opt/safo/bin/safo-agy-hook --event stop --timeout 10 -- /opt/safo/bin/safo hooks stop",
        "timeout": 15
      },
      {
        "type": "command",
        "command": "/opt/safo/bin/safo-agy-hook --event stop --timeout 10 -- /opt/safo/bin/safo-idle-check",
        "timeout": 15
      }
    ]
  }
}
```

## Check the installed settings

An explicit `--settings PATH` takes priority. Otherwise `safo hooks status` and
`safo hooks status --client antigravity` inspect the first existing Antigravity file in this order.

1. Workspace `.agents/hooks.json`
2. `~/.agents/hooks.json`
3. `~/.gemini/antigravity-cli/hooks.json`
4. `~/.gemini/config/hooks.json`
5. `~/.gemini/config/plugins/safo/hooks.json`

An unreadable file stops the search. Auto mode also reports `~/.claude/settings.json` when present
and defaults to Claude when no Antigravity file exists. Status reads commands without running them and checks
that each shim timeout is strictly shorter than its outer timeout.

## Portable edition (SHIT)

The Antigravity envelope adapter (`src/safo/envelope_adapters/antigravity.py`) and fail-closed `safo-agy-hook` shim contain no hardcoded maintainer paths, hostnames, accounts, or boards (`--command-dir` and `--tools-dir` make executable paths configurable). They are candidates to port to the portable edition (SHIT, Strategic-Herding-of-IT-Tasks) as configurable multi-client hook tooling when SHIT adopts hook adapters.

## Limits

- If Antigravity itself cannot find or launch `safo-agy-hook`, or if the outer `.agents/hooks.json` timeout expires before `--timeout`, Antigravity user and workspace hooks still fail open. Keep `--timeout` well below the outer `timeout` and verify that the generated absolute paths point to installed executables.
- `SAFO_ROLE` and `SAFO_RUN_ID` set on `agy -p` propagate to hook processes (verified on Antigravity 1.5.31), but environment variables are launcher attestations, not cryptographic proof against a same-user process.
