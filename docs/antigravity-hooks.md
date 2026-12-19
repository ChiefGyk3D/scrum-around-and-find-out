# safo-agy-hook: fail-closed Antigravity CLI hook shim

`safo-agy-hook` wraps Claude-protocol SAFO guards (`safo-guard`, `safo-rmguard`, `safo-detachguard`, `safo-merge-hint`, `safo-pool-guard`, `safo hooks probe`, and `safo-idle-check`) so they run under Antigravity CLI lifecycle hooks without failing open on crashes, timeouts, or non-zero exit codes.

It pairs with the Antigravity envelope adapter (`src/safo/envelope_adapters/antigravity.py`), which normalizes Antigravity hook payloads into SAFO's client-neutral `Envelope` and `Action` types (part of issue #1103; see [safo hooks](hooks.md) for the guard rules).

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

## Identity and role rules

`src/safo/envelope_adapters/antigravity.py` builds the normalized envelope:

- `client` is fixed to `"antigravity-cli"` (never read from environment variables).
- `provider` is read only from `SAFO_PROVIDER` (`anthropic`, `openai`, `google`, `local`); it is never inferred from the client name.
- `session_id` is the validated `rootConversationId` (falling back to `conversationId` only when `rootConversationId` is absent).
- `role` checks `SAFO_ENVELOPE_VERSION` (default `"1"`; any other value yields `"unknown"`). When `SAFO_ROLE` is `"worker"`, `"reviewer"`, or `"publisher"`, the adapter accepts it with source `"launcher"`. `SAFO_ROLE=lead`, any invalid value, or an absent `SAFO_ROLE` yields `("unknown", "none")` so controls take their strict path; payload conversation IDs never grant `worker`.
- Tool classification maps `run_command` to `shell`, `write_file` / `edit_file` / `write_to_file` / `replace_file_content` / `multi_replace_file_content` to `file_write`, `invoke_subagent` to `dispatch`. The read-only allowlist includes `update_steps` and `ask_question`. Only `list` and `status` qualify for `manage_task`, and only `list` qualifies for `manage_subagents`. Other actions, including `kill`, return `unknown`, as do `define_subagent`, `send_message`, and `schedule`.

When translating to Claude-compatible guard stdin, `safo-agy-hook` sets `"agent_id"` only when the launcher envelope role is `"worker"` or `"reviewer"` (never for lead, publisher, unknown, differing payload conversation IDs, or text inside a prompt).

## Basic Memory MCP calls

The adapter matches the `name` field in `toolCall` against exact names of the form `mcp__basic-memory__<tool>`. When `name` is absent, it also accepts `mcp_server` set to `basic-memory` and `mcp_tool` set to one of the short names below. The hook shim still requires a named call. Other MCP servers and unlisted tools return `unknown` and the shim denies the call.

- `read_only` covers `bm_project_list`, `bm_list`, `bm_read`, `bm_search`, `bm_recent`, `bm_context`, `read_note`, `search_notes`, `recent_activity`, `list_directory`, `list_memory_projects`, `build_context`, `read_content`, and `view_note`.
- `file_write` covers `bm_write`, `bm_edit`, `bm_move`, `bm_delete`, `bm_canvas`, `canvas`, `write_note`, `edit_note`, `move_note`, `delete_note`, and `sync_changes`. The adapter collects all string values from `path`, `file_path`, `identifier`, `destination_path`, and `folder` in `args`. The shim denies writes with no target or multiple distinct targets, including moves with distinct source and destination paths.

## Payload translation

- `PreToolUse` + allowlisted `read_only` tools -> allowed immediately (`{"decision": "allow"}`, exit `0`) without spawning the inner guard.
- `PreToolUse` + `unknown` (unmapped) tools -> denied fail-closed immediately (`{"decision": "deny", "reason": "safo-agy-hook fail-closed: unmapped tool"}`, exit `0`).
- `PreToolUse` + `run_command` -> `Bash` with `tool_input.command` and `tool_input.run_in_background` (`true` only when `IsDaemon` is boolean `true` or `WaitMsBeforeAsync` is an integer in `0..500`, rejecting negative numbers and booleans).
- `PreToolUse` + `invoke_subagent` -> `Agent` with `tool_input.prompt`, `tool_input.model`, and `tool_input.subagent_type`.
- `PreToolUse` + file write tools -> `Write` with `tool_input.file_path` when the adapter returns one distinct non-empty path. Native tools use `Path`, `TargetFile`, `path`, and `file_path`. Basic Memory tools use the keys listed above. Zero paths or multiple distinct paths deny fail-closed (`"safo-agy-hook fail-closed: ambiguous write target paths"`).
- `SessionStart` -> `SessionStart` with `session_id` and `cwd`.
- `Stop` -> `Stop` with `session_id`, `cwd`, `transcript_path`, and `stop_hook_active` (`true` only when `continuationActive` is boolean `true`).

## CLI usage

Hook mode:

```text
safo-agy-hook --event pre-tool|session-start|stop [--timeout SECONDS] [--silent-allow] -- <guard argv...>
```

- `--event`: required; must match the incoming `hookEventName` (`PreToolUse`, `SessionStart`, or `Stop`).
- `--timeout SECONDS`: total hook budget in seconds covering both stdin reading and inner guard execution (default `10`, maximum `120`). Set this strictly lower than the outer `timeout` in `.agents/hooks.json` so the shim can abort a stalled stdin pipe or kill the guard's process group (`SIGKILL`) and return a fail-closed deny before Antigravity times out and fails open. For `--event pre-tool`, the shim also sets `SAFO_GUARD_TIMEOUT` in the child guard environment to `int(--timeout)` clamped to `1..60` (overwriting any ambient value), so `safo-guard` matches the hook timeout budget instead of cutting 15 s YubiKey touch prompts short at its legacy 10 s default.
- `--silent-allow`: treat exit `0` with empty stdout as `{"decision": "allow"}` (required for silent-on-allow guards such as `safo-guard`, `safo-rmguard`, `safo-detachguard`, and `safo-merge-hint`). Without `--silent-allow`, empty stdout fails closed on `pre-tool`.
- `-- <guard argv...>`: executed directly with no shell, bounded stdin/stdout/stderr, and its own session (`start_new_session=True`).

Template generator (prints to stdout, writes nothing to disk; active only when neither `--event` nor `--` is passed):

```bash
safo-agy-hook --generate-config
safo-agy-hook --generate-config --command-dir /path/to/venv/bin > .agents/hooks.json
```

## Example `.agents/hooks.json`

`safo-agy-hook --generate-config` prints a complete `.agents/hooks.json` template matching Antigravity's schema (flat handler lists for `SessionStart` and `Stop`, `matcher: ".*"` on `safo-guard` so unmapped tools reach the shim, `"run_command"` on shell-only guards, and inner timeouts shorter than outer timeouts):

```json
{
  "safo": {
    "SessionStart": [
      {
        "type": "command",
        "command": "safo-agy-hook --event session-start --timeout 10 -- safo hooks probe",
        "timeout": 15
      }
    ],
    "PreToolUse": [
      {
        "matcher": ".*",
        "hooks": [
          {
            "type": "command",
            "command": "safo-agy-hook --event pre-tool --timeout 20 --silent-allow -- safo-guard",
            "timeout": 25
          }
        ]
      },
      {
        "matcher": "invoke_subagent|run_command",
        "hooks": [
          {
            "type": "command",
            "command": "safo-agy-hook --event pre-tool --timeout 10 --silent-allow -- safo-pool-guard",
            "timeout": 15
          }
        ]
      },
      {
        "matcher": "run_command",
        "hooks": [
          {
            "type": "command",
            "command": "safo-agy-hook --event pre-tool --timeout 10 --silent-allow -- safo-rmguard",
            "timeout": 15
          },
          {
            "type": "command",
            "command": "safo-agy-hook --event pre-tool --timeout 10 --silent-allow -- safo-detachguard",
            "timeout": 15
          },
          {
            "type": "command",
            "command": "safo-agy-hook --event pre-tool --timeout 10 --silent-allow -- safo-merge-hint",
            "timeout": 15
          }
        ]
      }
    ],
    "Stop": [
      {
        "type": "command",
        "command": "safo-agy-hook --event stop --timeout 10 -- safo-idle-check",
        "timeout": 15
      }
    ]
  }
}
```

## Portable edition (SHIT)

The Antigravity envelope adapter (`src/safo/envelope_adapters/antigravity.py`) and fail-closed `safo-agy-hook` shim contain no hardcoded maintainer paths, hostnames, accounts, or boards (`--command-dir` makes executable paths configurable). They are candidates to port to the portable edition (SHIT, Strategic-Herding-of-IT-Tasks) as configurable multi-client hook tooling when SHIT adopts hook adapters.

## Limits

- If Antigravity itself cannot find or launch `safo-agy-hook`, or if the outer `.agents/hooks.json` timeout expires before `--timeout`, Antigravity user and workspace hooks still fail open. Keep `--timeout` well below the outer `timeout` and use absolute paths via `--command-dir` when the venv is not on the default `PATH`.
- `SAFO_ROLE` and `SAFO_RUN_ID` set on `agy -p` propagate to hook processes (verified on Antigravity 1.5.31), but environment variables are launcher attestations, not cryptographic proof against a same-user process.
