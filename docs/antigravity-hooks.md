# safo-agy-hook: fail-closed Antigravity CLI hook shim

`safo-agy-hook` wraps Claude-protocol SAFO guards (`safo-guard`, `safo-rmguard`, `safo-detachguard`, `safo-merge-hint`, `safo hooks probe`, and `safo-idle-check`) so they run under Antigravity CLI lifecycle hooks without failing open on crashes, timeouts, or non-zero exit codes.

It pairs with the Antigravity envelope adapter (`src/safo/envelope_adapters/antigravity.py`), which normalizes Antigravity hook payloads into SAFO's client-neutral `Envelope` and `Action` types (part of issue #1103; see [safo hooks](hooks.md) for the guard rules).

## Why a shim is required (Antigravity CLI 1.5.31)

Live verification against Antigravity CLI 1.5.31 (2026-12-15) confirmed two protocol differences from Claude Code:

1. **User and workspace hooks fail open on errors.** A non-zero exit code (including exit 2), a timeout, a crash, or unrecognized JSON keys on stdout cause Antigravity to log the error and run the tool anyway.
2. **Strict camelCase protojson on stdin and stdout.** Antigravity sends camelCase payloads (`hookEventName`, `rootConversationId`, `conversationId`, `toolCall.name`, `toolCall.args`, `continuationActive`) and expects strict protojson responses:
   - `PreToolUse` deny: exit `0` with `{"decision": "deny", "reason": "..."}`.
   - `PreToolUse` allow: exit `0` with `{"decision": "allow"}` (and optional `"reason"` for warnings).
   - `SessionStart`: exit `0` with `{}` or `{"injectSteps": [{"systemMessage": {"systemMessage": "..."}}]}`.
   - `Stop`: exit `0` with `{}` (allow stop) or `{"decision": "continue", "reason": "..."}` (block stop).

Because of (1), `safo-agy-hook` **always exits `0` in hook mode**. For `pre-tool`, any inner guard crash, non-zero exit code, signal, timeout, missing binary, oversize stream, invalid or duplicate-key JSON, empty stdout without `--silent-allow`, or malformed stdin event produces `{"decision": "deny", "reason": "safo-agy-hook fail-closed: ..."}` with exit `0`.

## Identity and role rules

`src/safo/envelope_adapters/antigravity.py` builds the normalized envelope:

- `client` is fixed to `"antigravity-cli"` (never read from environment variables).
- `provider` is read only from `SAFO_PROVIDER` (`anthropic`, `openai`, `google`, `local`); it is never inferred from the client name.
- `session_id` is the validated `rootConversationId` (falling back to `conversationId` only when `rootConversationId` is absent).
- `role` checks `SAFO_ENVELOPE_VERSION` (default `"1"`; any other value yields `"unknown"`). When `SAFO_ROLE` is `"worker"`, `"reviewer"`, or `"publisher"`, the adapter accepts it with source `"launcher"`. `SAFO_ROLE=lead` and any invalid value yield `"unknown"` (launchers never set lead). When `SAFO_ROLE` is absent, a valid `conversationId != rootConversationId` identifies a subagent (`role="worker"`, `envelope_source="host"`); a root conversation (`conversationId == rootConversationId`) yields `"unknown"` so controls take their strict path.
- Tool classification maps `run_command` to `shell`, `write_file` / `edit_file` / `write_to_file` / `replace_file_content` / `multi_replace_file_content` to `file_write`, `invoke_subagent` to `dispatch`, and an explicit allowlist of 11 read-only tools to `read_only`. Unmapped tools (such as `run_workflow` and `swarm`) return `kind="unknown"`.

When translating to Claude-compatible guard stdin, `safo-agy-hook` sets `"agent_id"` only when the envelope role is `"worker"` or `"reviewer"` (never for lead, publisher, unknown, or text inside a prompt).

## Payload translation

- `PreToolUse` + `run_command` -> `Bash` with `tool_input.command` and `tool_input.run_in_background` (`true` only when `IsDaemon` is boolean `true` or `WaitMsBeforeAsync` is an integer `<= 500`, rejecting booleans).
- `PreToolUse` + `invoke_subagent` -> `Agent` with `tool_input.prompt`, `tool_input.model`, and `tool_input.subagent_type`.
- `PreToolUse` + file write tools -> `Write` with `tool_input.file_path` (first string from `Path`, `TargetFile`, `path`, or `file_path`).
- `SessionStart` -> `SessionStart` with `session_id` and `cwd`.
- `Stop` -> `Stop` with `session_id`, `cwd`, `transcript_path`, and `stop_hook_active` (`true` only when `continuationActive` is boolean `true`).

## CLI usage

Hook mode:

```text
safo-agy-hook --event pre-tool|session-start|stop [--timeout SECONDS] [--silent-allow] -- <guard argv...>
```

- `--event`: required; must match the incoming `hookEventName` (`PreToolUse`, `SessionStart`, or `Stop`).
- `--timeout SECONDS`: inner guard timeout in seconds (default `10`, maximum `120`). Set this strictly lower than the outer `timeout` in `.agents/hooks.json` so the shim can kill the guard's process group (`SIGKILL`) and return a fail-closed deny before Antigravity times out and fails open.
- `--silent-allow`: treat exit `0` with empty stdout as `{"decision": "allow"}` (required for silent-on-allow guards such as `safo-guard`, `safo-rmguard`, `safo-detachguard`, and `safo-merge-hint`). Without `--silent-allow`, empty stdout fails closed on `pre-tool`.
- `-- <guard argv...>`: executed directly with no shell, bounded stdin/stdout/stderr, and its own session (`start_new_session=True`).

Template generator (prints to stdout, writes nothing to disk):

```bash
safo-agy-hook --generate-config
safo-agy-hook --generate-config --command-dir /path/to/venv/bin > .agents/hooks.json
```

## Example `.agents/hooks.json`

`safo-agy-hook --generate-config` prints a complete `.agents/hooks.json` template matching Antigravity's schema (flat handler lists for `SessionStart` and `Stop`, matcher groups for `PreToolUse`, and inner timeouts shorter than outer timeouts):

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
        "matcher": "run_command|invoke_subagent|write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content",
        "hooks": [
          {
            "type": "command",
            "command": "safo-agy-hook --event pre-tool --timeout 20 --silent-allow -- safo-guard",
            "timeout": 25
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

## Limits

- If Antigravity itself cannot find or launch `safo-agy-hook`, or if the outer `.agents/hooks.json` timeout expires before `--timeout`, Antigravity user and workspace hooks still fail open. Keep `--timeout` well below the outer `timeout` and use absolute paths via `--command-dir` when the venv is not on the default `PATH`.
- `SAFO_ROLE` and `SAFO_RUN_ID` set on `agy -p` propagate to hook processes (verified on Antigravity 1.5.31), but environment variables are launcher attestations, not cryptographic proof against a same-user process.
