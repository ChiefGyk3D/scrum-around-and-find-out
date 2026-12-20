# safo-pool-guard

`safo-pool-guard` is a PreToolUse hook that makes pool balance mechanical (#1129). Brief text that asks the lead to
spread work over the Gemini, third-party Sonnet, Claude Code and Codex pools is only advice. This hook reads the last
known quota numbers from local files and refuses a worker launch aimed at a pool that is clearly hotter than a cooler
worker pool. The refusal names the live percentages and the exact command to run instead.

It follows the Claude hook protocol: one bounded JSON event on stdin, exit `0` and no output to allow, exit `2` with one
sanitized line on stderr to deny (the same reason is also written to stdout as a `hookSpecificOutput` deny so
`safo-agy-hook` can pass it on). It makes no network call and starts no subprocess.

## Pools

| Pool | What it is | Worker pool |
| --- | --- | --- |
| `agy-gemini` | Antigravity Gemini (the lead) | no: Gemini stays the lead |
| `agy-sonnet-3p` | Antigravity third-party Sonnet | yes |
| `claude-code` | Claude Code Sonnet | yes |
| `codex-general` | Codex general classes | yes |

## What is judged

- `Agent` / `invoke_subagent`: the model decides the pool. An omitted model, `inherit`, `pro`, `flash`, `flash_lite`
  or any name that starts with the vendor word for the Gemini family is `agy-gemini`. A name holding `sonnet`, `haiku`, `opus` or `claude` is `claude-code`. Any other model is
  allowed. The `research` and `image-generator` subagents are exempt unless `agy-gemini` is at 95% or more (weekly or 5h).

- `Bash` / `run_command`: launches of `safo-agy-run`, `safo-claude-run` and `safo-codex-run`, by program name or
  `python -m` with the agyrun, clauderun or codexrun module, also inside `bash -c`. Every other command is allowed at once.

  - `safo-agy-run`: Gemini classes (`implementer-gemini`, `review-gemini`, `fast-gemini`, `gemini-worker`) are
    `agy-gemini`; Sonnet classes (`implementer-sonnet`, `review-sonnet`, `sonnet-worker`, `sonnet-review`) are
    `agy-sonnet-3p`; `research` and `gemini-research` follow the research exemption.

  - `safo-claude-run`: `claude-code`. `safo-codex-run`: `codex-general`.

  - `safo-codex-run --class security` (and `security-report`, `security-handoff`, `security-remediation`) is ALWAYS
    allowed. Adversarial security review is never blocked by balance rules.

- Every other tool is allowed unread.

## Rules (block mode)

A launch aimed at pool T is denied when a fresh worker pool C (not T, not Gemini, under 95% on every present window;
with a fresh weekly reading for rules 1 and 2, and a confirmed 5h reading for rule 3) has:

1. spread: the target's weekly percent minus the coolest pool's weekly percent is at least `spread_pct` (default 8); ties within 1 point go to the
   earlier pool in `worker_pools` (3P Sonnet, then Claude Code, then Codex);
2. weekly high: the target's weekly percent is at least `weekly_high_pct` (70) while C is under 60%;
3. 5h hot: the target's 5h percent is at least `five_hour_hot_pct` (80) while C has a confirmed 5h under `five_hour_cool_pct` (50) and weekly under 90.

The replacement commands are `safo-agy-run --class implementer-sonnet`, `safo-claude-run --class implementer` and
`safo-codex-run --class implementer`.

## Telemetry

Order: the FAFO snapshot (`/run/user/<uid>/fafo/snapshot.json`, else `~/.local/state/fafo/snapshot.json` when the first is absent, or `snapshot_path`; the caller's `XDG_RUNTIME_DIR` and `HOME` are ignored, so a script cannot point the guard at a forged snapshot), then `~/.cache/safo/claude-usage.json`
and `~/.cache/safo/agy-usage.json` for any pool still missing. Files are opened without following a symlink and without
blocking, must be regular files owned by you, and are capped in size (snapshot 512 KiB, caches 256 KiB, the snapshot must
not be group or world writable, the caches must be mode 0600). It reads the real FAFO shapes under `quota`: the
`antigravity` entry (dict keys for the Gemini and 3P weekly and 5h windows, or a `windows` list), the `claude` entry
(`weekly`, `five_hour`) and the `codex` entry (`wk`, `5h`, or nested `weekly`/`five_hour`).

A reading counts only when it carries a time no older than `stale_seconds` (1800) and no more than 300 s in the future,
and is not flagged stale. A missing or stale reading is unknown, never 0%. With no usable telemetry the hook prints one
notice and allows, so a stopped collector cannot lock you out. Set `fail_closed_on_missing` to deny instead.

## Config

`~/.config/safo/pool-guard.json` in the account home, or `--config /absolute/path` on the hook command. There is no
environment override. An absent file means the defaults. A present file must be a regular file, owned by you, mode with
no group or other bits (0600), at most 32 KiB, strict JSON, with only these keys: `mode` (`block`, `warn`, `off`),
`spread_pct`, `five_hour_hot_pct`, `five_hour_cool_pct`, `weekly_high_pct`, `stale_seconds`, `snapshot_path`,
`fail_closed_on_missing`, `exempt_subagents`, `worker_pools`. Anything else fails closed (exit 2), in every mode, and so
does an unreadable hook event.

`warn` writes the would-be denial to stderr and allows. `off` allows everything (after the config check).

## Runner-boundary enforcement

The hook can be dodged by shell tricks (`eval`, `env -S`, a script, python), so the same decision is also made inside
`safo-agy-run`, `safo-claude-run` and `safo-codex-run` before any worker process starts. A denied launch exits 2 with
nothing run. `safo-codex-run` skips the check for the security classes, so security review is never blocked by balance.
It reads the same config (a bad config fails closed) and snapshot; with no config and no snapshot it allows. In `warn`
mode a would-be deny prints one `WARN` line on stderr and the run continues; `off` skips the check.

The hook also denies a command word it cannot verify (`$c ...`, `safo-$(...)-run`, `eval "$x"`, `bash -c "$x"`), looks
inside `eval 'literal'` and `env -S 'payload'`, and scans only the real span of each `$(...)` or backtick substitution.

## Install and check

`safo-agy-hook --generate-config` includes the hook for `invoke_subagent|run_command`. For Claude Code, add
`safo-pool-guard` as a PreToolUse hook for `Agent` and `Bash`. `safo-pool-guard --status` prints the live pool table and
the recommended worker pool.

## Limits

This is a balance gate, not a security boundary: a launch hidden from a plain read of the command line (a script that
calls a launcher, an alias) is not seen. Quota numbers are only as fresh as the collector.

## Portable edition

The pool names, thresholds, snapshot path and exempt list are all configurable, and nothing here names a person,
host or account, so it is a candidate to port to the portable edition (SHIT) as a configurable hook.
