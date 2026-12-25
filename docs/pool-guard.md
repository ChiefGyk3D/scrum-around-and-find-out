# safo-pool-guard

`safo-pool-guard` is a PreToolUse hook that checks worker launches against local quota readings (#1129, #1153).
It prefers Gemini while its weekly usage is below pace. A denial names a replacement command when a worker qualifies. The hook never starts the replacement itself.

It follows the Claude hook protocol: one bounded JSON event on stdin, exit `0` and no output to allow, exit `2` with one
sanitized line on stderr to deny (the same reason is also written to stdout as a `hookSpecificOutput` deny so
`safo-agy-hook` can pass it on). It makes no network call and starts no subprocess.

## Pools

The `worker_pools` order sets spillover priority. When comparing raw usage, it breaks ties within one percentage point of the lowest weekly usage.

| Pool | Default role | Worker command |
| --- | --- | --- |
| `agy-gemini` | Lead and primary worker | `safo-agy-run --class implementer-gemini` |
| `agy-sonnet-3p` | First spillover | `safo-agy-run --class implementer-sonnet` |
| `codex-general` | Second spillover | `safo-codex-run --class implementer` |

By default the guard denies Claude Code launches even without telemetry and recommends an eligible worker when available.
To opt in, explicitly include `claude-code` in `worker_pools`.
Claude Code is never a recommended replacement. Antigravity third-party Sonnet remains available separately.

## What is judged

- `Agent` and `invoke_subagent` use `agy-gemini` for omitted models, `inherit`, `pro`, `flash`, `flash_lite` and
  `gemini*`. Antigravity also recognizes the v4 family. Claude names (`sonnet`, `haiku`, `opus`, `claude`) use
  `agy-sonnet-3p` on Antigravity and `claude-code` on Claude Code. Other names pass through. The `research` and
  `image-generator` exemptions apply only to all-Gemini requests below 95% weekly and 5h usage.
- Only `--host-client antigravity-cli` selects Antigravity. The pre-tool shim supplies this flag for both
  native and translated pool guard events. All tools default to `claude-code` when the flag is absent.
  Both `--host-client VALUE` and `--host-client=VALUE` accept either client once. Event fields, environment
  variables and prompts cannot select a client.
- `swarm` checks `add` and `model` (including translated `SwarmModel`). The pool guard allows `status`, `models`,
  `title` and `kill` and denies missing or unknown actions.
- `run_workflow` parses inline Python `Script` without executing it. The limits are 64 KiB and 2,000 AST nodes.
  Allowed statements are expressions, simple assignments, `if`, `for` and `pass`. Assignment and loop targets
  must be names or flat tuples or lists of names. The guard checks every literal
  `model` or `Model` in calls and dictionaries, defaulting to Gemini when none appear. It denies dynamic model
  values, invalid scripts and `ScriptPath`. A denial in any pool wins. The separate catch-all guard still
  denies unmapped tools independently.

- `Bash` / `run_command`: launches of `safo-agy-run`, `safo-claude-run` and `safo-codex-run`, by program name or
  `python -m` with the agyrun, clauderun or codexrun module, also inside `bash -c`. Every other command is allowed at once.

  - `safo-agy-run`: Gemini classes (`implementer-gemini`, `review-gemini`, `fast-gemini`, `gemini-worker`) are
    `agy-gemini`; Sonnet classes (`implementer-sonnet`, `review-sonnet`, `sonnet-worker`, `sonnet-review`) are
    `agy-sonnet-3p`; `research` and `gemini-research` follow the research exemption.

  - `safo-claude-run`: `claude-code`. `safo-codex-run`: `codex-general`.

  - `safo-codex-run --class security` (and `security-report`, `security-handoff`, `security-remediation`) bypasses
    quota checks after config validation.

- Every other tool is allowed unread.

## Rules (block mode)

A replacement must be a different configured worker with usage below 95% on every known window. Any known
5h usage must be below `five_hour_hot_pct`. Weekly comparisons require a fresh weekly reading.

### Primary pool and weekly pace

Pace is the percentage of weekly quota used divided by the percentage of the seven-day window elapsed.
Halfway through the week, 40% used gives a pace of 0.80 and 50% gives 1.00.

- Below `primary_pace_limit` (default 1.0), prefer the primary unless it is in lockdown or its 5h usage is hot.
  When Gemini recovers, the guard redirects Sonnet launches back to Gemini immediately.
  Codex can still run in parallel within the spread, 5h, and lockdown limits.
- At or above the limit, during lockdown, or with a hot 5h window, the guard redirects primary launches
  to the first eligible worker in `worker_pools` below `weekly_high_pct`. The weekly spread rule allows
  that spillover. At exactly 1.0x Gemini pace, healthy `agy-sonnet-3p` at 30% comes before `codex-general` at 10%.
  If every eligible worker is at or above the weekly threshold, the guard recommends the coolest using the tie rule.
  If none qualify, the existing allow and missing-data rules apply.

The guard reads the weekly reset from `resets_in_s` (seconds remaining), `reset_time` (ISO 8601), or
`resets_at` (Unix epoch seconds). Right after a weekly reset, usage over a tiny elapsed time makes the raw pace
spike, so the guard floors elapsed time at `primary_pace_min_elapsed_seconds` (default 86400, one day). With
the default, 9% used 15 hours in is 0.63x (not over pace), 1% at the exact reset is 0.07x (not infinite), and
15% used one hour in is 1.05x and still spills over. From 24 hours on, the pace is the exact linear pace.
Set `primary_pace_min_elapsed_seconds` to 0 for the raw behavior, where 1% in the first 30 minutes is 3.36x
and positive usage at the exact reset is infinite (JSON omits an infinite pace). The optional
`primary_pace_min_weekly_pct` (default 0) keeps weekly pace alone from marking the primary over pace while its
weekly usage is below that percentage. Hot 5h windows and lockdown ignore both settings.
Missing or invalid reset data and `primary_pool` set to `null` leave launch decisions to raw usage rules
unless strict telemetry checks block the launch. Recommendations use the coolest eligible worker that would pass the weekly check.

### Raw usage rules

1. **Weekly spread.** The target exceeds the coolest eligible worker by at least `spread_pct` (8 percentage points
   by default).
2. **Weekly high.** The target is at or above `weekly_high_pct` (70%) and the replacement is below 60% weekly.
3. **Hot 5h window.** The target is at or above `five_hour_hot_pct` (80%). Without a preferred primary or eligible weekly spillover for a hot primary, the replacement needs confirmed
   5h usage below `five_hour_cool_pct` (50%) and weekly usage below 90% if known.

## Worker availability

The guard checks local runner configuration and executables before recommending a worker.
Use `disabled_pools` to block launches and recommendations for specific pools. In block mode,
a launch subject to the guard requires at least one verified ready worker. Research and image
generation still honor availability and lockdown. The security class exemption applies after config validation.

An optional private file at `~/.local/state/safo/pool-health.json` maps pool names to health records.
For example, `{"agy-gemini": {"status": "degraded", "as_of": 1800000000}}` marks Gemini as degraded
at the given Unix timestamp. Valid states are `healthy`, `failed` and `degraded`. Stale, future-dated or
invalid records cannot qualify a replacement. The file must be owned by the user, private and at most 4096 bytes.
The guard checks parent directory permissions for both policy and health files.

## Telemetry

Order: the FAFO snapshot (`/run/user/<uid>/fafo/snapshot.json`, else `~/.local/state/fafo/snapshot.json` when the first is absent, or `snapshot_path`; the caller's `XDG_RUNTIME_DIR` and `HOME` are ignored, so a script cannot point the guard at a forged snapshot), then `~/.cache/safo/claude-usage.json`
and `~/.cache/safo/agy-usage.json` for any pool still missing. Files are opened without following a symlink and without
blocking, must be regular files owned by you, and are capped in size (snapshot 512 KiB, caches 256 KiB, the snapshot must
not be group or world writable, the caches must be mode 0600). It reads the real FAFO shapes under `quota`: the
`antigravity` entry (dict keys for the Gemini and 3P weekly and 5h windows, or a `windows` list), the `claude` entry
(`weekly`, `five_hour`) and the `codex` entry (`wk`, `5h`, or nested `weekly`/`five_hour`).

A reading counts only when it carries a time no older than `stale_seconds` (1800) and no more than 300 s in the future,
and is not flagged stale. A missing or stale reading is unknown, never 0%. When a worker is ready but quota telemetry is missing, the
hook prints one notice and allows, so a stopped collector cannot lock you out. With `fail_closed_on_missing`, every target
needs fresh weekly and 5h readings, including research and image generation. Primary workers also need a valid reset.

## Config

`~/.config/safo/pool-guard.json` in the account home, or `--config /absolute/path` on the hook command. There is no
environment override. An absent file means the defaults. A present file must be a regular file, owned by you, mode with
no group or other bits (0600), at most 32 KiB, strict JSON, with only these keys: `mode` (`block`, `warn`, `off`),
`spread_pct`, `five_hour_hot_pct`, `five_hour_cool_pct`, `weekly_high_pct`, `stale_seconds`, `snapshot_path`,
`fail_closed_on_missing`, `exempt_subagents`, `worker_pools`, `disabled_pools`, `primary_pool`,
`primary_pace_limit`, `primary_pace_min_elapsed_seconds` (integer, 0 to 604800) and
`primary_pace_min_weekly_pct` (0 to 100). Anything else fails closed (exit 2) in every mode,
as does an unreadable hook event.

The default routing settings are shown below. Choose a configured worker as `primary_pool` or use JSON `null`
to disable the preference. The pace limit must be a finite number greater than zero and at most 5.

```json
{
  "worker_pools": ["agy-gemini", "agy-sonnet-3p", "codex-general"],
  "primary_pool": "agy-gemini",
  "primary_pace_limit": 1.0,
  "primary_pace_min_elapsed_seconds": 86400,
  "primary_pace_min_weekly_pct": 0.0
}
```

`warn` writes the would-be denial to stderr and allows. `off` allows everything (after the config check).

### Pending settings outside this change

The following three settings are design notes. The current parser rejects them.

The weekly spread rule would allow a worker launch when the target has spare 5h capacity and meets both limits below.
Its weekly usage must also be below `weekly_high_pct` and its 5h usage below `five_hour_hot_pct`.

- `short_window_idle_pct` (default 5) is the maximum 5h usage percentage for this exception. A fresh reading is required.
- `short_window_max_spread` (default 25) is the maximum weekly gap in percentage points above the coolest eligible worker.

`lead_drain_spread` (default 10) controls the offload suggestion in `--status`. When 3P Sonnet is the recommended
review pool and Gemini's weekly usage exceeds Sonnet's by at least this many percentage points, the suggestion
lists commands for reviews, research, and secondary workers. This setting would not block launches.

## Runner-boundary enforcement

The hook can be dodged by shell tricks (`eval`, `env -S`, a script, python), so the same decision is also made inside
`safo-agy-run`, `safo-claude-run` and `safo-codex-run` before any worker process starts. A denied launch exits 2 with
nothing run. `safo-codex-run` validates the config before skipping quota checks for security classes.
The runners read the same config and snapshot. Invalid config fails closed. With neither file present, the runners
allow ready default workers. In `warn` mode a would-be denial prints one `WARN` line on stderr and the run continues.
The `off` mode skips the check.

The hook also denies a command word it cannot verify (`$c ...`, `safo-$(...)-run`, `eval "$x"`, `bash -c "$x"`), looks
inside `eval 'literal'` and `env -S 'payload'`, and scans only the real span of each `$(...)` or backtick substitution.

## Install and check

`safo-agy-hook --generate-config` includes the hook for `invoke_subagent|swarm|run_workflow|run_command`. For Claude Code, add
`safo-pool-guard` as a PreToolUse hook for `Agent` and `Bash`. `safo-pool-guard --status` prints the live pool table and
the recommended worker pool. Use `safo-pool-guard --json` for per-pool readings under `pools` and the selected
pool under `recommended`. JSON also reports `readiness` and retains `usage` and `recommended_worker_pool`. Both formats round pace to two decimal places. JSON omits `pace` when it is unknown.

## Limits

This is a balance gate, not a security boundary: a launch hidden from a plain read of the command line (a script that
calls a launcher, an alias) is not seen. Quota numbers are only as fresh as the collector.

## Portable edition

The pool names, thresholds, snapshot path and exempt list are all configurable, and nothing here names a person,
host or account, so it is a candidate to port to the portable edition (SHIT) as a configurable hook.
