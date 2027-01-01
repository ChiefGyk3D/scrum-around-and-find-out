# `safo-zombie-sweep`: read-only zombie and stale process sweep (#1260)

## Why

The lead session runs a zombie sweep before status reports and dispatch batches to surface stale shells, hung agents,
hung watchers, and orphaned `sleep` processes. Running raw `ps` pipelines from the lead can collide with
`lead-role-guard` and risks echoing full command lines that contain tokens or prompt text.

`safo-zombie-sweep` is a fast, strictly read-only CLI that reads `/proc` directly using only the Python standard
library (no `ps` subprocess, no shell execution, and zero process signaling).

## Safety guarantees

- **Strictly read-only:** never calls `os.kill` or sends any signal. It reports PIDs and counts so the owner can
  review and Confirm/Deny before killing anything by PID.
- **UID isolated:** inspects only `/proc/<pid>` directories owned by the current effective UID (`os.geteuid()`),
  skipping symlinks and ignoring disappearing `/proc/<pid>` races cleanly.
- **Self-aware:** skips its own PID and parent chain so the active caller session is not flagged.
- **Secret-safe output:** never prints raw command-line arguments. Every candidate emits only
  `pid`, `ppid`, `state`, `elapsed_seconds`, `category`, and a sanitized `exe_basename` (for example `sleep`, `agy`,
  `safo-wait-ci`, or `gh run watch`).

## Categories and thresholds

| Category | Matches | Default trigger |
|---|---|---|
| `orphaned_sleep` | `sleep` | `ppid == 1`, zombie (`Z`), or age >= `--min-age-seconds` (default `300`) |
| `hung_watcher` | `safo-wait-ci`, `safo-codex-run`, `safo-agy-run`, `gh run watch` | zombie (`Z`) or age >= `--min-age-seconds` (default `300`) |
| `hung_agent` | `agy`, `codex`, `claude` | `ppid == 1`, zombie (`Z`), or age >= `--agent-min-age-seconds` (default `1800`) |
| `stale_shell` | `bash`, `sh`, `zsh` | `ppid == 1`, no controlling TTY (`tty_nr == 0`), and (zombie (`Z`) or age >= `--min-age-seconds`) |

## Usage

```bash
safo-zombie-sweep
safo-zombie-sweep --json
safo-zombie-sweep --min-age-seconds 600 --agent-min-age-seconds 3600
safo-zombie-sweep --fail-on-found
```

When clean, the default output prints:

```text
0 stale shells, 0 hung agents, 0 hung watchers, 0 orphaned sleeps
```

## Exit codes

- `0`: sweep succeeded (default even when candidates are found, so it never blocks normal work).
- `1`: candidates were found and `--fail-on-found` was explicitly requested.
- `2`: invalid CLI arguments or `/proc` could not be read.
