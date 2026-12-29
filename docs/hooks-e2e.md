# End-to-end hook self-test (`safo doctor --hooks-e2e`)

`safo doctor --hooks-e2e` runs a deterministic, 100% offline self-test against the actually installed hook binaries in an isolated `0700` temporary directory. Run it after `pipx install --force` or `dotsync` to catch install drift, missing JSON fields, or session-wide hook deadlocks before starting a real session.

```sh
safo doctor --hooks-e2e
safo doctor --hooks-e2e --json
```

Optional directory overrides (must be absolute, trusted directories):

```sh
safo doctor --hooks-e2e --command-dir /path/to/safo/bin --tools-dir /path/to/parity/tools
```

## Isolation guarantees

- Creates a throwaway `0700` temporary directory outside live user config/state holding synthetic `HOME`, `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `XDG_CACHE_HOME`, `TMPDIR`, `agents.yaml` (in `block` mode, with zero network endpoints), and local `git` repository fixtures.
- Never mutates the user's live `~/.config/safo`, `~/.local/state/safo`, or `~/.gemini`; isolates all mutable config, state, and receipts while fixed account-home policy/terms files remain read-only per SAFO's trust model; fails closed if `TMPDIR` points inside live user config or state or is untrusted.
- Strips ambient tokens and session variables (`GH_TOKEN`, `SAFO_TOKEN`, `SAFO_ROLE`, `SAFO_RUN_ID`, `SAFO_RUNNER_STATUS`, `GIT_*`) and filters `PATH` to trusted absolute directories before launching each hook subprocess.
- Runs every subprocess with explicit argument lists (`shell=False`), bounded timeouts, incremental output caps, and safe UTF-8 decoding, and unconditionally cleans up the temporary directory (including read-only fixture files) in `finally`.

## What it checks

1. **`SessionStart` (`safo-agy-hook -> safo hooks probe`)**:
   - Binds `.repo` cleanly for configured public, configured private, and unmapped repositories without emitting a degraded notice.
   - Verifies that omitting `source` (matching Antigravity CLI root session startups) still creates the initial `.repo` binding.
2. **`PreToolUse` (`safo-agy-hook -> safo-guard`)**:
   - Allows legitimate public-repo read-only (`research`) and worker (`generalist`) dispatches, allowlisted read-only tools, and safe read-only `git status` commands.
   - Denies private-repo and unmapped-repo cloud dispatches (`data_class=private` / `LOCAL_ONLY`), unbound sessions attempting prompt-header `data_class: public` trust upgrades, unmapped tools, secret-shaped dispatch payloads, unquoted heredoc command injection, and exemption path traversal.
3. **CLI boundary (`safo dispatch-check`)**:
   - Rejects invalid `--data-class` values with a non-zero exit code.
4. **Additional installed SAFO guards (`safo-pool-guard`, `safo-rmguard`, `safo-review-gate`)**:
   - Allows safe read-only `git status` commands and docs-only `gh pr create` commands through `safo-agy-hook`.
   - Denies duplicate `--class` launcher invocations, shared-zone wildcard deletions (`rm -rf ~/.local/share/safo-dev/*`), and unreviewed code-change `gh pr create` commands, verifying policy-specific deny reasons rather than shim crash fallbacks.
5. **Optional external parity hook (`lead-role-guard`)**:
   - When present on `PATH`, `--tools-dir`, or `~/dotfiles/claude/tools`, verifies that lead read-only `git status` and native subagent writes are allowed while lead writes inside a git work tree are denied.
   - Reports `SKIP` cleanly when `lead-role-guard` is not installed (for example in CI or containers) without failing the run.

## Exit codes and output

- Exit `0` when every executed case passes (optional `SKIP` cases do not fail the run).
- Exit `1` (`EXIT_DRIFT`) when any required binary is missing or any case fails, reporting the exact failing binary chain, stage, return code, and sanitized stdout/stderr excerpt.
- `--json` emits structured JSON (`ok`, `summary`, `cases`) suitable for post-install automation.

## CIA triad

- **Confidentiality**: Proves private-repo `LOCAL_ONLY`, secret-shape, and hostile-bypass blocks hold end-to-end on installed binaries before real sessions run, without mutating live state or printing secrets.
- **Integrity**: Detects hook-chain regressions, protocol drift, and binary skew between repository source and installed `pipx`/dotfiles executables.
- **Availability**: Catches P0 `SessionStart` or `PreToolUse` deadlocks immediately after install or `dotsync` while running offline with bounded timeouts.
- **Hardening level**: Proportional Tier-0 offline check; exercises real installed executables against synthetic fixtures with strict directory/file trust checks and zero network or GPU dependency.

## Portable edition (SHIT)

This self-test harness contains no hardcoded maintainer hostnames, accounts, boards, or hardware paths and is tracked for parity in the portable edition (`SHIT#442`).
