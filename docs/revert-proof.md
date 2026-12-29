# safo revert-proof

`safo revert-proof` automates revert-proof verification (Gap 25, #1304): it proves that targeted tests fail when the
production code changes are reverted while the test changes stay intact, catching tautological AI-written tests before
review.

```
safo revert-proof [--repo DIR] [--base REF] [--head REF] [--commit SHA]
                  [--target PATH ...] --pytest TARGET [--pytest TARGET ...]
                  [--runner pytest|unittest] [--skip-baseline]
                  [--timeout SECONDS] [--worktree-root DIR] [--json]
```

## How it works

1. Resolves `--head` (default `HEAD`) and either the merge-base with `--base` (default `origin/main`) or the parent of
   `--commit` via `src/safo/safegit.py` (so untrusted repository config cannot run hooks, filters, or monitors).
2. Identifies production files to revert:
   - With `--target PATH` (repeatable): verifies each target changed in the selected range and reverts only those files.
   - Without `--target`: automatically selects every changed non-test file while keeping test files (`tests/`, `test/`,
     `test_*.py`, `*_test.py`, `*.test.*`, `*.spec.*`) intact. Refuses if zero production files changed.
3. Creates a detached throwaway git worktree under `--worktree-root` (default `~/.local/share/safo-dev/revert-proof`),
   outside the target repository, with private `0o700` directory checks. The caller's working tree is never mutated.
4. Runs a **baseline** test pass at `--head` (unless `--skip-baseline` is passed) with an allowlisted environment (no
   ambient tokens) and `PYTHONPATH` pinned to the throwaway worktree so editable installs cannot shadow reverted files.
   If the baseline fails, the proof stops with exit 11 (`baseline-failed`).
5. Reverts only the selected production files inside the throwaway worktree and verifies `git diff` is non-empty.
6. Runs the exact same test command without the production fix:
   - Exit 0 means tests still passed without the fix -> `FAILED` (`still-passed`, exit 1).
   - Exit 1 (pytest/unittest test failure) -> `VERIFIED` (exit 0).
   - Pytest exit 2 (collection/import error) is accepted only when the baseline passed green and the output shows a
     collection/import failure rather than an interrupt.
   - Pytest exit 3, 4, 5 (internal error, usage error, no tests collected) and timeouts never count as a valid proof.
7. Unconditionally removes and prunes the throwaway worktree in a `finally` block. If cleanup fails, the command exits
   14 (`cleanup-failed`) so leaks are never silent.

## Exit codes

| Exit | Result / reason | Meaning |
| --- | --- | --- |
| 0 | `verified` | Baseline passed (or skipped), reverted run failed validly, throwaway worktree cleaned up |
| 1 | `still-passed` | Tests still passed after reverting production code (tautological test caught) |
| 2 | config / usage / git | Invalid flags, unsafe worktree root, bad ref, or no production files changed |
| 11 | `baseline-failed` | Baseline tests failed even with the fix intact |
| 12 | `timeout` | Baseline or reverted test run exceeded `--timeout` |
| 13 | `revert-error` | Revert failed, produced no diff, or reverted run ended with invalid exit code (e.g. 3/4/5) |
| 14 | `cleanup-failed` | Throwaway worktree could not be removed cleanly |

## CIA triad summary

- **Confidentiality:** Runs tests with a minimal allowlisted environment (zero ambient tokens) and a throwaway private
  `0o700` synthetic `HOME` and XDG directory tree inside a strictly `0o700` worktree root.
- **Integrity:** Mechanically proves tests fail without the production fix, pins `PYTHONPATH` to the throwaway worktree,
  rejects vacuous pytest exits (3/4/5), and runs all git commands through `src/safo/safegit.py`.
- **Availability:** Never mutates the caller's checkout, bounds test runtime with `--timeout` and process-group kill,
  and unconditionally cleans up throwaway worktrees.

## Port note for SHIT

Tracked in `SHIT#433`. Port cleanly as configurable tooling with zero hardcoded hostnames, boards, or local machine
paths; default worktree root and test runner stay configurable.
