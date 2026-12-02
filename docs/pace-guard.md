# Pace guard (warning only)

`safo-pace-guard` is a separate PreToolUse hook for Agent dispatches. It reads the current pace decision and looks for a `task-class:` line in the brief. The first marker outside triple-backtick fences wins; keys and values are case-insensitive. Use `implementer`, `copy`, or `review` for non-security work that can move to Codex. In shift, lean, hard, and lockdown modes these classes produce a warning on stderr and in hook `additionalContext`, naming the pace, mode, and `safo-codex-run`. Security reviews must use `security-review`; design judgment uses `design-judgment`. Those classes, unlabeled briefs, invalid labels, normal mode, and unknown mode do not warn.

This is advisory while false positives are measured. It never returns a denial or a nonzero exit code; internal errors allow silently. It does not replace the existing guard. Installation is a separate configuration step.

Each successfully processed Agent decision appends one JSON line to `~/.local/state/safo/pace-guard.jsonl` (or `$XDG_STATE_HOME/safo/pace-guard.jsonl` when that variable is an absolute path). The file is mode 0600. Rows contain UTC `ts`, `mode`, validated `class` or null, and `warned`; they contain no brief text. If reading pace or writing the log fails, the hook silently allows and no reliable log row is guaranteed.

To measure false warnings, review the warned dispatches during a defined period against their original briefs, record the count judged incorrect, and divide it by all dispatch decisions in that period. The log alone cannot identify false warnings because it intentionally omits brief text. Compare the resulting percentage with the issue's under-5% target after a live week; missing rows and independent guard denials are not captured by this hook.

To turn it off, remove or disable only the `safo-pace-guard` command entry from the PreToolUse hook configuration. The existing guard remains separate. Removing the entry stops new rows; retain or delete the log according to your retention practice.

The hook reads pace without updating hysteresis. Explicit non-Claude/Codex model targets are skipped. Hook input is size-limited and strictly parsed; malformed input and symlinked state directories are silently allowed without a log write.

## Worked decision

For example, `safo-pace --no-state` can report `mode=lean pace=1.04x used=52 elapsed=50.1 age=120`. An Agent brief with `task-class: implementer` then gets the advisory `Claude pace is 1.04x, mode lean; implementer should go to Codex via safo-codex-run.` The pace guard allows the call and adds that warning as context; the separate main guard can still deny it. This is an illustrative result, not a live reading.
