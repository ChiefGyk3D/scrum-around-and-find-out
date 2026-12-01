# Pace route markers

A Claude agent brief declares its task on a line of its own, for example `class: text-local`. Keys are case-insensitive and may be indented; class names are case-insensitive. The first class marker outside a triple-backtick fenced block wins, including when its value is invalid. An absent or unknown class is reported in shift, lean, hard, lockdown and unknown modes, but not normal mode.

A deliberate exception uses its own line, `route-override: <reason>`. The reason must contain at least 12 characters, including at least eight letters or digits. Markers inside triple-backtick fences do not count. The caller is responsible for logging an override separately.

| Class | normal | shift | lean | hard | lockdown | unknown |
| --- | --- | --- | --- | --- | --- | --- |
| public-copy | X | X | X | X | X | X |
| text-local | L | L | L | L | L | L |
| implementer-specified | C | X | X | X | X | X |
| second-review | C | X | X | X | X | X |
| mechanical | C | C | C | L | X | C |
| design-judgment | C | C | C | C | C | C |
| merge-ci-wait | S | S | S | S | S | S |
| security classes | D | D | D | D | D | D |

Security classes are those accepted by `safo.cyber_tier.may_use_cyber_tier`. Unknown modes use the lean route.

- C: Claude; no route finding.
- X: `safo-codex-run --class implementer --prompt-file FILE --worktree DIR`; for second-review use `--class review`.
- L: `llm-local --task LABEL "PROMPT" < /dev/null`.
- S: run it yourself as a background command, no agent.
- D: `~/.local/bin/ai-run bash SCRIPT` (the Daybreak path).
