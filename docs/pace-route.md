# Pace route markers

A Claude agent brief declares its task on a line of its own, for example `class: text-local`. Keys are case-insensitive and may be indented; class names are case-insensitive. The first class marker outside a triple-backtick fenced block wins, including when its value is invalid. An absent or unknown class is reported in shift, lean, hard, lockdown and unknown modes, but not normal mode.

An exception requires a prompt marker on its own line, `route-override: <reason>`, plus the approval token from `agents.yaml` (`hooks.approval_token`) anywhere in the brief. The token is a speed bump against accidents and replay, not proof of owner approval; stronger operator-controlled approval is a follow-up. The reason must contain at least 12 characters, including at least eight letters or digits. Markers inside triple-backtick fences do not count. The dispatch guard carries a valid override reason in its verdict when it suppresses a non-Claude route; the log never records its reason or token.

Use `class: live-host` only for work that needs network access, a live host, or a real install. Keep ordinary code work in its usual class. `live-host` routes to Claude (C) in every pace mode and never reaches the cyber tier.

| Class | normal | shift | lean | hard | lockdown | unknown |
| --- | --- | --- | --- | --- | --- | --- |
| public-copy | X | X | X | X | X | X |
| text-local | L | L | L | L | L | L |
| implementer-specified | C | X | X | X | X | X |
| second-review | C | X | X | X | X | X |
| mechanical | C | C | C | L | X | C |
| design-judgment | C | C | C | C | C | C |
| live-host | C | C | C | C | C | C |
| web-read | C | C | C | C | C | C |
| merge-ci-wait | S | S | S | S | S | S |
| security classes | D | D | D | D | D | D |

Security classes are those accepted by `safo.cyber_tier.may_use_cyber_tier`. Unknown modes use the lean route.

- C: Claude; no route finding.
- X: `safo-codex-run --class implementer --prompt-file FILE --worktree DIR`; for second-review use `--class review`.
- L: `llm-local --task LABEL "PROMPT" < /dev/null`.
- S: run it yourself as a background command, no agent.
- D: `~/.local/bin/ai-run bash SCRIPT` (the Daybreak path).

The dispatch guard applies this rule to Claude agents and unknown or model-less dispatches. Known non-Claude agents are not routed by it. In block mode a finding denies dispatch; in warn mode it warns. If the pace reader fails, the mode is unknown, which uses the lean routes and requires a class line. If the routing check itself fails, the guard adds a finding.

## Log and status

Routing rows carry optional `class` (a validated task or security class), `pace_mode` (the pace decision at dispatch), `route` (L, X, D, C or S), `override` (true when a valid override suppressed a routing finding), `override_digest` (the first 12 hex characters of SHA-256 of the stripped, lowercased reason), and `override_len` (its length). The auditable details are the occurrence, class, route, mode, reason digest and length. The existing `mode` key remains the guard's warn/block mode. A missing or invalid class is omitted; override reasons are never logged. Old rows remain valid. A routing check exception is recorded as the `pace_route_error` diagnostic.

When routing data exists, hooks status shows the current pace decision, or `UNKNOWN` and its reason when routing is hot. It counts pace-route denials, overrides and warnings over retained history, and shows sorted `class:route=count` pairs for the last seven days (UTC). It also counts overrides in the last seven days and flags more than five in 24 hours. A separate count reports routing check errors. Denials and warnings count rows carrying the pace-route finding, including rows with other findings.

## Routing health

Session start reports the pace routing mode and the installed guard's required rules. A `ROUTING FAIL` line means the pace is unknown or stale, a required rule is missing, or the installed guard cannot be probed; investigate the reported cause before relying on routing. The check reads the configured Claude hook and asks each recognized direct guard for its rule manifest; legacy guards must be reinstalled. `safo doctor` checks the same health without writing the pace state and fails when the cache is missing or the check cannot run.

## Self-test

`safo routing-selftest` checks dispatch decisions through the real guard, the pinned route table,
unknown-mode handling and the guard's rule policy. It runs without user state or network access.
The CI smoke command and `safo doctor` run the same check; any failure makes them fail.

## Class cross-check

The guard checks the declared class against the normalized subagent type in every mode. A mismatch requires the owner's approval token and a valid override reason. Unlisted types are denied unless an approved override supplies the owner’s approval token and a reason; their text is never echoed in the finding. A missing or non-text type defaults to general-purpose. The hook strips whitespace and accepts only ASCII letters, digits, dash, underscore, colon and dot before lowercasing; other strings become `unlisted`. The existing class and mode log fields record the routing outcome without a new type field.

| Subagent type | Allowed classes |
| --- | --- |
| implementer | implementer-specified, mechanical, live-host |
| transcriber | implementer-specified, mechanical |
| generalist | implementer-specified, mechanical, text-local, public-copy, live-host |
| reviewer | second-review |
| adversarial-reviewer | second-review and all security classes |
| analyst, assessor, planner, Explore, Plan | design-judgment, text-local |
| researcher, web-fetch, claude-code-guide | design-judgment, text-local, web-read |
| cloud-engineer, devops-engineer | implementer-specified, design-judgment, mechanical, live-host |
| general-purpose, statusline-setup, claude | all non-security classes except web-read and live-host |
| fork | the same non-security classes as general-purpose; forks inherit the lead’s capabilities |

The class cross-check applies to forks with explicit known models too; the separate model rule covers forks whose model is missing or unknown. A dishonest class that fits the type cannot be detected mechanically. The routing log provides the audit trail.
