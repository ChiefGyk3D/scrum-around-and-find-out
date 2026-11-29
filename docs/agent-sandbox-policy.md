# Agent sandbox policy

Issue #666, epic #657 (D1 follow-up). Owner baseline, 2026-11-29: least privilege, no widening. These agents read text
that other people can write (issues, comments, review threads) while holding tools, so the defense is separation and
least privilege, not removal. The policy is provider neutral: it applies to any agent tool, a Codex run as much as a
Claude subagent, and to an operator who uses one provider or both. The table names roles and rules only; no provider
or model appears in it. The code is `src/safo/agentpolicy.py`; the map of paths is
[untrusted-model-paths.md](untrusted-model-paths.md).

## Policy table

| Role | Sandbox mode | Network in the sandbox | Secrets in the environment | Untrusted text | Who writes externally | Enforcement |
|---|---|---|---|---|---|---|
| reader | read-only | none | none | delimited data block only | the lead | code (sandbox mode, via the Codex adapter) and test; the rest doctrine |
| reviewer | read-only | none | none | delimited data block only | the lead | code (sandbox mode, via the Codex adapter) and test; the rest doctrine |
| implementer | workspace-write (the named worktree only) | none (pinned off) | none | delimited data block only | the lead | code (sandbox mode and network switch) and test; the rest doctrine |
| lead | read-only as an agent sandbox; its own writes are the external writes | none in any sandbox it starts | none in any sandbox it starts | writes the briefs; wraps untrusted text | the lead (no one else) | doctrine |

External writes are push, comment, thread reply, merge, review submission and any other write to a service. Only the
lead performs them, after reading the agent's result. An agent never has the credentials to do it.

### What the code enforces

- `POLICY` is the only table. `check(role, actual)` refuses any difference from a row, so a
  widening (network on, secrets on, a write for a reader or reviewer, an agent as external writer, no data block, a
  broader access mode) is refused. `agentpolicy.policy_for` refuses an unknown role.
- `codexrun.build_argv` asks `agentpolicy.codex_sandbox(cls)`, which refuses an unknown class, and refuses any
  `SPECS` entry whose sandbox is not the one its role allows or whose implementer network switch is not pinned off.
  Tests: `tests/test_agentpolicy.py`, each revert-proved (see the pull request).
- `codexrun.child_env` carries no secret-shaped variable name (test). `codexrun` also keeps its existing prompt secret
  scan and allow-list environment (`docs/codex-run.md`).

### Codex-specific today, and the equivalent for a Claude subagent

| Rule | Codex adapter today | Claude subagent equivalent (not built; add a class map to `agentpolicy`) |
|---|---|---|
| read-only | `-s read-only` (class map `CODEX_CLASS_ROLE`, `CODEX_SANDBOX`) | tool allowlist of read tools only (no Edit, Write, Bash with writes) |
| workspace-write, implementer only | `-s workspace-write` in the named worktree | allowlist adds Edit and Write, and Bash limited to the worktree |
| no sandbox network | `sandbox_workspace_write.network_access=false` | no web or network tools in the allowlist; no Bash network |
| no secrets | allow-list environment built in `child_env` | an environment without credentials for the subagent's shell |
| data block | brief is lead-written | the same brief rule, no code check |

A Claude class is added by mapping it to a role in a new table beside `CODEX_CLASS_ROLE`; the rows above do not change.
Enforcement for that adapter does not exist yet and stays doctrine until it does.

### Not code-enforced (doctrine)

- Untrusted text goes inside a delimited data block in every brief. The data-block and canary module from D5 is not on
  main yet; this page references it and does not duplicate it. Until it lands, the lead follows the rule by hand.
- The lead, not the agent, performs every external write. No test can see this from the wrapper, because the agent's
  tools decide it; the control is that the agent holds no credential for a write (doctrine plus the secrets row).
- Codex needs its authentication state to call the model service, so that state stays readable by the run; it is the
  residual named in the OPEN rows of the map. The read-confined classes (copy, security) reduce it with bwrap.

### Offered to the owner and not chosen

Network for implementers, and comments posted by an agent, were offered and NOT chosen. They are not in the table. Any
change needs the owner's decision first, then a change to `POLICY` and to its tests.

### SHIT port

SHIT has its own agent classes: port this as a configurable policy table (roles, access mode, network, secrets,
external writer) with the same refuse-unknown and refuse-widening check.
