# Agent sandbox policy

Issue #666, epic #657 (D1 follow-up). Owner baseline, 2026-11-29: least privilege, no widening beyond the decision below. These agents read text
that other people can write (issues, comments, review threads) while holding tools, so the defense is separation and
least privilege, not removal. The policy is provider neutral: it applies to any agent tool, a Codex run as much as a
Claude subagent, and to an operator who uses one provider or both. The table names roles and rules only; no provider
or model appears in it. The owner baseline is least privilege; the one widening granted is the implementer allowlist below. The code is `src/safo/agentpolicy.py`; the map of paths is
[untrusted-model-paths.md](untrusted-model-paths.md).

## Policy table

| Role | Sandbox mode | Network from the sandbox | Secrets in the environment | Untrusted text | Who writes externally | Enforcement |
|---|---|---|---|---|---|---|
| reader | read-only | none (empty allowlist) | none | delimited data block only | the lead | code (sandbox mode, via the Codex adapter) and test; the rest doctrine |
| reviewer | read-only | none (empty allowlist) | none | delimited data block only | the lead | code (sandbox mode, via the Codex adapter) and test; the rest doctrine |
| implementer | workspace-write (the named worktree only) | allowlisted hosts over HTTPS only; default `github.com` and `api.github.com` (policy). The Codex sandbox itself stays offline today, see the gap below | none | delimited data block only | the lead | code (sandbox mode and network switch) and test; the rest doctrine |
| lead | read-only as an agent sandbox; its own writes are the external writes | none in any sandbox it starts (empty allowlist) | none in any sandbox it starts | writes the briefs; wraps untrusted text | the lead (no one else) | doctrine |

External writes are push, comment, thread reply, merge, review submission and any other write to a service. Only the
lead performs them, after reading the agent's result. An agent never has the credentials to do it.

### What the code enforces

- `POLICY` is the only table. `check(role, actual)` refuses any difference from a row, so a
  widening (an open or invalid network allowlist, any network for a non-implementer, secrets on, a write for a reader or reviewer, an agent as external writer, no data block, a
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
| network (reader, reviewer: none; implementer: allowlist) | offline for every class: `sandbox_workspace_write.network_access=false`; allowlist not passed (gap above) | fetch tools limited to the host allowlist, HTTPS only; none for readers and reviewers |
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

### Implementer network allowlist (owner decision 2026-11-29)

The owner chose: implementers only, allowlisted hosts that are easily configurable, GitHub allowed out of the box as
the example. Readers, reviewers and the lead's sandbox stay offline. Open network is not allowed, and agent-posted
comments are not allowed (the lead performs every external write). Network for implementers was first offered and not
chosen; this decision replaces that.

- The allowlist is operator configuration: the key `network_hosts` (a JSON list) in `~/.config/safo/codex-run.json`
  for the Codex adapter. Default when unset: `github.com` and `api.github.com` only (`DEFAULT_IMPLEMENTER_HOSTS`).
- `validate_hosts` accepts plain DNS names only: no scheme (HTTPS only is a fixed policy field, not a per-host
  choice), no port, path, user or wildcard, no IP literal, no single-label name, at most 32 entries. A bad entry makes
  the wrapper refuse to run. Adding a subdomain means listing it by name.
- `check` accepts any validated list for the implementer and refuses any host for another role.

**Honest gap: Codex host filtering is not wired.** The Codex sandbox stays offline for the implementer
(`sandbox_workspace_write.network_access=false`); the allowlist is recorded as policy and validated, but no host
reaches the Codex command line. What was checked: INFERRED from strings in the installed codex 0.172.0 binary, not
from its documentation and not by running it, Codex has a managed network proxy with `allowed_domains`, a permission
profile network section and an error that says domain entries must be "exact ASCII domain names without URLs, ports,
or wildcards" (the same rule as `validate_hosts`). NOT VERIFIED: the `config.toml` or `-c` key path that applies it to
the workspace-write sandbox, and that it filters by host there. `codex exec -c` and `codex sandbox` accept `-c`
overrides, but guessing keys would risk turning network on. A follow-up must verify against the vendor docs and a live
`codex sandbox` probe before any host is passed. Until then the fallback is: the lead, or a script the lead runs outside
the agent, performs the network step (fetch a dependency, clone, read a page) and hands the result into the worktree.

Claude subagent equivalent: a tool allowlist with a host allowlist for any fetch tool, HTTPS only, the same `network_hosts`
list. Not built.

### SHIT port

SHIT has its own agent classes: port this as a configurable policy table (roles, access mode, network host allowlist as a
configurable key with GitHub as the example, secrets, external writer) with the same refuse-unknown and refuse-widening check.
