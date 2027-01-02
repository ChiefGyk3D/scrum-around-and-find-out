# Scrum Around and Find Out

> [!WARNING]
> **Work in progress: expect breaking changes.** SAFO is under active pre-1.0 development. CLI flags, config schemas, and hook or guard interfaces on `main` may change without backward compatibility. Pin to a tagged release (`v0.2.0`) if you need a stable baseline.

> **No hidden work.** Every task starts with an issue or Jira key and a board card. Every pull request links
> its issue (`Refs #n` or `Closes #n`). [See what the guard and board checks enforce](docs/no-hidden-work.md).

SAFO lets one maintainer run a GitHub Project and a team of AI agents across repositories. The board lives in
[`board.yaml`](docs/board-yaml.md). The Action keeps cards current, and `safo audit` catches work the board missed.
The [playbook](docs/why.md) explains what went wrong often enough to warrant a rule.

Start with [Configuration](docs/configuration.md) to set repository policy, then follow
[Dispatch](docs/dispatch.md) to see how a task gets to Antigravity CLI, OpenAI Codex, the Daybreak cyber tier
or local Ollama. Paid [Kimi overflow](docs/kimi-overflow.md) requires a task budget and a signed lease.
Claude Code remains for legacy protocol compatibility only.

For teams, [SHIT (Strategic Herding of IT Tasks)](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks)
is the fully configurable, zero-dependency enterprise edition. Its P0 Beta gate is 100% complete on `main`.
[Git Your Ship Together (GYST)](https://github.com/ChiefGyk3D/git-your-ship-together) supplies reusable CI workflows.

The latest SAFO release is v0.2.0. The table distinguishes it from unreleased work on `main`.
The [roadmap](docs/roadmap.md) schedules optional interactive Pi support and a governed headless/RPC worker in
Phase P2 (v1.1+, [#1370](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1370)).

## Status

<!-- status:begin (generated from docs/status.yml by scripts/gen_readme_status.py; do not edit) -->

Checked 2026-12-31 against `main` at 4b2e5134.

| Piece | State |
|---|---|
| [Dispatch](docs/dispatch.md) scores complexity from T0 to T3, limits third-party usage and gives the lead model recommendations. Security work stays on Daybreak. | Built for #1360, merged on `main` and unreleased |
| [Task leases](docs/approval-broker.md#task-leases) require a separately provisioned broker and support YubiKey 5.7 and 5.8. | Built for #1359, merged on `main` and unreleased |
| [Kimi overflow](docs/kimi-overflow.md) through `safo overflow kimi` or `safo-kimi-run` debits a signed lease for each attempt. | Built for #1358, merged on `main` and unreleased |
| [Configuration](docs/configuration.md) covers the three-axis DLP policy and `safo doctor` classification drift checks. | Built for #1291, merged on `main` and unreleased |
| `safo doctor` checks Git credential helpers and hook binaries. [`safo doctor --hooks-e2e`](docs/hooks-e2e.md) tests installed hooks. | Built for #1190 and #1310, merged on `main` and unreleased |
| [`safo worktree add`](docs/worktree.md) reserves a private directory with mode `0700` before checkout. | Built for #1191, merged on `main` and unreleased |
| [Heavy test offload](docs/heavy-offload.md) supports a per-machine local or remote setting. | Built for #1356, merged on `main` and unreleased |
| Approval broker skeleton (see [`docs/approval-broker-skeleton.md`](docs/approval-broker-skeleton.md)) | Built for #996; unreleased; not installed |
| key doctor and recovery guide | Built for #942; unreleased |
| Key management: list, add, revoke and remove hardware keys, with a last-key lockout guard (see [`docs/key-approval.md`](docs/key-approval.md)) | Built for #941; unreleased |
| `safo-askpass` dialog helper and signing prompt flags `--gui` / `--no-gui` (see [`docs/key-approval.md`](docs/key-approval.md)) | Built for #940; unreleased |
| Python scaffold, CI on git-your-ship-together, repository files, `scripts/apply-baseline.sh` | Built, merged on `main` |
| `scripts/impacted-tests.py`: which tests a set of changed files needs for a targeted run, or ALL; CI stays the judge ([`docs/impacted-tests.md`](docs/impacted-tests.md)) | Built, merged on `main` |
| `safo-remerge` (merge `origin/main` into a branch, keep both sides of changelog, home and README list conflicts, abort and name the paths for anything else; never pushes; see [`docs/remerge.md`](docs/remerge.md)) | Built for #588 (#596); merged on `main` and unreleased (after v0.2.0) |
| GraphQL client (refuses redirects; never replays a mutation whose outcome is unknown), `board.yaml` schema and validator | Built, merged on `main` |
| `audit`, `bootstrap`, `reconcile`, `sync`, `status` (including `status --post`, grouped and counted in code) | Built, merged on `main` |
| `validate` and the Action (`action.yml`: a fresh hash-pinned venv, credential masking, a one-hour App installation token on the App credential path, no checkout needed) | Built, merged on `main` and released in v0.1.0. Read the trust boundary below before you call it |
| `agents-status` (the board, Codex, Copilot and the routing-guard counts in one read-only view) | Built, merged on `main` and released in v0.1.0 |
| `idlealarm` (an optional out-of-session idle alert with durable state claims, obstruction recovery, and log rotation; see [`docs/idle-policy.md`](docs/idle-policy.md)) | Built for #900; unreleased (after v0.2.0) |
| `exempt` (owner-signed exemptions for known dispatch guard false positives, one rule and scope each, 30 days at most; see [`docs/exemptions.md`](docs/exemptions.md)) | Built for #1084; unreleased (after v0.2.0) |
| `ready` (the deterministic, machine-readable ready-work list; see [`docs/idle-policy.md`](docs/idle-policy.md)) | Built for #674 (#675); merged on `main` and unreleased (after v0.2.0) |
| `safo-digest` (run `git` or `gh` only, save the full output to a private file and print a small capped digest in a fixed untrusted-data frame; see [`docs/digest.md`](docs/digest.md)) | Built for #531; merged on `main` and unreleased (after v0.2.0) |
| `lead-curve` (a read-only lead-session cost curve and handoff cost; see [`docs/spend-report.md`](docs/spend-report.md)) | Built for #556 (#558); merged on `main` and unreleased (after v0.2.0) |
| `safo-activity` entry point (a one-line status segment, a table, JSON, a watch view and quiet event monitors for Codex jobs and plan windows, the local spend ledger, the local model and Copilot code review; local and read only; the network providers are opt in; a legacy Claude Code pane ships in `mods/ai-activity/`; see [`docs/activity.md`](docs/activity.md)) | Built for #402; merged on `main` and unreleased (after v0.2.0) |
| `usage` (Codex, legacy Claude Code, Copilot and Ollama meters, local and read-only; the agents file comes only from `--agents`, `$SAFO_AGENTS` or `~/.config/safo/agents.yaml`, never the current directory) | Built, merged on `main` and released in v0.1.0 |
| `route` (recommends an agent and a reviewer from the rules and live headroom; dispatches nothing) | Built, merged on `main` and released in v0.1.0 |
| `outcome add` and `usage --report` (a validated, private outcomes log in `~/.local/state/safo/`, summarized per agent) | Built, merged on `main` and released in v0.1.0 |
| `local run` (one prompt to the local model routing picks; never one that would evict a protected model) and the optional local-model clause on `status --post` | Built, merged on `main` and released in v0.1.0 |
| `handoff check` (is the latest review report on a pull request about its current head; read-only, shows and never blocks; the merge step that passes the reviewed head to `safo-wait-ci` is not built, see [`docs/handoff.md`](docs/handoff.md)) | Built for issue #106 (first unit), merged on `main` and released in v0.2.0 |
| `hooks` (a legacy Claude Code SessionStart probe and a PreToolUse guard on the Agent and Bash tools that enforce `agents.yaml` and the rule that the lead never waits (see [`docs/orchestrator.md`](docs/orchestrator.md)): warn by default, block when asked, hook errors visibly degrade except that potentially gated dispatches deny when approval checks are unavailable; the approval token is a speed bump, not proof of the maintainer's approval, because a prompt-injected model can write it; see [`docs/hooks.md`](docs/hooks.md)) | Built, merged on `main`. The guard and probe were released in v0.1.0; the lead-waits rule (#77) was released in v0.2.0. The Agent-tool guard has run on real dispatches in warn mode (53 since 2026-10-09; see [Measurements](docs/measurements.md)), but the lead-waits rule has no measured hit rate yet and the disposable real-session smoke test that [`docs/hooks.md`](docs/hooks.md) asks for before `block` is not recorded as done |
| Owner approval for gated model tiers by a security key (touch and PIN) or the token, one method at a time, with an optional root-owned policy floor; see [`docs/key-approval.md`](docs/key-approval.md) | Built for #913; read-only key gate probe added for #953; unreleased (after v0.2.0) |
| `dispatch-check` (the Agent-tool dispatch rules as a command for a worker not started through the Agent tool: `--client CLIENT --brief-file FILE --model M` for codex, agy or legacy claude, exit 0 allow, exit 2 deny with the reason on stderr, any error denies; `safo-codex-run`, `safo-agy-run`, and `safo-claude-run` call it before launch) | Built for #1102 (epic #1100), merged on `main` and unreleased (after v0.2.0) |
| `gemini` (a Gemini client that cannot spend money on its own: free-tier calls for public material only, the maintainer's own rate limits from a local append-only ledger, a 429 that stops the job and never falls through to a billed call, billed calls only through the separate broker (single-use approval signed by an enrolled hardware security key, a touch; see [`docs/gemini-broker.md`](docs/gemini-broker.md)), a hash-chained ledger that shows tampering, the free key read by name from the secret store; plus two guard rules that deny in every mode; see [`docs/gemini.md`](docs/gemini.md)) | Built for #200 (issues #195 and #196), released in v0.2.0. Tested against a fake server only: no real API call, key or spend has been made, and the maintainer's real free-tier limits are not yet in a config |
| No hidden work (the guard needs an open `issue:` in every brief; `audit` finds pull requests with no linked issue and cards missing Kind, Epic, Effort or Area; `reconcile` and `sync` list what needs a human; see [`docs/no-hidden-work.md`](docs/no-hidden-work.md)). The pull request check that fails a pull request with no `Refs #n` is a reusable workflow in git-your-ship-together and is not built here | Built and merged on `main` (#60, issue #54); released in v0.2.0 |
| Threat model before build (`audit` and `reconcile` find issues labeled `ai-surface` with no usable `threat-model:` line; a `threat-model` routing shape; see [`docs/threat-model.md`](docs/threat-model.md)). The check that the Threat Dragon file is well formed and moves with the AI surface is a reusable workflow in git-your-ship-together and is not built here | Built and merged on `main` (#71, issue #70); released in v0.2.0 |
| [Untrusted model paths](docs/untrusted-model-paths.md): the model-call inventory, including each input, output, privilege, guard and open gap | Built for #658 (#665); merged on `main` and unreleased (after v0.2.0) |
| [Model output validation](docs/model-output-validation.md): one fail-closed validator for structured replies, closed labels and bounded text | Built for #659; merged on `main` and unreleased (after v0.2.0) |
| [Agent sandbox policy](docs/agent-sandbox-policy.md): provider-neutral least-privilege table for reader, reviewer, implementer and lead agents | Built for #666 (#700); merged on `main` and unreleased (after v0.2.0) |
| [Untrusted-data canaries](docs/untrusted-data-canaries.md): data block, per-call canary and counts-only events log for text that reaches a model (`safo-draft` only so far) | Built for #662; merged on `main` and unreleased (after v0.2.0) |
| `protection` (the read-only branch-protection read-back, spec 8.5 R2(a); GET only, exit 2 when it cannot tell) | Built for #139, released in v0.2.0. Not yet checked against a fully protected live repository: the field names were compared only with this repository's own (partly protected) `main`, see the pull request |
| `doctor` and [Prerequisites](docs/prerequisites.md) (verified minimum versions for the external tools, the plugins and packs SAFO relies on, the accounts and secret names; `safo doctor` is the read-only presence check, issue #197) | Built for #197 (#201), merged on `main` and released in v0.2.0 |
| The playbook pages in `docs/` and this README | Merged on `main` and released in v0.1.0 |
| The usage meter fix and the outcomes fields (the legacy Claude meter now reads the usage fields Claude Code nests in its transcripts; outcomes records gain `model` and `credits_used`) | Built, merged on `main` and released in v0.1.2 |
| `safo-draft` (local-first drafts of issues, pull requests and comments, with checks before filing, and local five-line digests of CI logs and board drift; [`docs/local-draft.md`](docs/local-draft.md)) | Built, merged on `main` and unreleased (after v0.2.0) |
| `kind` (rule-driven Kind for open board cards from a private REST snapshot and a human-approved map, with `reconcile --max-writes` and `--no-adds`; [`docs/board-kind.md`](docs/board-kind.md)) | Built, merged on `main` and unreleased (after v0.2.0) |
| `ratebudget` and `card` (the shared GitHub API budget and single-request card edits as `safo` subcommands, beside the `ghw`, `safo-ratebudget` and `safo-card` scripts; [`docs/ratebudget.md`](docs/ratebudget.md)) | Built and merged on `main`; the `ghw`, `safo-ratebudget` and `safo-card` scripts are in v0.2.0, the `safo ratebudget` and `safo card` subcommands are unreleased |
| Generated docs and the wiki mirror (`scripts/gen_wiki.py`, published by `.github/workflows/wiki.yml` through GYST's `wiki-publish.yml`) | Built, merged on `main` and live: the wiki is the generated mirror of `docs/` |
| Personas (`docs/personas.md`, a description of the Department of Internal Arguments roles and how to install them, with no copies kept here) and the examples (the outcomes log, systemd units) | Built and merged on `main` |
| [Measurements](docs/measurements.md): what the first month measured, dated and aggregated | Written; read it as a soak, not a finding |
| Issue #23 roadmap: agent profiles, promotion of lessons into rules, and metrics from the outcomes log | Profiles are built in stages: the loader, evidence resolution, `profiles verify` and the rendering into `examples/harness/`, and `profiles brief` (see [Agent profiles](docs/profiles.md)); the route surface, promotion that changes selection, and metrics from the outcomes log are not built |
| `spend-post` (#538: the weekly spend summary posted to a private issue only; see [`docs/spend-report.md`](docs/spend-report.md)) | Built for #538 (#572), tested against a fake `gh`; merged on `main` and unreleased (after v0.2.0) |
| `safo-pace` (the weekly pace routing mode, `normal` to `lockdown` or `unknown`, from the legacy Claude usage cache; one line, always exit 0, no network; see [`docs/pace.md`](docs/pace.md)) | Built and merged on `main`; unreleased (after v0.2.0) |
| `safo-codex-run` (one safe Codex command per task class from a prompt file, with the worktree and repository checks in [`docs/codex-run.md`](docs/codex-run.md)) | Built for #431 (#438); merged on `main` and unreleased (after v0.2.0) |
| `merge` (the lead's head-pinned squash merge for repos marked `stage: development` in agents.yaml; an unlisted repo is production and refuses; gates: pinned head, named check run on that commit, review threads, mergeability; one exit code per refusal; see [`docs/merge.md`](docs/merge.md)) | Built for #762 and #767 (stage marker); merged on `main` (PR 769) and unreleased (after v0.2.0) |
| `safo-wait-ci` (read-only wait for CI on a pull request or a pinned head commit; a separate entry point, not a `safo` subcommand; see [`docs/ship.md`](docs/ship.md)) | Built, merged on `main` and released in v0.2.0 |
| `safo-eval-canary` (compare the local models' pass rates with a stored baseline and alert on a drop; see [`docs/local-eval.md`](docs/local-eval.md)) | Built for #540 (#563); merged on `main` and unreleased (after v0.2.0) |
| [Pre-clone check](docs/precheck.md) (`safo-clone-guard` and the precheck module, a pinned `git-bouncer` v1.1.2 Podman wrapper that clones only the commit it attested; off by default) | Built for #736 (#737, #1171); merged on `main` and unreleased (after v0.2.0) |
| `pace-route` (the dispatch guard rule: a legacy Claude agent dispatch needs a class line and is denied when the weekly pace routes that class to Codex, the local model or a script; unknown pace routes hot; see [`docs/pace-route.md`](docs/pace-route.md)) | Built for #774; merged on `main` and unreleased (after v0.2.0) |
| `routing-selftest` (offline check of the routing rules; runs in the CI gate and in `safo doctor`; see [`docs/pace-route.md`](docs/pace-route.md)) | Built for #774; merged on `main` and unreleased (after v0.2.0) |
| `write-surface` (which client write tools SAFO can read as one path, old, new shape and which are reported unsupported; see [`docs/write-surface.md`](docs/write-surface.md)) | Built for #1104; merged on `main` and unreleased (after v0.2.0) |
| `safo-agy-hook` (fail-closed Antigravity CLI hook shim and envelope adapter with swarm and `run_workflow` mapping and SessionStart repository binding; see [`docs/antigravity-hooks.md`](docs/antigravity-hooks.md)) | Built for #1103, #1184, #1185, #1294; merged on `main` and unreleased (after v0.2.0) |
| `safo-agy-run` and `safo-claude-run` (headless Antigravity and legacy Claude Code worker launchers with fixed task classes and dispatch checks; see [`docs/agy-run.md`](docs/agy-run.md) and [`docs/claude-run.md`](docs/claude-run.md)) | Built for #1073, #1102; merged on `main` and unreleased (after v0.2.0) |
| `safo-pool-guard` and multi-pool pace (provider-qualified legacy Claude, Codex and Antigravity meters, 5h headroom unlock and post-reset damping; see [`docs/pool-guard.md`](docs/pool-guard.md) and [`docs/multipool-pace.md`](docs/multipool-pace.md)) | Built for #1105, #1153, #1270; merged on `main` and unreleased (after v0.2.0) |
| `safo-review-gate` and multi-framework review Stages 1 and 2 (local Daybreak receipt checks and path-driven framework selection; see [`docs/review-gate.md`](docs/review-gate.md) and [`docs/multi-framework-review.md`](docs/multi-framework-review.md)) | Built for #1164, #1223 and #1303; merged on `main` and unreleased (after v0.2.0) |
| `safo-mem` (trust-zone-isolated local SQLite/FTS5 memory store; see [`docs/mem.md`](docs/mem.md)) | Built for #1131; merged on `main` and unreleased (after v0.2.0) |
| `safo-audit-chain` (append-only SHA-256 hash-chained local audit ledger; see [`docs/audit-chain.md`](docs/audit-chain.md)) | Built for #1152; merged on `main` and unreleased (after v0.2.0) |
| `safo-system-policy` (root-owned `/etc/safo` policy resolver; see [`docs/system-policy.md`](docs/system-policy.md)) | Built for #1150; merged on `main` and unreleased (after v0.2.0) |
| `safo-mcp-wrap` (offline MCP server process confinement; see [`docs/mcp-confinement.md`](docs/mcp-confinement.md)) | Built for #1151; merged on `main` and unreleased (after v0.2.0) |
| `safo-key-ux` (single-step YubiKey approval UX with firmware 5.8 CTAP 2.3 preference and FIDO2 fallback; see [`docs/key-approval-ux.md`](docs/key-approval-ux.md)) | Built for #1133; merged on `main` and unreleased (after v0.2.0) |
| Tier-2 rootless Podman worker isolation Stages 1, 2A, 2B and 2C-1 (`safo-podman-check`, OWASP Threat Dragon threat model, digest-pinned Containerfile and host UDS egress broker; see [`docs/podman-isolation.md`](docs/podman-isolation.md) and [`docs/podman-stage2-architecture.md`](docs/podman-stage2-architecture.md)) | Built for #1132, #1227, #1231, #1232; merged on `main` and unreleased (after v0.2.0); Stage 2C-2/2D runner wiring in progress (#1236) |
| `safo-suite` and runner offload (remote heavy-suite execution with fast-fail probes and safe worktree pruning; see [`docs/heavy-offload.md`](docs/heavy-offload.md)) | Built for #851, #1226, #1246; merged on `main` and unreleased (after v0.2.0) |
| Pluggable `llama.cpp` and `llama-swap` local LLM backends and local-first `data_class` dispatch boundary (see [`docs/local-llm.md`](docs/local-llm.md) and [`docs/configuration.md`](docs/configuration.md)) | Built for #1176, #1244, #1276, #1278; merged on `main` and unreleased (after v0.2.0) |
| SubQ public-only overflow client and live context-rot SessionStart/Stop monitor (see [`docs/overflow-subq.md`](docs/overflow-subq.md)) | Built for #1175, #1179; merged on `main` and unreleased (after v0.2.0) |
| `kvm-stage` (toggleable KVM staging directory manager with fail-closed `lstat` verification, 0600 state file, copy-paste sudo output by default, and SessionStart reminder) | Built for #1285; merged on `main` and unreleased (after v0.2.0) |
| `agy-sync` (syncs tracked-repo work-dir allowlist entries in Antigravity settings with 0600 backups, unified diff, while keeping deny and prompt rules intact) | Built for #1285; merged on `main` and unreleased (after v0.2.0) |
| Configuration reference and project roadmap ([`docs/configuration.md`](docs/configuration.md), [`docs/roadmap.md`](docs/roadmap.md)) | Written for #1200 and #1292; unreleased (after v0.2.0) |
| `merge-queue` (sequential multi-PR merge-queue orchestrator checking `MERGEABLE`, `CLEAN`, `CI green`, 0 unresolved threads, and `safo-review-gate`, with optional `--update-behind`, bounded `--wait`, and exact head-pinned owner handoff commands; see [`docs/merge-queue.md`](docs/merge-queue.md)) | Built for #1304; unreleased (after v0.2.0) |
| `revert-proof` (automated revert-proof verifier that reverts only production files in an isolated throwaway worktree, proves tests fail without the fix, and cleans up unconditionally; see [`docs/revert-proof.md`](docs/revert-proof.md)) | Built for #1304; unreleased (after v0.2.0) |
| `tools` and `registry` (unified tool-version pins, out-of-band 7-day post-cooldown release cache `safo tools check`, strictly offline advisory `safo tools advisory`, post-upgrade CLI flag contract verifier `safo tools verify`, and 0600 manifest SHA-256 verifier `safo registry verify`; see [`docs/tools.md`](docs/tools.md)) | Built for #1311; unreleased (after v0.2.0) |
| `trace`, `query`, `digest`, windowed `hooks status`, and `safo-eval diff` (local-first hierarchical trace trees, read-only ephemeral SQLite queries over JSONL ledgers, deterministic Tier-0 anomaly and rule-attribution digests, immutable benchmark snapshots and side-by-side diffs, and uniform `--json`; see [`docs/observability.md`](docs/observability.md)) | Built for #1307; unreleased (after v0.2.0) |
| `budgets` and `context-index` (standalone Tier-0 per-task/swarm budget circuit breakers with atomic 0600 SHA-256 state, streaming stdout/artifact DLP redactor, and read-only SHA-256 shared context index bundles; see [`docs/budgets-dlp-context-index.md`](docs/budgets-dlp-context-index.md)) | Built for #1305; unreleased (after v0.2.0) |
| `repo` (`safo repo add`, receipt signing, and recovery: atomic, owner-authorized repository onboarding for `agents.yaml` and `board.yaml` with `0600` backups, loader validation, automatic dual-file rollback, downgrade protection, and single-use exact-parameter `approvalbroker` / hardware-key receipts; see [`docs/repo-add.md`](docs/repo-add.md)) | Built for #1343; unreleased (after v0.2.0) |
| Approval broker design for complete-brief gated model approval | Proposed for #993; not implemented |

<!-- status:end -->

The original design is in [`docs/superpowers/specs/2026-10-07-safo-design.md`](docs/superpowers/specs/2026-10-07-safo-design.md);
shipped milestones, active work, and upcoming Wave 1-3 ecosystem tracks live in
[docs/roadmap.md](docs/roadmap.md) (mirrored to the
[Roadmap](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Roadmap) wiki page).

## What it does

| Mode | Does |
|---|---|
| `validate` | Validates `board.yaml` offline; reads nothing from GitHub and makes no claim about the live board |
| `bootstrap` | Creates the fields, options, iterations and views `board.yaml` names and the project lacks. Never edits an existing field's options |
| `audit` | Compares the live board and the repositories' open work with `board.yaml`, and checks that each listed repository's default branch requires the gate check (see [the branch gate](docs/no-hidden-work.md#the-branch-gate)). Exit 0 clean, 1 drift, 2 cannot tell |
| `sync` | Brings the card of one issue or pull request event in line |
| `reconcile` | Adds every missing open issue and pull request, marks closed ones Done with the date, fills Area. Idempotent. `--max-writes N` stops cleanly after N writes; `--no-adds` repairs cards already on the board; `--closed-only` writes only Status and Done date on closed cards ([`docs/board-kind.md`](docs/board-kind.md)) |
| `status` | Posts a project status update from a Markdown file, or builds it from the board with `--post`: the cards are grouped and counted in code, with an optional one-line headline on top |
| `agents-status` | Shows the board, Codex, Copilot and routing guard counts in one read-only view |
| `idlealarm` | Checks for ready work while the lead is idle, validates stored state, and optionally sends an alert; see [`docs/idle-policy.md`](docs/idle-policy.md) |
| `exempt` | Adds, lists and removes owner-signed exemptions for known dispatch guard false positives; needs a terminal and a key touch to change; see [`docs/exemptions.md`](docs/exemptions.md) |
| `ready` | Prints ready work in deterministic order, with `--json` for the state hash and worker count |
| `usage` | What each agent has used and has left, from local files only: Codex windows, legacy Claude Code tokens, Copilot sessions, Ollama reachability. `--report` summarizes the outcomes log |
| `spend` | A weekly token-spend report from legacy Claude transcripts, the Codex sessions and the `llm-local`, hook and `safo-draft` logs: weighted spend by pool, cache-read share, per lead turn and per merged PR, local use, agent first-turn context, and the change against a stored baseline. Read-only, counts only. See [`docs/spend-report.md`](docs/spend-report.md) |
| `protection` | Reads a default branch's protection back (`--repo OWNER/NAME`, ten conditions) or audits every repository in the board file against the standard (`--all`: `CI green` and the declared security checks required, a pull request required, force pushes and deletion off, admin bypass and conversation resolution reported). GET only. See [`docs/protection-audit.md`](docs/protection-audit.md) |
| `merge` | The lead's head-pinned squash merge, `safo merge PR --repo OWNER/NAME --head SHA [--wait N]`, for repos marked `stage: development` in agents.yaml (an unlisted repo is production and refuses). Each refusal has its own exit code; the result is read back ([`docs/merge.md`](docs/merge.md)) |
| `merge-queue` | Sequential multi-PR merge-queue orchestrator (`--repo OWNER/NAME [PR ...] [--discover] [--update-behind] [--wait N] [--json]`): checks `MERGEABLE`, `CLEAN`, `CI green`, `0` unresolved threads, and `safo-review-gate`, and prints exact head-pinned merge commands without auto-merging public or production repos ([`docs/merge-queue.md`](docs/merge-queue.md)) |
| `revert-proof` | Automated revert-proof verification (`--pytest TARGET [--target PATH ...] [--commit SHA] [--json]`): reverts only production code changes inside an isolated throwaway git worktree, verifies tests fail without the fix, and cleans up unconditionally ([`docs/revert-proof.md`](docs/revert-proof.md)) |
| `scripts/apply-baseline.sh --mode standard\|basic\|secret-scanning` and `scripts/gen-protection-plan.py` (#541: the branch standard, the BASIC gate and secret scanning for one repository or a generated owner-run plan; dry run by default, backup, read-back, rollback lines; see [`docs/branch-protection-baseline.md`](docs/branch-protection-baseline.md)) | Built; the maintainer runs it, an agent never does |
| `lead-curve` | How lead-session cost grows with turn position, from legacy Claude lead transcripts: per session the turn count, context tokens and weighted spend by turn bucket, the share past turn 200 and 400, three labeled lines on where cost climbs, and the cost of each handoff (successor measured, note estimated). Read-only, counts only. See [`docs/spend-report.md`](docs/spend-report.md) |
| `spend-post` | Runs the `spend` report and posts a short summary (counts, weighted totals, change since the baseline) as one comment on an issue of a PRIVATE repo; refuses unless `gh api repos/OWNER/REPO --jq .private` says `true`, and the body carries no path, user or host name. No scheduler; timer and cron examples in [`docs/spend-report.md`](docs/spend-report.md) |
| `route <shape>` | Which agent a task shape should go to, from the rules in `agents.yaml` and the live headroom. Recommends; dispatches nothing |
| `outcome add` | Appends a finished task to the outcomes log |
| `handoff check <owner/repo> <pr>` | Whether the latest review report on a pull request names the head the pull request has now. Exit 0 fresh, 1 stale, 2 cannot tell. Read-only; shows, never blocks. See [Handoff](docs/handoff.md) |
| `overflow openrouter` | Sends one public prompt under a task budget and a signed lease. [OpenRouter overflow](docs/openrouter-overflow.md) covers Auto Code and pinned models. |
| `overflow openrouter-balance` | Refreshes the OpenRouter balance used by lease estimates. |
| `overflow kimi` | Sends a public or internal prompt from standard input to the paid Kimi API. Each attempt requires a task budget and a signed lease. See [Brokered Kimi overflow](docs/kimi-overflow.md) |
| `local run` | Sends one prompt to the local model (Ollama) that routing picks, never one that would evict a protected model |
| `profiles verify` | Resolves every evidence pointer of the agent profiles in `agents.yaml` and prints each claim beside what it cites; checks CODEOWNERS covers the files the profiles are made from. Read-only |
| `protection --repo OWNER/NAME` | Reads the default branch's protection back with GET requests only and exits 0 only when code-owner review, the `CI green` check, an up-to-date branch, administrators, no bypass, no force push or deletion and CODEOWNERS coverage (owners GitHub accepts, `board.yaml`, CODEOWNERS itself, and every existing or future file under `.github/workflows/`) all hold. Exit 1 names each condition that does not; exit 2 when a response cannot be read. A `CI green` check not pinned to an app prints a NOTE; `--require-app-id` makes the pin a condition. See [Adoption](docs/adoption.md) |
| `hooks` | The legacy Claude Code hook protocol for `agents.yaml` includes a session probe of the local model and a guard on every Agent dispatch (an explicit model, the approval token for Opus, a named local step). `install`, `mode`, `status`, `probe`, `guard`, `key-gate-active`; the installed guard hook is the `safo-guard` entry point ([`docs/hooks.md`](docs/hooks.md)) |
| `dispatch-check` | `--client codex\|agy\|claude --brief-file FILE\|- --model M` (`-` reads the brief from standard input): the Agent-tool dispatch rules (issue line, model, local step, approval, paid service) for a worker that does not start through the Agent tool. Exit 0 allow, exit 2 deny with the reason on stderr; any error denies. `safo-codex-run` calls it before codex starts. On allow it prints one line, `dispatch-check: allowed client=C model=M sha256=H` (H is the sha256 of the exact brief bytes checked). The check alone is not a gate: a launcher must launch with exactly model M and bytes with sha256 H, or not at all. The issue lookup uses a fixed PATH, never the caller's |
| `approve` | In key mode, a denial names a challenge ID: use `safo approve --list`, then `safo approve CHALLENGE_ID`; configure approval with `safo approve setup`, check readiness with `safo approve doctor`, inspect enrolled keys with `safo approve keys list` and prepare another with `safo approve keys add` and type a reason; use `--gui` to force a signing dialog or `--no-gui` to require terminal signing prompts; token mode uses the existing token. See [`docs/usage.md`](docs/usage.md) |
| `gemini` | `quota`, `ask`, `keys`, and the broker entries `paid` and `paid-dryrun`: a Gemini client that cannot spend money on its own: free-tier calls for public material follow the maintainer's own rate limits from a local ledger, a 429 stops the job and never falls through to a billed call, and a billed call goes only through the broker with its own single-use approval signed by a hardware security key; `keys` lists and checks the enrolled keys. The free key is read by name from the secret store at call time. Read-only unless you ask; see [`docs/gemini.md`](docs/gemini.md) |
| `ratebudget` | The shared GitHub API budget and who spent it, from the `ghw` ledger; the same as the `safo-ratebudget` script. See [`docs/ratebudget.md`](docs/ratebudget.md) |
| `card` | Edits one project card with one REST PATCH from a persisted map of ids and never lists the board; the same as the `safo-card` script. See [`docs/ratebudget.md`](docs/ratebudget.md) |
| `kind` | Writes Kind on open board cards from labels and title prefixes and a human-approved map; residue is listed, never written; `--read-board`, `--propose`, `--map`, `--max-writes`. See [`docs/board-kind.md`](docs/board-kind.md) |
| `routing-selftest` | Exercise routing decisions offline; also runs in CI and doctor. |
| `worktree add --project PROJECT --branch BRANCH NAME` | Creates a private agent checkout from HEAD. Run at the main checkout root or pass `--repo PATH`. See [Agent worktrees](docs/worktree.md). |
| `write-surface` | Lists which client write tools (Claude, Codex, Antigravity) map to one path, old, new shape and which are reported unsupported; `--check CLIENT TOOL --input JSON` tests one call. See [`docs/write-surface.md`](docs/write-surface.md) |
| `kvm-stage` | Enables, disables, or verifies a toggleable KVM staging directory under a libvirt images root (`enable`, `disable`, `status`) with fail-closed `lstat` checks, atomic 0600 state, and a SessionStart reminder when enabled |
| `agy-sync` | Checks, previews (`--dry-run`), or applies (`--apply`) missing tracked-repo work-dir allowlist entries in Antigravity settings with 0600 backups without changing deny or prompt rules |
| `budgets` | Per-task and per-swarm budget circuit breakers (`init`, `record`, `check`, `status`, `reset`) with atomic `0600` SHA-256 state for OWASP ASI08/ASI10; see [`docs/budgets-dlp-context-index.md`](docs/budgets-dlp-context-index.md) |
| `context-index` | Per-swarm read-only SHA-256 shared context bundle builder, verifier, and symbol reader (`build`, `verify`, `show`) with DLP filtering; see [`docs/budgets-dlp-context-index.md`](docs/budgets-dlp-context-index.md) |
| `tools` | Out-of-band 7-day release cooldown checker (`check`), strictly offline startup advisory (`advisory`), and live `--version`/`--help` CLI contract verifier (`verify`); see [`docs/tools.md`](docs/tools.md) |
| `registry` | Verifies installed skills, hooks, plugins, MCP definitions, and binaries against `0600` manifest SHA-256 pins (`verify`); see [`docs/tools.md`](docs/tools.md) |
| `repo` | Atomically registers a repository in `agents.yaml` and `board.yaml` (`add`, `approve`) with `0600` backups, automatic dual-file rollback, `data_class` downgrade refusal, and exact-parameter `approvalbroker` / hardware-key receipts; see [`docs/repo-add.md`](docs/repo-add.md) |
| `trace` | Stitches local JSONL ledgers (`hooks`, `codex-runs`, `agy-runs`, `claude-runs`, `outcomes`, `egress`) into a deterministic hierarchical execution tree (`--since`, `--issue`, `--session`, `--json`); see [`docs/observability.md`](docs/observability.md) |
| `query` | Runs a single read-only SQLite `SELECT` over local JSONL ledgers in an ephemeral in-memory database with authorizer, C-level engine limits, progress bounds, and `--json` (`--tables` lists schemas); see [`docs/observability.md`](docs/observability.md) |
| `digest` | Deterministic Tier-0 anomaly and friction digest (`--anomalies`, `--since`, `--json`) detecting client lockouts, rule denial spikes, retry loops, pace overrides, rework spikes, and context bloat with rule attribution; see [`docs/observability.md`](docs/observability.md) |
| `doctor` | Checks [prerequisites](docs/prerequisites.md), routing health, repository classification drift, hook binaries and Git credential helpers. [`--hooks-e2e`](docs/hooks-e2e.md) exercises the installed hooks with synthetic events. |

The Action runs the modes that talk to the board. The local modes (`ready`, `usage`, `spend`, `spend-post`, `route`, `outcome`, `local`, `hooks`, `profiles`, `handoff`, `protection`, `doctor`, `routing-selftest`, `write-surface`, `kvm-stage`, `agy-sync`, `merge-queue`, `revert-proof`, `budgets`, `context-index`, `tools`, `registry`, `repo`, `trace`, `query`, `digest`) read
files on a person's machine, or `protection` the repository's settings, and are not allowed in the Action.

## Standalone commands

These are console scripts, not `safo` subcommands, so they appear under their own names. All are local and none is
allowed in the Action. A new `safo` subcommand needs an edit of the guard's command list, which is guard code and waits
for the owner's OK; that is why these stay separate entry points.

| Command | Does |
|---|---|
| `safo-mem` | Appends notes to a local trust zone, searches them on demand and verifies the history. See [Local memory](docs/mem.md). |
| `safo-pace` | Prints the weekly pace routing mode (`normal`, `shift`, `lean`, `hard`, `lockdown` or `unknown`) on one line from the legacy Claude usage cache, or inspects Codex/Antigravity usage (`--client`) and balances across pools (`--balance`). No network; always exits 0, so a broken reader never blocks a caller. `--json` prints the decision as an object. See [`docs/pace.md`](docs/pace.md) and [`docs/multipool-pace.md`](docs/multipool-pace.md) |
| `safo-codex-run` | Runs one Codex command per task class (`implementer`, `review`, `copy`, `security`) from a prompt file, with the model, sandbox and working root fixed in code and the worktree checked first. Stops with exit 2 and no Codex call on the first refusal. See [`docs/codex-run.md`](docs/codex-run.md) |
| `safo-wait-ci <owner/repo> <pr\|sha>` | Read-only wait for CI on a pull request, or on a 40-hex commit that is the head of exactly one open pull request. Prints one result line. It is the same engine as `safo-ship` without the merge. See [`docs/ship.md`](docs/ship.md) |
| `safo-eval-canary` | Runs the local-model fixtures and compares each pass rate with a stored baseline; an absolute drop past the threshold is an alert. `--update-baseline` writes the baseline. See [`docs/local-eval.md`](docs/local-eval.md) |

The others (`safo-guard`, `safo-idle-check`, `safo-rmguard`, `safo-ship`, `safo-threads`, `safo-draft`, `safo-remerge` and
the rest) are listed with their pages in [docs/home.md](docs/home.md). A test fails when an entry point or a subcommand
is named in neither the README nor `docs/`.

## Trust boundary

Never run untrusted code (a PR checkout, a build, a script) in the same job before the SAFO Action. With
`pull_request_target`, run SAFO in its own job with no checkout of PR code. The job/runner boundary is the trust boundary:
a same-user process from an earlier step can mutate the Action's venv or read credential-step environments.

The approval token that `safo hooks` checks is a speed bump, not proof that the maintainer said yes: a prompt-injected
model can write it. The other accepted residuals are listed in [docs/limits.md](docs/limits.md).

[Choosing hardware keys](docs/hardware-keys.md) covers FIDO2 compatibility, backup keys and what happens without a key.

## Threat model

SAFO has a threat model as a whole: assets, actors, trust boundaries, 25 ranked risks, and a mitigation, a verification and
a residual risk for each, with each control marked verified or inferred. Read it in
[docs/safo-threat-model.md](docs/safo-threat-model.md); the OWASP Threat Dragon file is
[docs/threat-model/safo.threat-dragon.json](docs/threat-model/safo.threat-dragon.json). The Tier-2 Podman worker isolation
threat model is in [docs/podman-threat-model.md](docs/podman-threat-model.md)
([docs/threat-models/podman-worker-isolation.json](docs/threat-models/podman-worker-isolation.json)) alongside its Stage 2
architecture specification in [docs/podman-stage2-architecture.md](docs/podman-stage2-architecture.md). The paid Gemini path has its own model in
[docs/gemini-broker-threat-model.md](docs/gemini-broker-threat-model.md). The rule that requires a model is [docs/threat-model.md](docs/threat-model.md).

The [Threat-Hunt Assist design and threat model](docs/design/threat-hunt-assist.md) proposes bounded read-only investigations and copy-only evidence handling.

## Routing

Start with the [repository policy](docs/configuration.md). Private, sensitive and unclassified work stays local.
A prompt cannot declare a private repo public. Local Ollama also handles repetitive work like CI log digests.
Code does the grouping and counting. The model writes the summary.

| Task | Route |
|---|---|
| Ordinary work | The complexity router scores T0 (mechanical) through T3 (complex) and selects an Antigravity Gemini model. Lead model hints are advisory. |
| Overflow | The router lists OpenAI Codex implementer, leased Kimi, then Antigravity 3P Sonnet. Weekly usage, pace and concurrency limit third-party work. |
| Paid Kimi requests | Each attempt debits a [YubiKey-signed task lease](docs/approval-broker.md#task-leases), even if delivery fails. |
| Security and adversarial review | `safo-codex-run --class security` uses Daybreak only. No overflow. |
| Independent review | A separate reviewer checks every implementation diff. Copilot PR review adds a second opinion. |

[Dispatch](docs/dispatch.md) covers worker selection and launch checks. The [generated routing table](docs/routing.md)
shows the task shapes in `agents.yaml` that `safo route` uses for recommendations.

Before launching a worker, `safo doctor` checks hook binaries and Git credential helpers.
[`safo worktree add`](docs/worktree.md) reserves a private directory with mode `0700` before checkout.
[`safo-suite`](docs/heavy-offload.md) can offload heavy public test suites to a runner. Set the offload mode
per machine; it selects remote vs local from config/flags rather than repository `data_class`, so pass `--local`
for private repository test suites.

The maintainer approves spending, public copy and each public or production merge.

## Quick start

**Works today:** `scripts/apply-baseline.sh` in plan mode. It prints every `gh` command it would run to apply the
repository baseline (branch protection, the tag ruleset, private vulnerability reporting, fork-PR approval, the Actions
allow-list, auto-merge) and changes nothing.

```sh
scripts/apply-baseline.sh                  # plan mode: print the commands
scripts/apply-baseline.sh --repo OWNER/NAME  # plan mode for another repository
```

The maintainer runs `--apply`; an agent never does.

**Since v0.1.0** (needs installing):

```sh
pip install .                                  # Python 3.13+, one dependency: PyYAML
gh auth refresh -s project
safo --board board.yaml bootstrap              # create what is missing
safo --board board.yaml audit                  # 0 clean, 1 drift, 2 cannot tell
safo --board board.yaml reconcile              # add missing items, mark closed ones Done
safo route research                            # recommend an agent for a task shape
```

As an Action, see [docs/adoption.md](docs/adoption.md) and, for what it trusts from its caller,
[docs/action.md](docs/action.md): `ChiefGyk3D/scrum-around-and-find-out@<sha>` with a
bring-your-own GitHub App. There is no hosted service. The reference for the file is [docs/board-yaml.md](docs/board-yaml.md).

## Relationship to git-your-ship-together

[git-your-ship-together](https://github.com/ChiefGyk3D/git-your-ship-together) (GYST) is the delivery layer. Its CI
workflows already run this repository's checks, and its `project-sync.yml` is planned to become a thin wrapper that calls
SAFO's Action. SAFO keeps its own project-management logic: shared CI plumbing belongs in GYST, a self-contained component
keeps its logic in its own repository and GYST deploys it.

## Portable edition

[SHIT (Strategic Herding of IT Tasks)](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks)
brings SAFO's issue tracking, review and merge rules to teams. Teams configure their own boards
and tools and can work with or without a local model.

## Wiki

The wiki is a generated mirror of `docs/` (edit the files, not the wiki): `scripts/gen_wiki.py` writes the pages, groups the sidebar from `docs/_sidebar.md`, and
`.github/workflows/wiki.yml` publishes them on every push to `main` that touches `docs/`. The hand-written pages it
replaced are gone.

- [Home](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki)
- [Configuration](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Configuration) covers repository policy, routing and health checks.
- [Dispatch](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Dispatch)
- [Roadmap](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Roadmap): shipped milestones, active work, planned Wave 1-3 ecosystem tracks, and portable-edition (SHIT) parity
- [Journey](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Journey): a worked path from issue to merge
- [Why](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Why)
- [Design principles](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Design-principles)
- [Roles](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Roles)
- [Routing](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Routing)
- [Usage](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Usage)
- [Observability](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Observability): `safo trace`, read-only SQLite `safo query`, windowed `safo hooks status`, `safo digest --anomalies`, `safo-eval diff`, and uniform `--json` ([`docs/observability.md`](docs/observability.md))
- [Trace rollup](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Trace-rollup): offline, counts-only parent-to-child trace and cost rollup aggregator ([`docs/trace-rollup.md`](docs/trace-rollup.md))
- [Spend report](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Spend-report)
- [Digest](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Digest)
- [Impacted tests](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Impacted-tests)
- [Pace](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Pace): `safo-pace`, the weekly pace routing mode
- [Multi-pool pace](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Multipool-pace): provider-qualified usage sources, unified class marker, and multi-pool quota balancing
- [Pace guard](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Pace-guard): advisory dispatch warnings
- [Pace routing guard](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Pace-route): dispatch routing and guard checks based on weekly pace
- [Remerge](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Remerge): `safo-remerge`, merge `origin/main` into a branch and keep both sides of list conflicts
- [Port ledger](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Port-ledger)
- [Hooks](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Hooks)
- [Antigravity hooks](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Antigravity-hooks): `safo-agy-hook`, the fail-closed Antigravity CLI hook shim and envelope adapter for SAFO guards
- [Hooks E2E](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Hooks-e2e): `safo doctor --hooks-e2e`, live offline synthetic hook self-test harness ([`docs/hooks-e2e.md`](docs/hooks-e2e.md))
- [Review gate](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Review-gate) checks Daybreak receipts before a pull request opens.
- [Key approval UX](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Key-approval-ux): `safo-key-ux`, single-step YubiKey approval UX with firmware 5.8 CTAP 2.3 preference and `<5.8` FIDO2 fallback ([`docs/key-approval-ux.md`](docs/key-approval-ux.md))
- [Podman isolation](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Podman-isolation): `safo-podman-check` and Tier-2 rootless Podman worker isolation ([`docs/podman-isolation.md`](docs/podman-isolation.md))
- [Podman threat model](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Podman-threat-model): living OWASP Threat Dragon v2 threat model for Tier-2 rootless Podman worker isolation ([`docs/podman-threat-model.md`](docs/podman-threat-model.md))
- [Podman Stage 2 architecture](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Podman-stage2-architecture): Phase 2B-2D hardened worker OCI image, host auth/egress broker, and runner wiring spec ([`docs/podman-stage2-architecture.md`](docs/podman-stage2-architecture.md))
- [Handoff](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Handoff)
- [Limits](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Limits)
- [Board](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Board)
- [Board-yaml](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Board-yaml)
- [Repository onboarding](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Repo-add): `safo repo` (`add`, receipt signing, and recovery), atomic owner-authorized registration in `agents.yaml` and `board.yaml` ([`docs/repo-add.md`](docs/repo-add.md))
- [Agents-status](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Agents-status)
- [Activity](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Activity)
- [Lessons](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Lessons)
- [Measurements](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Measurements)
- [Action](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Action)
- [Adoption](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Adoption)
- [Approvals](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Approvals)
- [Privacy](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Privacy)
- [Look-before-instructing](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Look-before-instructing)
- [Done-means-verified](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Done-means-verified)
- [Access-planning](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Access-planning)
- [Act-then-report](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Act-then-report)
- [Audit chain](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Audit-chain) ([docs/audit-chain.md](docs/audit-chain.md))
- [Security-findings](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Security-findings)
- [Orchestrator](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Orchestrator)
- [Local memory](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Mem)
- [Exemptions](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Exemptions)
- [Sprint plan](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Sprint-plan)
- [Claude-run](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Claude-run): `safo-claude-run`, legacy Claude Code protocol compatibility
- [Codex-run](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Codex-run)
- [Agy-run](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Agy-run): `safo-agy-run`, headless Antigravity workers on the Gemini and 3P Sonnet quota pools
- [safo-ship](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Ship): the tested merge watcher, with a queue mode
- [safo-threads](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Threads): list, reply to and resolve review threads from a dispositions file
- [safo-protect-threads](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Protect-threads): require conversation resolution on a default branch, changing only that field
- [safo merge](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Merge): the lead's head-pinned merge for development repos, the per-repo stage setting and the exit code of each refusal
- [safo merge-queue](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Merge-queue): sequential multi-PR merge-queue orchestrator with five-gate verification and exact head-pinned handoff commands ([`docs/merge-queue.md`](docs/merge-queue.md))
- [safo revert-proof](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Revert-proof): automated revert-proof verification in an isolated throwaway git worktree ([`docs/revert-proof.md`](docs/revert-proof.md))
- [Swarm budgets, stdout DLP, and context index](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Budgets-dlp-context-index): `safo budgets`, streaming stdout/artifact DLP redaction, and `safo context-index` ([`docs/budgets-dlp-context-index.md`](docs/budgets-dlp-context-index.md))
- [Ratebudget](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Ratebudget): `ghw`, `safo-ratebudget` and `safo-card`, the shared GitHub API budget
- [Write surface](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Write-surface): `safo write-surface` lists the client write tools SAFO can read as one path, old, new shape and the ones reported unsupported.
- [Cards](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Cards): `safo-cards`, Kind, Epic and Effort from a table at issue creation
- [Board-kind](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Board-kind): `safo kind` and the reconcile write cap
- [Protection-audit](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Protection-audit): `safo protection --all`, the default-branch drift audit
- [Branch-protection-baseline](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Branch-protection-baseline): the standard (CI green, strict, conversation resolution), the BASIC gate, secret scanning and the owner-run rollout plan
- [safo-file](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/File): the idea gate and the cross-project line for filing work
- [Gemini](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Gemini)
- [Coding model benchmark design](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Model-benchmark)
- [Decode-to-execution guard flow design](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Decode-guard-flow): the proposed flow-based replacement for the decode-and-sink heuristic
- [Guard command capture](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Guard-capture): the off-by-default, redacted, local-only stage-0 command corpus and its count and wipe commands.
- [Guard-fix gate](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Guard-fix-gate): the CI check that a guard change brings a companion test and corpus case and that a corpus cannot shrink, plus the sanitized replay fixture.
- [Gemini keys](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Gemini-keys)
- [Gemini enrollment](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Gemini-enrollment)
- [Gemini passkeys](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Gemini-passkeys)
- [Gemini broker](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Gemini-broker)
- [Gemini broker threat model](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Gemini-broker-threat-model)
- [Brokered Kimi overflow](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Kimi-overflow)
- [Brokered OpenRouter overflow](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Openrouter-overflow)
- [Brokered safo-ssh](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Ssh-runner)
- [SubQ overflow](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Overflow-subq): optional public-only SubQ overflow client and microdollar budget ledger
- [Agent worktrees](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Worktree)
- [Rmguard](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Rmguard): `safo-rmguard`, the Bash hook that guards shared dev directories
- [Pool guard](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Pool-guard): `safo-pool-guard`, the PreToolUse hook that denies worker launches aimed at a hotter pool
- [Idle check](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Idle-check): `safo-idle-check`, the Stop hook that blocks the end of a turn while workers are under the floor and ready work exists
- [Zombie sweep](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Zombie-sweep): `safo-zombie-sweep`, read-only /proc sweep for stale shells, hung agents/watchers, and orphaned sleeps
- [Idle policy](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Idle-policy): `safo ready`, debounce and event-driven idle enforcement
- [System policy](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/System-policy) ([repository guide](docs/system-policy.md))
- [Approval broker](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Approval-broker) covers task leases and the proposed root-owned boundary.
- [Approval broker skeleton](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Approval-broker-skeleton): refusal-only socket activation
- [Choosing hardware keys](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Hardware-keys): FIDO2 compatibility, backup keys, trust boundaries, and planned HSM signing ([`docs/hardware-keys.md`](docs/hardware-keys.md))
- [Key approval](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Key-approval): approval for gated model tiers
- [Key approval rollout](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Key-approval-apply): applying the policy
- [Key management](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Wiki-key-management): enrolling, revoking and recovering hardware keys
- [Key approval recovery](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Key-approval-recovery): recover lost keys and access
- [Git hardening](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Git-hardening): running git on a checkout you do not trust (the safegit module)
- [Changelog](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/CHANGELOG): changes by release
- [Shared venv](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Shared-venv): `safo-shared-venv`, one read-only, hash-locked venv per lockfile shared by every agent, with its trust boundary.
- [Brief scan](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Brief-scan): `safo-brief-scan`, a standalone check that scans a brief or report for credentials and private data before it leaves the machine.
- [Instruction scan](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Instruction-scan): `safo-instruction-scan`, a report-only scan of agent instruction files in an untrusted checkout, run before an agent loads them.
- [Threat-model](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Threat-model)
- [Safo-threat-model](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Safo-threat-model)
- [Agent-sandbox-policy](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Agent-sandbox-policy)
- [MCP confinement](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Mcp-confinement) ([source](docs/mcp-confinement.md))
- [Untrusted-model-paths](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Untrusted-model-paths)
- [Model-output-validation](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Model-output-validation)
- [Untrusted-data-canaries](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Untrusted-data-canaries): data block, per-call canary and counts-only events log for text that reaches a model
- [Profiles](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Profiles)
- [Review-loop](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Review-loop)
- [Multi-framework review](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Multi-framework-review)
- [Personas](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Personas)
- [Plugins](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Plugins)
- [Local-llm](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Local-llm)
- [Local-draft](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Local-draft): `safo-draft`, local-first drafts and digests
- [Local-eval](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Local-eval): `safo-eval`, scoring the local models on routed work
- [Testing model clients](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Testing-model-clients): test model clients against hostile replies without a real model or external network access
- [Runner-first](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Runner-first): `safo-runner-check`, heavy work on a public repo goes to the runner
- [Heavy-work offload](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Heavy-offload): `safo-suite`, run a heavy command for a worktree on a configured target (the runner today, a pool later), optional, with one explicit local fallback.
- [Pre-clone check](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Precheck): a git-bouncer wrapper that clones only the commit it attested and refuses on anything but a clean pass, off by default.
- [Prerequisites](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Prerequisites)
- [Tools](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/Tools): `safo tools` and `safo registry`, version pins, 7-day release cooldown advisories, CLI flag verification, and artifact SHA-256 checks.
- [No-hidden-work](https://github.com/ChiefGyk3D/scrum-around-and-find-out/wiki/No-hidden-work)

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
