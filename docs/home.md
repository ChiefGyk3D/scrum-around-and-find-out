# Scrum Around and Find Out

SAFO keeps a GitHub Project in sync with issues and pull requests across repositories.
Each task starts with an issue and a board card. Every pull request links its issue.

On `main`, [dispatch](dispatch.md) routes ordinary work by complexity to Antigravity Gemini, with OpenAI Codex,
leased Kimi overflow and Antigravity 3P Sonnet available as capacity allows. Daybreak handles security review
without overflow. Private, sensitive and unclassified work stays local with Ollama or local tools.
Claude Code remains for legacy protocol compatibility only.

[SHIT (Strategic Herding of IT Tasks)](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks) is the
fully configurable, zero-dependency enterprise edition. Its P0 Beta gate is 100% complete on `main`.
[GYST](https://github.com/ChiefGyk3D/git-your-ship-together) provides reusable CI workflows.

## Playbook and command reference

- [Journey](journey.md): a worked path from an issue to a merge.
- [Design principles](design-principles.md): confidentiality, integrity and availability guide every change.
- [Why](why.md): the problem, and the idea that the board is the one place work is visible.
- [Configuration](configuration.md) covers repository classification, merge policy and `safo doctor` checks for hook binaries and Git credential helpers.
- [Dispatch](dispatch.md) explains task tiers, worker selection and approval checks.
- [Roadmap](roadmap.md) tracks optional interactive Pi support and a governed headless/RPC worker for Phase P2 (v1.1+, [#1370](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1370)).
- [Roles](roles.md) and [Routing](routing.md): who does what, and which agent a task goes to (routing is generated from `agents.yaml`).
- [Personas](personas.md): the four roles (implementer, reviewer, adversarial reviewer, transcriber) and six packs defined in the Department of Internal Arguments, how SAFO relates to them, and how to install and update them.
- [Agent profiles](profiles.md): how to brief each agent, with every claim tied to a pointer at a measurement (the loader, the evidence check and the rendering into `examples/harness/` are built).
- [Usage, routing and outcomes](usage.md): measure what each agent has left, get a recommendation, and keep a log of how it went.
- [Observability](observability.md): local-first `safo trace`, read-only SQLite `safo query`, windowed `safo hooks status`, deterministic `safo digest --anomalies`, evaluation snapshot diffs, and the uniform `--json` contract.
- [Trace rollup](trace-rollup.md): offline, counts-only parent-to-child multi-runner trace and cost rollup aggregator (`schema_version: 1`) for FAFO and SHIT consumers.
- [Spend report](spend-report.md): `safo spend`, the weekly weighted token-spend report and stored baseline every token-savings change is measured by.
- [Audit chain](audit-chain.md) shows how to record events, verify a checkpoint and export verified records.
- [Port ledger](port-ledger.md): one row per SAFO item with its port decision for the portable edition: ported, port as configurable, deferred (with its blocking issue), proposed, or not ported and why.
- [safo-pace](pace.md): `safo-pace`, the weekly pace routing mode, its thresholds and what each mode does to routing.
- [Multi-pool pace](multipool-pace.md): provider-qualified usage readers (Codex, Antigravity and legacy Claude), unified class markers, and 5h/weekly multi-pool balancing.
- [Pace guard](pace-guard.md): advisory dispatch warnings based on weekly pace.
- [Pace routing guard](pace-route.md): how weekly pace affects dispatch routing and guard checks.
- [Digest](digest.md): `safo-digest`, run an allow-listed command, save the full output privately and print a small capped digest.
- [Impacted tests](impacted-tests.md): `scripts/impacted-tests.py`, which changed files map to which tests for a targeted run, and when it says run the full suite. CI stays the judge.
- [safo-ship](ship.md): the tested merge watcher: pins the head, waits for `CI green` and every required check, checks review threads, merges that commit; `--queue` takes several PRs one at a time with head-lag retry, update-branch and named stops (exit codes 8 and 9).
- [safo merge](merge.md): the lead's head-pinned merge for development repos: a per-repo `stage` in agents.yaml (unlisted is production and refuses), then the pin, the named gate on that commit, review threads and mergeability, squash with `--match-head-commit`, read back; `--wait` is bounded.
- [safo merge-queue](merge-queue.md): sequential multi-PR merge-queue orchestrator checking `MERGEABLE` + `CLEAN` + `CI green` + `0` unresolved threads + `safo-review-gate`, with optional `--update-behind`, bounded `--wait`, and exact head-pinned handoff commands (never auto-merging public or production repos).
- [safo revert-proof](revert-proof.md): automated revert-proof helper that reverts only production code changes inside an isolated throwaway git worktree, verifies targeted tests fail without the fix and pass with it, and unconditionally cleans up.
- [Swarm budgets, stdout DLP, and shared context index](budgets-dlp-context-index.md): `safo budgets` circuit breakers (OWASP ASI08/ASI10), streaming worker stdout/artifact DLP redaction, and `safo context-index` read-only SHA-256 context bundles.
- [safo-threads](threads.md): list the open review threads of a pull request and reply to and resolve them from a strict dispositions file.
- [safo-protect-threads](protect-threads.md): turns on required conversation resolution on a default branch with one GraphQL field, dry run first, read back after.
- [No hidden work](no-hidden-work.md): the hard rule: an issue and a board card before any work starts, and how it is enforced.
- [Threat model before build](threat-model.md): an AI-facing issue names its threat model, or says why none applies, and how the file itself is checked.
- [SAFO threat model](safo-threat-model.md): the threat model of SAFO as a whole: assets, actors, trust boundaries, 25 ranked risks, a mitigation and a verification for each, and what SAFO does not guarantee.
- [Untrusted model paths](untrusted-model-paths.md): every path that sends text to a model, with its inputs, outputs, privileges, guards and open gaps.
- [Model output validation](model-output-validation.md): the shared fail-closed rules applied before model text is parsed or displayed.
- [Agent sandbox policy](agent-sandbox-policy.md): sandbox mode, network, secrets and external-write rules per agent role.
- [MCP confinement](mcp-confinement.md) shows how to launch an offline MCP server with a dedicated data directory.
- [System policy](system-policy.md) explains how to check which policy file takes precedence and when SAFO refuses a lookup.
- [Untrusted-data canaries](untrusted-data-canaries.md): the data block, per-call canary and counts-only events log for text that reaches a model.
- [Gemini](gemini.md): the free-only provider for public material, and the approval gate on every paid call.
- [Decode-to-execution guard flow design](decode-guard-flow.md): the proposed flow-based replacement for the decode-and-sink heuristic, with architecture choices, measurement gates, adversarial tests, and a staged rollout.
- [Guard command capture](guard-capture.md): the off-by-default, redacted, local-only stage-0 command corpus and its count and wipe commands.
- [Guard-fix gate](guard-fix-gate.md): the CI check that a guard change brings a companion test and corpus case and that a corpus cannot shrink, plus the sanitized replay fixture.
- [Gemini keys](gemini-keys.md): enrolling, rotating, backing up and revoking the security keys that sign paid approvals.
- [Gemini enrollment](gemini-enrollment.md): the maintainer runbook: enroll hardware keys, test a second device, make a release key, build the root-owned signer lines, rotate and revoke; plus a read-only preflight.
- [Gemini passkeys](gemini-passkeys.md): the opt-in passkey tier: real ES256 and EdDSA verification (optional `safo[passkeys]` extra); enrollment and approval wiring not built.
- [Gemini broker](gemini-broker.md): the design of the privileged broker that will hold the paid key, the approval records and the spend ledger, with image generation as the first case. Design only.
- [Gemini broker threat model](gemini-broker-threat-model.md): assets, actors, ranked risks, mitigations and verifications for that design.
- [Brokered Kimi overflow](kimi-overflow.md) covers paid requests, signed leases and task budgets.
- [Brokered OpenRouter overflow](openrouter-overflow.md) covers public-only Auto Code and pinned models, signed leases, task budgets, and balance refreshes.
- [Brokered safo-ssh](ssh-runner.md) covers fail-closed SSH troubleshooting, onboarding, and lease-gated maintenance.
- [SubQ overflow](overflow-subq.md): optional, off-by-default public-only SubQ overflow client with dev-only credentials and a locked microdollar budget ledger.
- [The Action](action.md): what it trusts from its caller: the trusted events, the bound revision the board file is read from, and what is and is not guaranteed.
- [safo hooks](hooks.md): how the legacy Claude Code protocol applies `agents.yaml`, and what the guard cannot prove.
- [safo-agy-hook](antigravity-hooks.md): the fail-closed Antigravity CLI hook shim and envelope adapter for SAFO guards.
- [safo doctor --hooks-e2e](hooks-e2e.md): live offline synthetic self-test harness for installed SAFO hook binaries.
- [safo-review-gate](review-gate.md) checks local Daybreak receipts before a pull request opens.
- [Agent worktrees](worktree.md) explains how `safo worktree add` reserves a private directory with mode `0700`.
- [safo-rmguard](rmguard.md): the Bash hook that blocks wildcard and parent deletes in shared dev directories.
- [safo-pool-guard](pool-guard.md): the PreToolUse hook that denies a worker launch aimed at a pool clearly hotter than a cooler worker pool.
- [safo-idle-check](idle-check.md): the Stop hook that blocks the end of a turn while workers are under the floor and ready work exists.
- [safo-zombie-sweep](zombie-sweep.md): read-only /proc sweep for stale shells, hung agents/watchers, and orphaned sleeps.
- [Idle policy](idle-policy.md): the `safo ready` source, idle rule, debounce and owner-controlled block rollout.
- [Approval broker](approval-broker.md) covers YubiKey-signed task leases and the proposed root-owned boundary.
- [Approval broker skeleton](approval-broker-skeleton.md): refusal-only socket activation.
- [Choosing hardware keys](hardware-keys.md): FIDO2 compatibility, daily and backup keys, trust boundaries, and planned HSM signing.
- [Key approval](key-approval.md): approval for gated model tiers.
- [Key approval rollout](key-approval-apply.md): applying the policy.
- [Key management](wiki-key-management.md): enrolling, revoking and recovering hardware keys.
- [Key approval recovery](key-approval-recovery.md): lost keys and recovery.
- [Changelog](CHANGELOG.md): changes by release.
- [safo-shared-venv](shared-venv.md): one read-only, hash-locked venv per lockfile shared by every agent, built once under a lock, with its trust boundary.
- [safo-claude-run](claude-run.md): legacy headless Claude Code (`claude -p`) worker runner with fixed classes, brief and pace checks, worktree checks, allowlisted env, and ledger.
- [safo-codex-run repository checks](codex-run.md): what the wrapper checks in a worktree before codex starts, and the residual risk it does not close.
- [safo-agy-run](agy-run.md): headless Antigravity workers on the Gemini and 3P Sonnet quota pools, for any lead, with fixed classes and the same checks as codex-run.
- [Key approval UX](key-approval-ux.md): `safo-key-ux`, single-step YubiKey approval UX with firmware 5.8 CTAP 2.3 preference and `<5.8` FIDO2 fallback.
- [Podman isolation](podman-isolation.md): `safo-podman-check` and Tier-2 rootless Podman worker isolation for untrusted and high-risk runs.
- [Tier-2 Podman worker isolation threat model](podman-threat-model.md): living OWASP Threat Dragon v2 threat model (`P01`-`P14`) with CIA, STRIDE, MITRE ATT&CK, and MITRE ATLAS traceability.
- [Tier-2 Podman Stage 2 architecture](podman-stage2-architecture.md): implementation specification for Phases 2B-2D (hardened OCI image, host auth/egress broker, opt-in runner wiring, and rollback contract).
- [The orchestrator](orchestrator.md): the lead is a project manager and never waits; the 2026-10-25 incident and the monitor-agent brief.
- [Dispatch guard exemptions](exemptions.md): owner-signed exemptions for known guard false positives, one rule and scope each, 30 days at most.
- [Sprint plan](sprint-plan.md): plan sprint work with board metadata.
- [Protection audit](protection-audit.md): `safo protection --all` audits every board repository's default branch against the standard.
- [Git on an untrusted checkout](git-hardening.md): how the safegit module runs git on a fork head or agent worktree without starting anything the repository names.
- [Branch-protection baseline](branch-protection-baseline.md): the standard (CI green, strict, conversation resolution), the BASIC gate, secret scanning, and the owner-run rollout plan.
- [Look before instructing](look-before-instructing.md): prior art, then the vendor's docs page, then the live system; never a click path from memory.
- [Done means verified](done-means-verified.md): "done" needs an observation this turn through the user's path, plus the destructive-step checklist.
- [Access planning](access-planning.md): plan the whole job, ask once for the union of scopes, no broader fallback, drop write scopes at the end.
- [Act, then report](act-then-report.md): a known fix inside approval is done this turn; the four reasons to ask; reports open with the result.
- [Where unfixed security findings live](security-findings.md): a safe summary in public, the detail in a local ignored path or a draft advisory.
- [Handoff](handoff.md): how work moves from a card to a merged pull request without losing the thread.
- [The review loop](review-loop.md): the implement, review, fix and adversarial cycle, with what the build showed.
- [Multi-framework review](multi-framework-review.md)
- [Legacy Claude Code plugins](plugins.md) documents the earlier Codex and Ollama integration.
- [Prerequisites](prerequisites.md): the tools, plugins, packs and accounts SAFO leans on, with verified minimum versions, and `safo doctor` to check them.
- [Tools and approved-artifact registry](tools.md): `safo tools` (`check`, `advisory`, `verify`) and `safo registry verify` for 7-day release cooldowns, CLI flag contracts, and 0600 SHA-256 artifact pins.
- [Local memory](mem.md) covers storing, finding and checking notes by trust zone with `safo-mem`.
- [Local LLM](local-llm.md): what a local model is good and bad at, and the guard that keeps it from evicting a resident model.
- [Local drafts](local-draft.md): `safo-draft`, local-first drafts of issues, pull requests and comments, checked in code before filing, and short digests of CI logs and board drift.
- [Coding model benchmark design](model-benchmark.md): a proposed coding model evaluation and task inventory.
- [Local LLM evaluation](local-eval.md): how well the local models do on the work SAFO routes to them, scored by code only, and the routing table.
- [Testing model clients](testing-model-clients.md): test model clients against hostile replies without a real model or external network access.
- [Brief scan](brief-scan.md): `safo-brief-scan`, a standalone check that scans a brief or report for credentials and private data before it leaves the machine.
- [Instruction scan](instruction-scan.md): `safo-instruction-scan`, a report-only scan of agent instruction files in an untrusted checkout, run before an agent loads them.
- [safo-remerge](remerge.md): merge `origin/main` into a branch, keep both sides of changelog, home and README list conflicts, hand anything else to an agent.
- [Runner-first](runner-first.md): `safo-runner-check`, which keeps heavy work on a public repo for the runner and prints the ra-remote command.
- [Heavy-work offload](heavy-offload.md) explains per-machine settings for running heavy public suites remotely with `safo-suite`. Because `safo-suite` selects remote vs local from config/flags rather than repository `data_class`, pass `--local` for private repository test suites.
- [Pre-clone check](precheck.md): a git-bouncer wrapper that clones only the commit it attested and refuses on anything but a clean pass, off by default.
- [Shared GitHub API budget and card edits](ratebudget.md): `ghw`, `safo-ratebudget` and `safo-card`: one budget view for every session, one REST call per card edit.
- [Write surface](write-surface.md): `safo write-surface` lists the client write tools SAFO can read as one path, old, new shape and the ones reported unsupported.
- [safo-cards](cards.md): sets Kind, Epic and Effort (with Area and Priority defaults) on cards from a table at issue creation, REST only, read back after every write.
- [Kind for open cards and a reconcile write cap](board-kind.md): `safo kind` writes Kind from rules and an approved map; `reconcile --max-writes` stops cleanly.
- [The idea gate and cross-project line](file.md): `safo-file` matches an idea against the tracked repos, `gh repo list` and memory, requires one answer, and counts cross-project issues.
- [Limits](limits.md): reading each tool's real usage and deciding when to switch.
- [Board](board.md) and the [board.yaml reference](board-yaml.md): the project as code.
- [Repository onboarding](repo-add.md): `safo repo` (`add`, receipt signing, and recovery), atomic owner-authorized registration in `agents.yaml` and `board.yaml` with `0600` backups, automatic rollback, downgrade protection, and `approvalbroker` / hardware-key receipts.
- [Approval issues](approvals.md): how a gate or change approval is read and what it must say.
- [agents-status](agents-status.md): one read-only view of what every agent is doing.
- [activity](activity.md): what Codex, the plan windows, the spend ledger, the local model and Copilot review are doing, read only.
- [Lessons](lessons.md): what went wrong, the evidence, and the rule the code enforces now.
- [Measurements](measurements.md): dated, aggregated first-month measurements and current collection capabilities.
- [Adoption](adoption.md): create an App, write a `board.yaml`, run it.
- [Privacy check](privacy.md): what the public files are scanned for, and how to add your own private terms safely.

The source of these pages is the `docs/` directory of the repository. The wiki is a generated mirror: edit the
files, not the wiki.

- Model approval key listings enrollment and revocation are available with `safo approve keys list` `safo approve keys add` and `safo approve keys revoke` and `safo approve keys remove`; see [usage](usage.md).
