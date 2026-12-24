<!-- The wiki sidebar source: scripts/gen_wiki.py reads it, and a test fails when a page is in no group. -->

## Start

- [Home](home.md)
- [Why](why.md)
- [Design principles](design-principles.md)
- [Journey](journey.md)
- [Roles](roles.md)
- [Adoption](adoption.md)
- [Prerequisites](prerequisites.md)
- [No hidden work](no-hidden-work.md)

## Board

- [The board](board.md)
- [board.yaml reference](board-yaml.md)
- [Kind and write controls](board-kind.md)
- [safo-cards](cards.md)
- [safo-file](file.md)
- [agents-status](agents-status.md)
- [The Action](action.md)
- [Approval issues](approvals.md)
- [API budget](ratebudget.md)
- [Write surface](write-surface.md)

## Routing and agents

- [Routing](routing.md)
- [Usage and outcomes](usage.md)
- [Personas](personas.md)
- [Agent profiles](profiles.md)
- [Spend report](spend-report.md)
- [safo-pace](pace.md)
- [Multi-pool pace](multipool-pace.md)
- [Pace guard](pace-guard.md)
- [Pace routing guard](pace-route.md)
- [safo-claude-run](claude-run.md)
- [safo-codex-run](codex-run.md)
- [safo-agy-run](agy-run.md)
- [Podman isolation](podman-isolation.md)
- [Podman Stage 2 architecture](podman-stage2-architecture.md)
- [Activity](activity.md)
- [Plugins](plugins.md)
- [The orchestrator](orchestrator.md)
- [Sprint plan](sprint-plan.md)

## Hooks and guard

- [safo hooks](hooks.md)
- [safo-agy-hook](antigravity-hooks.md)
- [safo-review-gate](review-gate.md)
- [safo-rmguard](rmguard.md)
- [safo-pool-guard](pool-guard.md)
- [safo-idle-check](idle-check.md)
- [Idle policy](idle-policy.md)
- [Guard exemptions](exemptions.md)
- [Key approval](key-approval.md)
- [Key approval UX](key-approval-ux.md)
- [Key approval rollout](key-approval-apply.md)
- [Key management](wiki-key-management.md)
- [Key approval recovery](key-approval-recovery.md)
- [Changelog](CHANGELOG.md)
- [Guard command capture](guard-capture.md)
- [Guard-fix gate](guard-fix-gate.md)
- [Decode guard flow design](decode-guard-flow.md)
- [Limits](limits.md)

## Local and Gemini

- [Local memory](mem.md)
- [Local LLM](local-llm.md)
- [Local drafts](local-draft.md)
- [Local evaluation](local-eval.md)
- [Coding model benchmark design](model-benchmark.md)
- [Testing model clients](testing-model-clients.md)
- [Heavy-work offload](heavy-offload.md)
- [Gemini](gemini.md)
- [Gemini keys](gemini-keys.md)
- [Gemini enrollment](gemini-enrollment.md)
- [Gemini passkeys](gemini-passkeys.md)
- [Gemini broker](gemini-broker.md)
- [Gemini broker threat model](gemini-broker-threat-model.md)
- [SubQ overflow](overflow-subq.md)

## Ship

- [Handoff](handoff.md)
- [The review loop](review-loop.md)
- [Multi-framework review](multi-framework-review.md)
- [safo-ship](ship.md)
- [safo merge](merge.md)
- [safo-threads](threads.md)
- [safo-protect-threads](protect-threads.md)
- [safo-remerge](remerge.md)
- [Protection audit](protection-audit.md)
- [Branch-protection baseline](branch-protection-baseline.md)
- [Impacted tests](impacted-tests.md)
- [Runner-first](runner-first.md)
- [Shared venv](shared-venv.md)
- [Digest](digest.md)

## Security

- [SAFO threat model](safo-threat-model.md)
- [Podman worker threat model](podman-threat-model.md)
- [Threat model before build](threat-model.md)
- [Untrusted model paths](untrusted-model-paths.md)
- [Model output validation](model-output-validation.md)
- [Untrusted-data canaries](untrusted-data-canaries.md)
- [MCP confinement](mcp-confinement.md)
- [Agent sandbox policy](agent-sandbox-policy.md)
- [System policy](system-policy.md)
- [Audit chain](audit-chain.md)
- [Security findings](security-findings.md)
- [Privacy check](privacy.md)
- [Brief scan](brief-scan.md)
- [Instruction scan](instruction-scan.md)
- [Pre-clone check](precheck.md)
- [Git on an untrusted checkout](git-hardening.md)

## Practice

- [Look before instructing](look-before-instructing.md)
- [Done means verified](done-means-verified.md)
- [Access planning](access-planning.md)
- [Act, then report](act-then-report.md)
- [Port ledger](port-ledger.md)
- [Lessons](lessons.md)
- [Measurements](measurements.md)

- [Approval broker](approval-broker.md)
- [Approval broker skeleton](approval-broker-skeleton.md)
