# Dispatch

A failed CI job gives you two different tasks. Have local Ollama summarize the log through
`llm-local`, then check the summary against the failing lines. Before you hand the fix to
Antigravity or OpenAI Codex, check what the worker would see. A public repository can still
produce a private log.

## Pick a worker

1. **Check the data.** Keep private, sensitive and unclassified material local. An unbound
   session or unlisted repository fails closed. A brief can tighten the
   [classification](configuration.md), never grant cloud access.
2. **Check capacity.** Run `safo doctor` for routing health and `safo usage` for headroom.
   Try `safo route ci-log-summary` to see a recommendation. Local shapes default to private.
   The [generated shape table](routing.md) reflects the entries in `agents.yaml`, including
   historical Claude roles. Claude Code remains for legacy protocol compatibility only.
   Antigravity's third-party (3P) Sonnet pool runs through Antigravity.
3. **Write the brief.** Name the issue, files in scope, acceptance test, local step or reason
   to skip it, and cleanup. Give each implementation worker its own [worktree](worktree.md).
   Check [heavy-work offload](heavy-offload.md) before assigning a large suite.
4. **Keep review independent.** Antigravity and OpenAI Codex can lead, implement or review.
   Send security and adversarial reviews and their reports to Codex on Daybreak. If that tier
   is unavailable, stop and report it. There is no overflow for those classes.
   See the [review gate](review-gate.md).

## When to use llm-local

Use [local Ollama](local-llm.md) first for CI and log digests, triage, bulk summaries and
repetitive drafts. Record the actual step, for example `local-llm: llm-local summarized the failing tests`.
For eligible work, a concrete reason like `local-llm: n/a - quality: user-facing copy` or
`local-llm: n/a - mechanical: one-line correction` explains why you skipped that step.
Code and implementation work can go straight to the appropriate worker.

Exit 75 means the queue is busy. Retry or use `--wait SECONDS`. Report a degraded probe or failed
call before troubleshooting. Even a confirmed outage leaves local-only data local.
See [local-first policy #1368](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1368).

## How Antigravity picks a tier

The [deterministic router](configuration.md#task-routing) scores scope before task labels.
A one-file docs correction can land at T0. A docs change across ten files starts at T3.
For ordinary work the router lists Codex implementer, leased Kimi, then Antigravity 3P
Sonnet as overflow candidates. Each still needs admission.

By default, 3P allows two concurrent workers, drops to one at 25% weekly usage and
closes at 40% usage or 1.0x weekly pace, whichever comes first. Missing quota data
blocks 3P. The lead check may suggest a model change when it has reliable model and
pace readings. Only the operator switches the lead. See [multi-pool pace](multipool-pace.md)
and [#1360](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1360).

## Paid overflow and overnight work

Before spending, agree on the exact issues, duration, call count and dollar cap.
A separately provisioned [approval broker](approval-broker.md#task-leases) accepts
task-scoped overnight leases signed with an enrolled YubiKey 5.7 or 5.8. The default
maximum is 12 hours. Every scope covers every listed issue. Grant only the scope you
need. The available scopes are `kimi-api-overflow` and `branch-push`. A lease cannot
authorize a merge, guard edit or production secret access.
See [#1359](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1359).

[Brokered Kimi overflow](kimi-overflow.md) requires an explicit public or internal
classification in the base policy, a task token budget and a matching lease.
`safo overflow kimi` debits a call and the estimated cost before credential retrieval.
A delivery failure can still spend that allowance. Check the balance before retrying.
See [#1358](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1358).

## Planned for Phase P2 (v1.1+)

[Pi integration #1370](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1370)
proposes an optional interactive Pi client and a governed headless or RPC worker that
Antigravity or Codex could dispatch. Neither path is available today.
