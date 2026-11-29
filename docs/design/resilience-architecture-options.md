# Resilience architecture options after D1 to D5

Status: design for the owner to pick from (issue #699, epic #629). No code is part of this change. Read on 2026-11-29
against `main` at 08133d5 and the open pull requests named below.

Claim marks: **VERIFIED** means the source (file, issue text or pull request diff) was read for this document.
**INFERRED** means reasoned from what was read and not checked by running anything. No test was run for this document
beyond the repository's doc checks.

## Hard design rule (owner)

Everything below must work for an operator who has only Claude, only OpenAI, or both (with both, SAFO uses both). No
option may require two providers, and no shared mechanism may name a provider or a model as its default. Section 5
checks each option against this rule.

Three places in the code read today do not yet meet it. They are findings, not part of the options:

- VERIFIED: `src/safo/codexrun.py` (main) fixes the OpenAI-side tool runner, its classes and one security tier in
  code. A Claude-only operator has no equivalent class table, and the Claude-side agent paths are not in the D1 map
  (see G1).
- VERIFIED (PR 694 diff): `src/safo/ollama.py` gains a `CONFIGURED_LOCAL_CONTEXTS` table with two named local models
  and a smallest-window fallback. That is a local model, not a provider, but a named model inside a shared mechanism
  is exactly what the rule forbids for SHIT. It should become operator configuration before the port.
- VERIFIED: `src/safo/localdraft.py` hard-codes `DRAFT_MODEL` and `DIGEST_MODEL` and uses them as the defaults for the
  draft and digest calls. It is the same kind of named-model default inside a shared mechanism and must become
  operator configuration before the port.

## 1. State of each lane

Status words: merged (on `main`), PR open (diff read, not on `main`), not started (no branch and no PR found).

| Lane | Issue | Status | Hostile-model behavior covered | Left open |
|---|---|---|---|---|
| Inventory (D1) | #658 | merged (PR 665; issue closed; VERIFIED) | A table of 14 model-call paths from code, each with input, output use, privileges, guard and OPEN or CLOSED; a regression test fails if a new primitive model function is not listed (VERIFIED: `docs/untrusted-model-paths.md`) | The test catches an unlisted path, not a listed path that skips a guard (INFERRED from the doc text) |
| Fake-model tests (S1) | #630 | merged (PR 668; VERIFIED: `tests/support/fake_model_server.py`, CHANGELOG) | Queue-scripted Ollama-compatible fake: hostile text, raw malformed bytes, resets, HTTP errors, busy, slow replies | Fake speaks the Ollama shape only. No fake for a Claude-side or OpenAI-side transport (INFERRED) |
| Truncation trap (S6) | #680 | PR open (694; VERIFIED) | Random per-call data delimiter, instructions repeated after the data, refusal before send when estimated tokens exceed the loaded window minus a 1,024-token reply reserve; window from `/api/ps` | Only the native Ollama client and `safo local`, `safo-draft`, `safo-eval`, headline. Codex paths and any remote API are not covered (INFERRED) |
| Output validator (D2) | #659 | PR open (677; VERIFIED) | One fail-closed validator: fence-tolerant strict JSON with caps before parse, closed schema and labels, links, markup, shell constructs, control and bidi characters; reason codes only. Wired into headline and `safo-eval` | #689: five hardening fixes from SHIT PR 106 not yet applied (open issue; VERIFIED). `safo-draft` does not use it (see G3) |
| Fail-closed draft (S4) | #679 | PR open (687; VERIFIED) | Draft refused before any confirmation or GitHub call on mentions, outside link and image hosts, shell text, leading dash | Implemented as a local rule set inside `localdraft.py`, separate from the D2 validator (VERIFIED: `_unsafe_output_reasons` in the diff) |
| Reader and actor (D3) | #660 | PR open (676; VERIFIED) | Every D1 row names its decision point (display only, code rule, or human); a test rejects a path whose output reaches an effect without one; decision functions take only closed-set values | Covers the paths in the table. A path outside the table is outside the test (INFERRED) |
| Detector (D4) | #661 | not started (issue open; no branch or PR found) | Nothing yet. Planned: a different checker model, fail closed, block rate measured | Needs the routing choice and D6 fixtures. Whether it earns its latency is undecided by design |
| Canaries (D5) | #662, #693 | PR open (692, first slice; VERIFIED) | Data block, per-call synthetic canary, counts-only events log, for `safo-draft` only. Canary or nonce in output blocks the draft | #693: local run, eval and Codex paths, plus a reader for the events log, not started |
| Test suite (D6) | #663 | not started (issue open; VERIFIED) | Nothing as a suite. Per-lane tests exist inside each PR | No shared fixture set, no block and false-block rates with intervals, no "path gained tool access" test beyond D1 |
| Strict JSON envelope (S5) | no issue number found | partly in PR 677 (VERIFIED: `test_run_one_rejects_an_envelope_outside_the_closed_schema`) | `safo-eval` envelope checked against a closed schema | D1 still lists S5 as owner of the headline closed-list path and the `llm-local --json` envelope (VERIFIED, `docs/untrusted-model-paths.md`) |
| Agent sandbox policy | #666 | not started (issue open; VERIFIED) | By design today: Codex classes run with fixed sandbox, empty-folder confinement for two classes, secret scan, allow-list environment (VERIFIED: `codexrun.py` docstring) | Four Codex agent paths still marked OPEN in the D1 table: they have tools and a readable session and read text others can write |
| API-key failover | #632 | not started (epic open; VERIFIED) | Not a defense lane. It changes which provider answers | Adds a second provider and a secret store to the path; see G6 |
| Outbound sensitive-data check | #686 | not started, design first (VERIFIED) | Not in the lane list asked for, listed because it guards the same write paths | Rules, allowlists and audit all undesigned |

Adjacent and not a resilience lane: PR 678 (guard stage 0 capture, #673) records shell-guard verdicts for the decode
guard in `docs/decode-guard-flow.md`. It is opt-in, local-only, and changes no rule (VERIFIED: PR body). It does not
touch model paths. It is relevant here only as the measurement pattern D6 can reuse (INFERRED).

## 2. Gaps left after every open pull request merges

Ranked by confidentiality, integrity and availability impact. Security wins ties.

| Rank | Gap | C | I | A | Why this rank |
|---|---|---|---|---|---|
| G1 | **Agent paths with tools read untrusted text.** The four Codex classes are OPEN in D1 (VERIFIED). Claude-side agents (the lead, subagents, reviewers) are not in the D1 table at all (INFERRED: the table lists local, Gemini and Codex paths only). #666 is not started | High | High | Low | A hostile issue or log that reaches a model holding tools and an authenticated session is the one path where "the model can be fully hostile" ends in an action or a leak. Provider-neutral: it exists for Claude and for OpenAI |
| G2 | **Guards are attached per path by hand.** The D1 test proves a path is listed, not that it uses the shared frame, the validator or the canary (INFERRED). The next path added can be listed as CLOSED and still skip a layer | Med | High | Low | This is how the current gaps arose: S4, S5 and S6 each fix a path one at a time (VERIFIED from the OPEN reasons in the table) |
| G3 | **Two validators.** `safo-draft` uses its own rule set (PR 687) and the rest use `modelout` (PR 677). A rule fixed in one (for example the #689 fixes) is not fixed in the other | Med | High | Low | Drift between two copies of one security rule. Cheap to fix once, costly to find later |
| G4 | **Remote-provider output is not validated, and the truncation trap is local-only.** Codex results go to a private file for a person or the lead to read. Context limits of remote APIs are not modeled (INFERRED) | Low | Med | Low | A reader who trusts a reviewer's result is the "actor". D3 treats a human as a decision point, so this is acceptable only while a human or code rule stays the actor |
| G5 | **No measured effect.** D6 and D4 not started: no block rate, no false-block rate, no shared fixtures. Canaries cover one command | Low | Med | Med | Without rates, "defended" is a claim. False blocks hurt availability once a detector exists |
| G6 | **Failover changes the trust set.** #632 adds a second provider, API keys and spend caps. Every guard must behave the same on whichever provider answers, and a failover must never loosen a guard (for example by skipping the truncation estimate for an unfamiliar window) | Med | Med | Med | Not a gap yet because #632 is not built. It becomes a gap the day it lands unless the guard sits above the provider choice |
| G7 | **Operator experience for Claude-only or OpenAI-only setups is unmeasured.** The routing table names both families (VERIFIED: `docs/routing.md`), but no test runs the guards with one family absent (INFERRED) | Low | Low | Med | Cheap to test; matters for SHIT |
| G8 | **Outbound text check (#686) and events-log reader (#693) are open.** Sensitive text can leave through a draft that passes the current `safo-draft` local checks (those check mentions, links, shell text and a leading dash, not sensitive content; `modelout` is not applied to this path today, and after the G3 merge the same would hold for the merged rules) | Med | Med | Low | Last because the draft path already needs a human confirmation unless `--yes` (VERIFIED: D1 table) |

## 3. Options

All three keep what is merged and what is in the open pull requests. They differ in how the guard is attached to a path
and in what stops the next path from skipping it.

### Option A: one shared untrusted-text pipeline

One module, for example an `untrusted_text` module, is the only way text that others wrote reaches a model on the non-agent request and response paths (D1 rows that are model calls, not agent sessions). A caller passes a task
description (instructions, the untrusted text, a closed output schema, the decision point) and receives either a
validated value or a named refusal. The module does, in fixed order: size and window check, data frame with repeated
instructions, canary, call through a transport adapter, output validation through `modelout`, event count. Transports
(local Ollama through `llm-local`, a Claude-side call, an OpenAI-side call) are small adapters selected by operator
configuration. A test fails if any other module calls a transport directly (an import and call-site scan, INFERRED
feasible because D1 already scans for primitive functions).

- **What changes:** `build_guarded_prompt`, the canary block, `modelout` and the draft rule set (G3) are moved behind
  one entry point. Existing paths become callers. D1 rows gain a "goes through the pipeline" column checked by test.
  Agent paths (G1) are not model calls in this sense; they stay under #666.
- **Cost in tasks (INFERRED estimate):** about 9. (1) Define the task type and entry point. (2) Transport adapter
  interface plus the local adapter. (3) Move the frame, window check and canary in. (4) Merge the draft rules into
  `modelout` (also closes G3 and applies #689). (5) Migrate local run, eval, headline. (6) Migrate draft paths.
  (7) Import scan test with a negative case. (8) Adapter stubs for a Claude-side and an OpenAI-side transport with
  fake servers, each optional. (9) Docs and D1 regeneration.
- **Failure mode:** one module becomes the single place a bug weakens every path at once. Mitigation: its tests are the
  D6 fixtures, revert-proved per layer. A migration done halfway leaves two ways in; the scan test prevents shipping that.
  A path with unusual needs (streaming, tool use) gets pushed into the module and bloats it.
- **Claude-only:** works. The transport adapter for Claude is the only one configured; the pipeline never asks for a
  second provider. **OpenAI-only:** same. **Both:** each task names its configured transport; with both configured the
  routing table picks per task class and the pipeline is identical. No provider or model name appears in the pipeline;
  context windows and reserves come from operator configuration (this removes the named-model table found above).

### Option B: per-path guards plus a conformance test

Keep each path's own guard code. Add one table-driven conformance test, generated from `MODEL_PATHS`, that drives every
listed path through the fake server (and per-provider fakes where a path uses a remote transport) with the same hostile
fixtures: out-of-list label, fenced and truncated JSON, shell and link text, planted canary, over-long input,
timeout. A path may be CLOSED only if its row passes every fixture. Add the "path gained tool access" test from D6.

- **What changes:** almost no production code. A shared fixture set, a per-path adapter in the test that knows how to
  call each path, and a rule that the D1 `CLOSED` state is computed from the conformance result, not typed by hand.
  Draft rules and `modelout` stay two validators unless a task merges them.
- **Cost in tasks (INFERRED):** about 5. (1) Fixture set. (2) Conformance runner over `MODEL_PATHS`. (3) Per-path
  adapters. (4) `CLOSED` derived from results. (5) Merge the two validators (G3), optional.
- **Failure mode:** drift is detected, not prevented. A new path can repeat every mistake until the test runs, and the
  per-path adapter is hand-written, so it can call the path differently from production. The test can pass while the
  production call site skips a layer.
- **Claude-only / OpenAI-only / both:** works for all. Needs one fake server shape per configured provider; an operator
  with one provider needs one fake. Never requires a second provider. Nothing provider-specific enters shared code.

### Option C: a gateway process in front of the model servers

A small local service takes every model request, applies the frame, window check, canary, validation and event
counting, then forwards to the configured backend. Callers speak one local protocol.

- **What changes:** a new long-running process, its protocol, its configuration, a supervisor entry, and a client in
  every caller. Backends (local Ollama, a Claude-side API, an OpenAI-side API) sit behind it.
- **Cost in tasks (INFERRED estimate):** about 13. Protocol and server, auth between caller and gateway, adapters,
  client library, migration of each path, process supervision, health and restart behavior, logging, docs, tests for
  the process boundary, and a fallback when it is down.
- **Failure mode:** it is a single point of failure for availability (A). When #632 lands, the gateway holds the API
  keys of every provider, which concentrates secrets in one process (C). A caller that bypasses it keeps working, so
  bypass must be blocked by a test, which is Option A's scan again. It cannot see agent tool paths (G1), because
  Codex and Claude-side agents talk to their providers directly (INFERRED).
- **Claude-only / OpenAI-only / both:** works only if the gateway has an adapter for each provider API an operator
  uses; a CLI-driven agent such as the Codex runner is not an API call and does not pass through it (INFERRED). With one
  provider the gateway is extra machinery for one backend.

### Comparison

| | A shared pipeline | B conformance test | C gateway |
|---|---|---|---|
| Closes G2 (skipped layer) | prevents (scan test) | detects | prevents for API paths |
| Closes G3 (two validators) | yes, by design | only if a task merges them | yes |
| Helps G1 (agent paths) | no, #666 still needed | no, #666 still needed | no |
| Helps G6 (failover) | yes: guard sits above the provider | partly: fakes per provider | yes, but holds all keys |
| New availability risk | none | none | high |
| New secret concentration | none | none | high once #632 lands |
| Tasks (INFERRED) | about 9 | about 5 | about 13 |

None of the options closes G1. Whatever is picked, #666 needs its own decision on sandbox mode per class, the
delimited data block in lead-written briefs, no secrets in the sandbox environment, and a rule that only the lead
performs external writes. Those are policy and tests, not a model-call pipeline.

## 4. Recommendation

Choose **Option A, delivered in B's order**: build the conformance fixtures and runner first (the first two tasks of B,
about 3 tasks), then move paths behind the pipeline one at a time while the same fixtures keep passing, and finish with
the import scan that makes bypass a test failure.

Reasons:

1. It makes "a path forgot a layer" fail a test rather than depend on a reviewer noticing (G2), at lower cost and
   lower availability risk than C, which can reach the same test-detectable state only with the same bypass scan. Every open gap before this was found by reading a path (VERIFIED: the OPEN reasons in the D1 table), so the
   process is not self-correcting without it.
2. It removes the duplicate validator (G3) and gives the #689 fixes one home.
3. It puts the guard above the provider choice, which is what #632 needs (G6): a failover swaps the transport, not the
   guard, and a stricter-than-needed estimate is the pipeline's default when a window is unknown.
4. It adds no process, no new secret holder and no availability risk, unlike C (security wins the tie on C/I/A).
5. The B-first order keeps the work shippable at each step. If the owner stops after the fixtures, B's detection is
   already in place.
6. Run #666 in parallel. It is the top-ranked gap and no option addresses it.

D4 (detector) and D6 rates stay on their own issues; the pipeline gives D4 a single place to insert a checker call.
Whether D4 is worth its latency stays a measured decision, not a design one.

## 5. What each option means for SHIT as a configurable port

SHIT is public. Port decisions already recorded in the pull requests: D2 is SHIT #99, D3 is SHIT #100, guard capture is
SHIT #96 (VERIFIED: PR bodies). The pipeline port (Option A, after the owner's choice) is not a SAFO-only change, so it
needs its own portable-edition issue as `CLAUDE.md` requires. That issue is filed in SHIT (configurable, no private
detail) and is linked at the end of this section. Until the first pipeline task starts, the port is tracked by that
issue and this document.

| Option | Port shape | Configurable settings | What would be hard-coded wrongly |
|---|---|---|---|
| A | A core module with a transport adapter interface. SHIT ships the local adapter and documents how to add one per provider | Transport per task class, context window and reply reserve per model, fail-closed policy, validator rules on or off per rule class, canary on or off, events log location and retention | Any provider or model name; the owner's local model table; the `llm-local` wrapper path as the only local transport |
| B | A conformance runner and a fixture set, shipped as a test helper | Which paths to drive, which fakes to start, which fixtures to include | The fixture content must stay synthetic; the per-path adapters must be written by each adopter for its own paths |
| C | A gateway would need its own port, auth and service definition | Listen address, auth, backends, restart policy | Ports, hosts and key locations. A public enterprise edition would also have to document the key concentration risk |

Operators with one provider use the same module with one adapter configured. With both configured, SHIT uses both,
chosen by the task-class routing the operator already sets. A mixed or tool-less worker setup (SHIT's stated goal) needs
only the local adapter. The port must not assume a Claude or OpenAI plan, a quota meter or a second provider (checked
against the hard design rule above).

The portable-edition issue for the pipeline port is filed as [#120](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/120).

## Decision

The owner chose Option A on 2026-11-29: one shared untrusted-text pipeline, with the fixtures and conformance runner
from Option B built first (the order in section 4). Option B's first two tasks are therefore the opening work, and C is
rejected. H3 is still undefined (section 6). The design must work for an operator with Claude only, OpenAI only, or
both; no part of the pipeline may require two providers or name a provider or model as a default. Q1 below is settled
by this decision; Q2 to Q5 stay open.

## 6. The undefined decision "H3"

The handoff mentions an owner decision called "H3". This document could not find its definition and does not guess it.
VERIFIED: a search of this repository's Markdown for "H3" and of the issues read for this task found no definition.
One other file under the agent-box work folder uses "H3" for an unrelated review finding (a package's auto-reboot
default). It belongs to a different task and is not assumed to be the same thing.

So the owner can map his own meaning, the decisions this document leaves open are listed with stable labels:

| Label | Decision | Options that depend on it |
|---|---|---|
| Q1 | Pipeline, conformance test or gateway (A, B, C) | all |
| Q2 | Whether a detector model (D4) is built before or after measurement (D6) | A and B equally |
| Q3 | Whether the agent paths (G1) get their own sandbox policy first (#666) | independent of A, B, C |
| Q4 | Whether `safo-draft --yes` stays allowed (the one path where model output reaches GitHub without a human) | all |
| Q5 | Whether a failover (#632) may use a provider the task class did not name | A and B depend on the answer; C more so |

If H3 is one of these, name the label and the document needs no other change. If it is something else, tell me and it
will be folded in as a new row.
