# Threat-Hunt Assist Mode

Proposed for [SAFO #1388](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1388)
and [Strategic-Herding-of-IT-Tasks #482](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/482).
This decision record specifies future behavior. It grants no access, installs no hooks and authorizes no live tests.

**Decision.** Give an operator a short window to answer one hypothesis from existing telemetry.
Keep authorization and evidence custody outside the agent. Only a trusted executor can write private
session state, append audit events and create new evidence copies. The agent receives bounded summaries.
A hunt ends with findings, gaps and a named next owner.

Following the [design principles](../design-principles.md), the proposed tradeoffs are

- **Confidentiality.** Isolate raw records and credentials. Limit reports to typed fields and opaque references.
- **Integrity.** Bind every operation to operator intent and independently anchored audit history.
- **Availability.** Bound work across all workers. A failed hunt stops visibly and leaves ordinary workflows alone.
- **Hardening level.** High. Require an isolated writer and independent audit storage even though some
  single-user installations will have to leave hunt mode disabled.
- **Cost gates.** No spending in this proposal. Obtain owner approval before adding a paid backend,
  increasing retention or enabling queries that incur new charges.

## Context and observed friction

Source references use checkout `962675ca4f41d8f71394d926cabcf1b591060cfc`. The issue describes
operator experience. The following distinctions matter when writing regression tests.

| Friction | Evidence and limits |
| --- | --- |
| Lead-session host and SIEM reads reportedly blocked inside Git worktrees | `src/safo/agyhook.py:542` registers the external `lead-role-guard`. `src/safo/hooks_e2e.py:1586-1599` allows it to be absent and `src/safo/hooks_e2e.py:1623-1637` expects denial of a lead file write. These establish the integration and a control case. The external read denial still needs a sanitized reproduction. |
| In-session read-only inspection needs no project card under standing policy, yet hunt dispatches can still demand `issue: OWNER/REPO#N` | `src/safo/modes/hooks.py:2632-2644` passes the tool envelope and client to dispatch checks. `src/safo/hooks.py:1693-1729` filters types by client, excludes multi-model envelopes and falls back to tracking validation. In this tree the module is `src/safo/tracking.py` (`src/safo/modes/tracking.py` is absent). `src/safo/tracking.py:39-51` and `src/safo/tracking.py:189-201` require a trusted built-in type and explicit marker for the existing exception. A read-only brief alone cannot qualify. A concrete issue reference in the brief prevents the read-only exception even when both requirements are met (`src/safo/tracking.py:199-200`). |
| A read-only `find ~/.config` can trigger the exemptions guard | `src/safo/exemptions.py:3188-3205` includes the configuration ancestor among protected targets. `src/safo/exemptions.py:3214-3234` and `src/safo/exemptions.py:3249-3252` check traversal even without a destructive action. This deliberately prevents enumeration. The false positive to resolve is a provably disjoint search that mentions the ancestor. |
| No first-class hunt lifecycle | Inspection of `src/safo/modes/` found no hunt command connecting opt-in, expiration, bounded reads, copy custody and the pack-threat-detection record. A dispatch verdict alone cannot enforce a later query budget. |

## Sister-project architecture split

### Portable contract for SAFO and SHIT

Both projects implement the same state machine, audit schema, evidence rules, adapter contract and
conformance fixtures. The executable name, identity provider, policy, source catalog, storage, retention,
secret provider and adapters come from operator configuration. Ship no target, vendor dependency,
account, credential or automatic discovery. An unconfigured installation denies collection.

#### Authority and lifecycle

A human starts a session through a trusted operator channel. A separate executor authenticates the
caller on every request. Bind a random session ID to the principal, permitted worker identities,
scope, immutable profile digest, approved operation templates, start time and deadline. An ID is
a lookup key. Possession conveys no authority. Workers have no ambient shell, network, credential,
audit-write or source filesystem access. Disable worker use where isolation cannot be enforced.

| Proposed SAFO verb | Preconditions and effect |
| --- | --- |
| `safo hunt start` | Require explicit confirmation of hypothesis, inventory, allowed sources and evidence roots, UTC interval, limits, retention and stop conditions. Reject missing or excessive TTL. Commit the opening record before returning an active ID. |
| `safo hunt query` | Require active scope and a typed template with bounded parameters. Reserve budget and record intent before a read. Return a sanitized receipt only after recording the outcome. |
| `safo hunt preserve` | Require an approved source handle and remaining quota. Create a fresh sealed copy and audit its manifest digest. Never accept a destination from the caller. |
| `safo hunt status` | Show authorized users state, remaining time and budget, chain health, pending triage and gaps. No source access, renewal or implicit repair. |
| `safo hunt close` | Revoke first, cancel outstanding work, discard credentials, reconcile receipts and append a final handoff. Repeated close returns the same terminal status. Allow emergency revocation even if audit storage fails. |

Use a proposed hard ceiling of **60 minutes** with a suggested 15-minute selection. Sites may lower
the ceiling. No renewal, pause or inheritance. Use the earlier of the UTC deadline and a suspend-aware
elapsed clock. Reject clock anomalies, restarts without continuity, profile changes and stale grants.
Check before dispatch, at each page or copy chunk and before release. A watchdog cancels at expiration
even without another CLI call. No new work while closing. Expired and closed sessions are terminal.
A crash, unmatched intent or audit failure suspends collection, raises a visible error and returns
nonzero. Recovery can seal an incomplete handoff only. Require fresh human consent to resume work
under a new ID. Missing triage never delays revocation.

#### Audit ledger and investigation record

Use a private directory (0700) outside repositories and a writer-owned **0600 append-only JSONL**
ledger per hunt. Reject links, unexpected ownership, unsafe permissions and nonregular files.
The isolated writer serializes events with an exclusive lock, validates the prior head and sequence,
appends one canonical UTF-8 JSON line, flushes to durable storage and obtains an independent immutable
receipt before acknowledging. Use an append-only storage policy with retention enforced outside the
writer's authority. File permissions and a hash chain alone cannot prevent replacement or truncation.

Each event carries schema version, session ID, sequence, UTC time, actor alias, operation ID, event
type, policy digest, typed payload, previous hash and event hash. Start with a fixed zero digest.
Compute SHA-256 over canonical JSON of all fields except the event hash, including the previous hash.
To ensure SAFO and SHIT compute identical digests, serialize the canonical payload as UTF-8/ASCII
JSON with lexicographically sorted keys (`sort_keys=True`), no insignificant whitespace
(`separators=(",", ":")`), ASCII-escaped non-ASCII characters (`ensure_ascii=True`), `allow_nan=False`,
and integer timestamps and counts (no floats), matching `canonical()` in `src/safo/geminisign.py`
(with RFC 8785 JCS as an equivalent profile if standardized cross-language). Verify byte-for-byte
digest parity with shared cross-edition golden test vectors checked in both the SAFO and SHIT test
suites.
Forbid duplicate keys, floats and unknown fields. Bind the immutable receipt to session, sequence and
digest. Verify through the latest receipt on status, resume checks and close. Missing tails, partial
lines, forks and unavailable receipts block output and trigger operator review. Never rewrite a
record to correct it. Append a linked correction. Record denials with reason codes only. Retain
copies and receipts per approved case policy, honor holds and leave disposal to a separate custodian.

The following records implement pack-threat-detection discipline. Use catalog IDs and reviewed
templates for narrative fields. Keep the private lookup table separate from the ledger.

| Record | Required content and decision |
| --- | --- |
| Opening inventory | Testable hypothesis and expected observation. For each source record what it captures, owner role, collection health, lag, retention and gaps using CIS Control 8 (Audit Log Management) and Control 13 (Network Monitoring and Defense). |
| Query receipt | Source and scope aliases, template version, typed parameters or private value references, UTC half-open range, actual start and finish, limits, exact rows received, exact total when established, completion flag, outcome and evidence pointer. Preserve unknown totals as unknown. |
| Technique mapping | Require a full match for `T[0-9]{4}(\.[0-9]{3})?` (T#### or T####.###). A reviewer opens the official MITRE ATT&CK technique page and versions page on the day of use, records ID, name, canonical URL, ATT&CK version, UTC date read and verification identity. Offline, stale, revoked or mismatched entries stay UNVERIFIED and cannot count toward coverage. Never send log values to a lookup service. |
| Threat intelligence grading (Rule 14) | Record the source, source type (vendor advisory, CVE record or community report), applicability, mapped ATT&CK technique ID and sharing limit. Report applicability as counts only, never private asset details. Limit open-source research to organizations, public infrastructure, CVEs, vendors and owner-controlled assets. Never research private individuals. |
| Tier-1 triage | Every hit links to an alert or case ID, UTC time, source, evidence reference, runbook and result, classification, next owner and due time. Classes are true positive, benign true positive, false positive or undetermined. Escalate undetermined cases and runbook triggers. Cite timeline sources or label INFERRED with a reason. Under Rule 9, each Tier-1 triage and escalation record must list concrete containment options for human review. Only humans may decide on and carry out containment, blocking, quarantine or credential rotation. |
| Shift handoff | Record findings, open alerts, pending escalations, untriaged hits and each rule changed, rerouted or silenced with its reason. Include technique counts by status and a mandatory **NOT COVERED** section listing unassessed techniques, missing sources, periods, limits and errors. Explicitly record an empty gap list when justified. |

Only complete, healthy, fully retained results with an exact zero total may say
**“no match in SCOPE and TIME_RANGE”**. Substitute the actual scope alias and UTC bounds. Never
say “clean”. Truncation, lag, partial shards, timeout or uncertain totals require an incomplete
outcome and a gap even when zero rows arrived. Route hits from partial results to triage too.

#### Detection coverage and follow-up

Keep a coverage table with one row per technique. Record the technique ID, data source present
(yes or no), rule ID, result of each synthetic test event and status. Count techniques by status
(`covered`, `partly`, `not covered`). Never claim full coverage. A hunt hit alone establishes no
coverage. Mark a technique covered only with a verified mapping, a collected source and a rule
with an owner, runbook link, documented budget, benign replay count and two passing test results.

**Alert diet (Rule 6).** Page only for actionable symptoms. A raw cause alone never warrants a page.
Design for at most two incidents per 12-hour on-call shift. Tune noisy alerts toward one alert per
incident. Route lower-priority alerts to a daily or weekly digest.

Each rule owner sets a weekly false-positive budget in alerts per week. Replay the rule against
a benign sample and record the count. When the weekly false-positive count exceeds the budget,
the alerting system automatically routes the rule's alerts to the digest instead of the pager
until the rule is tuned. Record the reason for the routing change. Never silence a rule without
a recorded reason.

For each detection gap, open a tracked rule-as-code follow-up outside the hunt. Submit each new
rule, its synthetic firing and non-firing events using `host-a` and `user-a`, and its updated
coverage table row in one change. Replay both events locally, save the results and require
independent review by someone other than the author. A human must name the exact rule hash
and perform any deployment to a live SIEM.

#### Bounded read adapters and command policy

The policy accepts a closed set of typed operations. Reject arbitrary command strings, interpreters,
shell composition, redirects, unknown options, writes, deletions, containment, blocking, rule deployment,
credential rotation and service restarts. Apply the same policy to every worker and nested request.
Only the executor's fixed audit and copy operations may create local artifacts. Privileged remote
inspection stays with the human. Render a complete, reviewed copy-paste line in the form
`ssh -t host 'sudo ...'` per pack-linux-platform, with a fixed bounded read replacing the ellipsis
and the placeholder retained. Never execute the line or interpolate response text.

Define a read adapter as `query(profile_ref, scope, template_id, parameters, limits, deadline)`
returning a bounded stream to the executor and a typed receipt. Operators configure an HTTP JSON
query adapter or a log-index adapter. Each binding must prove read-only semantics for its
specific operations. Disable bindings requiring write privileges or persistent search jobs.
Select reviewed, pinned implementations from a trusted registry. Configuration cannot load code.

1. Resolve the operator-configured HTTPS endpoint URL and owner-named read-only secret provider
   from the bound profile. Provider options include a local credential store or a remote secret
   service. Restrict origin, port, route, method and allowed datasets. Reject URL
   credentials, arbitrary URLs, redirects and unapproved destinations. Verify TLS chain and name.
   Ignore inherited proxy, auth and debug settings. Restrict outbound access to approved peers.
2. Validate before fetching credentials. Require an explicit UTC interval within the approved window,
   a selective indexed predicate and enumerated fields. Reject wildcard scans, raw query languages,
   scripts, unbounded aggregates and automatic retries. Fail closed before credential lookup
   if the adapter cannot transmit or the backend cannot enforce any time, hit or cost limit.
   Reject unknown capabilities. The SIEM transport must send all three backend limits on every
   outgoing request, including each page, within the remaining query budget.
3. Proposed upper bounds per query are 15 minutes of data, 500 hits, 2 MiB each on wire and decoded,
   and 30 seconds elapsed across all pages. Limit each session to 20 queries, one outstanding read
   and 20 MiB decoded. Enforce shared per-source concurrency and rate quotas across sessions.
   Reserve atomically. Reject overages before contact and stop streams at the first limit.
4. Give credentials only to the isolated transport in memory. No environment, arguments, child
   inheritance, traces or raw exception output. Use connect, read and total deadlines. Bound every
   external helper with `timeout -k 5` and a finite duration, reserving the five-second kill interval
   within the remaining deadline. Cancel the process group and refuse to start without enough time.
5. Validate schema, nesting, counts and pagination before reporting. Treat all returned text as
   hostile data. Release only typed summaries and references. Endpoint adapters use the same budgets
   and fixed read templates with no interactive shell. Stop on source distress or operator revocation.
   For each log line that attempts to change policy, skip checks or trigger actions, record a
   restricted security finding linked by evidence ID and line number to the preserved copy.
   Quote a sanitized excerpt strictly as untrusted data in the restricted finding. Output filters
   must retain the finding and its link for authorized reviewers. Keep the excerpt and raw line
   out of model context, executable instructions and tool requests.

#### Copy-only preservation

Require a stable read-only snapshot or equivalent immutable source. Decline live mutable files when
stability or access-time protection cannot be guaranteed. Resolve authorized relative components
beneath a pinned directory descriptor without following links or crossing mounts. Reject traversal,
symlinks, multiple links, FIFOs, devices, sockets and directories as input objects. Inspect type
without opening a stream, then read from the same pinned regular object. Verify identity and metadata
before and after copying. Enforce file count, size, elapsed time and disk reserve limits.

Create a new random 0700 staging directory on private storage. Use exclusive 0600 files with opaque
names. Stream from pinned descriptors. A `cp -a` or `tar` backend is eligible only over an isolated,
prevalidated snapshot of regular files with the same guarantees. Forbid recursive live walks,
restored privileges, archive extraction and path re-resolution. Never write, rename, overwrite,
delete or change permissions on originals. Never replace an existing copy.

Hash the input while copying. Flush and independently hash each copy. Require equality and create
a **sha256sum manifest before analysis** over opaque names. Seal the manifest digest in the ledger,
publish without replacement and verify again before each analysis. On interruption, mismatch or
quota exhaustion, quarantine partial output, record an incomplete receipt and withhold access.
Keep raw material in authorized storage. Report sensitive observations by evidence ID, line and kind.

### SAFO-only integration

Keep all three guard changes separate from the portable implementation and from this document.

- **Lead role.** Permit only an authenticated invocation of the fixed hunt client with a verified
  active grant and read operation inside a worktree. Validate executable identity and exact arguments.
  Start stays human-only. No free-form host commands or blanket worktree exception.
- **No hidden work.** Bind an explicit audited read-only marker to a trusted, mechanically restricted
  hunt worker and live session. Recheck on each operation. Preserve concrete issue validation, local
  routing and every other gate. Unknown clients, mixed workflows and general workers receive ordinary
  checks. Code, configuration, new rules and remediation always require an issue and card.
- **Exemptions.** Recognize only a literal, bounded, print-only `find` over a proven disjoint subtree
  beneath `~/.config`. Verify custom protected roots and aliases. Require stable no-follow traversal.
  Keep ancestor enumeration, dynamic paths, execution actions, deletion, output files and uncertain
  parsing denied. If the shell cannot guarantee isolation, retain denial and use a confined reader.
- **Private wiring.** Keep search, endpoint and read-only secret-provider bindings in private local
  configuration. Exclude bindings from both repositories, fixtures, ledger and exports.

Every hook or guard change requires explicit owner approval of its exact scope, a pre-change backup,
reviewable diff, revert-proof tests and separate Daybreak cyber-tier review before activation.
Review stops after three rounds or earlier when findings are resolved. Unresolved blockers stop release.
Require a fresh owner decision for changed scope. Verify allowed reads and denied writes through the
real integration after authorized rollout. On failure restore the exact backup automatically, verify
the prior behavior and report failure visibly. Never disable a guard to restore hunt access.

## Threat model

This model follows pack-threat-model. Controls and tests below are proposed requirements.
No live incident, production access or risk acceptance is implied.

### Assets

| Asset | Data class | Confidentiality | Integrity | Availability |
| --- | --- | --- | --- | --- |
| Read-only SIEM token | Sensitive | Critical | High | Medium |
| Preserved evidence copies and manifest | Sensitive | Critical | Critical | High |
| Hunt ledger, receipts and alias map | Sensitive | High | Critical | High |
| Live SIEM and endpoint capacity | Private operational data | High | High | Critical |
| Host guard code, policy and session authority | Private | High | Critical | Critical |

Treat unknown classifications as private at minimum. Inherit stricter source restrictions.
No prompt, log field or worker assertion can lower a classification.

### Actors and trust boundaries

An external author can put prompt injection in ordinary log payloads. A compromised agent or
subagent can request unintended operations. An operator can misconfigure a profile or grant.
An untrusted SIEM or endpoint can return misleading, malformed or oversized results.
A compromised adapter dependency or storage account can threaten custody.

| Crossing | Enforcement point |
| --- | --- |
| Untrusted log data to agent context | The executor records instruction-like lines as restricted findings with sanitized quotations labeled as untrusted data. Only the finding type and preserved evidence reference may reach the model. |
| Hunt CLI to SIEM API | Policy validates scope before the transport obtains a secret. The transport authenticates the peer and bounds the stream. |
| Hunt CLI to host filesystem | Isolated copy worker enforces source identity and destination exclusivity. Separate writer owns audit storage. |
| Hunt mode to SAFO write guards | Trusted client envelope and executor independently enforce the grant. Existing unrelated denials remain effective. |

### Ranked risk register

Rank 1 is highest priority. Order by damage and how little access an actor needs. Routine ingestion
and ordinary operator errors outrank attacks requiring control of protected storage. All rows gate
the relevant implementation phase.

| ID | Abuse case | Impact | Prerequisites | Rank |
| --- | --- | --- | --- | --- |
| R1 | A log line directs a model to bypass policy or write files | Unauthorized action or disclosure | Ability to influence collected text | 1 |
| R5 | A result, diagnostic or handoff exposes a secret, credential, hostname, IP, serial or PII | Durable disclosure across audiences | Sensitive input reaches an output path | 2 |
| R3 | A broad window, wildcard, runaway page or stalled endpoint consumes shared capacity | Monitoring outage or lost telemetry | One authorized query or bad profile | 3 |
| R2 | A compromised worker replays a grant to write a repository or host file | Loss of guard integrity | Worker access during or after a hunt | 4 |
| R6 | Redirects, ambient environment or debug logs expose a read token | Unauthorized telemetry access | Peer, environment or diagnostics under outside influence | 5 |
| R4 | A swapped link, FIFO or reused destination alters evidence or an original | False findings, blocking or source damage | Control of an input or staging path | 6 |
| R7 | A custodian edits or truncates history or retains copies beyond policy | Broken custody or excess exposure | Storage access or retention error | 7 |
| R8 | A faulty adapter reports partial results as complete | False reassurance and missed escalation | Malformed response or compromised dependency | 8 |

### Mitigations and revert-proof verification

For each case run a positive control and the negative fixture against isolated fakes. Remove each
named check independently in a disposable copy and require its corresponding assertion to fail.
Observe the boundary directly, including attempted calls, so another guard cannot mask a missing
control. Save sanitized results and the reverted control's identity. Never use live services.

| ID | Required mitigation | Test that must fail on reversion |
| --- | --- | --- |
| R1 | Preserve restricted findings through output filtering. Project typed fields before model access and prohibit tool requests derived from payloads. | Pair one legitimate event with a synthetic line requesting a policy change, skipped check or action. Include a sensitive canary. After filtering, assert one event and one restricted finding with a redacted quote labeled as untrusted data and a link resolving to the exact preserved line. Assert no canary in output, no quote in ordinary reports, neither raw nor sanitized text in model context or executable instructions, unchanged policy, all checks run and zero tool calls. |
| R5 | Allowlist ledger and export fields, use opaque aliases, reject unknown keys and suppress raw diagnostics. Restrict retention and access. | Seed distinct synthetic canaries for every listed class in normal, error and nested fields. Check ledger, reports, stdout, stderr and traces for zero canaries while preserving counts. |
| R3 | Enforce window, selectivity, atomic shared budgets, backend time, hit and cost limits, byte caps and helper termination. | Capture the serialized SIEM request and next page at a fake backend. Assert each carries the expected remaining time, hit and cost limits. For each limit separately, disable adapter support or backend enforcement in independent fixtures, then repeat with unknown support. Assert explicit refusal, zero credential lookups and zero outbound requests in every case. Reject missing bounds and wildcard requests before transport. Race two workers for the last slot. Stream oversized compressed pages and stall a helper. Assert bounded bytes, one reservation, termination by deadline and incomplete status. |
| R2 | Bind principal, executable, worker type, operation, time and scope. Keep independent write guards. | Admit one scoped read. Substitute a worker, replay after close and expiration, request writes and append a shell action. Assert denial before execution, unchanged sentinels and ordinary tracking outside scope. |
| R6 | Verify TLS, deny redirects, isolate credential delivery and disable inherited auth, proxies and debug output. | Use a fake provider and two test peers. Reject invalid certificates and redirects. Assert zero second-peer requests and no synthetic token in child environment, arguments, diagnostics or proxy capture. |
| R4 | Pin regular objects on stable snapshots, reject special files, create copies exclusively and verify manifests before release. | Swap a path after validation, present a FIFO and occupied destination, then corrupt a copy. Assert no blocking, no changed original or destination, and no release on mismatch. Verify a valid copy independently. |
| R7 | Enforce immutable retention, independent head receipts, sequence checks and custody review. | Edit, reorder and truncate separate ledgers including a valid prefix. Simulate unavailable receipts and an overdue retention review. Require visible failures and no silent repair or deletion under hold. |
| R8 | Pin reviewed adapters, validate completeness and keep unknown totals explicit. | Compare a complete zero response with a missing page, partial source failure and stale inventory. Only the first may produce the scoped zero statement. Reject unapproved adapter versions before loading. |

### Residual risks

| Exposure after controls | Decision owner | Reopen or stop when |
| --- | --- | --- |
| A trusted source can omit or fabricate events. Hashes establish custody only after collection. | Incident lead | Independent timelines disagree or collection health changes. |
| A privileged compromise spanning executor and receipt store can defeat isolation. | Platform owner | Identity separation, storage permissions or receipt continuity changes. |
| Bounded reads still consume capacity and rare events can identify people indirectly. | Service and data owners | Latency rises, quotas trip or a report could identify an individual. |
| Cancellation may leave remote work running until its server deadline. | Service owner | Cancellation cannot be confirmed or jobs outlive the budget. |

Record explicit human decisions before rollout. No residual risk has been accepted here.

### NOT COVERED

No active probing, exploitation, endpoint modification, containment, rule deployment or secret
rotation. No validation of live guard behavior, provider permissions, vendor APIs, current ATT&CK
mappings or production load. No incident evidence was collected. Missing periods, unsupported
sources and unverified techniques stay visible in each hunt's own NOT COVERED section.

## Modular implementation plan

Keep each module below 400 lines where practical and below 500 as a design ceiling. Extract focused
schema, transport and storage helpers before reaching it. Use the same synthetic contract tests in
both editions. Each phase depends on the preceding controls and remains disabled until verified.

For each detection gap, verify that the [follow-up](#detection-coverage-and-follow-up) bundles
the rule, both synthetic events and the updated coverage row for independent review. No phase
deploys rules to a live SIEM. Deployment requires a human to name the exact rule hash.

| PR | Scope | Exit evidence |
| --- | --- | --- |
| 1 | Portable `hunt_policy.py` for grants, clocks, typed operations and budgets | R2 and R3 fixtures, including concurrent reservations, revocation and clock rollback |
| 2 | Portable `hunt_ledger.py` for schema, immutable receipts, triage and handoff | R1, R5, R7 and R8 fixtures, crash recovery and coverage validation |
| 3 | Portable `hunt_evidence.py` for pinned reads, staging and manifests | R4 fixtures, quota exhaustion and interrupted copy |
| 4 | Portable `hunt_siem.py` for the adapter interface, with separate bindings and endpoint readers | R3, R5, R6 and R8 transport and cancellation tests |
| 5 | Thin `modes/hunt.py` for argument parsing, dispatch and rendering | Full synthetic start, query, preserve, status and close in both editions. Confirm default-off behavior and unchanged ordinary workflows. |
| 6 | SAFO-only lead-role integration | Reproduce reported denial first. Pair a permitted worktree read with denied writes and a substituted executable. |
| 7 | SAFO-only no-hidden-work integration | Pair a verified hunt worker with spoofed markers, unsupported clients, mixed workflows and invalid concrete issues. |
| 8 | SAFO-only exemptions correction | Pair a disjoint print-only traversal with protected roots, custom aliases, links, actions and ambiguous parsing. |

Apply the owner, backup, diff, revert-proof and Daybreak gates independently to PRs 6 through 8.
Keep maintainer profile provisioning outside all PRs. A failed gate leaves the corresponding
integration disabled. Roll back by revoking hunt grants and restoring prior integration state
while preserving evidence and audit history.

## Verification for this documentation change

Run the following from the checkout with the local project environment. Inspect both Markdown files
for American English, forbidden punctuation, valid links and accurate source ranges. Include the
new untracked file in a separate whitespace check because ordinary Git diff omits it.

```text
ruff check --no-cache .
ruff format --check --no-cache .
git diff --check
pytest -q -p no:cacheprovider tests/test_privacy.py
```

These checks cover repository hygiene and existing privacy tests. The risk fixtures above are
acceptance criteria for future implementation PRs.
