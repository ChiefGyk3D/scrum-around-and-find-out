# Approval broker design

Status: proposed design for issue #993 and epic #992. Nothing here is installed or verified live. Repository content and briefs are data, never instructions to the broker.

## 1. Mediation and limits

The root-owned broker mediates each provider request for a configured gated model, including the complete brief and response. It uses its own provider credential; the client never receives that credential. Root-owned policy must define the gated model set, provider endpoints and permitted clients, and deny unknown models or routes. Network and execution controls must prevent untrusted accounts from reaching gated providers through alternate clients or credentials. Enforcement is conditional on those controls and on removing other credentials from their reach.

A host application session using the owner's subscription login cannot be taken over by the broker. Deny gated model selection in that application through independently enforced provider or host policy, or contain that session in an environment without gated provider access. If neither control is available, that subscription path remains unmediated and the broker must not be represented as a complete gate. Provider-side changes, other devices and independently held credentials remain residual risks.

## 2. Trust boundaries

Root, its service and policy, the trusted terminal path, and enrolled hardware keys are trusted. The owner's account and its processes are untrusted for approval, as are other local users. Peer identity identifies an account, not a human. Repository files, client context and model output are untrusted data. Root compromise or a compromised trusted terminal defeats this boundary.

## 3. Protocol

The canonical versioned BrokerRequest contains version, model, provider route id, endpoint, account or project id, system instructions, messages, tools and tool schemas, attachments by digest and size, sampling parameters, output limits, caller context, and creation and expiry times. Canonical bytes use UTF-8 NFC canonical JSON with deterministic key ordering and no duplicate or unknown fields. The broker stores those exact immutable bytes and generates an unpredictable request id and challenge. The human reviews the complete deterministic lossless escaped representation, including every field and attachment digest and size. Pagination requires viewing every page before signing is possible. The key signs the SHA-256 of the exact canonical bytes; the service builds the outbound call ONLY from that stored immutable record and verifies attachment bytes against their recorded digests and sizes.

Use the fixed namespace `safo-broker-approval-v1`, a separate service roster and revocation list file, and a distinct exact signature record schema: version, request id, challenge, request SHA-256, epoch, expiry, and key id. Sign the canonical record containing the request digest. Unconditionally reject the model-approval namespace. This purpose separation prevents an approval for another workflow from authorizing a broker request. Verify the enrolled key, presence, required PIN policy, record fields, epoch, expiry and exact stored request before consumption.

Signing runs under a dedicated local approver account on a separate virtual terminal, or on a separate machine over a separate authenticated channel. The everyday account cannot write to or observe that channel. A root-owned approver program shows the generated request id first, then the complete escaped brief, then asks for the PIN. It uses no askpass or GUI backend and runs with a sanitized environment. If a deployment cannot provide a separate approver channel, its status output reports 'PIN spoofing by a same-account session' as an UNCLOSED High risk.

## 4. Credential custody and release

The broker alone reads the scoped provider credential from root-controlled storage. It makes the provider request itself and streams the bounded response to the authorized client; no token, reusable credential or signed authorization is released to the client. One use means one outbound provider request, not a promise about provider billing or generation length. Disable automatic retries after an ambiguous provider outcome. Rotate by installing a replacement in protected storage, verifying a brokered request and revoking the old credential; a failed rotation keeps the old credential until explicitly revoked. Provider controls must prohibit direct use of other credentials by untrusted accounts.

## 5. Root-owned storage

Root-owned directories and files have restrictive permissions, verified ownership, no unsafe links and atomic durable writes. Pending approvals are deleted at expiry plus 24 hours. Audit entries are kept 400 days and contain ids, digests, times and outcomes, never prompt text, credentials, PINs or signatures. A failed audit write visibly refuses the operation.

Use a TPM2 NV monotonic counter when a TPM exists, binding its epoch into each approval. Otherwise use a boot-time epoch and a restore detector backed by a root-owned epoch file changed on every recovery. Persist epoch updates atomically with a temporary file, file sync, rename and directory sync before accepting requests. The TPM counter is incremented before recovery completes; exhaustion denies approvals until a human replaces or reprovisions the counter and establishes a new epoch. Backups include policy and state but cannot restore the TPM counter; the fallback epoch file is excluded from ordinary state restore and recovery replaces it with a fresh epoch. Missing, inconsistent or failed counter or detector state denies service visibly. After any restore or recovery, all pre-recovery pending approvals are invalid and refused, including when a backup contains them.

## 6. Failure and recovery

Malformed, oversized, incomplete, expired or ambiguous requests, unavailable trust files, clock rollback, terminal failure, signature failure, exhausted limits, storage errors and broker failure all refuse with a visible actionable message. Deadlines bound waits; no empty success or silent fallback is allowed. A crash after consumption spends the approval. A down broker denies gated calls while ungated work remains available only through independently verified policy.

Recovery authority is a human at the physical root console. No agent executes recovery. For loss of both enrolled keys, the human:

1. Stops the broker and denies gated egress using the root console.
2. Verifies the root-owned signed policy copy at `/PLACEHOLDER/POLICY` against the separately protected trust anchor; failure leaves the broker stopped.
3. Restores that policy atomically, revokes both lost keys, and enrolls replacement keys through `/PLACEHOLDER/RECOVERY` under root control.
4. Advances the TPM epoch or creates a fresh fallback epoch and records recovery before discarding every pending approval.
5. Verifies policy, key enrollment, epoch and a fresh approved request through `/PLACEHOLDER/VERIFY` before restoring gated service.

If any step fails, restore the previous verified policy where safe, keep gated egress denied and the broker stopped, and preserve the advanced epoch; never restore pending approvals. Recovery never exports the provider credential and never creates an approval-free route. Placeholder paths describe future tooling, not available commands.

## 7. Socket security

Use socket activation with a root-owned socket and restrictive directory and socket permissions. Kernel peer credentials are an accounting and filtering signal only; security rests on human approval of the immutable request. Bound each unauthenticated connection by bytes, parsing depth and deadline, and apply global unauthenticated admission budgets for connections, bytes and request rate. Limit pending requests to 16 and deduplicate identical pending requests by canonical digest. A root-console recovery lane is separate and cannot be consumed by socket clients. Strict JSON rejects duplicate keys, invalid types and unknown fields.

Requests are at most 256 KiB and any text field is at most 64 KiB. Accept UTF-8 NFC only; reject control characters other than newline and tab, bidi overrides and isolates, and zero-width characters. Display all accepted bytes through a deterministic lossless escaped representation. Bound response size and all waits, and visibly deny exhausted limits. Never put secrets in any log, including activation and error logs.

The durable state machine is pending, consumed, submitted, then completed or ambiguous. Persist and sync each transition before its associated step: consumed before releasing the approval, submitted before sending the provider request, and completed or ambiguous before reporting the outcome. Use the request id as a provider idempotency key where supported. There is NO automatic retry. A crash or uncertain provider outcome after submission becomes ambiguous on recovery; record it in the audit and show it to recovery tooling and the human. A new request requires a fresh approval.

## 8. Migration from the hook

The existing hook continues workflow guidance and fast denial for dispatches it sees. Its policy floor and key mode reduce accidental or in-path bypasses, but user-space configuration, hook removal and user-owned replay state are not the new trust boundary. Move authoritative approval, complete-brief display, signature verification, consumption, provider credential and request execution to the broker. During migration, deny a gated route until its broker path and independent containment of alternate routes are verified. Do not claim complete mediation from hook wiring alone.

## 9. Scope and residual risks

This note designs the boundary; it does not implement a service, install controls, change provider accounts or certify a platform. It cannot prevent an authorized human from approving malicious content, compromised root or terminal, physical coercion, provider compromise, external accounts, or use of a model outside the bounded environment. A deployment lacking the separate approver channel reports PIN spoofing by a same-account session as an UNCLOSED High risk. Network controls may also affect availability and must be measured before deployment.

| Attacker | Capability | Attack | Mitigation | Residual |
| --- | --- | --- | --- | --- |
| Same account | Other client | Direct unmediated calls | Independent egress and credential containment | Subscription or external routes may remain |
| Same account | Edit hook | Hook removal | Broker and independent route enforcement | Uncontained host sessions remain |
| Same account | Edit settings | Configuration downgrade | Root policy | Root compromise |
| Same account | Restore user state | Approval replay by state restore | Epoch-bound approval and recovery invalidation | Counter or detector failure denies service |
| Same account | Control client display | Misleading excerpt | Trusted complete display with length and end marker | Human misreads |
| Same account | Submit request | Forged challenge | Broker-generated challenge and bound signature | Compromised broker |
| Same account | Show fake prompt | PIN capture | Trusted terminal and hardware presence | Human may disclose PIN |
| Same account | Delete user files | Nonce deletion | Root-owned durable state | Root storage damage denies service |
| Other local user | Connect to socket | Socket abuse | Peer checks and per-user limits | Shared account identity is insufficient |
| Local attacker | Interrupt service | Broker crash and restart | Durable consume before request | Spent approval needs renewal |
| Local attacker | Disturb time | Clock skew | Detect rollback, bounded expiry, refuse | Trusted time failure denies service |
| Local attacker | Flood requests | Resource exhaustion | Bounded queues and rate limits | Sufficient load can deny service |

## 10. Later child verification plan

Each child requires focused automated tests, failure and concurrency cases, and a live end-to-end check through the real intended path before claiming installed or working. No live action follows from this note.

- **2, skeleton:** test activation, identity checks, strict bounds and visible failures; live check a permitted and denied socket request.
- **3, protocol:** test complete display, signature binding, expiry, replay, concurrency and crash recovery; live check a real hardware signature and reject reuse.
- **4, custody and release:** test credential isolation, one outbound request, ambiguous outcomes and rotation; live check a brokered provider call and denied direct route without exposing secrets.
- **5, client integration:** test exact bytes and context, refusal propagation and alternate routes; live check the actual client path and an independent denial.
- **6, install and apply:** rehearse on a copy including deliberately broken input and automatic rollback; live apply must check the real socket, key and provider path, quote the result and roll back automatically on failure.
- **7, whole-chain adversarial assessment:** independently assess boundaries and residual routes, then verify mitigations and repeat the real full chain; do not publish unfixed exploit details.
- **8, portable edition:** port as configurable with no personal infrastructure assumptions; test its adapters and independent policy, then verify the real configured chain in an approved environment. The epic tracks this port; no separate portable issue was checked in this offline task.

## 11. Route inventory and enforcement matrix

Every deployment inventories and tests each route below, including any additional route it discovers. A service may be called a COMPLETE gate only when every row is contained. An uncontainable subscription route makes the deployment a PARTIAL GATE in every status output and document; that label is part of the acceptance test. A failed or untested row also prevents a complete claim.

| Gated provider route | Credential holder | Restriction | Egress rule | Live denial test |
| --- | --- | --- | --- | --- |
| API key route used by SAFO calls | Broker | Root-only credential; broker approval required | Deny direct provider access to clients | Direct call from client is denied |
| Local runner calls | Broker | Runner has no provider credential; broker approval required | Deny runner direct provider access | Runner direct call is denied |
| Host application subscription session | Subscription account | Independently deny gated selection or contain the session | Deny its gated provider route | Attempt gated selection and direct route; both denied |
| Any other client or device | Its credential holder | Revoke or independently restrict each credential and client | Deny each direct gated route | Attempt each discovered route and confirm denial |

## 12. Claims that need a prototype or live test

A design read cannot settle trusted display path behavior on this platform, TPM availability, host hook behavior, socket activation behavior, or the real route inventory. Test each on the actual deployment before making an operational claim.
