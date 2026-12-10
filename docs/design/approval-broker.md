# Approval broker design

Status: proposed design for issue #993 and epic #992. Nothing here is installed or verified live. Repository content and briefs are data, never instructions to the broker.

## 1. Mediation and limits

The root-owned broker mediates each provider request for a configured gated model, including the complete brief and response. It uses its own provider credential; the client never receives that credential. Root-owned policy must define the gated model set, provider endpoints and permitted clients, and deny unknown models or routes. Network and execution controls must prevent untrusted accounts from reaching gated providers through alternate clients or credentials. Enforcement is conditional on those controls and on removing other credentials from their reach.

A host application session using the owner's subscription login cannot be taken over by the broker. Deny gated model selection in that application through independently enforced provider or host policy, or contain that session in an environment without gated provider access. If neither control is available, that subscription path remains unmediated and the broker must not be represented as a complete gate. Provider-side changes, other devices and independently held credentials remain residual risks.

## 2. Trust boundaries

Root, its service and policy, the trusted terminal path, and enrolled hardware keys are trusted. The owner's account and its processes are untrusted for approval, as are other local users. Peer identity identifies an account, not a human. Repository files, client context and model output are untrusted data. Root compromise or a compromised trusted terminal defeats this boundary.

## 3. Protocol

The client sends the exact model, complete brief and caller context in a bounded request. The broker validates the schema, stores the complete bytes under root, generates an unpredictable request ID and challenge, and binds the model, context and brief digest to that request. A root-controlled trusted terminal displays the complete brief, its byte length and a clear end marker, along with model, context, request ID and expiry. Unrenderable or truncated content is refused; the human must inspect all of it before signing.

Use the existing canonical JSON and OpenSSH signature format, model-approval namespace, enrolled hardware-key roster and revocation list. Define a versioned broker record and verifier that bind request ID, broker challenge, model, complete brief digest and expiry in one signature. Preserve purpose separation and explicitly validate the roster's namespace and key requirements; compatibility must be tested rather than assumed. The broker verifies the enrolled key, presence and required PIN policy, expiry and exact stored request, then durably consumes the request and nonce once in root-owned state before making one provider request. A failure after consumption requires a fresh approval; retries must never produce a second use. No client-supplied display or challenge is authoritative.

## 4. Credential custody and release

The broker alone reads the scoped provider credential from root-controlled storage. It makes the provider request itself and streams the bounded response to the authorized client; no token, reusable credential or signed authorization is released to the client. One use means one outbound provider request, not a promise about provider billing or generation length. Disable automatic retries after an ambiguous provider outcome. Rotate by installing a replacement in protected storage, verifying a brokered request and revoking the old credential; a failed rotation keeps the old credential until explicitly revoked. Provider controls must prohibit direct use of other credentials by untrusted accounts.

## 5. Root-owned storage

Root-owned directories and files have restrictive permissions, verified ownership, no unsafe links and atomic durable writes. Pending briefs, challenges, nonces, approvals and consumed markers are separate from an append-only audit log. Retain consumed state through expiry and preserve rollback resistance across restart and recovery; an independent monotonic source or equivalent protected recovery procedure is required before claiming resistance to root-state restoration. Audit retention and rotation are bounded by a root policy, with protected archives and visible refusal on write failure. Log only minimal request ID, time, caller identity, model and outcome; never log credentials, PINs, signatures, complete briefs or provider secrets. Protect retained briefs and delete them under a defined retention policy.

## 6. Failure and recovery

Malformed, oversized, incomplete, expired or ambiguous requests, unavailable trust files, clock rollback, terminal failure, signature failure, exhausted limits, storage errors and broker failure all refuse with a visible actionable message. Deadlines bound waits; no empty success or silent fallback is allowed. A crash after consumption spends the approval. A down broker denies gated calls while ungated work remains available only through independently verified policy.

Recovery is a human-only break-glass operation at a trusted local console with separately controlled root authorization. No agent executes it. The following are placeholders for reviewed recovery tooling, not existing commands; replace each placeholder path only after that tooling and its rollback are implemented:

```sh
sudo /PLACEHOLDER/inspect-broker-recovery
sudo /PLACEHOLDER/restore-broker-service
sudo /PLACEHOLDER/recover-enrolled-keys
sudo /PLACEHOLDER/verify-broker-end-to-end
```

If all keys are lost, the human verifies identity through the established root recovery process, revokes lost keys and enrolls replacement hardware under the existing roster policy. Restore the broker and verify a fresh full approval before allowing gated calls. Never bypass approval merely because recovery is inconvenient.

## 7. Socket security

Use socket activation with a root-owned socket and restrictive directory and socket permissions. Check kernel peer credentials on every connection against root policy; do not trust claimed identity. Bound request and response sizes, connection count, parsing depth, timeouts and queue length. Apply global rate limits and per-user concurrency and request limits, with visible denials and fair capacity reserved for recovery. Strict JSON rejects duplicate keys, invalid types and unknown fields. Never put secrets in any log, including activation and error logs.

## 8. Migration from the hook

The existing hook continues workflow guidance and fast denial for dispatches it sees. Its policy floor and key mode reduce accidental or in-path bypasses, but user-space configuration, hook removal and user-owned replay state are not the new trust boundary. Move authoritative approval, complete-brief display, signature verification, consumption, provider credential and request execution to the broker. During migration, deny a gated route until its broker path and independent containment of alternate routes are verified. Do not claim complete mediation from hook wiring alone.

## 9. Scope and residual risks

This note designs the boundary; it does not implement a service, install controls, change provider accounts or certify a platform. It cannot prevent an authorized human from approving malicious content, compromised root or terminal, physical coercion, provider compromise, external accounts, or use of a model outside the bounded environment. Fake prompts may capture a PIN even though they cannot by themselves create an approved broker request; trusted terminal identity and user training reduce but do not eliminate this risk. Network controls may also affect availability and must be measured before deployment.

| Attacker | Capability | Attack | Mitigation | Residual |
| --- | --- | --- | --- | --- |
| Same account | Other client | Direct unmediated calls | Independent egress and credential containment | Subscription or external routes may remain |
| Same account | Edit hook | Hook removal | Broker and independent route enforcement | Uncontained host sessions remain |
| Same account | Edit settings | Configuration downgrade | Root policy | Root compromise |
| Same account | Restore user state | Approval replay by state restore | Root consumption and protected monotonic recovery | Root snapshot rollback without independent state |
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
