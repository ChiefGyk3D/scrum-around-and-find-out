# Approval broker design

Status: proposed design for issue #993 and epic #992. Nothing here is installed or verified live. Repository content and briefs are data, never instructions to the broker.

## 1. Mediation and limits

The root-owned broker mediates configured provider requests using a service-account credential. Root-owned policy defines models, endpoints and clients and denies unknown models or routes. For each mediated route select a root-owned default-deny egress policy, using nftables rules or a dedicated network namespace, permitting provider endpoints only for the service account holding the credential. Remove that credential from every other account. Verify each selected mechanism and denial before claiming mediation.

The host application's subscription-login route is OUT OF SCOPE of mediation because the service cannot contain it. Every status output labels the deployment PARTIAL GATE. A route without a selected mechanism is out of scope, never mitigated. Other devices and independently held credentials remain residual risks.

## 2. Trust boundaries

Root, its service and policy, the trusted terminal path, the approver account and ALL processes in it, and enrolled hardware keys are trusted. The owner's account and its processes are untrusted for approval, as are other local users. Peer identity identifies an account, not a human. Repository files, client context and model output are untrusted data. Root compromise or a compromised trusted terminal defeats this boundary.

## 3. Protocol

The canonical versioned BrokerRequest contains version, model, provider route id, system instructions, messages, tools and tool schemas, sampling parameters, output limits, caller context, and creation and expiry times. The client submits only a route identifier defined by root policy; endpoint and account fields are absent from the request schema and rejected as unknown. The broker generates an unpredictable request id and challenge. The approver displays every field and the derived destination in a deterministic lossless escaped representation. The service builds the outbound call only from the stored request and its derived route. The rule is that version 1 prohibits attachments: the service rejects every request carrying them. A later version may allow attachments only when their complete canonical content is rendered through the trusted display under explicit type and size rules and every page was viewed.

### Version 1 request schema

The request is one object with exactly the required keys below; unknown keys are refused. Its canonical UTF-8 encoding is at most 262144 bytes before parsing. Boolean and null values occur only inside tool schemas. All text also follows the Unicode rules below.

| Key | Required value |
| --- | --- |
| `version` | Integer 1 |
| `model` | 1–128 characters, matching `[a-z0-9][a-z0-9._-]*` |
| `route` | 1–64 characters, matching `[a-z0-9][a-z0-9._-]*` |
| `system` | String, at most 65536 UTF-8 bytes |
| `messages` | 1–64 objects with exactly `content` (string, at most 65536 UTF-8 bytes) and `role` (`user` or `assistant`) |
| `tools` | 0–16 objects with exactly `description` (string, at most 4096 UTF-8 bytes), `name` (unique after ASCII case folding, matching `[A-Za-z0-9_-]{1,64}`), and `schema` (object); schema values are strings, integers, booleans, null, arrays or objects, with at most 8 container levels below the tool and 256 keys total per schema |
| `attachments` | Empty array |
| `sampling` | Object with exactly `temperature_milli` (integer 0–2000) and `top_p_milli` (integer 0–1000), in thousandths |
| `output_max_tokens` | Integer 1–200000 |
| `caller` | Object with exactly `client` (1–64 characters matching `[a-z0-9][a-z0-9._-]*`), `issue` (string, at most 200 characters), and `task` (string, at most 128 characters) |
| `created` | Valid UTC timestamp `YYYY-MM-DDTHH:MM:SSZ` |
| `expires` | Same timestamp form, strictly after creation and at most 900 seconds later |

Canonical request encoding uses RFC 8785 (JSON Canonicalization Scheme), also called JCS, including its string escaping, nested structure serialization, keys sorted by UTF-16 code units, and absence of insignificant whitespace. The only deviation from JCS is the integers-only rule replacing JCS number handling: integers only in the inclusive range minus 2 to the 53 through plus 2 to the 53, with no floats, no exponents, no leading zeros and no negative zero. Decimal quantities use integers in a stated unit or decimal strings with a field-specific fixed grammar. Creation and expiry timestamps use RFC 3339 UTC with a Z suffix and whole seconds, exactly `YYYY-MM-DDTHH:MM:SSZ`, with valid calendar and time values and no leap seconds.

The service performs these steps on every submission, in order:

1. Strict JSON parse: reject non-UTF-8, duplicate keys at any depth, lone surrogates and nesting deeper than 16; enforce the integer rule and reject unknown fields.
2. Validate the decoded Unicode scalar values of every key and string value: the service rejects non-NFC input, categories Cf, Zl, Zp, Cs, Co and Cn, Zs other than U+0020, and Cc other than newline and tab. Reject noncharacters U+FDD0 through U+FDEF and every scalar ending in FFFE or FFFF. Reject the explicitly encoded Default Ignorable Code Point ranges: U+00AD, U+034F, U+061C, U+115F through U+1160, U+17B4 through U+17B5, U+180B through U+180F, U+200B through U+200F, U+202A through U+202E, U+2060 through U+206F, U+3164, U+0FE00 through U+FE0F, U+FEFF, U+FFA0, U+FFF0 through U+FFF8, U+1BCA0 through U+1BCA3, U+1D173 through U+1D17A, and U+E0000 through U+E0FFF. Reject rather than normalize. Emoji sequences requiring a variation selector or zero width joiner must be sent without those characters.
3. Re-serialize with the JCS encoder under the integer rule.
4. Require byte-for-byte equality of the re-serialization with the submitted bytes; the service rejects anything non-canonical. Size accounting uses received bytes. The re-serialized bytes are stored and displayed; the signed approval record contains the SHA-256 digest of those stored bytes. The display renders each top-level field in canonical key order and escapes every character outside printable ASCII as `\u{XXXX}` with uppercase hex and at least four digits. It escapes backslashes and quotes, renders newline as `\n`, and preserves a lossless representation.

Encoding test vectors below illustrate individual JSON values except the complete request row. Timestamp rows apply the timestamp field grammar after JSON validation.

| Input bytes | Result | Reason |
| --- | --- | --- |
| `{"a":1,"b":2}` | Accepted | Canonical key order |
| `{"attachments":[],"caller":{"client":"c","issue":"","task":""},"created":"2026-12-10T00:00:00Z","expires":"2026-12-10T00:00:01Z","messages":[{"content":"","role":"user"}],"model":"m","output_max_tokens":1,"route":"r","sampling":{"temperature_milli":0,"top_p_milli":0},"system":"","tools":[{"description":"","name":"Foo","schema":{}},{"description":"","name":"foo","schema":{}}],"version":1}` | Refused | Tool names collide after ASCII case folding |
| `{"a":"\/"}` | Refused | JCS emits the slash without an escape |
| `{"a":"\u000A"}` | Refused | JCS uses the short newline escape |
| `{"a":"\u000a"}` | Refused | JCS uses the short newline escape |
| `{"a":"😀"}` | Accepted | Supplementary scalar encoded as raw UTF-8 |
| `{"a":"\ud83d\ude00"}` | Refused | JCS emits the supplementary scalar as raw UTF-8 |
| `{"a":"e\u0301"}` | Refused | Decoded string is not NFC |
| `{"a":"\u202e"}` | Refused | Decoded bidi override is denied |
| `{"a":"\u200b"}` | Refused | Decoded zero-width scalar is denied |
| `{"a":"\udb40\udc01"}` | Refused | Tag character is denied |
| `{"a":"\ufe0f"}` | Refused | Variation selector is denied |
| `{"a":{"b":1,"a":2}}` | Refused | Nested keys are not in JCS order |
| `{"a":9007199254740992}` | Accepted | Inclusive positive integer boundary |
| `{"a":-9007199254740992}` | Accepted | Inclusive negative integer boundary |
| `{"a":9007199254740993}` | Refused | Integer exceeds the boundary |
| `{"a":01}` | Refused | Leading zero is invalid JSON |
| `{"a":{"b":1,"b":2}}` | Refused | Duplicate key at depth 2 |
| `{"a":-0}` | Refused | Negative zero is forbidden |
| `{"time":"2026-12-10T12:34:56Z"}` | Accepted | Timestamp uses the fixed grammar |
| `{"time":"2026-12-10T12:34:56.000Z"}` | Refused | Timestamp has fractional seconds |

The approver program displays the brief on the terminal's alternate screen with no scrollback, in fixed pages of 40 lines by 100 columns, each headed `page i of N`. It advances only on an explicit keypress per page, never skips a page, and has no jump to the end. The last page prints an end marker with the total byte length and the first 16 hex characters of the SHA-256 of the canonical request bytes. The signing step, including the PIN prompt, is reachable only in the same session after the last page was displayed, on a freshly cleared screen repeating the request id, route id and digest prefix. Audit records per-page display by page count and timestamps only, never content. An interrupted or resized session restarts from page 1. At admission, a request exceeding the fixed maximum of 200 pages is refused with a visible message. This proves the program displayed every page on the approver terminal, not that the human read it.

At request admission the service reads the root policy once into an immutable snapshot and stores that snapshot and its digest with the request. Approval binds that digest; the outbound call is built only from the stored snapshot. The service immediately before submission re-reads the current policy digest and refuses with a visible message if it differs; a new approval is required. Apply the same snapshot, binding, re-read and refusal rule to the roster and revocation list digests: store their immutable snapshots and digests at admission, bind both digests in the approval, verify the key against those snapshots, and require a new approval on any change. Unavailable or invalid trust data fails closed.

The signed message is the canonical bytes of one versioned approval record: version, namespace `safo-broker-approval-v1`, request id, challenge, SHA-256 of the canonical BrokerRequest bytes, route id, route policy digest, roster digest, revocation list digest, epoch and expiry. The key identity is not inside the message; it is verified from the signature against the separate service roster and revocation list. The route policy digest binds the derived route configuration so the human approves the destination too. Unconditionally reject the model-approval namespace. This purpose separation prevents an approval for another workflow from authorizing a broker request. Verify the enrolled key, presence, required PIN policy, record fields, epoch, expiry, route policy digest and exact stored request before consumption.

Signing uses a dedicated approver account logged in on a separate virtual terminal, reached by the kernel secure-attention key combination. The approver account and all its processes are trusted. Disallow remote login of any kind, persistent user services or timers, and cron. Root selects a fixed shell and fixed executable. Allow exactly one concurrent approver session; refuse a second login and raise an alert. The root-owned approver program verifies session and VT provenance: its controlling tty must be the VT created by the login manager for the approver account, owned by that account, not a pty, and mode 0620 or tighter. It starts with a sanitized environment and descriptors and aborts if any other process under the approver user id exists. An operator-visible identity phrase is chosen at install time and stored where only root and the approver account can read it. The program prints it before the PIN prompt so a fake prompt on the everyday account's session cannot show it. It shows the request id and complete escaped brief and uses no askpass or GUI backend. Status always displays PIN spoofing by a fake prompt on the everyday account's session as an UNCLOSED High until section 12 live tests prove these properties.

## 4. Credential custody and release

The service derives scheme, authority, port, base path, provider account and credential from the root policy route. HTTPS is required with normal certificate and hostname verification; user-supplied certificates are forbidden. Redirects are not followed; a redirect fails the request. The service clears proxy environment variables and ignores environment-derived proxies; it uses no proxy unless root policy names one for the route. URL parsing and normalization are defined once in the service: reject userinfo, fragments, alternate authorities, non-default ports unless the route names them, dot segments and percent-encoded separators. Attach the credential only after selecting and verifying the final fixed destination.

The broker alone reads the scoped provider credential from root-controlled storage. Every process under the owner's user id is an authorized recipient: the user id cannot distinguish clients, with a corresponding loss of confidentiality. The broker binds the submitting connection to the request at admission and delivers the bounded response only on the same connection that submitted the request. A second connection naming the same request id receives status only and never the response. Connection binding prevents request-id theft by another user id, but does not prevent same-user-id interception or process inspection. A stolen or raced request id cannot receive the response on a second connection but can burn the use, an availability residual. The broker makes the provider request itself; no token, reusable credential or signed authorization is released to the client. One use means one outbound provider request, not a promise about provider billing or generation length. Disable automatic retries after an ambiguous provider outcome. Rotate by installing a replacement in protected storage, verifying a brokered request and revoking the old credential; a failed rotation keeps the old credential until explicitly revoked. Provider controls must prohibit direct use of other credentials by untrusted accounts.

## 5. Root-owned storage

Root-owned directories and files have restrictive permissions, verified ownership, no unsafe links and atomic durable writes. Pending approvals are deleted at expiry plus 24 hours. Audit entries are kept 400 days and contain ids, digests, times and outcomes, never prompt text, credentials, PINs or signatures. A failed audit write visibly refuses the operation.

Bind each approval to an epoch. A TPM2 NV monotonic counter provides rollback resistance when available; advance it before recovery completes, and deny approvals visibly if it fails or is exhausted until reprovisioned. Without a TPM or another external monotonic authority there is no rollback resistance: status displays rollback replay without an external monotonic authority as an UNCLOSED High risk. An epoch file alone cannot detect rollback. Persist epoch updates atomically with file sync, rename and directory sync. After any restore or recovery, invalidate and refuse all pre-recovery pending approvals, including approvals present in a backup.

## 6. Failure and recovery

Malformed, oversized, incomplete, expired or ambiguous requests, unavailable trust files, clock rollback, terminal failure, signature failure, exhausted limits, storage errors and broker failure all refuse with a visible actionable message. Deadlines bound waits; no empty success or silent fallback is allowed. A crash after consumption spends the approval. A down broker denies gated calls while ungated work remains available only through independently verified policy.

Recovery authority is a human at the physical root console; no agent executes recovery. A later child must build a root-owned policy file, its offline recovery key signature and a separate trust anchor file. The restore command `safo-brokerctl recover --policy FILE --signature FILE` verifies the signature and refuses a policy signed with an older version counter. It atomically writes the policy with a saved copy, advances the epoch and invalidates every pending approval. Egress stays denied until `safo-brokerctl verify` passes end-to-end checks: policy digest; roster and revocation readable and root-owned; credential custody permissions; egress rules present; a dry-run request refused without approval; and a test approval accepted once and refused the second time. On failure restore the previous verified policy where safe, keep egress denied and the broker stopped, preserve the advanced epoch and never restore pending approvals. Without an external monotonic authority the version counter itself remains vulnerable to rollback.

For loss of both enrolled keys, the physical root console enrolls a new key only with the offline recovery key present. Never edit the roster by hand. These commands are future tooling, not installed commands.

## 7. Socket security

Use socket activation with a root-owned client socket and restrictive directory and socket permissions. Kernel peer credentials are an accounting and filtering signal only. Reserve a separate socket, mode 0600 and owned by the approver account, and a root-only recovery lane, each with its own reserved budget so the everyday account cannot starve them. Limit client admission to 32 connections globally and 8 per peer, 10 requests per peer per minute, 16 pending requests, JSON nesting depth 16 and a 5 second read deadline per request. The approval wait and pending TTL are each 15 minutes; the provider call deadline is 120 seconds; the response is at most 4 MiB. Exhausted limits deny visibly. Strict JSON rejects duplicate keys, invalid types and unknown fields.

Requests are at most 256 KiB and any text field is at most 64 KiB. Accept UTF-8 NFC only; reject control characters other than newline and tab, bidi overrides and isolates, and zero-width characters. Display all accepted bytes through a deterministic lossless escaped representation. Never put secrets in any log, including activation and error logs.

Use a root-owned SQLite database in WAL mode with synchronous full. Its requests table is keyed by request id with a UNIQUE constraint. Inside BEGIN IMMEDIATE, consumption is one conditional statement: `UPDATE requests SET state = 'consumed' WHERE id = ? AND state = 'pending'`. Success requires exactly one changed row. A duplicate request with an identical digest while one is pending attaches only as an observer of the existing request and can never claim it.

The durable state machine is pending, consumed, submitted, then completed or ambiguous. Persist and sync each transition before its associated step: consumed before releasing the approval, submitted before sending the provider request, and completed or ambiguous before reporting the outcome. Use the request id as a provider idempotency key where supported. There is NO automatic retry. A crash or uncertain provider outcome after submission becomes ambiguous on recovery; record it in the audit and show it to recovery tooling and the human. A new request requires a fresh approval.

## 8. Migration from the hook

The existing hook continues workflow guidance and fast denial for dispatches it sees. Its policy floor and key mode reduce accidental or in-path bypasses, but user-space configuration, hook removal and user-owned replay state are not the new trust boundary. Move authoritative approval, complete-brief display, signature verification, consumption, provider credential and request execution to the broker. During migration, deny a gated route until its broker path and independent containment of alternate routes are verified. Do not claim complete mediation from hook wiring alone.

## 9. Scope and residual risks

This note designs the boundary; it does not implement a service, install controls, change provider accounts or certify a platform. It cannot ensure human attention or prevent an authorized human from approving malicious content, compromised root or terminal, physical coercion, provider compromise, external accounts, or use of a model outside the bounded environment. Status displays PIN spoofing by a fake prompt on the everyday account session and rollback replay without an external monotonic authority as UNCLOSED High risks until their stated conditions are met. Every status output also includes: UNCLOSED: responses are confidential only to the owner user id, not to a process or an initiating application. Network controls may also affect availability and must be measured before deployment.

| Attacker | Capability | Attack | Mitigation | Residual |
| --- | --- | --- | --- | --- |
| Same account | Other client | Direct unmediated calls | Independent egress and credential containment | Subscription or external routes may remain |
| Same account | Edit hook | Hook removal | Broker and independent route enforcement | Uncontained host sessions remain |
| Same account | Edit settings | Configuration downgrade | Root policy | Root compromise |
| Same account | Restore user state | Approval replay by state restore | TPM counter and recovery invalidation | Without external monotonic authority rollback replay is UNCLOSED High |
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

Every deployment inventories and tests each route below, including any additional route it discovers. The subscription route is out of scope, so every status output and document labels the deployment PARTIAL GATE; that label is part of the acceptance test. A failed or untested row also prevents a complete claim.

| Gated provider route | Credential holder | Restriction | Egress rule | Live denial test |
| --- | --- | --- | --- | --- |
| API key route used by SAFO calls | Broker | Root-only credential; broker approval required | Deny direct provider access to clients | Direct call from client is denied |
| Local runner calls | Broker | Runner has no provider credential; broker approval required | Deny runner direct provider access | Runner direct call is denied |
| `safo gemini paid` | Existing paid-model broker | contained by its own broker, outside this design | Its own broker controls its route | [live denial test](../gemini-broker.md#egress-control-for-the-service-user) |
| Host application subscription session | Subscription account | OUT OF SCOPE of mediation | No broker containment claim | PARTIAL GATE in every status output |
| Any other client or device | Its credential holder | Revoke or independently restrict each credential and client | Deny each direct gated route | Attempt each discovered route and confirm denial |

### Relation to the existing paid-model broker

The existing paid-model broker stays a separate credential boundary with its own hardware-key approval, ledger and limits, reviewed on its own terms. The approval broker does not take over its credential, change its image attachment support or weaken its controls. The two services share no code at runtime: separate packages, separate sockets, separate accounts. A possible later merge is out of scope and requires its own design and review.

The PARTIAL GATE inventory counts this route as contained only while its own acceptance checks pass, including the live denial test in the linked paid-model broker documentation. Those checks have not yet been run on a real machine. The version 1 attachments prohibition applies to the approval broker's request schema only.

## 12. Claims that need a prototype or live test

Platform tests must prove secure-attention login, remote-login denial, absence of persistent services, timers and cron, fixed shell and executable, exactly one concurrent approver session with second-login refusal and alert, session and VT provenance, terminal ownership and mode, sanitized environment and descriptors, other-process abort, session-only program launch, identity phrase secrecy and display behavior before closing the PIN spoofing residual. Rollback replay without an external monotonic authority remains UNCLOSED High. Every status output includes: UNCLOSED: responses are confidential only to the owner user id, not to a process or an initiating application. Connection binding does not prevent same-user-id interception or process inspection. A design read cannot settle trusted display path behavior on this platform, TPM availability, host hook behavior, socket activation behavior, or the real route inventory. Test each on the actual deployment before making an operational claim.
