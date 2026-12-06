# Hardware-key model approval design

Issue #913 · Stage 1 design only; none of this is implemented yet.

## Scope and trust

An approval authorizes one dispatch of one gated model in one session, for one
exact brief. The owner starts `safo approve <model> --reason TEXT` at a real
terminal and touches an enrolled hardware key. The command must obtain the
session identifier and exact dispatch brief from the active session context;
if either is unavailable or ambiguous, it refuses and asks for a fresh,
unambiguous context. It displays the model, session, brief digest, reason and
expiry for the owner before signing. It never prints or logs a signature or
secret. The private key remains on the authenticator. PIN entry follows the
key's enrolled policy.

The same account can write the approval state and run the command. File
permissions do not distinguish the owner from a model running under that
account: the security boundary is the hardware signature and its required
physical touch, not the state directory. A malicious process may delete state,
request a touch, or alter the terminal; the owner must inspect what is being
approved. This design does not protect against a compromised terminal or an
owner tricked into touching the key.

## Signed record and verifier

Use the existing canonical JSON function: sorted keys, no whitespace and ASCII
encoding. The strict JSON loader rejects duplicate keys and malformed input;
the parser accepts an exact, versioned field set and requires re-encoding to
equal the verified text byte for byte. Bound sizes and types before parsing.
The record contains:

- version and purpose `safo-model-approval-v1`;
- normalized, exact model and session identifier;
- SHA-256 digest of the exact UTF-8 dispatch brief, and SHA-256 digest of the
  exact UTF-8 reason; the reason itself need not be stored;
- creation and expiry times in UTC, with `created < expiry <= created + 15
  minutes`; and
- a cryptographically random nonce generated independently for each approval.

The command uses the existing signing helper and `ssh-keygen -Y sign` with the
constant namespace `safo-model-approval-v1`. The guard verifies those exact
canonical bytes with the existing verifier, the allowed-signers file and the
required revocation list. Only enrolled `sk-ed25519` or `sk-ecdsa` keys with a
verified user-presence flag are accepted; apply the enrolled PIN requirement
and never enable the software-key opt-in. The verified principal must match any
principal included in the signed record. Use a bounded verifier timeout and
refuse all verifier errors.

The current signer parser requires the broker namespace even though the
verifier accepts a namespace argument. Stage A must make trust parsing explicitly
purpose-aware, retaining the broker's existing strict namespace checks and
using a separately scoped signer entry for this purpose. A broker signature,
dry-run signature, or approval for another purpose must never verify here. Do
not change the broker's trust policy as a side effect.

## State and consumption

Store signed records under an owner-only directory in the SAFO state directory:
directories mode 0700, files mode 0600. Traverse and open relative to verified
directory descriptors, without following symlinks; check ownership, type,
permissions and link count, and reject hard links. Publish a complete record
atomically after signing; reject partial, oversized or unreadable records. No
signature or reason is written to the decision log.

For a gated dispatch, compare model, session and the digest of the actual brief,
validate the time window and signature, then atomically consume the nonce
before allowing the dispatch. Concurrent guards must serialize the check and
consume so exactly one succeeds; persist the consumed marker before allowing,
and fail closed on any lock, write or durability failure. A crash after
consumption may require a new approval. Keep consumed markers at least through
the record's expiry; reject a reused nonce even if its signed file is copied
back. Restoring an older state snapshot or an attacker with the same account
who can rewrite the whole store can erase that history: filesystem state alone
cannot provide rollback-resistant replay protection. Addressing that requires an
independent trusted monotonic store; do not claim this design prevents it.

## Guard and configuration

`hooks.approval_methods` defaults to `['key', 'token']` for compatibility. The
existing token remains a weaker alternative only when `token` is enabled; a
valid key approval is an alternative only when `key` is enabled. Removing
`token` denies a token alone. Record `method=token` or `method=key` on a pass
in the decision log without logging the signature or reason. Reject malformed,
unknown, duplicate or empty method configuration for gated dispatches. Resolve
whether the dispatch is gated before consulting approval state or this setting,
so approval configuration and verifier failures never block ungated work.
Preserve the separate unknown-model rule and other dispatch checks; an approval
must not override an unrelated denial. Consume only when all other checks pass
and the guard is ready to allow the dispatch.

## Refusals

All messages are plain and omit signature material. A token may still authorize
when explicitly enabled; the following are key-method refusals, and deny a
gated dispatch when no enabled alternative succeeds.

| Condition | Reason shown |
| --- | --- |
| No enrolled key | No approval key is enrolled; enroll one or use an enabled alternative. |
| Expired | Approval expired; request a fresh approval. |
| Replayed | Approval was already used; request a fresh approval. |
| Wrong model | Approval is for another model; request a fresh approval. |
| Revoked key | Approval key is revoked; use an enrolled key. |
| Unreadable state | Approval state is unavailable; no key approval was accepted. |
| Verifier timeout | Approval verification timed out; no key approval was accepted. |

Wrong session or brief, malformed records, future creation times and other
verification errors also deny with a plain reason. Ungated work never consults
this path. Reject future creation times beyond a small explicit skew allowance;
never extend expiry for skew. Clock rollback can otherwise make expired records
appear valid: fail closed on detected rollback and document that detecting a
rollback across restored state needs an independent trusted clock or store.

## Threats and delivery

A forged token can pass while the weaker token method is enabled; remove that
method to require a hardware signature. A model can write an approval file but
cannot create a valid hardware signature without a touch. A stolen signed file
is bound to the model, session, brief digest and nonce, expires quickly and is
single use subject to the state rollback limitation above. Clock skew can cause
legitimate refusals; it must not lengthen the signed lifetime.

- **A:** purpose-aware verifier, strict record and atomic store, including
  concurrency, crash, replay and trust-boundary tests.
- **B:** terminal-only `safo approve` command and hardware signing flow.
- **C:** guard wiring, method configuration and decision logging, with gated
  failure and ungated availability tests.
- **D:** user documentation and a reviewable live-configuration diff; applying
  guard configuration remains a separate owner-authorized action.
