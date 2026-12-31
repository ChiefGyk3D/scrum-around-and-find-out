# Key approval UX

Stage 1 provides a standalone command. Existing hooks and guards keep their current behavior.
Check the action, target, scope and first 12 digest characters before touching the key.

```text
APPROVE deploy on release-bundle [scope=staging, digest=0123456789ab]
Touch security key within 20s (FIDO2 via ssh-keygen; single-use, expires in 120s)
```

## Select and preview

`safo-key-ux detect --firmware 5.8.0 --json` reports the preferred tier from supplied information.
Both `detect` and `prompt` label supplied hints as `caller-asserted (unverified)`.
Firmware 5.8.0 or newer, a FIDO_2_3 version or a previewSign extension selects
`ctap23_preview`. Applications can pass versions and extensions to `select_backend`.
Older firmware and unknown devices automatically select `fido2_ssh_keygen`. No upgrade is required.

`prompt` previews the preference. Stage 1 has no native CTAP 2.3 transport or device discovery.
For all firmware, `sign` shows and records the actual FIDO2 OpenSSH backend.
A firmware hint cannot attest to an on-device transaction preview.
The touch timeout defaults to 20 seconds. SAFO_GUARD_TIMEOUT sets it within 5 to 60 seconds,
capped by the receipt lifetime (15 to 900 seconds, default 120).

## Sign once and consume once

Use a trusted Ed25519 security key handle and an independently provisioned OpenSSH allowed-signers
file binding the principal to its hardware public key. Set DIGEST to the full SHA-256 hex digest
of the intended target. Use fresh output paths in a private working directory.

```sh
safo-key-ux prompt --action deploy --target release-bundle --digest "$DIGEST" --scope staging --firmware 5.8.0
RECEIPT=approval
safo-key-ux sign --action deploy --target release-bundle --digest "$DIGEST" --scope staging \
  --key "$KEY" --out "$RECEIPT"
safo-key-ux verify --receipt "$RECEIPT" --sig "${RECEIPT}.sig" --action deploy \
  --digest "$DIGEST" --scope staging --allowed-signers "$SIGNERS" --principal "$PRINCIPAL" \
  --replay-dir "$REPLAY_DIR" --json
```

The verifier must derive the expected action, digest and scope independently. Only exit 0 authorizes
use. Exit 2 means refusal. Verification consumes the receipt even if the subsequent action fails.

Configure one persistent replay directory with `--replay-dir` or `SAFO_KEY_UX_REPLAY_DIR`.
The CLI flag and the Python `verify_receipt(replay_dir=...)` argument take precedence over
the environment variable. Without explicit configuration, verification fails closed.
There is no home directory default.

Use the same absolute path for every verifier. The verifying account must own the directory,
so route requests from multiple accounts through one trusted verification account. Use mode
0700 or 0770 with a verified Linux user private group. Keep the path under trusted configuration
control. A receipt or untrusted caller could bypass replay protection by selecting a fresh ledger.

Every active signer must use a FIDO2 Ed25519 or P-256 key. Certificate authorities are refused.
The verifier copies the checked, single-link signers file into a private directory.
Signing requires an interactive terminal on both stdin and stdout.
Signing and verification always require a security key and a signed user-presence flag.

## Confidentiality, integrity and availability

- **Confidentiality**. The target appears on the terminal and in plaintext receipts. Keep secrets out
  of it. Files use mode 0600 and private temporary and replay directories use 0700.
- **Integrity**. OpenSSH signs canonical JSON in namespace `safo-key-ux-v1`. Verification checks the
  security key type, signed presence flag, principal, full digest, action, scope and lifetime.
  A locked ledger atomically claims the random nonce through the expiration second. All verifiers
  must share one trusted, persistent replay directory. Deleting or rolling back the ledger loses
  replay protection. Protect the signers file and ledger from untrusted writers.
- **Availability**. A missing key, timeout, failed signature or unreadable ledger blocks approval.
  Expired entries are pruned on the next successful claim. Keep clocks synchronized. Issuance up to
  30 seconds ahead is accepted. The ledger and signers file each have a
  65,536-byte limit. If active entries fill the ledger, wait for entries to expire and retry.

## Hardware approval leases

The [lease broker](approval-broker.md) must be available under a separate user ID.
Only the interactive client needs access to the key. After signing, the client submits
the grant to the broker, which verifies it and owns the usage ledger. Losing broker
access blocks verification and consumption even when the key is connected.
The broker rejects caller-owned stores for enforcement. It keeps counters, revocations
and the audit checkpoint in its own private directory. The same-UID test option
prints a warning and cannot authorize brokered actions.

The broker requires a task-scoped lease for every `kimi-api-overflow` request
([SAFO#1358](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1358))
and every brokered `branch-push`. One touch can cover multiple requests within the
signed issue, scope, time, call and spending limits. Each approval consumes a call
and the estimated cost. No caller setting disables this check. Remote test suites
run independently and do not consume a lease.

Lease grants use the [model approval roster](key-approval.md) and its revocation list.
The signer uses the configured approval handle, including an explicit `SAFO_APPROVAL_KEY`,
or scans `~/.ssh/safo-model-approval*.pub` in enrollment order when no handle is configured.
For a cold backup, select its handle explicitly or let the scan try the matching key.
A missing or unusable explicit handle stops the grant. The touch window is shared across attempts.

The signer uses FIDO2 through OpenSSH on all firmware generations. An enrolled Ed25519 or P-256
security key must provide both user presence and user verification. The existing signer has no
PIV transport. A software key cannot approve a lease, even if enabled for a different purpose.

Optional inventory fields in the **root-owned roster entry's trailing comment** describe the
individual key. For example, a test inventory might contain
`firmware=5.8.0 versions=FIDO_2_3 algorithms=ES256,EdDSA,ES384 attestation=packed`.
The capability selector also recognizes `extensions=previewSign`. These are operator-supplied
hints. The signer does not discover attached devices, validate attestation, or offer a native
CTAP 2.3 transaction preview. Additional advertised algorithms do not change the OpenSSH allowlist.
Firmware 5.7.x records `5.7`, and 5.8.0 or later records `5.8`. Earlier or unknown firmware uses
the `pre-5.8` compatibility label. Existing enrollments need no changes.

- **Confidentiality**. Keep PIN entry in OpenSSH. Never include a PIN, serial number or private
  key in an inventory comment or test record. The lease stores a detached signature and fingerprint.
  Verification rebuilds the OpenSSH envelope in memory using the public key from the trusted roster.
- **Integrity**. The `safo-approval-lease-v1` signature binds the SHA-256 digest of the canonical
  lease, the enrolled fingerprint and the firmware label. Verification checks the current roster,
  validity period and revocation list again. The signature protects the label against edits but
  cannot establish the truth of a firmware hint.
- **Availability**. Older backup keys remain usable. Missing trust data or a failed touch blocks
  approval. The hardening choice is to require a verified touch on every grant across all tiers.

### Physical key rehearsal

1. Use an isolated test account, test broker and test roster with a primary and a separate backup. Run
   `safo approve doctor` and confirm both keys are enrolled. Keep production trust files untouched.
2. Attach only the 5.7 key. In a terminal, grant a short lease for a test issue with a single call.
   Check the displayed scope, issue, budget, call limit and duration (`ttl`) before entering the PIN
   and touching the key.
   Check the recorded fingerprint and compatibility label against the test inventory.
3. Disconnect the key. Verify the lease through the broker and consume it once. Check that a second use fails.
   Repeat with a 5.8 or later key and with the older backup. An unannotated key should retain
   the compatibility label even when a newer device is connected.
4. Cancel a fresh touch and confirm no grant appears. In the isolated roster, revoke a test key
   with an unused lease and confirm verification fails. Retain only the outcomes and firmware
   generations in the test report. Automated fixtures cannot prove physical touch or firmware.
