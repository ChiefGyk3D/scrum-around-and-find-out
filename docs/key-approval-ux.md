# Key approval UX

Stage 1 provides a standalone command. Existing hooks and guards keep their current behavior.
Check the action, target, scope and first 12 digest characters before touching the key.

```text
APPROVE deploy on release-bundle [scope=staging, digest=0123456789ab]
Touch security key within 20s (FIDO2 via ssh-keygen; single-use, expires in 120s)
```

## Select and preview

`safo-key-ux detect --firmware 5.8.0 --json` reports the preferred tier from supplied information.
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
safo-key-ux sign --action deploy --target release-bundle --digest "$DIGEST" --scope staging \
  --key "$KEY" --out approval.json
safo-key-ux verify --receipt approval.json --sig approval.json.sig --action deploy \
  --digest "$DIGEST" --scope staging --allowed-signers "$SIGNERS" --principal "$PRINCIPAL" \
  --replay-dir ./replay --json
```

The verifier must derive the expected action, digest and scope independently. Only exit 0 authorizes
use. Exit 2 means refusal. Verification consumes the receipt even if the subsequent action fails.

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
  30 seconds ahead is accepted. There is no unsigned or software-key fallback.
