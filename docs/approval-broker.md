# Approval broker

The proposed [approval broker design](https://github.com/ChiefGyk3D/scrum-around-and-find-out/blob/main/docs/design/approval-broker.md) describes a root-owned boundary for complete-brief hardware-key approvals. It is design only and is not installed.

## Task leases

A lease lets a caller debit a limited number of actions for specific issues after one hardware approval. The lease commands run locally. They do not install the socket broker, contact a provider, push a branch or start a suite. Existing approval checks still apply. A caller must explicitly integrate consumption before acting.

Grant a lease at a terminal with an enrolled hardware key. The example permits two zero-cost suite requests for a single issue during the next hour.

```sh
safo approve grant --scope remote-suite --issues 'acme/demo#12' --ttl 1h --budget-usd 0 --max-calls 2
safo approve list --json
safo approve verify ID --scope remote-suite --issue 'acme/demo#12'
safo approve consume ID --scope remote-suite --issue 'acme/demo#12' --cost-usd 0
safo approve revoke ID
```

Replace `ID` with the 32-character hexadecimal lease ID. The grant accepts repeated `--scope` flags and a comma-separated list of exact, case-sensitive `owner/repo#N` references. Every listed scope applies to every listed issue. The scopes are `kimi-api-overflow`, `branch-push` and `remote-suite`. The store rejects unknown scopes, wildcards, `merge`, `guard-edit`, `prd-secrets`, `exemptions` and `admin` on both grant and use. Durations take a positive whole number followed by `s`, `m` or `h`. The default maximum is 12 hours, measured from creation, including signing time. Dollar inputs allow up to six decimal places. A zero budget permits only zero-cost calls. Use only non-sensitive text with `--note` because arguments can appear in process listings and shell history.

### Caller contract and storage

Use `LeaseStore(directory, signer, max_ttl_seconds=43200, lock_timeout=2.0)` from `safo.approvalbroker.leases` with `HardwareSigner` from `safo.approvalbroker.lease_signer`. Call `consume_lease(lease_id, scope, issue, cost_usd)` once before each action. Pass a trusted upper bound in decimal dollars, including any provider overhead. Omitting the cost means zero. The store cannot measure the actual bill. Use `verify` only for a preview. It reserves nothing. A `LeaseError` denies the action. Never retry an ambiguous external operation against an earlier debit.

The CLI stores records in `$XDG_STATE_HOME/safo/leases/`, defaulting to `~/.local/state/safo/leases/`. Each lease has a JSON file and a separate lock file. The canonical signed payload includes the purpose, random ID, scopes, issues, creation and expiry in Unix seconds, call limit, budget in integer microdollars and optional SHA-256 note digest. Signer metadata includes the key fingerprint, firmware generation, signature and canonical payload digest. Mutable state tracks calls used, microdollars spent and the revocation time. Every read checks the signature and matches the record against the latest state digest in `audit.jsonl`. Refusals do not supersede that digest.

### Security and operational limits

- **Confidentiality** requires a private directory (0700) and unshared files (0600). The audit contains IDs and usage details. It excludes signatures and note text.
- **Integrity** relies on the enrolled hardware key, the local clock and a trusted storage owner. Keep independent audit checkpoints to detect joint rollback of the records, ledger and local checkpoint. Processes with the same user ID can rewrite local storage.
- **Availability** trades a full audit scan and bounded lock waits for consistent accounting. The per-lease lock covers verification through debit. The audit commits before atomic publication. A crash between them can leave an unusable lease. Stop using that ID and investigate the ledger against a trusted checkpoint before granting a replacement.
- **Hardening level** is fail-closed local enforcement. A failed audit write denies use even when a refusal cannot be recorded. Cross-user isolation requires a separately protected broker.
