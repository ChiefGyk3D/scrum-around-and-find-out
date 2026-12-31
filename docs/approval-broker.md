# Approval broker

The proposed [approval broker design](https://github.com/ChiefGyk3D/scrum-around-and-find-out/blob/main/docs/design/approval-broker.md) describes a root-owned boundary for complete-brief hardware-key approvals. The lease implementation requires a separately provisioned broker. The CLI does not install or start it.

## Task leases

A lease lets a caller debit a limited number of actions for specific issues after one hardware approval. The interactive client signs the grant and sends it to the broker. All lease operations require the broker, including read-only verification. Existing approval checks still apply.

Grant a lease at a terminal with an enrolled hardware key. The example permits two zero-cost suite requests for a single issue during the next hour.

```sh
safo approve grant --scope remote-suite --issues 'acme/demo#12' --ttl 1h --budget-usd 0 --max-calls 2
safo approve list --json
safo approve verify ID --scope remote-suite --issue 'acme/demo#12'
safo approve dispatch ID --issue 'acme/demo#12'
safo approve revoke ID
```

Replace `ID` with the 32-character hexadecimal lease ID. The grant accepts repeated `--scope` flags and a comma-separated list of exact, case-sensitive `owner/repo#N` references. Every listed scope applies to every listed issue. The scopes are `kimi-api-overflow`, `branch-push` and `remote-suite`. The store rejects unknown scopes, wildcards, `merge`, `guard-edit`, `prd-secrets`, `exemptions` and `admin` on both grant and use. Durations take a positive whole number followed by `s`, `m` or `h`. The default maximum is 12 hours, measured from creation, including signing time. Dollar inputs allow up to six decimal places. A zero budget permits only zero-cost calls. Use only non-sensitive text with `--note` because arguments can appear in process listings and shell history.

### Suite dispatch

Run `dispatch` from the repository root. It checks the checkout's GitHub origin and passes the lease ID and issue directly to the suite launcher in the same process. It requires a remote target and runs only `python -m pytest -q` for HEAD. It accepts no custom command, scope, cost, runner options or test arguments.

To require leases for direct remote launches, set `heavy_work.require_broker_lease: true` in the trusted `~/.config/safo/heavy.yaml`. It defaults to false for existing installations. An alternate runner config cannot disable this requirement. Even with the default off, supplying a lease ID activates enforcement.

```sh
safo-suite --require-remote --lease-id ID --issue 'acme/demo#12' -- python -m pytest -q
```

Flags take precedence over `SAFO_LEASE_ID` and `SAFO_LEASE_ISSUE`, then `heavy_work.lease_id` and `heavy_work.lease_issue`. The launcher removes both variables from the runner environment. An optional `heavy_work.broker_socket` selects an absolute socket path with the same ownership and peer checks.

For both entry points, `safo-suite` checks the selected worktree's origin against the issue and requests one zero-dollar `remote-suite` debit before the first runner call, including the automatic plan. Missing credentials or broker refusal return exit 2 without starting the runner. A later plan failure, timeout or test failure still uses the call. Check the ledger before retrying. A remote `--check` runs preflight and uses a call when gated. Local runs, `--plan-only` and read-only `--probe` do not launch a remote suite or debit a lease.

The origin check catches checkout mistakes. The grant does not bind a commit or authenticate checkout contents. Use a trusted home directory, source and runner configuration. This gate does not cover standalone runner commands, branch pushes, provider requests or host sessions.

### Caller contract and storage

Call `safo.approvalbroker.client.authorize_brokered_action(scope, issue, estimated_cost_usd, lease_id=lease_id)` once before each integrated action. A `LeaseError` denies the action. Supply a trusted upper bound in decimal dollars, including any provider overhead. The broker cannot measure the actual bill. Use `verify` only for a preview. It reserves nothing. The standalone command `safo approve consume ID --scope remote-suite --issue 'acme/demo#12' --cost-usd 0` debits a call without launching work. Do not pre-consume for dispatch.

The broker uses `/run/safo-approval-broker.sock` and a private `/var/lib/safo-approval-broker` directory (0700) owned by the broker account. The caller and broker must have separate user IDs. The broker checks the signed user ID against `SO_PEERCRED` and selects the matching subdirectory for records, revocations, the audit ledger and its checkpoint. The client checks socket ownership and accepts only the root activation listener or the broker service as its peer. Each reply binds to the exact request and a fresh nonce. A receipt cannot be submitted as permission for a later call. The CLI has no local storage fallback. Existing user-owned records do not authorize actions. The `LeaseStore` option `allow_same_uid_for_tests=True` is for isolated tests only.

Each lease has a JSON file and a separate lock file. The canonical signed payload includes the purpose, random ID, caller user ID, scopes, issues, creation and expiry in Unix seconds, call limit, budget in integer microdollars and optional SHA-256 note digest. Signer metadata includes the key fingerprint, firmware generation, signature and canonical payload digest. Mutable state tracks calls used, microdollars spent and the revocation time. Every read checks the signature and matches the record against the latest state digest in `audit.jsonl`. Refusals do not supersede that digest.

### Security and operational limits

- **Confidentiality** requires a private directory (0700) and unshared files (0600). The audit contains IDs and usage details. It excludes signatures and note text.
- **Integrity** relies on the enrolled hardware key, the local clock and a trusted storage owner. Keep independent audit checkpoints to detect joint rollback of the records, ledger and local checkpoint. Processes running as the same caller share lease access. Protect privileged access to the broker and its files.
- **Availability** trades a full audit scan and bounded lock waits for consistent accounting. The per-lease lock covers verification through debit. The audit commits before atomic publication. A crash between them can leave an unusable lease. Stop using that ID and investigate the ledger against a trusted checkpoint before granting a replacement.
- **Hardening level** is fail-closed broker enforcement. A failed audit write denies use even when a refusal cannot be recorded. Unavailable broker storage or a missing socket blocks lease use.
