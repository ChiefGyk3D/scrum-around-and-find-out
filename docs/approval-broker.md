# Approval broker

The proposed [approval broker design](https://github.com/ChiefGyk3D/scrum-around-and-find-out/blob/main/docs/design/approval-broker.md) describes a root-owned boundary for complete-brief hardware-key approvals. The lease implementation requires a separately provisioned broker. The CLI does not install or start it.

## Enroll hardware keys

Before enrollment, [check FIDO2 compatibility and choose a backup key](hardware-keys.md).
You need an enrolled key to grant a lease.

Run `safo approve keys setup` in a terminal with a private `~/.ssh` directory.
Press Enter for two keys, one for daily use and one to keep as a backup.
You can enroll one to eight keys per run. A single key leaves no backup,
so the wizard asks for confirmation. Insert only the requested key at each step.

Accept the suggested nickname or enter a unique name such as `desk-key`.
Start with a lowercase letter or digit and use up to 64 lowercase letters,
digits, dots, underscores or hyphens. Avoid `..` and runs of four or more digits.
The wizard uses the existing [key enrollment procedure](key-approval.md)
to create an Ed25519 security key with `verify-required` and register it in
the allowed-signers file. Interactive apply prints a concise summary (target
file, key label and fingerprint, backup directory, and expected SHA-256
digest) before confirmation; pass `--print-script` to `safo approve keys`
commands to inspect the full sudo update script before applying. Follow the
OpenSSH and sudo prompts for each key.
The first enrollment initializes a missing roster. Check the result with
`safo approve keys list`. Existing handles such as `safo-model-approval` and
`safo-model-approval-key2` can stay in place.

### Optional YubiKey detection

On Debian, Ubuntu and Parrot, the optional system packages are available with

```sh
sudo apt install -y yubikey-manager pcscd
sudo systemctl enable --now pcscd
```

The PC/SC daemon (`pcscd`) provides the required CCID smart card access.
Use the distribution package. PEP 668 protects externally managed Python
installations. SAFO ignores `PATH` and `~/.local/bin` and does not support
`pip install --user yubikey-manager`.

Setup first looks for a trusted static `ykman` executable. It also accepts
a packaged Python script whose first line names a system Python 3 interpreter
by absolute path with no arguments. Both resolved files must be executable
and in system binary directories. Root must own both files and every parent
directory, with no group or other write access. Setup checks that the
interpreter is an ELF binary and runs the script in isolated mode
(`python3 -I`) to exclude user-installed Python packages.

When the trusted tool detects exactly one device within five seconds,
the suggestion uses its model and only the last three serial digits,
for example `yubikey-5c-nfc-842`. If `ykman` is missing, fails these checks,
or cannot identify a single device, accept a generic nickname or enter your
own. You can enroll other FIDO2 keys the same way without `ykman`. Never
enter a full serial number.

## Task leases

A lease lets a caller debit a limited number of actions for specific issues after one hardware approval. The interactive client signs the grant and sends it to the broker. All lease operations require the broker, including read-only verification. Existing approval checks still apply.

Grant a lease at a terminal with an enrolled hardware key. The example permits up to two Kimi overflow requests for one issue during the next hour, with a shared budget of $0.50.

Only one signature is required. To choose a key in advance, append
`--key desk-key` or `--key ~/.ssh/safo-model-approval-key2` to the grant.
The path must identify a trusted enrolled handle under your SSH directory.
An invalid selection stops the grant. You can also set `SAFO_APPROVAL_KEY`.
With multiple available keys and no explicit selection, choose a number
at the prompt or press Enter for the first key. Check the label and path
on the `Signing with key:` line before touching the device.

Each signing attempt gets 60 seconds by default. Set `SAFO_GUARD_TIMEOUT`
in seconds to adjust it (minimum 5, maximum 120). When the signer tries
keys in order without a menu, each key gets the full interval.
The grant command still requires an interactive terminal.

```sh
safo approve grant --scope kimi-api-overflow --issues 'acme/demo#12' --ttl 1h --budget-usd 0.50 --max-calls 2
safo approve list --json
```

Once the broker accepts the grant, the lease is active. No manual verification
is required. Run `safo approve revoke` to end it early. Confirm a single
lease with Enter, or choose a number or `all` from the menu. Scripts can use
`safo approve revoke ID` or `safo approve revoke --all` for all active leases.
The menu skips expired and revoked leases.

Replace `ID` with the 32-character hexadecimal lease ID. The grant accepts repeated `--scope` flags and a comma-separated list of exact, case-sensitive `owner/repo#N` references. Every listed scope applies to every listed issue. The only static scopes are `kimi-api-overflow`, `subq-api-overflow`, `openrouter-api-overflow` and `branch-push` (plus dynamic `ssh-write:<alias>`). The store rejects unknown scopes, wildcards, `merge`, `guard-edit`, `prd-secrets`, `exemptions` and `admin` on both grant and use. Durations take a positive whole number followed by `s`, `m` or `h`. The default maximum is 12 hours, measured from creation, including signing time. Dollar inputs allow up to six decimal places. A zero budget permits only zero-cost calls. Use only non-sensitive text with `--note` because arguments can appear in process listings and shell history.

### Pre-lease cost, headroom, and live-balance check

Before requesting a hardware-key touch on `safo approve grant`, the CLI prints a read-only preflight summary and flushes stdout so the operator can review the cost math and balance headroom first. Pass `--estimate` to print the same report and exit `0` without requiring an interactive terminal or hardware-key touch:

```sh
safo approve grant --estimate --scope kimi-api-overflow --issues 'acme/demo#12' --ttl 4h --budget-usd 2.00 --max-calls 40
```

The preflight check reports:

- **Window and hourly ceiling:** validates `--ttl` against the 12-hour (`43200s`) policy cap and prints the hourly average spend ceiling (`budget_usd / hours`).
- **Per-scope call math:** loads strict `0600` `~/.config/safo/kimi.json` or `~/.config/safo/subq.json` when present, or falls back to verified default model floors (`kimi-k3.2-flash` at 300k/1.2M microUSD/1M; `subq-savant-1.5` at 100k/500k microUSD/1M). Prints illustrative typical (10,000 input + 2,000 output tokens) and default-max (65,536 input + 4,096 output tokens at the runner default `--max-tokens 4096`) single-call estimates, estimated typical calls supported by `--budget-usd`, and the illustrative ceiling `min(budget_usd, max_calls * default_max_call_cost)`. Because the runner prices serialized JSON request bytes (which can expand with escaping) and accepts higher `--max-tokens` (up to `200000`) or `--model`/`--tier` overrides, `--budget-usd` remains the enforced hard spend cap.
- **Stacked active lease commitment:** queries `lease_list` best-effort and sums remaining uncommitted budget (`budget_usd_cap - budget_usd_spent`) across active, unexpired, non-revoked leases on the same scope plus the new lease cap. If the broker is unreachable, preflight emits an explicit `WARNING:` rather than hiding missing active leases.
- **Live balance headroom (`kimi-api-overflow`):** reads `${XDG_CACHE_HOME:-~/.cache}/safo/api-balance.json` with `O_NOFOLLOW`, regular-file, owner, mode `0600`, 64 KiB cap, and strict JSON checks. Emits explicit `WARNING:` lines when the cache is missing, unreadable, or stale (`> 1800s`), when stacked commitment exceeds available Moonshot balance, or when projected post-commitment balance drops below `$5.00` (low) or `$1.00` (critically low).
- [OpenRouter](openrouter-overflow.md) uses the default model from the optional mode `0600` file `~/.config/safo/openrouter.json`. Without configuration, Auto Code reserves $5 per million input tokens and $25 per million output tokens. The same balance checks apply to the `openrouter` account. A scoped key can report its own remaining allowance even when the organization has less credit available.
- **SubQ billing note (`subq-api-overflow`):** prints stacked lease commitment and rate math and notes that SubQ has no public balance API (verify credits in `console.subq.ai` Billing). If `subq-api-overflow` is not yet enabled in the broker's `ALLOWED_LEASE_SCOPES`, preflight emits an explicit `WARNING:` so `--estimate` never implies a grant will succeed before broker support lands.

### Multi-hour lease verification

Durations up to 12 hours (`2h`, `4h`, `8h`, `12h`) are supported out of the box. To verify a multi-hour lease end-to-end:

```sh
safo approve grant --estimate --scope kimi-api-overflow --issues 'acme/demo#12' --ttl 4h --budget-usd 2.00 --max-calls 40
safo approve grant --scope kimi-api-overflow --issues 'acme/demo#12' --ttl 4h --budget-usd 2.00 --max-calls 40
safo approve list --json
safo approve verify ID --scope kimi-api-overflow --issue 'acme/demo#12'
safo approve revoke ID
```

### Mandatory approval for brokered actions

| Scope or action | Caller and approval requirement |
| --- | --- |
| `branch-push` | The approve CLI dispatches `safo approve consume ID --scope branch-push --issue REF` as a standalone debit. A brokered push requires its own approval request. |
| `kimi-api-overflow` | The Kimi overflow caller requires a lease. [SAFO #1358](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1358) tracks that integration. |
| `openrouter-api-overflow` | [OpenRouter overflow](openrouter-overflow.md) requires a signed lease for every public-only inference attempt. |
| `subq-api-overflow` | The public-only SubQ overflow caller requires a lease. [SAFO #1389](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1389) tracks that integration. |
| `repo-add` | The repository add command requires single-use hardware-key approval for the exact parameters. It cannot use a lease. |
| Merges, guard edits and production secrets | No caller can authorize these actions with a lease. |

The broker takes the scope from the route and the issue from the `issue` field
of the `caller` object. For either leased route, a missing, expired, revoked,
mismatched or exhausted lease blocks approval. No configuration switch skips
this check.

The [Kimi runner](kimi-overflow.md) calls `ApprovalBrokerClient.authorize_brokered_action`
immediately before each attempt. The broker verifies the grant and debits it in one
`lease_consume` operation. Only the invoking runner uses the result for that attempt.
Do not run a separate consume command or request a second debit.

For clients using the full-brief approval path, pass the exact issue, lease ID and estimated cost in decimal dollars with the
approval request. For example, use `route="kimi-api-overflow"`,
`issue="acme/demo#12"`, `lease_id=lease_id` and `cost_usd="0.25"` with
`request_approval` alongside the model, prompt and client. Supply a trusted upper
bound including provider overhead. The broker cannot measure the actual bill.

The broker debits one call and the estimated cost before returning approval.
Proceed only on an approved decision for that request. A later provider failure
does not refund the debit. Check the ledger before retrying if the reply is lost.
`verify` reserves nothing. In the standalone command, replace `REF` with an exact
issue reference such as `acme/demo#12`. The `dispatch` function in
`src/safo/approvalbroker/lease_cli.py` handles `consume`. It spends one call
without approving or executing a push. Skip this step for brokered approvals
to avoid a second debit.

The broker does not execute the provider call or Git push. Direct commands and
host sessions are outside its control. Remote suites intentionally run without
a lease. The suite launcher never checks or debits one.

### Broker storage

The client connects to the Unix socket specified by `DEFAULT_SOCKET` in `src/safo/approvalbroker/client.py`. The broker uses a private `/var/lib/safo-approval-broker` directory (0700) owned by the broker account. The caller and broker must have separate user IDs. The broker checks the signed user ID against `SO_PEERCRED` and selects the matching subdirectory for records, revocations, the audit ledger and its checkpoint. The client checks socket ownership and accepts only the root activation listener or the broker service as its peer. Each reply binds to the exact request and a fresh nonce. A receipt cannot be submitted as permission for a later call. The CLI has no local storage fallback. Existing user-owned records do not authorize actions. The `LeaseStore` option `allow_same_uid_for_tests=True` is for isolated tests only.

Each lease has a JSON file and a separate lock file. The canonical signed payload includes the purpose, random ID, caller user ID, scopes, issues, creation and expiry in Unix seconds, call limit, budget in integer microdollars and optional SHA-256 note digest. Signer metadata includes the key fingerprint, firmware generation, signature and canonical payload digest. Mutable state tracks calls used, microdollars spent and the revocation time. Every read checks the signature and matches the record against the latest state digest in `audit.jsonl`. Refusals do not supersede that digest.

### Security and operational limits

- **Confidentiality** requires a private directory (0700) and unshared files (0600). The audit contains IDs and usage details. It excludes signatures and note text.
- **Integrity** relies on the enrolled hardware key, the local clock and a trusted storage owner. Keep independent audit checkpoints to detect joint rollback of the records, ledger and local checkpoint. Processes running as the same caller share lease access. Protect privileged access to the broker and its files.
- **Availability** trades a full audit scan and bounded lock waits for consistent accounting. The per-lease lock covers verification through debit. The audit commits before atomic publication. A crash between them can leave an unusable lease. Stop using that ID and investigate the ledger against a trusted checkpoint before granting a replacement.
- **Hardening level** is fail-closed broker enforcement. A failed audit write denies use even when a refusal cannot be recorded. Unavailable broker storage or a missing socket blocks lease use.
