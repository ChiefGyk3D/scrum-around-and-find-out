# Brokered Kimi overflow

`safo-kimi-run` and `safo overflow kimi` send one text prompt from standard input to the paid
Chat Completions API. Each attempt spends one call and its full estimated cost from a
[YubiKey-signed lease](approval-broker.md#task-leases), even if credential retrieval or delivery fails.
Choose the call and dollar caps before granting the lease. Keep private and sensitive work on `llm-local`.

## Configure the paid route

Store the default model and per-model rates in the effective user's private `~/.config/safo/kimi.json`
with mode `0600`. The runner accepts only the models below. It rejects rates below the verified price
floors before requesting a debit. Rates are integer microdollars per million tokens.
One dollar equals one million microdollars.

### Live Moonshot K3 models (verified January 1, 2027)

| Model | Tier alias (`--tier`) | Input | Cached input | Output including reasoning |
| --- | --- | ---: | ---: | ---: |
| `kimi-k3.2-flash` | `flash` | 300000 | 6000 | 1200000 |
| `kimi-k3.1-pro` | `pro` | 2000000 | 200000 | 10000000 |
| `kimi-k3.1-pro-highspeed` | `highspeed` | 4000000 | 200000 | 20000000 |
| `kimi-k3` | `base` | 3000000 | 300000 | 15000000 |

### Legacy Moonshot K2 models (retired on Moonshot native API)

Kept for backward compatibility with existing configurations and historical fixtures.

| Model | Input | Cached input | Output including reasoning |
| --- | ---: | ---: | ---: |
| `kimi-k2.5` | 600000 | 100000 | 3000000 |
| `kimi-k2-thinking` | 600000 | 150000 | 2500000 |
| `kimi-k2-0905-preview` | 600000 | 150000 | 2500000 |

The configured `input` must cover the higher of the two input rates. The estimate assumes
no cache discount. Check current provider pricing and model availability before granting a lease
and raise the configured rates if needed. The runner never substitutes another model.

Multi-model `kimi.json` example covering all four K3 models:

```json
{
  "model": "kimi-k3.2-flash",
  "prices": {
    "kimi-k3.2-flash": {"input": 300000, "output": 1200000},
    "kimi-k3.1-pro": {"input": 2000000, "output": 10000000},
    "kimi-k3.1-pro-highspeed": {"input": 4000000, "output": 20000000},
    "kimi-k3": {"input": 3000000, "output": 15000000}
  },
  "doppler_project": "ai-keys"
}
```

### Switching models and tiers

Lead callers (such as Antigravity or Codex) can override the default `model` in `kimi.json`
for any single call using either `--model` or `--tier` (mutually exclusive):

- `--model <id>`: selects an exact model ID (for example `--model kimi-k3.1-pro`).
- `--tier <alias>`: resolves deterministically to the matching K3 model:
  - `flash` -> `kimi-k3.2-flash`
  - `pro` -> `kimi-k3.1-pro`
  - `highspeed` -> `kimi-k3.1-pro-highspeed`
  - `base` -> `kimi-k3`

Every selected model must have an entry in `prices` in `kimi.json` at or above its verified floor.
If the selected model is missing from `prices` or configured below the floor, the runner exits
with code 2 before requesting a broker debit and never silently falls back to another model.

The default base is the official Moonshot HTTPS API at version 1. To use a different endpoint,
set `base` and list its exact value in `allowed_bases`. Use a lowercase DNS name, implicit port 443
and the path `/v1`. Approving a base entrusts it with both the prompt and the API key.
The client rejects user information, nonpublic addresses and redirects.

Provision `KIMI_API_KEY` in the selected Doppler project's `dev` configuration. The runner invokes the
trusted Doppler executable only after the broker approves the attempt. It ignores ambient Kimi keys.

## Prepare an issue

Use the exact case-sensitive issue reference for both the budget and the lease. The following example
looks up the task ID offline and initializes a [task budget](budgets-dlp-context-index.md) once.

```sh
issue='acme/demo#12'
id=$(safo-kimi-run --issue "$issue" --print-budget-id)
safo budgets init --scope task --id "$id" --max-tokens 50000
```

Follow the [lease grant instructions](approval-broker.md#task-leases) with scope `kimi-api-overflow`.
With the returned lease ID in `LEASE_ID`, run the following command from the same shell.

```sh
safo overflow kimi --issue "$issue" --lease-id "$LEASE_ID" --tier pro --max-tokens 1024 < prompt.txt
```

The repository must have an explicit `data_class` in a valid `agents.yaml`.
The runner refuses missing or invalid policy and unbound repositories even with
`--data-class public`. Neither the flag nor `agents.local.yaml` can relax the base policy.
Only public and internal work can use the paid `kimi-api-overflow` route.
The existing `kimi` pool stays public-only.
Prompt headers can restrict routing further. A lease cannot override classification or DLP.
A refusal exits with code 2. On success, stdout contains the scrubbed answer.
Keep input within 65,536 UTF-8 bytes. The client limits response bodies to 4 MiB and
answer text to 80,000 characters. Set `SAFO_DRAFT_DENY_FILE` to include additional
private terms in both scans.

## Refresh Moonshot balance cache for FAFO

`safo overflow kimi-balance` (also installed as `safo-kimi-balance`) queries the Moonshot
account balance endpoint using the same pinned HTTPS transport and
Doppler `dev` key lookup, and atomically writes a strict `0600` JSON cache at
`~/.cache/safo/api-balance.json` (inside a `0700` directory).

```sh
safo overflow kimi-balance
safo-kimi-balance --json
safo-kimi-balance --no-write
safo-kimi-balance --cache-path ~/.cache/safo/api-balance.json --currency USD
```

Key behaviors:
- Reads optional `~/.config/safo/kimi.json` for `base`, `allowed_bases` and `doppler_project`;
  if `kimi.json` is absent, defaults safely to the official Moonshot API base and Doppler project `ai-keys`.
  Untrusted CLI or ambient base URLs are never accepted.
- Defaults currency to `CNY` for `.cn` hosts and `USD` otherwise; `--currency` accepts a 3-letter uppercase code.
- Preserves existing non-`moonshot` provider entries in `accounts` when updating an existing `0600` cache.
- Refuses symlink parents, parent directories not set to mode `0700`, symlink targets and non-`0600` existing caches.
- Serializes read-merge-replace updates with a sibling advisory lockfile and syncs both file and directory descriptors.
- On any fetch, validation or pre-replace I/O error, prints a fixed reason to stderr, exits with code 2, and leaves
  any existing cache file untouched. Directory `fsync` errors after replacement also exit with code 2. The API key
  is never printed or logged.

Cache schema (compatible with FAFO `[sources.api_balance]`):

```json
{
  "accounts": [
    {
      "provider": "moonshot",
      "currency": "USD",
      "available": 24.999079,
      "cash": 19.999538,
      "voucher": 4.99954,
      "captured_at": 1800000000
    }
  ]
}
```

Example systemd user units for periodic 15-minute refreshes are provided in `examples/systemd/`
(`safo-kimi-balance` service and timer). Pair `~/.cache/safo/api-balance.json` with FAFO's
`[sources.api_balance]` configuration to display live API balances in the fleet view.

## Reconcile an attempt

The input estimate counts one token per UTF-8 byte of the serialized request plus 64 tokens for
framing. The output estimate uses `--max-tokens` (default 4096). Multiply each token count by
its rate, add the products and divide by one million, rounding up to a whole microdollar.
Before each broker debit the runner checks and reserves projected usage under the shared
budget store lock. A refusal before sending releases the reservation. After sending,
the runner reconciles it to reported usage or keeps the projection if usage is unknown.
The broker debit remains spent. Check the task budget with `safo budgets status --scope task --id "$id"`.

The task ID starts with `kimi-` followed by the first 32 hexadecimal digits of the issue's
SHA-256 digest. Under the [budget state directory](budgets-dlp-context-index.md),
`<task-id>/usage.jsonl` records preflight checks and usage. Match the lease ID digest
to the broker debit. A usage record includes the charged token count (`units`),
`estimated_micro_usd` and `actual_micro_usd`. For example, 100 input and 20 output
tokens at the sample rates cost 180 microdollars. If credential retrieval fails,
the usage record shows zero units. Once transport starts, unknown usage consumes
the projected tokens and actual spend remains null. Compare incomplete
records with provider billing and the broker ledger before resetting a task budget.

Only HTTP 429 and 503 qualify for retries. The runner waits one second and then two seconds,
checking the budget and requesting a new debit each time. A timeout can mean the provider
already billed the request. Check the broker ledger and provider billing before any manual retry.

## Hardening choices

- **Confidentiality**. Outbound DLP findings block transmission. Response redaction runs before
  stdout, including when redirected to an artifact. Keep the original input private.
- **Integrity**. The broker verifies the signed scope, issue, expiration, revocation and caps.
  Actual usage never restores a spent lease balance.
- **Availability**. Missing policy, unavailable credentials or an unreachable broker can stop a
  dispatch. Bounded reads and retries limit resource use.
- **Strict hardening**. A failed attempt can consume approved capacity. This prevents automatic
  reuse of a debit when delivery is uncertain.
