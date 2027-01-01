# Brokered SubQ paid overflow (#1179, #1389)

`safo-subq-run` and `safo overflow subq` send one public-only text prompt from standard input to
the paid SubQ Chat Completions API. Each attempt spends one call and its full estimated cost from
a [YubiKey-signed lease](approval-broker.md#task-leases) with scope `subq-api-overflow`, even if
credential retrieval or delivery fails. Choose the call and dollar caps before granting the lease.

Keep this provider strictly **public-only** until zero data retention (ZDR), no training, and US
residency are verified in `console.subq.ai`. Internal, private, sensitive, and unbound repositories
are refused before any broker debit or credential lookup. Security and adversarial work stay on
their existing routes.

## Configure the paid route

Store the default model and per-model rates in the effective user's private
`~/.config/safo/subq.json` with mode `0600`. The runner accepts only pinned, versioned models below
(never rolling `-latest` aliases or Decisions API models such as `subq-snap-1.3`). It rejects rates
below the verified price floors before requesting a debit. Rates are integer microdollars per
million tokens. One dollar equals one million microdollars.

### Verified SubQ models (verified January 1, 2027)

| Model | Tier alias (`--tier`) | Input | Cached input | Output |
| --- | --- | ---: | ---: | ---: |
| `subq-savant-1.5` | `savant` | 100000 | 10000 | 500000 |
| `subq-savant-1.4` | `legacy` | 100000 | 10000 | 500000 |

The configured `input` must cover the higher of the uncached and cached input rates. The estimate
assumes no cache discount. Check current provider pricing and model availability before granting a
lease and raise the configured rates if needed. The runner never substitutes another model.

Multi-model `subq.json` example with `subq-savant-1.5` as default:

```json
{
  "model": "subq-savant-1.5",
  "prices": {
    "subq-savant-1.5": {"input": 100000, "output": 500000},
    "subq-savant-1.4": {"input": 100000, "output": 500000}
  },
  "doppler_project": "ai-keys"
}
```

### Switching models and tiers

Lead callers can override the default `model` in `subq.json` for any single call using either
`--model` or `--tier` (mutually exclusive):

- `--model <id>`: selects an exact pinned model ID (for example `--model subq-savant-1.4`).
- `--tier <alias>`: resolves deterministically to the matching pinned SubQ model:
  - `savant` -> `subq-savant-1.5`
  - `legacy` -> `subq-savant-1.4`

Every selected model must have an entry in `prices` in `subq.json` at or above its verified floor.
If the selected model is missing from `prices`, is unpinned (such as `subq-savant-latest`), is not
a chat model (such as `subq-snap-1.3`), or is configured below the floor, the runner exits with
code 2 before requesting a broker debit and never silently falls back to another model.

The default base is `https://api.subq.ai/v1`. To use a different endpoint, set `base` and list its
exact value in `allowed_bases`. Use a lowercase DNS name, implicit port 443, and the path `/v1`.
The client rejects user information, nonpublic addresses, proxies, and redirects.

Provision `SUBQ_API_KEY` in the selected Doppler project's `dev` configuration (default project
`ai-keys`). The runner invokes the trusted Doppler executable only after the broker approves the
attempt. It ignores ambient SubQ keys.

## Prepare an issue and grant a lease

Use the exact case-sensitive issue reference for both the budget and the lease. Initialize the
[task budget](budgets-dlp-context-index.md) once:

```sh
issue='acme/demo#12'
id=$(safo-subq-run --issue "$issue" --print-budget-id)
safo budgets init --scope task --id "$id" --max-tokens 50000
```

Grant a YubiKey-signed lease with scope `subq-api-overflow`:

```sh
safo approve grant --scope subq-api-overflow --issues "$issue" --ttl 1h --budget-usd 0.50 --max-calls 2
```

With the returned lease ID in `LEASE_ID`, run from stdin:

```sh
safo overflow subq --issue "$issue" --lease-id "$LEASE_ID" --tier savant --max-tokens 1024 < prompt.txt
```

## Strict public-only enforcement and DLP

Both base `agents.yaml` and merged `agents.local.yaml` must explicitly set `data_class: public`
for the target repository and allow the `subq` provider. The runner refuses missing or invalid
policy, unbound repositories, and `internal`, `private`, or `sensitive` repositories even if
`--data-class public` is passed. Neither `--data-class` nor `agents.local.yaml` can relax the base
policy, and any prompt header (`data_class`, `sensitivity`, or `classification`) naming `internal`,
`private`, or `sensitive` causes a refusal. If the repository configures `private_paths` or
`sensitive_paths` in either base or local policy, the runner fails closed unless `--repo-root` and
at least one `--source-path` are provided and every declared source path passes confined path
verification as `public`. A lease cannot override classification or DLP.

Outbound DLP (`stdout_dlp`, `draftscan`, email/phone/address/national-ID checks, and
`SAFO_DRAFT_DENY_FILE`) blocks transmission before any debit. Inbound `stdout_dlp` redaction scrubs
the response (including any accidental echo of the API key) before writing to stdout. A refusal
exits with code 2. Keep input within 65,536 UTF-8 bytes; response bodies are capped at 4 MiB and
answer text at 80,000 characters.

## Balance monitoring and budget reconciliation

SubQ has no public `/v1/` balance endpoint. Monitor prepaid balance directly in `console.subq.ai`
Billing (keep prepaid balance modest with automatic reload disabled) and rely on SAFO task budgets
(`safo budgets status --scope task --id "$id"`) and YubiKey lease caps (`--budget-usd` and
`--max-calls`) to bound spend per issue.

The task ID starts with `subq-` followed by the first 32 hexadecimal digits of the issue's SHA-256
digest. Under the budget state directory, `<task-id>/usage.jsonl` records `subq-preflight` and
`subq-usage` audit entries with `units`, `estimated_micro_usd`, `actual_micro_usd`, and the lease
ID digest. Only HTTP 429 and 503 qualify for retries (1s then 2s backoff), and every retry spends
a fresh broker debit.

## Library overflow path (`safo.overflow`)

The existing programmatic `safo.overflow` module remains available for host-verified mechanical
overflow with `SubQConfig`, `BudgetLedger`, and `select_pool --allow-subq`:

- `SubQConfig` is off by default and enforces a prepaid cap of 5,000,000 to 10,000,000 microdollars.
- `complete()` requires an explicit opt-in, an original `BalanceDecision` from `select_pool`,
  host `verify_sources` returning `"public"` for every source, and an explicit one-shot `approve`
  callback.
- `BudgetLedger` persists reservations, `pending_meta`, and up to 256 history entries under
  `~/.local/state/safo/subq/`, settling 400/401/403/404/422 rejections at zero and retaining
  ambiguous outcomes for manual reconciliation.
