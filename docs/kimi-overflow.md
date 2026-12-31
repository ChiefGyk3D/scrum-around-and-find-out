# Brokered Kimi overflow

`safo-kimi-run` and `safo overflow kimi` send one text prompt from standard input to the paid
Chat Completions API. Each attempt spends one call and its full estimated cost from a
[YubiKey-signed lease](approval-broker.md#task-leases), even if credential retrieval or delivery fails.
Choose the call and dollar caps before granting the lease. Keep private and sensitive work on `llm-local`.

## Configure the paid route

Store the model and rates in the effective user's private `~/.config/safo/kimi.json` with mode `0600`.
The runner accepts only the models below. It rejects rates below the verified price floors
before requesting a debit. Rates are integer microdollars per million tokens.
One dollar equals one million microdollars.

| Model | Input | Cached input | Output including reasoning |
| --- | ---: | ---: | ---: |
| `kimi-k2.5` | 600000 | 100000 | 3000000 |
| `kimi-k2-thinking` | 600000 | 150000 | 2500000 |
| `kimi-k2-0905-preview` | 600000 | 150000 | 2500000 |

The configured `input` must cover the higher of the two input rates. The estimate assumes
no cache discount. The example adds margin above both required rates. Check the endpoint's
rates before granting a lease and raise the configured rates if needed.

These are [historical Moonshot list prices](https://model-prices.com/providers/moonshotai/)
checked December 31, 2026. [Kimi's pricing page](https://platform.kimi.ai/docs/pricing/chat)
announces planned K2 retirement by the end of December 2026. Verify availability before
granting a lease. The runner never substitutes another model.

```json
{
  "model": "kimi-k2.5",
  "prices": {
    "kimi-k2.5": {"input": 1000000, "output": 4000000}
  },
  "doppler_project": "ai-keys"
}
```

Use `--model` to select another priced model. The default base is the official Moonshot HTTPS API
at version 1. To use a different endpoint, set `base` and list its exact value in `allowed_bases`.
Use a lowercase DNS name, implicit port 443 and the path `/v1`. Approving a base entrusts it with
both the prompt and the API key. The client rejects user information, nonpublic addresses and redirects.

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
safo overflow kimi --issue "$issue" --lease-id "$LEASE_ID" --max-tokens 1024 < prompt.txt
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
