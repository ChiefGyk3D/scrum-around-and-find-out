# Brokered Kimi overflow

`safo-kimi-run` and `safo overflow kimi` send one text prompt from standard input to the paid
Chat Completions API. Each attempt spends one call and its full estimated cost from a
[YubiKey-signed lease](approval-broker.md#task-leases), even if credential retrieval or delivery fails.
Choose the call and dollar caps before granting the lease. Keep private and sensitive work on `llm-local`.

## Configure the paid route

Store the model and rates in the effective user's private `~/.config/safo/kimi.json` with mode `0600`.
The example uses **illustrative rates**. Replace both numbers with verified upper bounds for the chosen
model and context size before granting a lease. Each rate is a positive integer in microdollars per
million tokens. One dollar equals one million microdollars. Underpricing a model can cause the real
bill to exceed the lease estimate.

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

The runner uses the repository's `data_class` in `agents.yaml` or a trusted caller's explicit
`--data-class`. An explicit repository classification still applies when the caller supplies a flag.
Missing or unknown classification defaults to private. Only public and internal
work can use the paid `kimi-api-overflow` route. The existing `kimi` pool stays public-only.
Prompt headers can restrict routing further. A lease cannot override classification or DLP.
A refusal exits with code 2. On success, stdout contains the scrubbed answer.
Keep input within 65,536 UTF-8 bytes. The client limits response bodies to 4 MiB and
answer text to 80,000 characters. Set `SAFO_DRAFT_DENY_FILE` to include additional
private terms in both scans.

## Reconcile an attempt

The input estimate counts one token per UTF-8 byte of the serialized request plus 64 tokens for
framing. The output estimate uses `--max-tokens` (default 4096). Multiply each token count by
its rate, add the products and divide by one million, rounding up to a whole microdollar.
The broker atomically checks and debits the lease before each attempt. The task budget tracks
token usage separately. Check it with `safo budgets status --scope task --id "$id"`.

The task ID starts with `kimi-` followed by the first 32 hexadecimal digits of the issue's
SHA-256 digest. Under the [budget state directory](budgets-dlp-context-index.md),
`<task-id>/usage.jsonl` records preflight checks and usage. Match the lease ID digest
to the broker debit. A usage record includes the charged token count (`units`),
`estimated_micro_usd` and `actual_micro_usd`. For example, 100 input and 20 output
tokens at the sample rates cost 180 microdollars. When usage is unknown, the task
consumes the projected tokens and actual spend remains null. Compare incomplete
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
