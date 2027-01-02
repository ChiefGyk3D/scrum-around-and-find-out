# Brokered OpenRouter overflow

`safo overflow openrouter` and `safo-openrouter-run` send one public text prompt from
standard input. Each attempt consumes one call and the full estimated cost from a
[YubiKey-signed lease](approval-broker.md#task-leases) before credential lookup.
A failed attempt can still spend lease capacity. No other route automatically switches to OpenRouter.

## Choose the route and spending limits

Auto Code selects the coding model by default.
For a repeatable choice, use `--tier pinned` or select an exact ID with `--model`.
Use `--tier auto-code` to override a pinned default. Supply only one selector.

| Model | Input microdollars per million tokens | Output microdollars per million tokens |
| --- | ---: | ---: |
| `openrouter/auto-code` | 5000000 | 25000000 |
| `qwen/qwen3-coder` | 300000 | 1000000 |
| `qwen/qwen3-coder-next` | 110000 | 800000 |

The pinned rates reflect the listed prices checked January 1, 2027. Auto Code has dynamic
pricing. Its row sets a reservation policy of $5 per million input tokens and $25 per
million output tokens. The runner ignores dynamic price placeholders such as `-1`.
It counts each serialized request byte as one input token, adds 64 tokens for framing,
reserves the entire output limit and rounds up to the next microdollar.
OpenRouter's provider price limits
restrict token rates to the reserved rates and exclude per-request fees. If no provider
qualifies, the request can fail. Higher configured rates increase both the reservation
and the prices the router may accept.

For each request, `--max-tokens` accepts 1 through 16,384 and defaults to 4,096.
This leaves room for typical replies under the 80,000-character scan limit.
Token lengths vary. If the reply or its normalized form exceeds the limit, the
runner withholds the reply and records valid reported token usage and cost.

The optional file `~/.config/safo/openrouter.json` must belong to the user and have mode
`0600`. Omit it to use these defaults. Unknown models and rates below the table are refused.

```json
{
  "model": "openrouter/auto-code",
  "pinned_model": "qwen/qwen3-coder",
  "prices": {
    "qwen/qwen3-coder": {"input": 300000, "output": 1000000}
  },
  "doppler_project": "ai-keys",
  "doppler_config": "dev",
  "doppler_secret": "OPENROUTER_API_KEY"
}
```

Keep the key in Doppler. The client reads the named secret through a trusted executable
and ignores ambient API keys. The HTTPS destination is fixed. Redirects are refused.

## Run a public task

The repository must explicitly be public in the base `agents.yaml` and remain public
after local overrides. Both policies must allow `openrouter`. Private or sensitive path
rules disqualify the entire repository. Neither prompt headers nor `--data-class` can
raise the trust level. The runner checks outgoing text and filters returned text for secrets.

Initialize a [task budget](budgets-dlp-context-index.md) once for the exact issue.
Preview the lease before granting it. The example allows two attempts sharing $0.50.

```sh
issue='acme/demo#12'
id=$(safo-openrouter-run --issue "$issue" --print-budget-id)
safo budgets init --scope task --id "$id" --max-tokens 50000
safo approve grant --estimate --scope openrouter-api-overflow --issues "$issue" --ttl 1h --budget-usd 0.50 --max-calls 2
safo approve grant --scope openrouter-api-overflow --issues "$issue" --ttl 1h --budget-usd 0.50 --max-calls 2
```

With the returned lease ID in `LEASE_ID`, submit the prompt. Preflight estimates use
the configured default. A model override or larger output limit can change the debit.

```sh
safo overflow openrouter --issue "$issue" --lease-id "$LEASE_ID" --max-tokens 1024 < prompt.txt
```

## Refresh the FAFO balance

`safo overflow openrouter-balance` and `safo-openrouter-balance` read billing metadata
without sending a prompt. Use `--json --no-write` to inspect the result without updating the cache.
The client subtracts total usage from total credits at `/api/v1/credits`. Only HTTP 401
or 403 triggers a fallback to `/api/v1/key`. A key with a periodic reset or missing
`limit_reset` must report numeric `limit_remaining`. The client subtracts lifetime
usage from the limit only when `limit_reset` is explicitly null. The key allowance can
exceed the actual account balance. An unlimited key without a numeric balance cannot
establish available credit. A failed refresh leaves the previous snapshot intact.

The writer locks a sibling file and atomically replaces the OpenRouter entry in
`${XDG_CACHE_HOME:-~/.cache}/safo/api-balance.json` while preserving other accounts.
FAFO rejects extra fields, so the cached provider name encodes the source and selector.
Account credits use `openrouter-c-<16 hex>` and key allowances use `openrouter-k-<16 hex>`.
The 16 hexadecimal digits come from hashing only the Doppler project, config and
secret names. Preflight ignores a mismatched selector until you refresh the balance.
The directory uses mode `0700` and the file uses `0600`. Preflight warns about missing
or stale data after 30 minutes and flags low headroom at $5 and $1.
The optional `safo-openrouter-balance` user service and timer in
[the systemd examples](../examples/systemd/) refresh every 15 minutes.
