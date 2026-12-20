# SubQ paid overflow (#1179)

SubQ is off by default. The pace balance option `--allow-subq` only reports
`subq-eligible-pending-approval` for public mechanical tasks after positive
exhaustion evidence: every eligible ordinary cloud pool must be in lockdown and
`llm-local` must be confirmed unavailable. Missing, stale, or unknown pool
readings fail closed as `no-eligible-pool`. The decision keeps `pool=null`. It
grants no dispatch permission. Security and adversarial work stay on their
existing routes.

Keep this provider **public-only** until zero data retention (ZDR), no training,
and US residency are verified in `console.subq.ai`. The code has no policy
override. A trusted host must enable `SubQConfig`, explicitly opt in to
`complete`, and pass the original decision from `select_pool`. SAFO checks the
object's identity and original fields in memory. Copies and reconstructed
decisions are ineligible. The host's `verify_sources` callback must
independently verify every source of the exact prompt and return a mapping from
each identifier in the `sources` field of `SubQRequest` to `"public"`. The manifest must
contain unique, nonblank identifiers. It stays local. Missing, mixed, internal
or private evidence fails closed. SAFO checks the prompt and outgoing JSON for
secrets and requires a nonempty `~/.config/safo/privacy-terms.txt`.

The host's `approve` callback must check a one-use authorization for SubQ, the
model, the exact request digest and a verified worst-case cost in integer
microdollars. Decline if pricing or the ceiling is unknown. The chat completions
route accepts only `subq-savant-1.4`. SAFO rejects the Decisions API model
`subq-snap-1.3` before reserving funds or sending a request. After reservation,
SAFO resolves `doppler` only from verified root-owned system directories via
`trusted_executable` in the `trust` module (ignoring ambient `PATH`) with a fixed system
`PATH`, bounded stdout (1,024 bytes) and discarded stderr, reading
`SUBQ_API_KEY` from project `ai-keys`, config `dev` only. There is no
environment fallback. One nonstreaming HTTPS request goes to
`https://api.subq.ai/v1/chat/completions` with proxies and redirects disabled
and a bounded concurrent connect slot cap.

Prepay **$5 to $10** with automatic reload disabled. Set the local cap before
first use (default 5,000,000, maximum 10,000,000 microdollars). Keep
`~/.local/state/safo/subq/` intact across restarts. The locked ledger counts
pending reservations, persists per-reservation reconciliation metadata
(`model`, `request_sha256`, `reserved_microdollars`, `reserved_at`) in
`pending_meta` and retains the most recent 256 settled or released records in
`history` (never prompts, sources, or credentials), and warns at 50%, 80% and
100%. Credential failure releases the reservation. Before approval, SAFO prices
one input token per UTF-8 byte of the full JSON request plus the maximum output
tokens. It rejects any lower ceiling. Successful replies require positive
`prompt_tokens` and `completion_tokens` when usage is reported, and settle at
the published uncached text rates for reported tokens, rounded up to a whole
microdollar. Missing usage costs the full approved ceiling; invalid or
inconsistent usage (including zero `completion_tokens` on a nonempty reply)
retains the full reservation. An overrun freezes the ledger. The HTTPS call has
a 30-second total deadline. Complete HTTP 400, 401, 403, 404 and 422 rejections
settle at zero and release the reservation. Timeouts, dropped connections,
truncated responses, HTTP 429, 5xx and other ambiguous outcomes keep the full
reservation and its `pending_meta` entry pending without retry. Reconcile
against billing using the stored reservation ID, model, request SHA-256 and
timestamps before any manual adjustment. The local cap cannot enforce the
vendor's account balance or account for other clients.
