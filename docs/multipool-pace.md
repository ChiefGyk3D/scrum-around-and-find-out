# Multi-pool pace and usage sources

`safo-pace` supports provider-qualified usage readers, a unified brief class marker, and a multi-pool balancer that
distributes non-security work across 5-hour and weekly quota windows without touching the network.

See [Dispatch](dispatch.md) for current worker selection. With no arguments, `safo-pace` still reads
the legacy Claude Code weekly window. Use `--client antigravity` for Gemini and third-party Sonnet.

```sh
safo-pace --client codex                           # Codex 5h/weekly rate limits (rollout tail or --codex-cache)
safo-pace --client codex --codex-cache PATH        # dedicated prompt-free strict-0600 Codex quota cache
safo-pace --client antigravity                     # Antigravity dual buckets (agy-gemini, agy-sonnet-3p)
safo-pace --sync-agy --json                        # ingest local FAFO/agy snapshot into strict-0600 cache + history
safo-pace --client antigravity --balance --task-class implementer --data-class public --json
safo-pace --sync-agy --balance --task-class implementer --data-class public --effort S --json
safo-pace --balance --task-class implementer-specified --data-class public --json
safo-pace --advise-lead --session-id SESSION --task-class mechanical
safo-pace --report --json
safo-pace --balance --task-class security-review --data-class public --author-family google --json
safo-pace --balance --task-class security-review --data-class public --author-family openai --json
safo-pace --balance --task-class public-copy --data-class public --allow-kimi --kimi-cache PATH --json
```

## Task routing and measurements (#1360)

With `--sync-agy --balance`, synchronization runs first. Success prints just the balance decision. A failed
sync prints the failure and returns 1 without balancing against old data. Scope inputs include `--effort`
(XS through XL), `--file-count`, `--diff-lines`, repeatable `--label` and repeatable `--target-path`.
The router uses these inputs to choose the tier and model. The lead can request a suggestion with
`--advise-lead` and a session ID. It emits nothing when no change is indicated and never switches models.

For ordinary offline workers under Gemini pressure, prefer an eligible Codex implementer, then Kimi
with a lease, then Sonnet Low for T0 or Medium for T1 through T3. General balancing preserves the best 5h
headroom tier. Kimi recommendations require an explicit public opt-in and a fresh cache. The CLI labels
the lease requirement and never buys or grants a lease. A weekly usage of 40% or a damped pace of 1.0x
stops 3P by default. The default concurrent limit drops from two to one at 25% weekly usage.

A native child Stop counts as a completion when exactly one pending dispatch matches its root session and
model. The router uses hashed identifiers to match events and ignore duplicate Stops. It measures the weekly
quota change from fresh FAFO snapshots when the second reading is newer, both readings have the same
known reset time and usage has not decreased. This measures pool usage during the interval, including any
concurrent work. A Stop alone provides no evidence of review clearance.

Record a separate measured review outcome with
`safo-pace --record-outcome --tier T1_SMALL --model gemini-4-hydrogen-low --effort S --rounds 2 --escalated --quota-delta 0.5`.
Omit `--escalated` when the task stayed at its original tier. Omit `--quota-delta` when usage is unknown
or already counted by Stop. Each manual entry adds one observation. The report shows the mean
`rounds_to_clear` for cleared reviews and counts matched native Stops separately under `completions`.

`safo-pace --report` groups observations by tier and model. A positive round count through three means
cleared. Zero means uncleared. Missing outcomes are excluded from the pass rate. The escalation rate covers
all observations and the quota delta sums measured percentage points. An unmeasured result is null in JSON.

- Confidentiality. Keep the prompt and session ID out of the local 0600 JSONL file under
  `$XDG_STATE_HOME/safo/router-telemetry.jsonl` (default `~/.local/state/safo`).
- Integrity. Validate each record and lock the file before appending. Reject malformed reports.
- Availability. Limit the log to 4 MiB and use a bounded lock wait. Measurement failures cannot block dispatch.
- Hardening. Use owner-only storage and fail closed on unavailable 3P quota or activity, at the cost of
  fewer available workers during a telemetry outage.

## Provider-qualified usage sources

All readers are local-only, fail closed on missing or unsafe files, and never fabricate 0% usage on missing, corrupt,
oversize, rolled-over, or stale input. Stale readings older than 30 minutes stay `unknown` (`reason=stale`) unless the
used percentage already implies `shift` or higher, in which case the lower-bound mode is reported with
`reason=stale-lower-bound` for diagnostics while keeping `available=False` so stale pools are never assigned new work.

| Provider | Pool(s) | Family | Source | Hardening |
|---|---|---|---|---|
| `claude` (legacy) | `claude-code` | `anthropic` | `~/.cache/safo/claude-usage.json` | Trusted regular file, no symlink follow, size/depth/duplicate-key/non-finite caps; any window at >= 100% triggers `lockdown` |
| `codex` | `codex-general` | `openai` | Dedicated strict-`0600` prompt-free cache (`--codex-cache`) when configured; otherwise newest `rollout-*.jsonl` under `codex_home/sessions` (`$CODEX_HOME` or `~/.codex`) | Dedicated cache avoids rollout files entirely. Rollout fallback uses `O_NOFOLLOW` + `O_NONBLOCK` traversal, regular user-owned non-writable file, bounded <= 64 KiB tail-read scanned in memory for allowlisted rate-limit keys and record-level timestamps only (never file `mtime`); buffers and parsed dicts are cleared and released promptly (standard Python release, not cryptographic zeroization of immutable strings/bytes), and prompt text is never extracted, stored, logged, or emitted |
| `antigravity` | `agy-gemini`, `agy-sonnet-3p` | `google`, `anthropic` | Strict `0600` JSON cache (`~/.cache/safo/antigravity-usage.json`) or pure parser `parse_antigravity_usage` | Component-wise `O_NOFOLLOW`, `O_NONBLOCK`, exact mode `0600`, 256 KiB cap, depth/duplicate-key/non-finite caps |

Antigravity reports two independent pools (`agy-gemini` from the Gemini 5h/weekly buckets, and `agy-sonnet-3p` from the
third-party 5h/weekly buckets). Buckets are validated independently per pool: pressure or a malformed bucket on one pool
never masks headroom or discards a valid reading on the other. An untouched idle Antigravity bucket at `0.0%` used with
`resets_at=null` is treated as fresh `normal` (`available=True`, Tier 0 cool 5h) only when its capture timestamp is fresh
and no active unexpired non-zero high-water entry exists for that pool; stale, non-zero undated readings, or active
high-water lockdown entries continue to fail closed.

## Live Antigravity quota feeder and proactive load balancer (#1351)

`src/safo/agy_quota.py` provides a prompt-free, strict-`0600` local quota feeder and proactive load balancer:

- **Strict-`0600` cache sync (`safo-pace --sync-agy`)**: ingests documented local quota snapshots (FAFO `snapshot.json`,
  raw `agy usage --json`, or FAFO `views.json`) with component-wise `O_NOFOLLOW`, `O_NONBLOCK`, `fstat` regular-file and
  permission checks, advisory `flock`, and atomic temp-file + `fsync` + rename into
  `~/.cache/safo/antigravity-usage.json` inside a `0700` directory (refusing without modifying permissions if an existing
  leaf directory has group/other bits). Read-only `read_antigravity_usage` probes never write disk state unless
  explicitly invoked with `sync=True` and a non-`None` `state_dir`. Zero network access, zero subprocesses, zero
  undocumented host probing, and zero prompt or secret text.
- **Monotonic burn-rate history**: retains up to 96 strictly monotonic samples per pool (`agy-gemini`, `agy-sonnet-3p`)
  within the active weekly cycle and resets cleanly on a new cycle reset timestamp.
- **Proactive burn-rate spillover with early-window damping and hysteresis**:
  - `safo-pace --client antigravity --balance --task-class <CLASS> --data-class <...> --json` returns the deterministic
    recommended pool and task-specific model plus structured
    diagnostics.
  - `lead` always stays pinned to `agy-gemini` (default `gemini-4-neon-medium`).
  - Worker dispatches prefer `agy-gemini` until either an unconditional limit triggers (`5h >= 80%` or lockdown `>= 95%`)
    or a damped trigger fires (`damped_pace >= 1.0x`, rolling EMA `burn_ratio >= 1.15x`, `projected_end_used_pct >= 95%`,
    or `weekly >= 80%`) AFTER both early-window floors are met (`elapsed >= 24h` AND `weekly >= 15%`).
  - A cool-down hysteresis return band (`pace < 0.85x`, `burn_ratio < 0.90x`, `weekly < 75%`, `5h < 65%` held for
    `>= 600s`, or an immediate weekly cycle reset) shifts workers cleanly back to `agy-gemini`.
  - Cross-family review (`reviewer` / `second-review`) prefers `agy-sonnet-3p` (default `claude-sonnet-5-5-medium`) for Google-
    authored work when healthy and `agy-gemini` (default `gemini-4-hydrogen-medium`) for Anthropic-authored work.
  - Missing, stale, symlinked, or bad-mode caches never fabricate healthy telemetry; they fail visibly with `unknown`
    and explicit reason diagnostics.
- **Antigravity 3P Claude dispatch and `swarm action="model"`**:
  - Antigravity 3P Claude dispatches (`claude-sonnet-5-5-*` / `claude-haiku-*` inside `antigravity-cli`) are governed by
    the Antigravity `agy-gemini`/`agy-sonnet-3p` pool policy (`safo-pool-guard`) rather than the retired Claude Code
    pace cache (`~/.cache/safo/claude-usage.json`), while Opus and policy-gated models remain strictly approval-gated.
  - `src/safo/envelope_adapters/antigravity.py` maps `swarm action="model"` for concrete approved Gemini and concrete
    ungated Antigravity 3P Sonnet/Haiku models to `kind="model_switch"` (`SwarmModel`), while continuing to fail closed
    on `inherit`, bare symbolic aliases, Opus, cyber-tier names, policy-gated models, or unknown keys.

Code: `src/safo/agy_quota.py`, `src/safo/multipool.py`, `src/safo/pace.py`, `src/safo/poolguard.py`,
`src/safo/envelope_adapters/antigravity.py`, `src/safo/hooks.py`, `src/safo/paceroute.py`. Tests:
`tests/test_agy_load_balancer_1351.py`, `tests/test_multipool.py`, `tests/test_pace.py`, `tests/test_poolguard.py`,
`tests/test_envelope_antigravity.py`, `tests/test_hooks.py`.

`collect_pool_readings` also populates `codex-cyber` from `--codex-cyber-cache` when provided, or from the
freshness-validated Codex reading (since Codex Daybreak shares the Codex rate-limit envelope unless a separate cache is
supplied), and reads `kimi` from `--kimi-cache` (strict `0600`, failing closed with `no-cache` when unset).

## Pool capabilities and balancing (`select_pool`)

Seven pools are modeled in `src/safo/multipool.py`:

| Pool | Family | Network access (`allows_network`) | Constraints |
|---|---|---|---|
| `llm-local` | `local` | No | Preferred for `text-local`; spillover for `mechanical` when cloud pools are hot or hard |
| `agy-gemini` | `google` | Yes | General worker, network work, cross-family review |
| `agy-sonnet-3p` | `anthropic` | Yes | General worker, network work, cross-family review |
| `claude-code` | `anthropic` | Yes | Legacy Claude Code configurations only |
| `codex-general` | `openai` | No | General worker and non-OpenAI second review; never receives network classes |
| `kimi` | `moonshot` | No | Disabled by default; eligible only with `--allow-kimi` (`allow_kimi=True`) and `data_class="public"` |
| `codex-cyber` | `openai` | No | Cyber tier only (`may_use_cyber_tier`); never selected for non-security classes |

The default data class is `private`. Both `private` and `sensitive` exclude every cloud pool.
Only `text-local`, `design-judgment`, `public-copy` and `mechanical` can use local inference.
Other model tasks return `local-only-unsupported`. Use `internal` only for non-sensitive work
cleared for cloud processing. Use `public` only for public data.

Selection rules:

1. **`text-local`**: picks `llm-local` whenever it is healthy and available. When `llm-local` is unavailable,
   `select_pool` fails closed with `pool=None`, `mode=unknown`, and `reason=local-pool-unavailable` (never falling
   through silently to a paid cloud pool).
2. **Required `author_family` on review classes**: both cyber-tier review classes (`security-review` and all
   `CYBER_CLASSES`) and `second-review` require a validated `author_family` in `VALID_FAMILIES` (`local`, `google`,
   `anthropic`, `openai`, `moonshot`). Missing, empty, or invalid `author_family` fails closed with `pool=None`,
   `mode=unknown`, and `reason=author-family-required`.
3. **Cyber-tier classes (`security-review` and all `CYBER_CLASSES`)**:
   - When `author_family != "openai"`: pinned strictly to `codex-cyber` after verifying `codex-cyber` passes the same
     availability, freshness, and lockdown checks. Missing, stale, or unavailable `codex-cyber` fails closed with
     `reason=cyber-pool-unavailable`; locked-down `codex-cyber` fails closed with `reason=cyber-pool-lockdown`. Non-OpenAI
     security review is never downgraded silently to another pool.
   - With `author_family == "openai"`, the only approved cyber tier belongs to the author's family. Defer with
     `mode=unknown` and `reason=no-independent-cyber-reviewer`. General workers cannot take this review.
4. **Network-requiring classes (`implementer-network`, `live-host`, `web-read`)**: never select a pool with
   `allows_network=False`. If no network-capable pool is available, `select_pool` fails closed with
   `reason=no-eligible-pool`.
5. **Privacy gating (`kimi`)**: refused whenever `allow_kimi` is false (`disabled`) or `data_class != "public"`
   (`public-data-only`). Private and internal data never route to `kimi`.
6. **Cross-family second review (`second-review`)**: every pool whose family equals `author_family` is skipped
   (`same-author-family`). If none remain, `select_pool` fails closed with `reason=no-independent-reviewer`.
7. **5h headroom first (3 tiers), then lowest weekly pace**: pools in `lockdown` (5h or weekly >= 100%) or
   `stale-lower-bound` (`available=False`) are skipped. Each 5h window's own `captured_at` and `resets_at` are validated
   independently (stale or future 5h rows are dropped to unknown, while a stale unexpired 100% 5h row still enforces
   lockdown). Remaining pools are ranked in three 5h tiers before comparing weekly pace: tier 0 confirmed cool 5h
   (`used < 85%` with known `resets_at`), tier 1 unknown/expired/missing-expiry 5h (never fabricated as 0% cool), and
   tier 2 hot 5h (`used >= 85%`). Within the best non-empty tier, the lowest weekly pace ratio
   (`used% / max(elapsed%, 5)`) wins, breaking ties by actual 5h usage (when known), lower weekly usage, and
   deterministic pool order. For `mechanical`, any non-`hard`, non-5h-hot cloud pool is preferred; spillover to
   `llm-local` happens only when every eligible cloud pool is `hard` or 5h-hot.

## Unified class marker (`parse_class_marker`)

`parse_class_marker(text)` (exported from `src/safo/pace.py` and `src/safo/multipool.py`, and enforced by
`src/safo/paceroute.py`) parses brief class lines outside fenced code blocks:

- Accepts canonical `class: <name>` and legacy `task-class: <name>` (case-insensitive).
- Validates against `VALID_CLASSES` (all `pace._ROUTES` classes including `implementer-network` and
  `implementer-security`, plus `CYBER_CLASSES`).
- Rejects unknown class names, oversize briefs, and conflicting class markers when two markers in the same brief name
  different classes (`ClassMarkerError`, producing a `pace-route` refusal in every pace mode).

Code: `src/safo/multipool.py`, `src/safo/pace.py`, `src/safo/paceroute.py`. Tests: `tests/test_multipool.py`,
`tests/test_pace.py`, `tests/test_paceroute.py`.
