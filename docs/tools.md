# Tools and approved-artifact registry

SAFO tracks external CLI version pins, enforces a configurable post-release supply-chain cooldown (default 7 days),
reads offline update advisories at startup without touching the network, verifies post-upgrade CLI flag contracts,
and checks installed skills, hooks, plugins, MCP definitions, and binaries against pinned SHA-256 digests
(`SAFO#1311`, Gap 5).

## Commands

```sh
safo tools check [--manifest PATH] [--cache PATH] [--cooldown-days N] [--timeout S] [--tool NAME] [--json]
safo tools advisory [--manifest PATH] [--cache PATH] [--cooldown-days N] [--json]
safo tools verify [TOOL] [--manifest PATH] [--json]
safo registry verify [--manifest PATH] [--json]
```

### `safo tools check` (out-of-band upstream check)

Queries upstream release publish timestamps out-of-band (manual run or scheduled timer), probes local binary versions
through trusted PATH entries without mutating any installed tool, and atomically writes an `0600` local cache to
`~/.local/state/safo/tool-updates-cache.json` (`$XDG_STATE_HOME/safo/tool-updates-cache.json`, or `--cache`).

Security controls on `safo tools check`:

- HTTPS only in production, TLS 1.2 minimum, DNS-pinned connections via the `netguard` module (blocking cloud metadata,
  link-local, private, and multicast addresses).
- Bounded connect/read timeout (`--timeout`, validated within 1 to 30 seconds; out-of-range values are rejected) and 1 MiB response size cap.
- Bounded redirects (maximum 3 hops); HTTPS-to-HTTP downgrades are refused, and any cross-origin redirect
  (scheme, host, or port change) unconditionally strips `Authorization`, `Proxy-Authorization`, and `Cookie` headers.
- Atomic `0600` cache writes under an advisory file lock inside a user-owned, non-group/world-writable directory;
  symlinks, hardlinks, FIFOs, and world-writable directories are refused fail-closed.
- `custom_json` URLs reject query strings and fragments so credentials never enter the cache or JSON output, and
  pinned `binary_sha256` digests are verified before any `--version` or `--help` subprocess probe runs.
- Transient upstream outages preserve prior valid cached release fields so offline advisories are not silently
  suppressed; `safo tools check` exits `1` (`EXIT_DRIFT`) when any checked tool is `unavailable` and `0` when all
  checked tools succeed.

### `safo tools advisory` (strictly offline fast path)

Standalone offline advisory CLI (`safo tools advisory`) designed as a zero-network fast path: zero network calls, zero
subprocesses, and zero disk writes. Automatic callouts from `SessionStart` (`hooks.py`), `safo doctor` (`doctor.py`),
and worker launchers (`safo-codex-run`, `safo-agy-run`) are not yet wired and will follow in a separate integration
change. It reads only the local manifest (if present)
and the `0600` cache file, verifying cached binary `mtime` and size via `lstat` so stale advisories are suppressed when
a binary changed on disk.

Output contract:

- Silent (exit 0, empty stdout) when the cache is absent, all tools are current, or a newer release is still inside
  the cooldown window (`now - published_at < cooldown_days`).
- Prints one concise line on stdout only when at least one release clears the cooldown (or an API registry check
  triggers), distinguishing:
  - `past <N>d cooldown, ready for ai-hardening inspection` (not yet approved in the manifest)
  - `approved in ai-hardening and ready to upgrade; run safo tools verify <tool>` (approved by allowlist, semver range,
    or `ai_hardening_verdict`)
- Versions marked `rejected` in `ai_hardening_verdict` are never recommended for upgrade.
- Corrupt, oversize, symlinked, or non-`0600` cache files are refused fail-closed without blocking startup (stdout
  stays free of untrusted cache data; a sanitized diagnostic is written to stderr or `--json`).

### `safo tools verify [TOOL]` (post-upgrade contract verifier)

Runs live `--version` and configured `--help` subcommand probes against trusted resolved binaries on PATH (closed
stdin, allowlisted environment `PATH`/`LC_ALL`/`HOME`, 5-second timeout, 128 KiB output cap) and checks:

- Minimum semver floor (`min_version`) and optional approved version allowlists / semver ranges.
- Expected CLI flags and subcommands (flag-drift detection), including `codex` (`--sandbox`, `--cyber-access-program`),
  `safo` (`doctor`, `hooks`, `tools`, `registry`, `audit`), `git-bouncer` (`scan --ref --json`), `podman`
  (`run --default-mounts-file`), `bwrap` (`--bind-fd`), `git` (`worktree`), and `gh` (`auth status --active`).
- Optional pinned binary SHA-256 digest (`binary_sha256`).
- Hardware-agnostic 6-state availability (`disabled`, `unconfigured`, `ready`, `busy`, `unavailable`, `unknown`) so
  optional local-model tools (`ollama`, `llama-swap`) degrade cleanly on hosts without a local GPU.

Exit codes: `0` when all verified tools pass, `1` on version/flag/digest drift or missing required/named tool, `2` on
invalid manifest or unknown tool name.

### `safo registry verify` (Gap 5 artifact digest verifier)

Requires an `0600` local manifest (`~/.config/safo/approved-tools.json`, `$SAFO_APPROVED_TOOLS`, or `--manifest`)
derived from `ChiefGyk3D/ai-hardening` verdicts. Fails closed (exit 2) when the manifest is missing, untrusted, or
malformed.

Hashes every pinned skill, hook, plugin, MCP definition, and binary using `O_NOFOLLOW | O_NONBLOCK` regular-file opens
with before/after stat snapshot checks and constant-time digest comparison (`hmac.compare_digest`). Fails loudly
(exit 1) on any digest mismatch, missing required artifact, symlink, or non-regular file.

## Manifest schema (`~/.config/safo/approved-tools.json`)

The manifest must be a user-owned regular file with mode `0600` and `nlink == 1` inside a user-owned non-writable
directory. Duplicate JSON keys, unknown fields, and control characters are rejected.

```json
{
  "schema_version": 1,
  "cooldown_days": 7,
  "tools": {
    "codex": {
      "min_version": "0.164.0",
      "approved_versions": ["0.177.4"],
      "approved_ranges": [">=0.164.0,<1.0.0"],
      "ai_hardening_verdict": {
        "verdict": "approved",
        "ref": "ChiefGyk3D/ai-hardening#43",
        "pinned_version": "0.177.4",
        "reviewed_at": "2026-12-28"
      }
    },
    "llama-swap": {
      "availability": "unconfigured"
    }
  },
  "artifacts": [
    {
      "id": "skill:pack-python-untrusted-input",
      "kind": "skill",
      "path": "~/.agents/skills/pack-python-untrusted-input/SKILL.md",
      "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "verdict_ref": "ChiefGyk3D/ai-hardening#12",
      "required": true
    }
  ],
  "api_registries": {
    "gemini": {
      "availability": "ready",
      "pricing_updated_at": "2026-12-15",
      "max_pricing_age_days": 30,
      "configured_models": ["gemini-2.5-pro"],
      "deprecated_models": ["gemini-1.5-pro"],
      "remaining_budget_microdollars": 5000000,
      "low_budget_threshold_microdollars": 1000000
    }
  }
}
```

## CIA triad impact and hardening level

- **Confidentiality**: Prevents uninspected or trojanized skills, hooks, MCP definitions, and CLI upgrades from
  running silently; keeps manifests and caches mode `0600`; strips credentials on cross-origin HTTP redirects.
- **Integrity**: Mechanically enforces pinned `ai-hardening` SHA-256 digests, semver floors/ranges, the 7-day
  supply-chain cooldown, and post-upgrade CLI flag contracts.
- **Availability**: Offline advisory reads stay non-blocking with zero network calls and fail-safe diagnostics when
  the cache is absent or untrusted; optional local-model providers use the 6-state availability model without assuming
  a local GPU.
- **Hardening level**: Standard Tier-0 fail-closed validation with descriptor-relative `O_NOFOLLOW` file checks,
  `netguard` destination pinning, and strict JSON schema parsing. No hardware signature verification is required
  on the local cache (tradeoff: protects against accidental drift and multi-user tampering; same-user mutation remains
  out of scope without root-owned policy).

## Portable edition parity

This design belongs in the portable edition (`SHIT#435`) as a fully configurable tool registry and cooldown advisory
with no hardcoded maintainer paths, repositories, or hardware assumptions.
