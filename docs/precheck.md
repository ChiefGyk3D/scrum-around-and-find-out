# Pre-clone check (git-bouncer wrapper)

Issue #736, epic #654. Module: `src/safo/precheck.py`. Status: library only; no command line or signing backend yet (#738).

## Flow

1. `run_check(config, url, ref, operations)` runs `bouncer scan <canonical url> --ref <ref> --json` as an argument list (no
   shell), under one deadline (the process group is killed on timeout), with no stdin, stdout and stderr each capped at 1 MiB
   (read incrementally; passing the cap kills the group), and an environment of only `PATH`, an empty temporary `HOME`
   (removed afterwards) and `LC_ALL`, plus the names in `checker_env_passthrough`.
2. It validates the answer and returns a `Verified`. `Verified` is the in-process proof that this process ran the checker and
   it passed: it cannot be built from a dict or file (the constructor needs a private token) and cannot be copied or pickled.
3. `acquire(authority, config, dest, operations)` takes that `Verified` (or a signed envelope, below), fetches only the
   attested commit with the configured absolute git binary into a fresh `dest` (0700), with hooks, filters, LFS, submodules and
   every protocol but https off, checks commit and tree before any file is checked out and again after, removes the remote, and
   deletes `dest` on any failure. Every git call runs through the same bounded runner as the checker (one deadline, capped
   streams, process group killed and reaped, a descendant that outlives git is killed).
4. `run_precheck(...)` is the entry point. With `enabled: false` (the default) it returns `skipped-by-config` and calls the
   `record` hook (stderr by default, through the output module): a skipped check is never silent.

## What the checker's answer must look like

Exit code 0 with verdict and outcome `pass`, or exit 3 with `warn` and a `HumanException` bound to the commit, the operations
and an unexpired time. The JSON must be one object (the last non-empty output line) with `schema` 1 and exactly these fields:
`schema, outcome, verdict, sandbox_only, reason_codes, target, commit, tree, scanner_version, counts, problems, findings`; any other or
missing field is refused. The checker's `target` must equal the requested canonical source (`host/owner/repo`). Each finding
needs a plain-token `id` and a `severity`; counts are recomputed from the findings and must equal the declared counts exactly;
a critical, high or unknown finding, a pass that counts a medium, a warn with none, any `reason_codes` or `problems` are
refused. The `sandbox_only` field must be false; a true or non-boolean value is refused as `scan-incomplete`. Build-unverified reasons, scan-incomplete and sandbox errors are refused as `unverified-build`. Exit 2 uses the same output-line parsing; malformed JSON is refused as `not-json`, and any reason containing `BUILD-UNVERIFIED` is refused as `unverified-build`. Early exits are refused. Duplicate JSON keys at any depth are refused (the repo's strict JSON loader).

## One validator

`check_attestation(envelope, config)` is the only place that says what a pass or a warn means (field types, https source on the
allowlist, a safe ref, a full-hash ref equal to the commit, commit and tree ids, counts with no critical, high or unknown and a
medium only under a warn, versions, finding ids (unique, present when the counts declare findings, never more than the
findings declared; one id may name many findings because the checker repeats an id per file), well-formed sorted unique operations inside the policy, the exception fields
agreeing with the verdict, a sane lifetime that does not outlive its exception). `run_check` builds an envelope from the
checker's answer and runs it through this function; `verify` (called by `acquire` for every envelope, including a signed one)
runs the same function and then the clock rules. The two cannot drift.

## Refusals (typed `PrecheckRefusal`, with a short `reason`)

Exit 1, 2 or any other code; a warn without a bound exception; timeout; oversize output on either stream; not a JSON object;
duplicate key; unknown schema or field set; verdict, outcome and exit code that disagree; target mismatch; bad commit, tree,
counts, findings or scanner version; a full-hash ref that is not the scanned commit; a URL that is not
`https://<allowlisted host>/<owner>/<repo>` (no credentials, port, query, fragment, IP literal); an operation not in the
policy. On an envelope: a changed digest, expiry (a warn also ends with its exception), a policy-version change, an operation
the envelope does not cover, an unknown shape. On acquisition: a git binary that is not configured, absolute, a regular
executable and not world-writable; a destination that exists; commit or tree that differ from the attestation.

## What authorizes a fetch

The `content_sha256` digest in an `Envelope` is an INTEGRITY check against accidents. It is not authentication: anyone who can
write the file can recompute it, so `acquire()` never trusts an envelope read from disk because of it. `acquire()` accepts
only (a) a `Verified` made by `run_check` in the same process, or (b) an `Envelope` whose `signature` an injected
`SignatureVerifier` accepts (`verify(payload, signature) -> bool`, payload = `Envelope.signing_payload()`; the interface only,
the signing backends come in #738). With no verifier a disk envelope is refused (`no-signature-verifier`). The digest and
expiry are still checked after the signature.

## Known limit: scanner identity

The approved build is git-bouncer 1.1.1 at commit a536cef, approved with conditions on 2026-12-02 (inspection record ai-hardening issue 23). Point the wrapper at exactly that build; any update requires a new inspection. The `scanner_pin` setting defaults to `1.1.1` and must equal the reported version, or the check refuses with `missing-scanner-version`. The envelope records the scanner version the checker reports about itself (`scanner_version`). It does not record or check a
digest of the executable behind `bouncer_command`, nor a container image id, so a different executable that prints the same
version would produce an apparently valid attestation. Pinning the build is deployment work (install the checker from a pinned
release and keep its folder write-protected); binding an immutable scanner identity into a signed envelope is tracked with the
signature work (#738). A test pins the current behavior.

## Settings (`PrecheckConfig.from_mapping`)

`enabled` (false), `bouncer_command` (`["bouncer"]`), `git_path` (absolute path of git; required to acquire, never looked up
on PATH), `scan_timeout_seconds`, `git_timeout_seconds`, `allowed_hosts` (`["github.com"]`), `allowed_operations`
(`["clone", "read"]`), `scanner_pin` (`1.1.1`), `policy_version`, `ttl_seconds` (at most 86400), `checker_env_passthrough` (names only, default none).
Nothing is tied to a machine. WARNING: each name in `checker_env_passthrough` widens the trust boundary. A container socket
variable such as `DOCKER_HOST` or `XDG_RUNTIME_DIR` gives the checker's sandbox a path to that daemon, so list only what the
container engine on that host needs. The lab config sets what podman needs. SHIT port: same module, same settings.

## Tests

`tests/test_precheck.py` uses a fake `bouncer` script with canned answers and a local bare repository built at runtime; the
fetch is pointed at it through the private module seams `_remote_url` and `_PROTOCOLS`, which are not parameters of the public
API (a test asserts the signature).
