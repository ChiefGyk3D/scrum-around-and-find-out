# Pre-clone check (git-bouncer wrapper)

Issue #736, epic #654. Module: `src/safo/precheck.py`. The scanner wrapper is a library. Signing is tracked in #738.

## PreToolUse clone gate

`safo-clone-guard` reads one event on stdin. It waits up to two seconds for EOF and accepts at most 64 KiB.
It checks `tool_input.command` for Bash. Other tools pass through. An allow is silent. A denial writes
PreToolUse JSON with `permissionDecision` set to `deny` and exits 0 so the hook consumer reads the decision.
Malformed events, read failures, and ambiguous clone sources get a denial. Registration in the package leaves
live hook settings unchanged.

For a dry check, `--check-command` uses the same policy, skips stdin and exits 1 on denial or 0 on allow.
Neither mode executes the command. `--help` skips stdin too.

```sh
safo-clone-guard --check-command 'gh repo clone ChiefGyk3D/example'
safo-clone-guard --check-command 'git status && git clone https://github.com/other/example'
```

The guard checks `git clone`, `gh repo clone`, and both `add` and `set-url` for Git remotes and submodules.
It also checks explicit sources for `git fetch`, `git pull`, `git ls-remote` and `git archive --remote`.
Plain remote names such as `origin` pass without reading repository configuration. The guard checks each command in chains,
transparent wrappers such as `env` and `timeout`, and literal `bash -c` or `sh -c` scripts. Use
`https://github.com/OWNER/REPO`, GitHub SSH addresses in SCP or URL form, or `OWNER/REPO` for `gh` only.
The gate normalizes these forms through `precheck.canonical_source`. Variables, other remotes
and local sources are refused. For isolated tests, `--allow-local` also permits explicit Git paths beginning
with `/`, `./` or `../` and local file URLs with three slashes after the colon. Leave this flag off in hook settings.

The default owner is `ChiefGyk3D`. An optional `~/.config/safo/clone-guard.json` replaces the list.
For example, `{"trusted_owners":["example-org"]}` trusts only that owner, ignoring case. An empty list trusts
no owners. Names use 1 to 39 ASCII letters, digits and single internal hyphens. Use a regular file owned
by the current user, at most 64 KiB, with no group or world write access. Symlinks, unreadable files,
invalid JSON and unexpected fields block clones. Configuration is read only when the guard finds a source to check.

`safo-clone-guard` is an offline PreToolUse hook that checks literal commands and makes zero network
requests per command. `trusted_owners` authorizes repositories by owner name regardless of public or
private visibility. Only list an owner if you trust their public repositories and forks too.

A trusted root does not establish trust in its submodules. The hook denies recursive clones, including
`--recursive`, `--recurse-submodules`, `--also-filter-submodules` and clone configuration overrides.
It also denies `git submodule update` with `--init` or `--remote`. Acquire the root without recursion and
precheck each additional source separately. The hook cannot redeem a scan receipt.

For an untrusted source, use `bouncer scan` and the verified acquisition flow below (Python import
`from safo import precheck`). The scanner commands
`bouncer scan`, `bouncer clone` and `safo-precheck` can run independently. They grant no exception to later
commands. The gate reuses the rmguard shell tokenizer and checks literal commands only. It cannot determine
what aliases, external scripts, runtime-generated commands, Git URL rewrites or SSH settings will actually
execute. It provides no attestation and never starts a scan itself.

## Flow

1. `run_check(config, url, ref, operations)` runs `bouncer scan <canonical url> --ref <ref> --json` as an argument list (no
   shell), under one deadline (the process group is killed on timeout), with no stdin, stdout and stderr each capped at 1 MiB
   (read incrementally; passing the cap kills the group), and an environment of only `PATH`, an empty temporary `HOME`
   (removed afterwards) and `LC_ALL`, plus configured passthrough variables and the optional Snyk token.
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
the envelope does not cover, an unknown shape. On acquisition: a missing or untrusted Git executable; a destination that exists; commit or tree that differ from the attestation.

## What authorizes a fetch

The `content_sha256` digest in an `Envelope` is an INTEGRITY check against accidents. It is not authentication: anyone who can
write the file can recompute it, so `acquire()` never trusts an envelope read from disk because of it. `acquire()` accepts
only (a) a `Verified` made by `run_check` in the same process, or (b) an `Envelope` whose `signature` an injected
`SignatureVerifier` accepts (`verify(payload, signature) -> bool`, payload = `Envelope.signing_payload()`; the interface only,
the signing backends come in #738). With no verifier a disk envelope is refused (`no-signature-verifier`). The digest and
expiry are still checked after the signature.

## Executable trust

The default `bouncer` means `~/.local/bin/bouncer`. For another installation, set the first element of
`bouncer_command` to an absolute path. Git requires an absolute `git_path`. Both must be regular executables.
The file and every parent through `/` must belong to root or the effective user and prohibit group and world
writes. Symlinks and paths under `/tmp` are refused. The scanner receives a fixed
`/usr/local/bin:/usr/bin:/bin` search path even if passthrough includes `PATH`.

## Optional Snyk checks

`snyk` defaults to false. Setting `snyk: true` adds `--snyk` and forwards `SNYK_TOKEN` when present to the
host scanner. With Snyk off, even explicit passthrough cannot forward the token. Git-bouncer 1.1.2 runs
Snyk on the host against copied manifests and never forwards host environment variables into its Podman
container. Acquisition uses a separate environment without the token.

## Known limit: scanner identity

The approved build is git-bouncer 1.1.2 at commit 772cb6f, approved with conditions on 2026-12-18 (inspection record ai-hardening issue 23). Point the wrapper at exactly that build. Any update requires a new inspection.
The reported version must match `scanner_pin` (default `1.1.2`) or the check refuses with `missing-scanner-version`.

Set `scanner_sha256` to the approved executable's SHA-256 digest (64 lowercase hexadecimal characters).
When configured, precheck hashes the scanner through its open file descriptor immediately before `Popen`.
Precheck reports `scanner-not-startable` if the binary exceeds 256 MiB, hashing takes more than 10 seconds,
the file changes during hashing, or the digest differs. It checks elapsed time between reads, so a blocked
read can delay refusal. The default empty string skips this check, so a different executable can report
the same version. If the command starts a wrapper, the digest covers only that wrapper.

Because `Popen` reopens the path, verification alone cannot prevent replacement before launch.
To close that window, install the root-owned scanner in a root-owned directory and ensure the unprivileged
agent cannot modify the executable, its directory, or any ancestor directory.

The envelope records `scanner_version` only for scanner identity. Binding an executable digest or container
image ID into a signed envelope is tracked with the signature work (#738).

## Settings (`PrecheckConfig.from_mapping`)

`enabled` (false), `bouncer_command` (`["bouncer"]`), `git_path` (absolute path of git; required to acquire, never looked up
on PATH), `scan_timeout_seconds`, `git_timeout_seconds`, `allowed_hosts` (`["github.com"]`), `allowed_operations`
(`["clone", "read"]`), `scanner_pin` (`1.1.2`), `scanner_sha256` (empty), `runtime` (`podman`, passes `--runtime podman`; set `auto` to let the scanner pick), `policy_version`, `ttl_seconds` (at most 86400), `checker_env_passthrough` (names only, default none).
Nothing is tied to a machine. WARNING: each name in `checker_env_passthrough` widens the trust boundary. A container socket
variable such as `DOCKER_HOST` or `XDG_RUNTIME_DIR` gives the checker's sandbox a path to that daemon, so list only what the
container engine on that host needs. The lab config sets what podman needs. SHIT port: same module, same settings.

## Tests

`tests/test_precheck.py` uses a fake `bouncer` script with canned answers and a local bare repository built at runtime; the
fetch is pointed at it through the private module seams `_remote_url` and `_PROTOCOLS`, which are not parameters of the public
API (a test asserts the signature).
