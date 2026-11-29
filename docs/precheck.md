# Pre-clone check (git-bouncer wrapper)

Issue #736, epic #654. Module: `src/safo/precheck.py`. Status: first tranche (library only; no command line yet).

## Flow

1. `scan(config, url, ref, operations)` runs `bouncer scan <canonical url> --ref <ref> --json` as an argument list (no shell),
   with a bounded time (process group killed on timeout), no stdin, output capped at 1 MiB and an environment of only `PATH`,
   `HOME` and the names in `env_passthrough`.
2. It builds an `Envelope` (schema 1): canonical source, requested ref, commit, tree, verdict, counts, scanner version,
   policy version, allowed operations, created and expiry time (UTC), finding IDS only (never finding text: it is taken from
   the scanned repository and is hostile), and `content_sha256`.
3. `acquire(envelope, config, dest, operations)` makes a fresh `dest` (0700), fetches only the attested commit (by id, so a
   moved branch cannot change it) with hooks, filters, LFS, submodules and every protocol but https off, checks commit and
   tree before any file is checked out and again after, removes the remote, and deletes `dest` on any failure.
4. `run_precheck(...)` is the entry point. With `enabled: false` (the default) it returns `skipped-by-config` and calls the
   `record` hook (stderr by default): a skipped check is never silent.

## Refusals (typed `PrecheckRefusal`, with a short `reason`)

Exit 1 (`scan-failed`), 2 (`scan-incomplete`), any other code, or a warn (exit 3) without a `HumanException` bound to the
commit, the operations and an unexpired time; timeout; output that is not a JSON object (only the last output line counts);
missing or malformed commit or tree; an unknown `schema`; a verdict that disagrees with the exit code; bad or unknown severity
counts; non-empty `problems`; a finding id that is not a plain token; a missing scanner version; a full-hash ref that is not
the scanned commit; a URL that is not `https://<allowlisted host>/<owner>/<repo>` (no credentials, port, query, fragment, IP
literal); an operation not in the policy. On an envelope: a changed digest, expiry, a policy-version change, an operation the
envelope does not cover, a signature value (see below), an unknown shape.

## Not a signature

`content_sha256` detects accidental or careless edits only. Anyone who can write the file can recompute it. The `signature`
field is a reserved hook and must be `null`; an envelope that carries one is refused. A real detached signature is a follow-up
(TODO tracked under #736).

## Known limit

bouncer 1.1.0 prints the commit but not the tree or a schema field in `--json`; the tree is required, so a stock 1.1.0
result is refused with `missing-tree` until upstream adds it (the scanner's own report already has it).

## Settings (`PrecheckConfig.from_mapping`)

`enabled` (false), `bouncer_command` (`["bouncer"]`), `scan_timeout_seconds`, `git_timeout_seconds`, `allowed_hosts`
(`["github.com"]`), `allowed_operations` (`["clone", "read"]`), `policy_version`, `ttl_seconds` (at most 86400),
`env_passthrough`. Nothing is tied to a machine. SHIT port: same module, same settings (configurable port).

## Review round 1 (security review of c4da452)

- Scanner output is read incrementally: at most 1 MiB of stdout is ever held, stderr is counted and discarded, and one
  deadline covers the run. Passing either cap, or the deadline, kills the whole process group and refuses (`output-too-large`
  or `timeout`).
- A warn envelope expires at the earlier of the ttl and its human exception; the exception expiry is stored in the digested
  body (`exception_expires_at`), and `verify()` refuses after it, or if the envelope outlives it.
