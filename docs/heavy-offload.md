# Heavy-work offload: `safo-suite`

`safo-suite` runs one heavy command (a full test suite, a mutation loop, any long job) for a worktree on a configured
target instead of on the workstation. Today the target is the CI runner, reached with the `ra-remote` tool. The target is
an adapter, so a cluster pool can replace or join it later without changing how the command is called.

The [per-machine mode](#desktop-or-laptop-the-per-machine-mode) lets a laptop offload heavy suites
while a desktop runs them locally at nice 10, one at a time.

## Use

```
safo-suite [options] [WORKTREE] -- COMMAND [ARG...]
safo-suite ~/src/project/wt-12 -- python -m pytest -q
safo-suite --fetch out/report-xml --timeout 1800 -- ./run-gate
safo-suite --plan-only -- python -m pytest -q
safo-suite prune --dry-run --older-than-hours 1
```

Everything after the first `--` is the command, passed as separate arguments; no shell ever sees it, so `;`, `$(...)` and
quotes are plain text. In order it:

1. reads the config and applies the command-line limits (`--timeout`, `--cpus`, `--memory`, `--py`, `--profile`, `--backend`, `--wait`, `--no-deps`, `--no-editable`, `--require-tool`);
2. resolves the worktree (it must be a worktree root) and the commit (`--commit REF`, default `HEAD`);
3. makes, or reuses, a detached checkout of that exact commit under the allowed folder, named `suite-<16 hex of the
   commit>`, with `git worktree add --detach`. Your worktree is never changed. A checkout of that name that is a link, or
   is another repository or commit, is refused. When the run finishes (including on error, timeout, or interrupt),
   `safo-suite` automatically removes that exact clean, detached, verified managed `suite-*` checkout via `git worktree remove` and
   `git worktree prune` once no concurrent `safo-suite` run or active process is using it;
4. prints the plan (for `ra-remote`, its own `--plan`, which connects nowhere), then runs;
5. streams every line to the screen and to a log under `~/.local/share/safo-dev/runner-logs` (mode 600, folder mode 700),
   and ends with `safo-suite: target=NAME outcome=OUTCOME exit=CODE log=PATH`.

To reclaim older leaked `suite-*` checkouts under `checkout_root`, run `safo-suite prune [--dry-run] [--older-than-hours N]`
(default `1` hour). `prune` only removes clean, verified managed `suite-<16 hex>` detached linked worktrees inside
`checkout_root` (without `--force`) whose linked gitdir carries the `safo-suite-managed` provenance marker written when
`safo-suite` created the checkout. It skips non-`suite-*` worktrees, unmanaged or pre-marker checkouts, dirty or
untracked worktrees, symlinks, locked git worktrees, non-detached branch worktrees, and checkouts with an active lock or
running process, and reports the exact paths and reclaimed size. Unmarked pre-existing `suite-*` worktrees (including
any created before provenance markers were introduced) are never silently adopted or deleted on a guess: `prune` lists
them with their sizes and age so the operator can inspect and remove them explicitly with `git worktree remove`.

The exit code is the command's own. `2` is a refusal or bad usage; `75` means the target was unavailable or the local job
slot was taken, and nothing ran. Uncommitted files are not sent unless you pass `--with-uncommitted`; that flag needs the
worktree itself to sit under the allowed folder (after links are resolved), because `ra-remote` reads that worktree directly. With `--local` the worktree may be anywhere. The allowed folder must be a real directory (no link in its path below your home folder) that you own and others cannot write to, or the run is refused. An existing log folder is set to mode 0700. A tool check that answers for fewer tools than were asked is treated as unverified.
A runner-only failure is a lead to confirm in CI, not a verdict: the runner has about the same toolchain as CI, not the same.

## Config

`~/.config/safo/heavy.yaml`, or `--config FILE`, or the `SAFO_HEAVY_CONFIG` environment variable. The file must be a
regular file you own, not writable by others, in directories that are not writable by others. A copy of every setting with
placeholders is `examples/heavy.example.yaml`. No file means these defaults.

| key under `heavy_work` | default | meaning |
| --- | --- | --- |
| `enabled` | `true` | `false` turns offload off: commands run locally |
| `target` | `runner-ra-remote` | `runner-ra-remote` or `local`; any other name is a refusal that lists the known ones |
| `checkout_root` | `~/.local/share/safo-dev/agents` | where the detached checkouts go; `ra-remote` accepts only its own allowed folders |
| `limits`: `timeout_seconds` | `3600` | 5 to 7200 |
| `limits`: `cpus` | `8` | 1 to 16 |
| `limits`: `memory` | `32g` | 1g to 64g |
| `limits`: `python` | 3.13 | 3.11, 3.12 or 3.13 (ignored when `profile` is set) |
| `limits`: `profile` | empty | optional `run2` container profile: `py311`, `py312`, `py313`, `node` or `visual` |
| `limits`: `wait_seconds` | `0` | 0 to 3600; bounded wait when all reachable backends return busy (`75`) |
| `limits`: `no_deps` | `false` | skip the dependency install |
| `limits`: `no_editable` | `false` | skip editable package install on the runner (`--no-editable`; also set automatically when neither `[build-system]` in `pyproject.toml` nor `setup.py`/`setup.cfg` is present; omitted when `no_deps` is true) |
| `preflight` | `true` | check the target for the tools the tests call before a remote run |
| `preflight_required_tools` | `[]` | optional extra tool names required by preflight (in addition to `git`, `bash`, `sh`, `python3`; up to 32) |
| `pytest`: `compact`, `maxfail` | `true`, `500` | add compact pytest arguments to remote runs; the failure cap |
| `ra_remote`: `command` | `ra-remote` | the tool, by name or absolute path |
| `ra_remote`: `backend` | empty | optional backend name from `~/.config/ra-remote/backends/order` |
| `ra_remote`: `host`, `key`, `user` | empty | optional single-runner settings; leave empty to use `~/.config/ra-remote/backends/order` or `RA_RUNNER_*` |

The config holds a key path, never a key. A value still containing `REPLACE` is refused when the target is used.

## Desktop or laptop: the per-machine mode

Offload exists for a lightweight workstation. A desktop with local CPU and memory headroom does not need it, and should
not be told a runner is missing. The mode is set per machine, in files that stay out of the shared, synced dotfiles, so
the shared configuration stays identical across hosts.

| Machine | `heavy_work` in `~/.config/safo/heavy.yaml` | Result |
| --- | --- | --- |
| Laptop | `heavy_work: {enabled: true, target: runner-ra-remote}` | Remote by default, even with no file |
| Desktop | `heavy_work: {enabled: false}` or `heavy_work: {target: local}` | Local by default |

Every file needs a top-level `version: 1`. Here's the complete desktop configuration.

```yaml
version: 1
heavy_work:
  enabled: false
```

Check `safo hooks status` for the mode and its source. With this file and no override,
`safo-suite --probe` checks the local job slot.

An optional `SAFO_HEAVY_MODE` environment variable (`local` or `remote`, nothing else) is an owner-profile setting for
the read-only consumers below (the `SessionStart` probe, `safo hooks status`, `safo doctor` and `safo-runner-check`),
where `local` can only reduce alarms and advice. It overrides a valid file for those; a value other than `local` or
`remote` is a visible refusal, never a silent default.

**The environment variable cannot make `safo-suite` run locally.** The `PreToolUse` guard never sees what a stateful
shell exported in an earlier call, so `SAFO_HEAVY_MODE=local` against a remote-routed configuration makes `safo-suite`
refuse (exit 2) and say so; use `heavy_work.enabled: false` in the trusted `heavy.yaml` (the desktop mechanism) or
`--local` for one run. `SAFO_HEAVY_MODE=remote` may still force offload for a session on a machine whose file says local.

`safo-suite` finds the trusted default `.config/safo/heavy.yaml` under the home directory listed in
the passwd database for the process's real UID. A missing default means remote mode. If the default
routes work to the runner, exporting `HOME`, `SAFO_HEAVY_CONFIG`, or both to select a local configuration
causes exit 2 before any job starts or the runner is contacted, including for `--probe`.

For one local run, pass `--local` or select a local file explicitly with `--config FILE` so the guard
can see the choice. When `SAFO_HEAVY_CONFIG` selects a file, `safo-suite` validates both that file and
the trusted default even for remote runs or with `--local`. An invalid file causes exit 2.

The probe, doctor and runner-check validate the file named by `SAFO_HEAVY_CONFIG` but use the default file
to determine machine mode unless `SAFO_HEAVY_MODE` overrides it.

In local mode:

- `SessionStart` and `safo hooks probe` do not probe the runner and print an informational line (`Runner: not probed
  (local heavy-work mode is configured on this machine)`). They never print `Runner: NOT SEEN` or the four outage
  choices, even when `SAFO_RUNNER_STATUS` or `~/.config/ra-remote/backends/order` is present from shared dotfiles.
  `safo hooks status` shows `heavy-work mode: local [heavy.yaml]`.
- `safo-suite` runs on this machine (niced, one job at a time) and never calls `ra-remote`, as it already did for
  `enabled: false` or `target: local` in the trusted file (see above for why the environment variable alone is not
  enough).
- `safo-runner-check` stops advising `ra-remote` for local full suites (`keep local: this machine is configured for local
  heavy work`) and its `--hook` mode no longer warns or denies them.
- `safo doctor` prints `Heavy-work offload: local mode (heavy.yaml); runner not probed, no outage alarm.`

Fail closed, visibly:

- A `heavy.yaml` that is malformed, uses an unknown key, is a symlink (or sits under one below your home), is writable
  by group or others, is owned by someone else, is too large, or is not valid UTF-8 is **invalid**, never `local`. The
  runner is probed as before, `SessionStart` adds `Heavy-work config: INVALID (reason); local mode is NOT applied`,
  `safo doctor` prints `FAIL: heavy-work config` and exits non-zero, and `safo-suite` refuses. A valid
  `SAFO_HEAVY_MODE` does not mask a broken file.
- Only the process's own environment and your home folder are consulted; nothing a repository contains can switch the
  mode. A config folder (`~/.config` or `~/.config/safo`) that is a link, a dangling link or a plain file is invalid too,
  never "no file". Inside a restricted sandbox, `safo doctor` reports only a permission-denied lookup as unverified; a
  file it can see and rejects still fails.
- `safo-runner-check` never counts a `safo-suite` command that names `SAFO_HEAVY_MODE` or `SAFO_HEAVY_CONFIG` (inline,
  `env`, `export`, inside `bash -c`) as remote-routed, exactly like `--local`: the hook judges it with its own
  environment and cannot know what the prefixed command will do.
- The mode changes only where heavy work runs. `data_class` is untouched: private and sensitive repositories stay local
  whatever the machine mode, and the runner's own allow and deny lists still decide what may leave.

The portable edition (SHIT) port is planned, not done (see the port ledger): it will ship the same configurable
local-versus-remote heavy-work toggle with no host names, accounts or other maintainer-specific values built in.

## Non-package Python repositories (`--no-editable`)

When a remote run installs dependencies (`no_deps: false`), `safo-suite` inspects the checkout's top-level
`pyproject.toml`, `setup.py`, and `setup.cfg` safely (descriptor-relative `O_NOFOLLOW` open, non-blocking regular-file
check, 256 KiB size cap, strict UTF-8 and `tomllib` parse; symlinks, FIFOs, oversized files, and malformed TOML fail
closed with exit 2). Whenever neither a `[build-system]` table in `pyproject.toml` nor `setup.py`/`setup.cfg` is present
(including repositories with no `pyproject.toml` at all), `safo-suite` automatically skips editable install by forwarding
`--no-editable` to `ra-remote` and logs why. Pass `--no-editable` (or set `heavy_work.limits.no_editable: true`) to skip
editable install explicitly on any repository that should run tests directly against source paths. When `--no-deps` (or
`limits.no_deps: true`) is active, `--no-editable` is cleared and omitted because `--no-deps` already skips both
dependency and editable installs. Under `--with-uncommitted`, `safo-suite` records bounded SHA-256 digests of
`pyproject.toml`, `setup.py`, and `setup.cfg` during inspection and re-verifies right before remote transfer, failing
closed (exit 2) if packaging metadata changed mid-flight. If an older installed `ra-remote` rejects `--no-editable` as an unknown option
during `--plan`, `safo-suite` fails closed with an actionable upgrade notice rather than silently dropping the flag.

## Before a long run: the tool check

A suite that needs a tool the target lacks does not fail once; it errors in every test that uses it (the first full runner
run had no `ssh-keygen` and about 21,700 tests errored at setup, in a log of 4.3 million lines). So a remote run first sends a
tiny command through the same path (no dependency install, no network, 120 seconds, one CPU) that asks which tools the
tests call are missing, and stops with exit 3 and a plain message if a required one is. `safo-suite --check [WORKTREE]`
does only that and needs no command. Skip it with `--no-preflight` or `preflight: false`.

- Core required: `git`, `bash`, `sh`, `python3`. Optional (reported, never blocking unless declared required):
  `ssh-keygen`, `gh`, `node`, `curl`, `jq`, `rsync`, `unshare`, `nft`, `systemd-analyze`, `docker`. Since SAFO #720,
  tests that invoke `ssh-keygen` skip cleanly when the binary is absent, so `py313` runner containers without
  `openssh-client` stay green on preflight by default while still reporting `ssh-keygen` under optional missing tools.
- Extra required tools can be declared per repository in `pyproject.toml` under `[tool.safo.suite]` as
  `required_tools = ["ssh-keygen"]`, in `heavy.yaml` under `heavy_work.preflight_required_tools`, or on the command line
  with repeatable `--require-tool TOOL` (up to 32 extra tools, plain tool names only). When a required tool is missing on
  the target, `safo-suite` stops with exit 3 (`preflight=missing-tools`); adding the package to the runner image is an
  owner-side runner change.
- If the target does not answer the check (the probe exits non-zero or prints incomplete/unusable output) the tools
  could not be verified; `safo-suite` stops with exit 3 (`preflight=unverified`) and runs nothing. Pass `--no-preflight`
  to bypass when you explicitly want to proceed without tool verification.

## Compact output and the summary

For a remote pytest command (`pytest ...` or `python -m pytest ...`) the helper adds, right after the pytest word and
only where you gave no choice of your own: `-q`, `--tb=line`, `-rfE` and `--maxfail=N` (default 500, set with
`pytest: maxfail`). The cap stops a run that is failing everywhere early, and the result line is always printed. Switch it
off with `--no-compact` or `pytest: compact: false`. It is never added to the local fallback or to a command that is not
pytest.

While the output streams, the helper reads it line by line (the log is never re-read) and, when the run ends, prints the
result line, `failed=N errored=N`, whether pytest stopped at the cap, and the top five causes grouped by message with their
counts (paths and numbers in a message are normalized so the same cause groups together). A 4-million-line log never has
to be read. If no result line was seen, the counts come from the listed `FAILED` and `ERROR` lines and the summary says
the run may have been cut off.

## The extension point

The target is an `Adapter` in the `heavy` module of safo: `plan_argv(job)` (a command that prints the plan and connects nowhere, or none),
`run_argv(job)`, `environment(job)`, `wall_seconds(job)` and `unavailable(code, planning=...)`, which maps an exit code to
`unreachable`, `busy` or `refused`. Each returns argument lists, never shell strings. To add a pool target, subclass
`Adapter`, register a factory under its name in `ADAPTERS`, and read its own settings in `parse_config`. The checkout, plan,
log, exit-code and fallback behavior come with it.

## Probing availability

`safo-suite --probe [--backend NAME]` runs `ra-remote --probe` read-only without creating a detached checkout or staging any files, and exits `0` (ready), `2` (refused, unsupported `--probe`, or oversized output), `75` (busy), `124` (timed out), `255` (unreachable), or propagates any other non-zero exit code returned by `ra-remote`.

Before staging or transferring a large archive during a remote run (including `safo-suite --check`), `safo-suite` runs a bounded read-only `ra-remote --probe` reachability check. If `ra-remote` reports all backends unreachable (or times out), `safo-suite` fast-fails with `transport=unreachable outcome=unreachable` (exit `75`) without packing or uploading the checkout. If an older installed `ra-remote` binary does not support `--probe`, `safo-suite` logs a notice and falls back cleanly to the direct path.

`safo-suite --check [WORKTREE]` reports transport reachability (`transport=reachable` vs `transport=unreachable`) separately from runner-image tool preflight (`preflight=ok`, `preflight=missing-tools`, `preflight=unverified`, or `preflight=not-run`) on stdout and in the structured run log. Exit `3` with `transport=reachable preflight=missing-tools` proves the network/SSH path works and only a container-image tool (such as `ssh-keygen`) is missing.

`safo-suite --local --probe` checks the local job slot without starting a job. It reports `ready` (exit 0)
or `busy` (exit 75). Combining `--local` with an explicit `--backend` exits 2.

## When the target is unavailable

When the local fallback (`--local`) runs on a Linux workstation with a trusted `ai-run` binary and a systemd user session bus, `LocalAdapter` launches the command through `ai-run` (inside its systemd user slice at nice 10) and falls back to `nice -n 10` elsewhere.

If `ra-remote` cannot reach the runner (exit 255), the runner is busy or low on disk (75), or it refuses the request in the
plan step (a privacy gate, a missing setting), `safo-suite` stops, says which, and prints that the runner or target is
unavailable: tell the owner in the same turn. On `unreachable`, `safo-suite` also runs a bounded read-only tunnel status check (never claiming a false outage when a restricted sandbox makes the client report `not-running`) and prints sanitized recovery guidance. Nothing runs locally by itself. Exactly one fallback exists: run the same
command again with `--local`. A local job runs in the same checkout, niced at 10, and only one heavy local job runs at a
time (a lock file in the log folder; a second one stops with exit 75 instead of waiting).

## Outage troubleshooting (after power, network, or reboot events)

When either Local AI or the private-network runner becomes unreachable after a power outage, router bounce, or host reboot, check in this order:

1. **Check the zero-trust remote-access client on the host first.** Run the tunnel client's status check directly on the workstation (never trust a `not-running` answer from inside a restricted sandbox, which cannot reach the host daemon socket). If the client is offline or awaiting authentication, sign in or reconnect on the host. If the client reports `online` while connections time out, restart the host tunnel service and re-check.
2. **Do not infer connector health from a different service.** Reaching Local AI does not prove tunnel connectivity to the runner's connector or resource, and reaching the runner does not prove connectivity to Local AI. Verify the specific connector and resource routing for each unreachable target.
3. **Verify the runner host and SSH daemon.** Confirm the runner machine finished booting, holds its expected DHCP lease / DNS entry, and accepts SSH on its configured alias. Run `safo-suite --probe` (read-only) or `safo-suite --check WORKTREE` to verify `transport=reachable`.
4. **Separate transport reachability from image preflight gaps.** If `safo-suite --check` prints `transport=reachable preflight=missing-tools` (exit 3), the tunnel and SSH transport are healthy and only the runner container image needs the missing package (for example, the OpenSSH client package for `ssh-keygen`). Suites that do not need the missing tool can pass `--no-preflight` while the image is rebuilt.

## Limits

- Offload eligible public suites in remote mode. `safo-suite` does not read repository `data_class` (it defaults to remote whenever `heavy.yaml` enables offload or is absent), so operators and workers must explicitly pass `--local` (or configure local mode) for private or sensitive checkouts even when the runner is reachable. Check [repository policy](configuration.md) before choosing a target.
- From a sandboxed agent session, `safo-suite` and `ra-remote` must run unsandboxed on the host (`BypassSandbox: true`) because sandbox UID mapping (`65534` / `nobody`) fails `ra-remote` `TRUSTED_PATH` ownership validation and blocks SSH; keep preparation, build, and lint steps sandboxed. See [sandboxed agent execution](runner-first.md#sandboxed-agent-execution).
- It does not install anything and writes only into the checkout folder and the log folder. It never reads or edits the
  `ra-remote` deny file or allow list, the ssh config or any key. A private repository must already be on the owner's
  allow list for `ra-remote` to accept it.
- A job that exceeds its time limit stops with exit 124. Logs stop growing at 256 MiB; the command keeps running.
- The local fallback bounds CPU priority, not memory. Limits for the runner are enforced by `ra-remote`.
- Output from the command is shown through the same escaping as the rest of safo, so it cannot forge a workflow command.
