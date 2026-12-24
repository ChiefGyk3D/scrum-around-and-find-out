# Heavy-work offload: `safo-suite`

`safo-suite` runs one heavy command (a full test suite, a mutation loop, any long job) for a worktree on a configured
target instead of on the workstation. Today the target is the CI runner, reached with the `ra-remote` tool. The target is
an adapter, so a cluster pool can replace or join it later without changing how the command is called.

It is optional. With `enabled: false` in the config, `safo-suite` runs the command on this machine (niced, one at a
time) and never calls `ra-remote`; an operator without a runner loses nothing.

## Use

```
safo-suite [options] [WORKTREE] -- COMMAND [ARG...]
safo-suite ~/src/project/wt-12 -- python -m pytest -q
safo-suite --local-podman ~/src/private-repo -- pytest -q
safo-suite --gyst all --plan-only ~/src/project/wt-12
safo-suite --fetch out/report-xml --timeout 1800 -- ./run-gate
safo-suite --plan-only -- python -m pytest -q
```

Everything after the first `--` is the command, passed as separate arguments; no shell ever sees it, so `;`, `$(...)` and
quotes are plain text. In order it:

1. reads the config and applies the command-line limits (`--timeout`, `--cpus`, `--memory`, `--py`, `--profile`, `--backend`, `--wait`, `--no-deps`);
2. resolves the worktree (it must be a worktree root) and the commit (`--commit REF`, default `HEAD`);
3. makes, or reuses, a detached checkout of that exact commit under the allowed folder, named `suite-<16 hex of the
   commit>`, with `git worktree add --detach`. Your worktree is never changed. A checkout of that name that is a link, or
   is another repository or commit, is refused. Remove one you no longer need with `git worktree remove` on its exact path;
4. prints the plan (for `ra-remote`, its own `--plan`, which connects nowhere), then runs;
5. streams every line to the screen and to a log under `~/.local/share/safo-dev/runner-logs` (mode 600, folder mode 700),
   and ends with `safo-suite: target=NAME outcome=OUTCOME exit=CODE log=PATH`.

The exit code is the command's own. `2` is a refusal or bad usage; `75` means the target was unavailable or the local job
slot was taken, and nothing ran. Uncommitted files are not sent unless you pass `--with-uncommitted`; that flag needs the
worktree itself to sit under the allowed folder (after links are resolved), because `ra-remote` reads that worktree directly. With `--local` the worktree may be anywhere. With `local-podman`, `--with-uncommitted` is always refused (exit 2) so the live worktree is never bind-mounted writable into a container. The allowed folder must be a real directory (no link in its path below your home folder) that you own and others cannot write to, or the run is refused. An existing log folder is set to mode 0700. A tool check that answers for fewer tools than were asked is treated as unverified.
A runner-only failure is a lead to confirm in CI, not a verdict: the runner has about the same toolchain as CI, not the same.

## Config

`~/.config/safo/heavy.yaml`, or `--config FILE`, or the `SAFO_HEAVY_CONFIG` environment variable. The file must be a
regular file you own, not writable by others, in directories that are not writable by others. A copy of every setting with
placeholders is `examples/heavy.example.yaml`. No file means these defaults.

| key under `heavy_work` | default | meaning |
| --- | --- | --- |
| `enabled` | `true` | `false` turns offload off: commands run locally |
| `target` | `runner-ra-remote` | `runner-ra-remote`, `local`, or `local-podman`; any other name is a refusal that lists the known ones |
| `podman_image` | empty | digest-pinned (`@sha256:<64-lowercase-hex>`) container image ref required by `local-podman`; mutable tags are always refused |
| `podman`: `pids_limit`, `tmpfs_mb` | `256`, `256` | `local-podman` PID limit (16..4096) and `/tmp` tmpfs size in MiB (16..4096); digest pinning is always enforced with no opt-out |
| `checkout_root` | `~/.local/share/safo-dev/agents` | where the detached checkouts go; `ra-remote` accepts only its own allowed folders |
| `limits`: `timeout_seconds` | `3600` | 5 to 7200 |
| `limits`: `cpus` | `8` | 1 to 16 |
| `limits`: `memory` | `32g` | 1g to 64g |
| `limits`: `python` | 3.13 | 3.11, 3.12 or 3.13 (ignored when `profile` is set) |
| `limits`: `profile` | empty | optional `run2` container profile: `py311`, `py312`, `py313`, `node` or `visual` |
| `limits`: `wait_seconds` | `0` | 0 to 3600; bounded wait when all reachable backends return busy (`75`) |
| `limits`: `no_deps` | `false` | skip the dependency install |
| `preflight` | `true` | check the target for the tools the tests call before a remote run |
| `pytest`: `compact`, `maxfail` | `true`, `500` | add compact pytest arguments to remote runs; the failure cap |
| `ra_remote`: `command` | `ra-remote` | the tool, by name or absolute path |
| `ra_remote`: `backend` | empty | optional backend name from `~/.config/ra-remote/backends/order` |
| `ra_remote`: `host`, `key`, `user` | empty | optional single-runner settings; leave empty to use `~/.config/ra-remote/backends/order` or `RA_RUNNER_*` |

The config holds a key path, never a key. A value still containing `REPLACE` is refused when the target is used.

## Before a long run: the tool check

A suite that needs a tool the target lacks does not fail once; it errors in every test that uses it (the first full runner
run had no `ssh-keygen` and about 21,700 tests errored at setup, in a log of 4.3 million lines). So a remote run first sends a
tiny command through the same path (no dependency install, no network, 120 seconds, one CPU) that asks which tools the
tests call are missing, and stops with exit 3 and a plain message if a required one is. `safo-suite --check [WORKTREE]`
does only that and needs no command. Skip it with `--no-preflight` or `preflight: false`.

- Required: `git`, `ssh-keygen`, `bash`, `sh`, `python3`. Optional (reported, never blocking): `gh`, `node`, `curl`, `jq`,
  `rsync`, `unshare`, `nft`, `systemd-analyze`, `docker`. The list comes from grepping the tests and the source for
  subprocess calls and `which` lookups; whether each test skips when a tool is absent was not checked one by one.
- The runner image needs the OpenSSH client package (it provides `ssh-keygen`). That is an owner-side change to the runner,
  not something this command does or can do.
- If the target does not answer the check (the probe exits non-zero or prints nothing usable) the tools could not be verified;
  a warning is printed and the run goes on. `--check` then exits 3.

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

## Offline GYST parity (`--gyst`)

`safo-suite --gyst {python,bash,security,all} [--plan-only] [WORKTREE]` builds the offline GYST check list (`ruff check .`,
`ruff format --check .`, `mypy`, `pytest`, `shellcheck`, `shfmt -d .`, `actionlint`, `zizmor --offline .github/workflows`,
`gitleaks detect --no-git --source .`) and routes automatically by `safo.runner_check.repo_class`:

- Verified `public` repositories go to `runner-ra-remote` with default `--profile py313` (unless `--profile` or `--py` is given).
- `private` or `unknown` repositories route strictly to `local-podman` (`--network=none`) via `safo.podman.run_isolated`
  and refuse any other explicit target (`--local`, `--target local`, `--target runner-ra-remote`, etc.).

## Probing availability

`safo-suite --probe [--backend NAME]` runs `ra-remote --probe` read-only without creating a detached checkout or staging any files, and exits `0` (ready), `75` (busy), or `255` (unreachable).

`safo-suite --local --probe` checks the local job slot without starting a job. It reports `ready` (exit 0)
or `busy` (exit 75). Combining `--local` with an explicit `--backend` exits 2.

`safo-suite --local-podman --probe` runs `safo.podman.preflight()` and checks the local job slot without staging a
checkout or launching a container. It reports `ready` (exit 0), `busy` (exit 75), or `unavailable` (exit 75 when
rootless Podman preflight fails).

## When the target is unavailable

When the local fallback (`--local`) runs on a Linux workstation with a trusted `ai-run` binary and a systemd user session bus, `LocalAdapter` launches the command through `ai-run` (inside its systemd user slice at nice 10) and falls back to `nice -n 10` elsewhere.

If `ra-remote` cannot reach the runner (exit 255), the runner is busy or low on disk (75), or it refuses the request in the
plan step (a privacy gate, a missing setting), `safo-suite` stops, says which, and prints that the runner or target is
unavailable: tell the owner in the same turn. Nothing runs locally by itself. Exactly one fallback exists: run the same
command again with `--local`. A local job runs in the same checkout, niced at 10, and only one heavy local job runs at a
time (a lock file in the log folder; a second one stops with exit 75 instead of waiting).

## Limits

- It does not install anything and writes only into the checkout folder and the log folder. It never reads or edits the
  `ra-remote` deny file or allow list, the ssh config or any key. A private repository must already be on the owner's
  allow list for `ra-remote` to accept it.
- A job that exceeds its time limit stops with exit 124. Logs stop growing at 256 MiB; the command keeps running.
- The local fallback bounds CPU priority, not memory. Limits for the runner are enforced by `ra-remote`.
- Output from the command is shown through the same escaping as the rest of safo, so it cannot forge a workflow command.
