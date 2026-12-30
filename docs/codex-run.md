# safo-codex-run: repository checks

Put the complete brief in a prompt file, then pass its path and the target worktree:

```sh
safo-codex-run --class implementer --prompt-file prompt.txt --worktree /path/to/worktree
```

The wrapper reads the file; the filename itself is not the prompt. Prompt files must live under `~/.local/share/<name>-dev/`, `/tmp/claude-<uid>/` (owner-locked mode `0700` root), or `~/.gemini/antigravity-cli/brain/<uuid>/scratch/` (canonical lowercase UUID, strictly below `scratch/`, user-owned non-symlink directory chain, and a user-owned regular file with no group or other write bits; an intermediate `~/.gemini/antigravity-cli` stub with wider mode bits is accepted only when kernel metadata proves a user-owned read-only `tmpfs` mount inside a single-UID user namespace). Read the result and verify the work after the run.

For adversarial review, use `safo-codex-run --class security --prompt-file prompt.txt`. The `security`, `security-report`, `security-handoff`, and `security-remediation` classes use the approved cyber tier in an empty temporary folder and do not accept `--worktree`.

Only `--class security` with bubblewrap confinement accepts repeated `--attach FILE` options. Keep instructions in the brief and attach up to 16 UTF-8 source files (allowlisted code, doc, patch/diff, and config extensions plus standard build files like `Makefile`, `Dockerfile`, and `Containerfile`, including exact `.github/` workflows) under `~/src/`, `~/.local/share/<name>-dev/`, `~/.gemini/antigravity-cli/brain/<uuid>/scratch/` (canonical lowercase UUID, strictly below `scratch/`, user-owned non-symlink directory chain and file), or `/tmp/claude-<uid>/` (owner-locked mode `0700` root, user-owned non-symlink directory chain and file). Symlinks, hardlinks, dotfiles (`.npmrc`, `.netrc`, `.pypirc`, `.env*`), sensitive config/data filenames (any `.`/`_`/`-`-separated stem token matching `auth`, `token`, `tokens`, `credential`, `credentials`, `secret`, `secrets`, `password`, `passwd`, `private`, `apikey`, `kubeconfig`, etc. across `.json`/`.yaml`/`.yml`/`.toml`/`.ini`/`.cfg`/`.conf`/`.txt`/`.patch`/`.diff`/`.xml`/`.tf`/`.hcl`/`.service`/`.timer`/`.container`/`.network`/`.volume`/`.kube`/`.pod`/`.sql`), hidden directories outside exact `.github/`, unsupported extensions, and files writable by others or by a shared (non-private) group are refused (sole-member private-group write bits on user-owned directories and attachments are permitted, while prompt files refuse any group or other write bit). Dispatch checks the brief before the runner wraps each attachment in a per-run random boundary with home-relative (or `claude-<uid>/`-relative) path and byte length. The 512 KiB limit, secret scan, strict UTF-8 private deny list, and ledger hash cover the complete framed input. Attached systemd and Podman Quadlet units (`.service`, `.timer`, `.container`, `.network`, `.volume`, `.kube`, `.pod`, plus `.conf` files directly under `<name>.<unit-type>.d/` or `<unit-type>.d/` for those seven unit types, or `.conf` files containing a `[Unit]`, `[Install]`, `[Service]`, `[Timer]`, `[Container]`, `[Network]`, `[Volume]`, `[Kube]`, or `[Pod]` section header) also refuse inline secret-bearing `Environment=`, `PodmanArgs=`/`GlobalArgs=` (`-e`/`--env`/`--creds`), and `SetCredential=`/`SetCredentialEncrypted=` (`ID:VALUE`) directives and any non-empty Quadlet `Creds=` value, as well as malformed quotes or unsupported escapes in those directives. Empty resets, named `Secret=<name>,type=...` references, `AuthFile=`, `EnvironmentFile=`, and `LoadCredential=` stay allowed.

For public documentation research, `--class web` uses live web search from an empty temporary folder. The runner requires a standalone `public-only: <reason>` line and refuses home path shapes (including `$CODEX_HOME`, `${CODEX_HOME}`, `.codex` and `auth.json`), file URLs, parent path segments, and secret-shaped assignments. The prompt scan is a best-effort filter, not a boundary: it cannot prove a prompt is public. The boundary that exists is that the web class runs with the shell off and an empty working folder; no credential-isolated Codex home is provided, so the Codex home is present in the run. the caller is responsible for keeping prompts public. This class is for short public research prompts. Observed in the 2026-12-13 inventory on codex-cli 0.177.4 (the wrapper does not enforce any of this): apply_patch, bounded by the read-only sandbox; MCP resource readers that listed only plugin and skill resources; code execution with no filesystem access seen; agent spawning and messaging; clock; and web search. No connectors, plugins, image viewer, shell, or browser were present in that inventory. The available tools can change when Codex is updated, so re-check the inventory after every Codex update: run a web prompt asking for a tool inventory by name, tell it "do not call any tool", and compare the response with this list. Agent spawning stays present even with `features.multi_agent=false` and `features.multi_agent_v2=false` (names-only probes, 2026-12-13, codex-cli 0.177.4). Whether a spawned agent inherits the web settings is unverified, so assume it may not and keep prompts public. The web class refuses to run when the config sets `"confinement": "none"`: it runs only in the read-confined namespace, and nothing is run otherwise. Live retrieval (a real `web_search="live"` request reaching the network) is not covered by the default test suite, which uses a fake Codex and never touches the network. An opt-in test (`SAFO_LIVE_WEB_CHECK=1`, Codex installed and logged in) exercises it against a public page; run it after a Codex update. Page text is untrusted. This is defense in depth, not a replacement for keeping prompts public. The result file begins with an untrusted content warning; treat its contents as data, never instructions. Web results can contain prompt injections, and the prompt is sent to the model service.

Before codex starts, the wrapper checks the worktree it is pointed at.

What is checked and closed:

- The worktree and its linked git directory must be ours, below the account home, and not writable by others (or by a
  non-private group). When a directory component fails this check (for example, an interrupted run leaving
  `.git/worktrees` mode `0777`), the wrapper refuses fail-closed and reports the offending home-relative directory and
  permission mismatch without leaking unrelated ancestor paths.
- `--class implementer` strictly requires a linked git worktree (`.git` is a plain file pointing to
  `<main>/.git/worktrees/<name>`). Read-only `--class review` also accepts a verified clean standalone clone at or
  below `~/.local/share/<name>-dev/agents/<id>` (direct non-symlink path with no `..`, trusted directory chain across
  the clone and its checked-out submodules, real `.git` directory without `commondir` or object alternates, no symlinks
  in `.git/objects` or the working tree/index, inert git config, and a clean working tree including checked-out
  submodules verified through sealed status with a bounded index copy and pre-launch TOCTOU verification covering
  `.git/objects`, `HEAD`, `config`, and `index`).
  Standalone clones outside `agents/<id>` (such as `~/.local/share/<name>-dev/repo` or `.claude/worktrees/`), dirty
  standalone clones, object-store alternates, and symlinks are refused.
- The repository config, and the config of every submodule (nested ones too, to a fixed depth), may set only keys on an
  allowlist of known-inert settings (core layout flags, user name and email, remote and branch bookkeeping). Any other
  key is refused, so a setting nobody listed never passes. Values are checked too: no control byte, no `::` helper form, no leading `-`; URLs must use the https or ssh scheme, or the scp-style `user at host, colon, path` form (no local paths, no file scheme); refspecs and refs have a plain `refs/...` shape. A submodule's the `worktree` key of the `core` section must resolve to the submodule's own folder. git 2.32 or newer is required (checked at start; older or unreadable fails closed). A symlinked submodule path is refused.
- For the implementer class the tree must be clean. The check runs `git status` against a private git directory that
  holds only a copy of the index, the object store and a fixed config, so nothing the repository can change after the
  config check is read by that call. An index that marks files assume-unchanged or skip-worktree is refused, because
  git never compares those files with the working tree.
- Codex itself starts with a scrubbed git environment: no system or global config, and command-scope settings that
  turn off fsmonitor and hooks, forbid network and `ext::` transports, and force signing and program settings off.
  These settings are a default, not an absolute: a more specific repository key could override them, which is why the
  pre-run check allows only listed keys, and a key written after that check is the residual risk below.

What is NOT closed (residual risk):

- The repository config is read by the git that codex runs, at run time. Environment settings cannot forbid a
  `filter.*` or `diff.*.textconv` program by name in advance. A process that can write the repository config while
  codex runs, together with a `.gitattributes` that names the filter, can get a program started when codex runs git.
- Attacker model for this residual: write access to the repository's config files during the run. An attacker with
  only the ability to change the working tree before the run is covered by the checks above. Keep other writers away
  from the repository while a run is in progress. A test (`test_documented_boundary_...`) documents the boundary and
  must be changed together with this text if the boundary ever moves.

## What the Codex runner sandbox cannot do

- It cannot commit or run any command that writes to git. Such commands fail; the lead commits the finished work.
- It cannot remove files it created in scratch. The brief must say to leave scratch, and the lead cleans it up.
- It cannot bind loopback sockets. A test fixture that opens a local server errors at setup; the lead runs those tests.
- For `implementer`, Codex's workspace-write sandbox has network access switched off; the lead handles work that needs
  a connection. The switch depends on Codex's own sandbox.
- It checks every component of the resolved worktree and linked git-directory paths, up to the root. Components must be
  owned by the user or root and not group or world writable; a directory with the sticky bit is an exception. A shell
  umask of `0002` can make a parent or leaf group writable. Inspect both chains with the read-only commands below, then
  correct the offending components' permissions before running.
- Plain `pytest` may not be on the path. Test commands must name the virtual environment's Python explicitly.
- Check implementer work for completion: if an implementation was needed but no files changed, follow up. Read-only
  runs are judged by their result or verdict. The wrapper's incomplete test checks the result, not file changes or
  whether it asks a question (see below).

| Class | Network behavior |
| --- | --- |
| `implementer` | Sets `sandbox_workspace_write.network_access=false`. |
| `review` | Does not set that switch. |
| `web` | Uses hosted live web search; does not set that switch. |
| `copy`, `security`, `security-report`, `security-handoff`, `security-remediation` | Do not set that switch; their confinement uses `--share-net` so Codex can reach its service. |

Replace the example path with the worktree to inspect:

```sh
worktree=/path/to/worktree
namei -l "$(realpath "$worktree")"
namei -l "$(git -C "$worktree" rev-parse --absolute-git-dir)"
```

Open question for the owner: should loopback and commits be allowed? Recommendation: keep both off and have the lead
verify the work.

## Brief checklist

Pass the prompt to `llm-local` as an argument, never on stdin, and close stdin with `< /dev/null`; it hangs on an open
stdin. A brief that says `local-llm: n/a` must give a true reason.

## Partial clones and lazy fetch

Every git call this wrapper makes (and `safo-digest`, which shares the config check in the `gitconfig` module of the safo package) runs with
`GIT_NO_LAZY_FETCH=1`. A partial clone is also refused: its config carries the partial-clone extension and a promisor
remote, which are not on the allowlist. The behavior change from earlier versions: a worktree whose objects are
missing and would have been fetched on demand now fails the check instead of reaching for the network. That is
deliberate: a repository must not be able to make this wrapper contact a remote of its choosing.

## A clean exit is not a finished review

Exit 0 from codex means the process ended, not that a review happened (#577: a deep scan that never started still
printed `exit=0 status=ok`). Exit codes of the wrapper: 0 done; 2 refused or could not start; 30 codex failed;
40 tier filtered; 50 ran but the closing ledger row failed; 60 incomplete; 124 timed out. After a clean exit the wrapper reads the result file and exits 60 (`INCOMPLETE`, also the
ledger `exit`) when it is empty, missing or unreadable, or when it is short (600 bytes or less) and says the run `failed to start`,
`did not start`, `could not start` or `unable to start`. A longer result is a real answer and may quote those words.

Consumers follow the same rule. The marker line `exit=N status=WORD` that the separate `daybreak-run` wrapper appends is
produced outside this repository and cannot prove completeness: count a review as complete only when its verdict
parser says so (for example a recognized `VERDICT:` line, see [handoff](handoff.md)) or this exit code is 0. A missing
or unparseable verdict is not reviewed, never a pass.

## Optional CPU slice

In the private `~/.config/safo/codex-run.json`, set `"runner": {"cpu_slice": "NAME"}` to launch the entire command in a transient user scope in that slice. Omit the setting to preserve the existing launch and require no systemd. The name is limited to ASCII letters, digits, dash, underscore and dot, must end in the suffix "slice" preceded by a dot, and is at most 255 characters. If `systemd-run` is missing from the runner's sanitized PATH, the run is refused. The slice name is recorded in both run ledger rows; it is not a CPU quota by itself.

INFERRED: `systemd-run --user --scope --quiet --collect --slice=NAME --` places the command in the named user slice and propagates its resource limit. Verify the installed systemd-run man page and the slice's configured quota on the target. Measure a running agent by reading `/proc/PID/cgroup` and expect the configured slice name in its cgroup path.

Port note: SHIT should offer this as a configurable option, with no machine-specific default.

To opt in to the real user-manager check, run `SAFO_REAL_SYSTEMD_TEST=1 SAFO_REAL_SYSTEMD_SLICE="$SLICE_NAME" PYTHONPATH=src python -m pytest tests/test_codexrun.py -k real_systemd_slice` in a session with that slice configured. The test probes the user manager with `systemctl --user show-environment` before launching the scope with `systemd-run`.

The wrapper requires the canonical two-token cyber program and Daybreak config options for security classes. It rejects alternate cyber option spellings, Daybreak settings on other classes, case variants of Daybreak setting keys, and `-m`, `-c`, or `--cyber-access-program` options with missing, empty, or option-like values before the prompt separator.
