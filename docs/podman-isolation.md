# Rootless Podman isolation

Stage 1 of #1132 adds a standalone Podman runner. Existing hooks
and dispatch paths stay unchanged.

| Tier | Where the command runs |
| --- | --- |
| 1 | On the host under existing [agent sandbox controls](agent-sandbox-policy.md). There is no Podman boundary. |
| 2 | Inside a rootless Podman container with one writable worktree and networking disabled by default. |

Choose Tier 2 explicitly with `run_isolated`. If the check or launch fails,
the runner never retries the command on the host.

## Check readiness

Run the check as the account that will launch the command.

```sh
safo-podman-check --json
```

Exit 0 returns `"ok": true` when the rootless preflight passes. Exit 2
returns `"ok": false` and a `reason` for refusal.
An effective UID of 0 fails even if Podman reports rootless.
The runner searches only `/usr/local/bin`, `/usr/bin` and `/bin` for Podman.
The resolved executable and its parent directories must be root-owned,
executable, free of setuid and setgid bits, and closed to group and other writes.
For a nonzero UID, `preflight` requires an explicit boolean `true` for
the `rootless` flag under `host` / `security` in Podman's JSON info output.
Missing, malformed or unavailable information fails closed. A passing check
alone cannot establish that a particular image, mount or resource limit will work.

## Configure a run

Create a `PodmanConfig(image, worktree)` with a trusted image and a dedicated
worktree. Pass a `Path` pointing to an existing directory you own.
Use an absolute path without symlinks. The runner refuses `/`, your home
directory, sensitive credential subdirectories under home (`~/.ssh`,
`~/.gnupg`, `~/.aws`, `~/.config`, `~/.kube`, `~/.docker`, `~/.gemini`,
`~/.claude`, `~/.codex`), and worktrees writable by others or a shared group.
The runner checks every parent directory. The trust policy allows a private
primary group and root-owned sticky ancestors such as `/tmp`.

Before launch, the runner scans the worktree without following symlinks.
It refuses any hardlinked regular file, including files under `.git/objects`,
even when both names are inside the worktree. The scan fails closed if it
cannot inspect an entry or exceeds 250,000 entries or 128 directory levels.

Keep credentials and unrelated files out of the worktree.
Review changes before using them on the host.

Call `PodmanConfig(image, worktree, require_digest=True)` and pass the config
and command argv list (for example `["pwd"]`) to `run_isolated`. Handle
`PodmanError` for a refusal or timeout and inspect the completed process status
for command failures.

Specify an explicit tag or SHA-256 digest. Tags can move. Set
`require_digest=True` to enforce an immutable image reference. The `latest`
tag requires `allow_latest=True`.

To enable networking, select `network="pasta"` or `network="slirp4netns"`
and set `allow_network=True`. The default remains `none`. Pass only
nonsecret values in `env` because they appear in the Podman arguments.
The host Podman client gets a fixed system `PATH` and inherits only `HOME`
and `XDG_RUNTIME_DIR` when set. The `--env-host=false` flag blocks bulk
host-environment import into the container.
The runner passes each allowed variable as a separate `-e KEY=VALUE` pair
and places `--` before the validated image name.

The runner limits stdout and stderr separately to 1 MiB each. Set
`max_output_bytes` to a value from 1 byte through 64 MiB per worker stream.
The readiness check always uses 1 MiB per stream. `run_isolated` enforces one
overall `timeout_s` deadline across `create`, `inspect`, and `start --attach`
(keeping the bounded cleanup timeouts separate so container removal still runs).
If either stream exceeds its limit or the deadline expires, the runner kills
the Podman client process group and raises `PodmanError` (`PodmanTimeoutError`
for stage or overall timeouts).

## Default launch options

| Purpose | Podman arguments |
| --- | --- |
| Clean up the container and reap child processes | `--rm` `--init` |
| Restrict privileges | `--cap-drop=ALL` `--security-opt=no-new-privileges:true` `--userns=keep-id` |
| Protect the root filesystem | `--read-only` |
| Bind the single writable host worktree at `/work` | `--mount=type=bind,src=<worktree>,dst=/work,rw` `--workdir=/work` |
| Provide bounded temporary storage | `--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=256m` |
| Disable container networking and bulk host environment import | `--network=none` `--env-host=false` |
| Limit processes, CPU and memory | `--pids-limit=256` `--cpus=2.0` `--memory=2048m` |

## `safo-suite` integration (`local-podman` and `--gyst`)

`safo-suite` registers `PodmanAdapter` under target `local-podman`. It wraps
`safo.podman.run_isolated` with `--network=none`, `--read-only`,
`--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--userns=keep-id`,
and `--env-host=false`, while holding the local heavy-job lock for every
container launch (including `--local-podman --check`, returning exit 75 when
busy) so one heavy local container runs at a time. `--with-uncommitted` is
always refused (exit 2) for `local-podman` so the live worktree is never
bind-mounted writable into a container. Any Podman stage timeout (`create`,
`inspect`, `run`, or overall deadline exhaustion) maps to exit 124.

Configure `heavy_work.podman_image` in `~/.config/safo/heavy.yaml`:

```yaml
version: 1
heavy_work:
  podman_image: localhost/safo-gyst@sha256:<64-lowercase-hex>
  podman:
    pids_limit: 256
    tmpfs_mb: 256
```

`safo-suite` always enforces digest pinning (`@sha256:<64-lowercase-hex>`) for
`podman_image` with no opt-out. Mutable tags (including `:latest`), untagged
references, and `podman.require_digest` keys in `heavy.yaml` are refused with
exit 2. Leaving `podman_image` unset also fails closed with exit 2.

Invoke `local-podman` explicitly with `--local-podman` or
`--target local-podman`, probe readiness with `safo-suite --local-podman --probe`,
or preview the offline container command without launching Podman via
`--plan-only`:

```sh
safo-suite --local-podman --plan-only -- pytest
safo-suite --gyst all --plan-only /path/to/private-repo
```

For `safo-suite --gyst {python,bash,security,all}`, repositories that
`safo.runner_check.repo_class` classifies as `private` or `unknown`
(including `AI-Shit`, `dotfiles`, and denylisted repos) route strictly to
`local-podman` (`--network=none`) and refuse any other explicit target
(`--local`, `--target local`, `--target runner-ra-remote`, etc.).

## Shared workstation prerequisite and `git-bouncer` 1.1.2 boundary

Both `safo-suite --local-podman` and `safo.precheck` (`git-bouncer` 1.1.2,
default `runtime: podman`, passing `--runtime podman`) rely on the same
workstation rootless Podman engine:

1. Verify rootless Podman readiness before using either path:
   `safo-podman-check --json` must exit 0 with `"ok": true` and `"rootless": true`.
2. External or untrusted repositories cross the pre-acquisition boundary first
   through `safo.precheck` (`bouncer scan <url> --ref <ref> --runtime podman --json`,
   pinned to `1.1.2`; see `docs/precheck.md`). Only an attested commit is acquired.
3. Private local repositories never leave the workstation and run offline checks
   through `safo-suite --local-podman` or `safo-suite --gyst <preset>`.

## What remains at risk

Immediately before starting Podman, the runner reopens the worktree without
following symlinks and checks the device and inode against the directory
selected at configuration time. Podman receives a pathname. The kernel
resolves that pathname later for the bind mount. Another process running
as you can still replace the directory after the check or add hardlinks
after the scan. Keep the worktree and its parents under exclusive control.

- **Confidentiality.** The command can read files in the mounted worktree
  and disclose them through output. Container network settings do not govern
  image retrieval by the host.
- **Integrity.** Writes under `/work` persist after container removal, even
  when a command fails. The container shares the host kernel.
- **Availability.** Resource limits can interrupt a build. The temporary
  storage limit does not limit writes to the host worktree. Killing the client
  group cannot guarantee that the container has exited. Check for a remaining
  worker after an output overflow or timeout (900 seconds by default).

Podman CLI behavior verified against local `podman info` and `podman run`
manual pages (`podman-info(1)` and `podman-run(1)`) on December 16, 2026.
