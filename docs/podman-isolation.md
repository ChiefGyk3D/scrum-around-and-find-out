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
The readiness check always uses 1 MiB per stream. If either stream exceeds
its limit or the deadline expires, the runner kills the Podman client process
group and raises `PodmanError`.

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

## Stage 2 threat model and architecture

Stage 2A (issue `#1227`, Part of `#1132`) documents the living OWASP Threat
Dragon v2 threat model and implementation specification for Phases 2B-2D
(hardened OCI image, host auth and egress broker, and opt-in `--backend podman`
runner wiring):

- [Tier-2 Podman worker isolation threat model](podman-threat-model.md)
  (machine-readable Threat Dragon v2 JSON:
  [docs/threat-models/podman-worker-isolation.json](https://github.com/ChiefGyk3D/scrum-around-and-find-out/blob/main/docs/threat-models/podman-worker-isolation.json))
- [Tier-2 Podman Stage 2 architecture specification](podman-stage2-architecture.md)
