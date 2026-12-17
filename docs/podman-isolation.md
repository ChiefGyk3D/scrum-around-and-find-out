# Rootless Podman isolation

Stage 1 of #1132 adds a standalone runner in `safo.podman`. Existing hooks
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
For any other UID, `preflight` requires an explicit boolean `true` for
`host.security.rootless` in Podman's information. Missing, malformed or
unavailable information fails closed. A passing check alone cannot establish
that a particular image, mount or resource limit will work.

## Configure a run

Create a `PodmanConfig(image, worktree)` with a trusted image and a dedicated
worktree. Use a `pathlib.Path` pointing to an existing directory you own.
Use an absolute path without symlinks. The runner refuses `/`, your home
directory, sensitive credential subdirectories under home (`~/.ssh`,
`~/.gnupg`, `~/.aws`, `~/.config`, `~/.kube`, `~/.docker`, `~/.gemini`,
`~/.claude`, `~/.codex`), and worktrees writable by others or a shared group
(Linux user-private primary groups are allowed via `safo.trust`).
Keep credentials and unrelated files out of the worktree.
Review changes before using them on the host.

```python
from pathlib import Path

from safo.podman import PodmanConfig, run_isolated


def check_workspace(image: str, worktree: Path) -> None:
    config = PodmanConfig(image, worktree, require_digest=True)
    result = run_isolated(config, ["pwd"])
    result.check_returncode()
    print(result.stdout.strip())  # Expected /work for an image that runs pwd.
```

`run_isolated` repeats the preflight. Handle `PodmanError` for a refusal or
timeout and check the returned process status for command failures.

Specify an explicit tag or SHA-256 digest. Tags can move. Set
`require_digest=True` to enforce an immutable image reference. The `latest`
tag requires `allow_latest=True`.

To enable networking, select `network="pasta"` or `network="slirp4netns"`
and set `allow_network=True`. The default remains `none`. Pass only
nonsecret values in `env` because they appear in the Podman arguments.
The host Podman client inherits only `PATH`, plus `HOME` and `XDG_RUNTIME_DIR`
when set (all host credentials are stripped), while `--env-host=false` blocks
bulk host-environment import into the container. Use a trusted search path.
The runner passes each allowed variable as a separate `-e KEY=VALUE` pair
and places `--` before the validated image name.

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

- **Confidentiality.** The command can read files in the mounted worktree
  and disclose them through output. Container network settings do not govern
  image retrieval by the host.
- **Integrity.** Writes under `/work` persist after container removal, even
  when a command fails. The container shares the host kernel.
- **Availability.** Resource limits can interrupt a build. The temporary
  storage limit does not limit writes to the host worktree or captured output.
  The default 900-second timeout stops the Podman client. It cannot guarantee
  that the container has exited. Check for a remaining worker after a timeout.

Podman references checked December 16, 2026 include
[`podman info`](https://docs.podman.io/en/latest/markdown/podman-info.1.html)
and [`podman run`](https://docs.podman.io/en/latest/markdown/podman-run.1.html).
