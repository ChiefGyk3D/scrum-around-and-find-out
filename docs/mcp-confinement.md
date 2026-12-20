# MCP confinement

Use `safo-mcp-wrap` as the launch command for a local Model Context Protocol (MCP)
server that communicates over standard input and output. Choose an existing, user-owned
directory for that server. Use an absolute path without symlinks. The wrapper rejects
the home directory, its ancestors, and sensitive folders such as `.ssh` and `.config`.
Only trusted ancestors and private user groups may have write access. The server can read, change and delete files there.
Keep credentials, unrelated files and host sockets out of it.

The data directory cannot equal, contain or sit inside a system executable
directory or the resolved backend directory. The wrapper keeps the verified directory open until the backend exits.
Bubblewrap must support `--bind-fd`. Podman receives a path to the wrapper's
open directory under `/proc/<pid>/fd/<fd>`. The wrapper checks that the device
and inode match before launch. The local runtime needs access to that procfs
entry. If it resolves the entry to a pathname and later reopens that name,
the wrapper cannot guarantee the final mount identity. Keep the directory
and its ancestors under trusted control. Neither backend gets a retry with
the original host path. Dry runs show the directory name for readability.

```text
safo-mcp-wrap --backend bwrap|podman --data-dir DIR [--image IMAGE] [--env KEY=VAL] [--dry-run] -- CMD ARGS
```

Put the server executable and its arguments after `--`. Use `--dry-run` to
inspect the backend command as JSON without starting the server. **The JSON
includes argument and environment values.** Pass only nonsecret configuration
through `--env`. The wrapper rejects credential keys, but an ordinary key can
still carry a sensitive value.

## Bubblewrap

Bubblewrap clears the inherited environment and runs the server offline.
The data directory is the only writable host mount and keeps its host path.
The wrapper limits virtual address space per process with `RLIMIT_AS`
(default 512 MiB). It imposes no process count limit. Both an explicit
`--pids-limit` and a non-None `pids_limit` in Python are rejected, including
during a dry run. Linux counts threads across the real user ID for
`RLIMIT_NPROC`, so it cannot provide a per-server limit.
Bubblewrap has no built-in cgroup PID limit. For a strict fork-bomb cap,
use Podman with PID limits enforced or run the wrapper in an external
cgroup process limit, such as a systemd unit with `TasksMax=`.

For example, preview a server installed under `/usr/bin` using an existing
data directory in the current workspace.

```sh
safo-mcp-wrap --backend bwrap --data-dir "$PWD/mcp-data" --dry-run \
  -- /usr/bin/example-server --storage "$PWD/mcp-data"
```

## Podman

The wrapper runs rootless Podman with the global option
`--default-mounts-file=/dev/null` before `run`. This selects an empty list
instead of automatic host mounts from user or system default mounts configuration files.
Changing `CONTAINERS_CONF` alone would leave that separate lookup in place.
Podman versions that reject the option stop the launch. The wrapper never
retries without it.

Podman receives `--pids-limit` (default 64) for the container. Supply a
positive integer to override it. Podman uses `--userns=keep-id` and `--network=none`. The host data directory
appears at `/data` inside the container. Supply a locally available image with an explicit tag
other than `latest` or a SHA-256 digest. Prefer a digest because tags can move.

```sh
safo-mcp-wrap --backend podman --data-dir "$PWD/mcp-data" \
  --image example-server:release-1 --dry-run -- /usr/bin/example-server --storage /data
```

Replace the example image, executable and storage option with those for your
server. Check the paths in the preview, then remove `--dry-run` to launch it.

## Backend trust

Install the backend in a system binary directory under `/usr/local/bin`, `/usr/bin`, or `/bin`.
The resolved executable must keep its backend name in one of those directories.
Root must own the executable and every ancestor directory. None may allow
group or other writes. The wrapper rejects setuid and setgid executables.
Invalid settings or a missing backend stop the launch with exit code 2.
