# MCP confinement

Use `safo-mcp-wrap` as the launch command for a local Model Context Protocol (MCP)
server that communicates over standard input and output. Choose an existing, user-owned
directory for that server. Use an absolute path without symlinks. The wrapper rejects
the home directory, its ancestors, and sensitive folders such as `.ssh` and `.config`.
Only trusted ancestors and private user groups may have write access. The server can read, change and delete files there.
Keep credentials, unrelated files and host sockets out of it.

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
For example, preview a server installed under `/usr/bin` using an existing
data directory in the current workspace.

```sh
safo-mcp-wrap --backend bwrap --data-dir "$PWD/mcp-data" --dry-run \
  -- /usr/bin/example-server --storage "$PWD/mcp-data"
```

## Podman

Podman uses `--userns=keep-id` and `--network=none`. The host data directory
appears at `/data` inside the container. Supply a locally available image with an explicit tag
other than `latest` or a SHA-256 digest. Prefer a digest because tags can move.

```sh
safo-mcp-wrap --backend podman --data-dir "$PWD/mcp-data" \
  --image example-server:release-1 --dry-run -- /usr/bin/example-server --storage /data
```

Replace the example image, executable and storage option with those for your
server. Check the paths in the preview, then remove `--dry-run` to launch it.
Install the backend in a system binary directory under `/usr/local/bin`, `/usr/bin`, or `/bin`.
Invalid settings or a missing backend stop the launch with exit code 2.
