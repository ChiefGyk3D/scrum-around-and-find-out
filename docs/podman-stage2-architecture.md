# Tier-2 Podman Stage 2 architecture specification

> **Status: Phase 2A implementation-ready engineering specification (issue #1227, Part of #1132, companion `ChiefGyk3D/Strategic-Herding-of-IT-Tasks#408`).**
> Builds directly on Stage 1 (`src/safo/podman.py`, `docs/podman-isolation.md`), root-owned system policy (`src/safo/system_policy.py`), and the append-only audit chain (`src/safo/audit_chain.py`).
> Every control in this specification traces to a ranked threat (`P01`-`P14`) in [Tier-2 Podman worker isolation threat model](podman-threat-model.md) and
> [docs/threat-models/podman-worker-isolation.json](https://github.com/ChiefGyk3D/scrum-around-and-find-out/blob/main/docs/threat-models/podman-worker-isolation.json).

## Goals and non-goals

**Goals:**
1. Run AI worker CLIs (`safo-codex-run`, `safo-agy-run`, `safo-claude-run`) inside an opt-in, rootless Podman container (`--backend podman`) with `--network=none` and zero host secrets inside the container.
2. Mediate every required model or tool API call through a host-side auth and egress broker listening on a per-run `0600` Unix-domain socket mounted as a single file into the container.
3. Build and consume a minimal, non-root, digest-pinned worker OCI image verified through `git-your-ship-together` (`container-release.yml`) with Cosign signatures, SPDX SBOM, SLSA provenance, Trivy scanning, and a 7-day dependency cooldown.
4. Enforce root-owned `/etc/safo` policy precedence, strict worktree boundary scanning, clean container teardown, `safo-audit-chain` logging, and live end-to-end verification with explicit rollback criteria.
5. Keep every setting configurable so the entire design ports cleanly to the portable edition (`ChiefGyk3D/Strategic-Herding-of-IT-Tasks#408`) without hard-coding hostnames, accounts, or hardware.

**Non-goals:**
- Replacing the Linux kernel boundary (VM/microVM isolation is out of scope for Tier 2).
- Granting containerized workers direct GitHub push, PR merge, or secret-store access (host lead and owner retain all forge mutations and approvals).
- Silent fallback from Tier 2 to Tier 1 host execution on any failure.

## End-to-end Stage 2 control flow

```mermaid
flowchart TD
    START["Lead invokes runner with --backend podman"] --> POL["Read /etc/safo/worker-policy.json via system_policy.py"]
    POL --> PRE["Run preflight() in src/safo/podman.py + verify @sha256 digest"]
    PRE --> SCAN["Scan worktree (reject hardlinks, bad symlinks, FIFOs, sockets, devices)"]
    SCAN --> BRK["Start per-run host egress broker (0700 dir, 0600 UDS, SO_PEERCRED)"]
    BRK --> AUD1["Append started row to safo-audit-chain + runner ledger"]
    AUD1 --> CRE["podman create (--network=none, --read-only, --cap-drop=ALL, /work RW, UDS file mount)"]
    CRE --> INS["podman inspect: verify exact mode-aware mount allowlist (RW/RO flags)"]
    INS --> RUN["podman start --attach (bounded stdout/stderr, hard timeout)"]
    RUN --> POST["Post-run worktree boundary check"]
    POST --> CLEAN["Teardown: stop broker, podman kill/rm -f, confirm container exists == 1, unlink UDS"]
    CLEAN --> AUD2["Append finished row to safo-audit-chain + runner ledger"]
```

Any failure at `POL`, `PRE`, `SCAN`, `BRK`, `AUD1`, `CRE`, or `INS` aborts immediately with exit code `2` (refused), executes deterministic cleanup of any created resources, and **never** retries the command on the host.

---

## Phase 2B: Hardened worker OCI image

### Base image and toolchain contract (`Containerfile`)

Phase 2B separates the shared minimal toolchain base image from thin per-client worker images so each runner (`safo-codex-run`, `safo-agy-run`, `safo-claude-run`) executes its pinned worker CLI cleanly without an entrypoint collision:

1. **Immutable base image pin:** `FROM <registry>/<base>@sha256:<64-hex>` only. Mutable tags (`latest`, `3.12-slim`) are forbidden and rejected by CI and `PodmanConfig(require_digest=True)`. Base digest updates follow a minimum 7-day cooldown (matching GYST Dependabot and `base-image-digest.yml` policy).
2. **Minimal shared base toolchain (`containers/worker/Containerfile`):** Install ONLY the shared runtime and verification tools workers need:
   - `python3` (matching repository minimum 3.11+)
   - `git` (for read-only inspection or detached worktree diffs under hardened config)
   - `ruff` and `mypy` (installed from hash-locked wheels via `pip install --require-hashes --only-binary=:all: --no-deps`)
   - `ripgrep` (`rg`) for fast read-only search
   - `ca-certificates` (baseline TLS bundle; container itself runs `--network=none` so outbound TLS happens on the host broker)
   - Explicitly **exclude** `sudo`, `su`, `ssh`, `gpg`, `gh`, `curl`, `wget`, compilers (unless in a discarded multi-stage builder), and package managers in the final stage where feasible.
   - Strip setuid and setgid bits across the rootfs in the build stage (`find / -xdev -perm /6000 -type f -exec chmod a-s {} +`).
   - Clear `ENTRYPOINT []` so `podman create ... -- <image@sha256:...> <worker-cli> <args>` executes the runner's exact verified command vector rather than passing it to a Python interpreter entrypoint.
3. **Per-client digest-pinned worker images (or verified RO CLI layer):**
   - Each runner class consumes a thin client image (`containers/worker/codex/Containerfile`, `containers/worker/agy/Containerfile`, `containers/worker/claude/Containerfile`) layered `FROM <worker-base>@sha256:<digest>` that adds only the pinned, hash-verified headless CLI binary/runtime for that client (keeping `ENTRYPOINT []` and `USER 10001:10001`).
   - All client image digests are pinned in `/etc/safo/worker-policy.json` by worker class; runners never pull mutable tags or accept CLI-supplied image overrides.
4. **Non-root user, `--userns=keep-id` UID alignment, and read-only rootfs compatibility:**
   - Create a dedicated unprivileged account (`uid=10001`, `gid=10001`, `USER 10001:10001`) as the static image default so GYST's `require-non-root: true` check passes when the image is tested standalone.
   - At runtime, `src/safo/podman.py` passes `--userns=keep-id` together with `--user=<euid>:<egid>` (using the non-zero launching host effective UID/GID; `preflight` already refuses UID `0`). Because `--userns=keep-id` maps the host launching UID/GID to the same numeric UID/GID inside the container, passing `--user=<euid>:<egid>` guarantees the container process runs as that mapped host UID on **any** workstation (not only UID `10001`), giving it exact ownership of `/work` and the `0600` broker socket while host `SO_PEERCRED` matches the launching effective user ID.
   - Set `ENV HOME=/tmp XDG_CACHE_HOME=/tmp/.cache RUFF_CACHE_DIR=/tmp/.ruff_cache MYPY_CACHE_DIR=/tmp/.mypy_cache PYTHONDONTWRITEBYTECODE=1` so every tool operates cleanly under `--read-only` + `--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=256m` regardless of the runtime `--user` UID.
   - `WORKDIR /work` (`/work` and `/run/safo` exist as `0755` mount points in the image).
5. **Reference shared base `Containerfile` skeleton (`containers/worker/Containerfile`):**

```dockerfile
# syntax=docker/dockerfile:1
# Digest-pinned base image updated on a >= 7-day cooldown.
FROM example.org/base/python-minimal@sha256:0000000000000000000000000000000000000000000000000000000000000000

ARG WORKER_UID=10001
ARG WORKER_GID=10001

COPY containers/worker/requirements-worker.lock /tmp/requirements-worker.lock

RUN set -eu \
    && groupadd -g "${WORKER_GID}" worker \
    && useradd -u "${WORKER_UID}" -g "${WORKER_GID}" -d /tmp -s /bin/sh -M worker \
    && python3 -m pip install --no-cache-dir --require-hashes --only-binary=:all: --no-deps \
         -r /tmp/requirements-worker.lock \
    && rm -f /tmp/requirements-worker.lock \
    && find / -xdev -perm /6000 -type f -exec chmod a-s {} + \
    && mkdir -p /work /run/safo \
    && chown "${WORKER_UID}:${WORKER_GID}" /work /run/safo

ENV HOME=/tmp \
    XDG_CACHE_HOME=/tmp/.cache \
    RUFF_CACHE_DIR=/tmp/.ruff_cache \
    MYPY_CACHE_DIR=/tmp/.mypy_cache \
    PYTHONDONTWRITEBYTECODE=1 \
    LANG=C.utf8 \
    LC_ALL=C.utf8

USER 10001:10001
WORKDIR /work
ENTRYPOINT []
CMD ["/usr/bin/python3", "-I", "--version"]
```

### GYST `container-release.yml` build, signing, and supply-chain pipeline

Every build and publish of the worker image calls `ChiefGyk3D/git-your-ship-together/.github/workflows/container-release.yml@<40-char-sha> # vX.Y.Z`:
- `dockerfile: containers/worker/Containerfile`
- `platforms: linux/amd64,linux/arm64` (native runners, zero QEMU for amd64/arm64)
- `hadolint: true` (`--failure-threshold warning`, pinned hash-checked binary)
- `require-non-root: true` (`id -u` must not equal `0`)
- `probe-read-only: true` (verifies the image boots and executes under `--read-only --tmpfs /tmp`)
- `docker-test-command`: verifies `python3 --version`, `git --version`, `ruff --version`, `mypy --version`, `rg --version`, and asserts zero setuid/setgid binaries inside the image
- **No Actions cache on publish:** `container-release.yml` disables Actions build cache on publishing runs so pull requests cannot poison signed layers
- **Vulnerability and provenance gates:** Trivy SARIF scan uploaded to GitHub Security, keyless Sigstore Cosign signing bound to the GYST workflow OIDC identity, SPDX SBOM attached via Cosign attestation, and SLSA build provenance via GitHub Artifact Attestations
- **Runtime consumption:** Host policy (`/etc/safo/worker-policy.json`) pins the exact verified `@sha256:<64-hex>` image digest; `PodmanConfig(require_digest=True)` refuses any tag-only reference.

---

## Phase 2C: Host-side auth and API-egress broker (`src/safo/egress_broker.py`)

### Security invariant

A Tier-2 worker container runs with `--network=none` and holds **zero** credentials, API keys, session cookies, or tokens. Every outbound model or tool API call traverses a single per-run Unix-domain socket owned by the host broker process.

### Socket transport and container mount contract

1. **Per-run isolated socket directory:** Before `podman create`, the host runner creates a fresh private directory under `$XDG_RUNTIME_DIR/safo-egress/<run_id>` (mode `0700`, verified via `O_NOFOLLOW` directory walk and owned by the effective user ID).
2. **Single-socket bind mount:** The broker binds `<run-dir>/broker-ipc` with mode `0600` (set via `umask(0o177)` before `bind()` and verified via `fstat`/`lstat`). Podman mounts **only that single socket file** into the container:
   - `--mount=type=bind,src=<run-dir>/broker-ipc,dst=/run/safo/broker-ipc,rw`
   - Never mount `$XDG_RUNTIME_DIR`, `/run`, or the parent directory into the container.
3. **Pre-start mode-aware mount allowlist (`src/safo/podman.py`):** Extend `_verify_mounts` to compute the exact expected set of `(Type, Source, Destination, RW)` mount tuples from the active `PodmanConfig` and refuse any missing, extra, swapped-source, or mismatched-RW mount before `podman start`:
   - **Always required (base mounts):**
     - `("bind", <verified worktree>, container_workdir, RW=True)`
     - `("tmpfs", None/""/"tmpfs", "/tmp", RW=True)`
   - **Broker mount (when `broker_socket` is enabled):**
     - `("bind", <verified single 0600 socket file>, "/run/safo/broker-ipc", RW=True)`
   - **Git worktree boundary mounts (per configured `git_mode`, see Phase 2D):**
     - `git_mode="none"` (empty/non-git working directory): no extra mount (3 mounts total with broker).
     - `git_mode="detached"` (default for git worktrees with `.git`): `("bind", "/dev/null", "/work/.git", RW=False)` (4 mounts total with broker).
     - `git_mode="ro-objects"` (optional read-only git inspection): **both** `("bind", "/dev/null", "/work/.git", RW=False)` (masking the host `.git` pointer read-only so the container cannot alter or replace it) **and** `("bind", <verified main-repo .git/objects>, "/run/safo/git-objects", RW=False)` (5 mounts total with broker).
   - Any unexpected mount, missing required mount, or `RW=True` on a read-only mount fails closed immediately before `podman start`.
4. **Peer authentication and server-bound identity:**
   - On every `accept()`, the broker reads `SO_PEERCRED` (`pid, uid, gid`) and immediately closes the connection if peer `uid` does not equal the effective user ID.
   - Because `src/safo/podman.py` launches the container with `--userns=keep-id` and `--user=<euid>:<egid>` (the verified non-zero host effective UID/GID), the container process executes as the mapped host UID regardless of the image's static default `USER 10001:10001`. It can therefore open the host-owned `0600` socket file and passes `SO_PEERCRED`, while other local host users are blocked by both `0700`/`0600` DAC permissions and `SO_PEERCRED`.
   - The worker's `run_id`, `worker_class`, and allowlist profile are bound **server-side** to the per-run listener instance. The broker never reads or trusts a worker class or profile asserted in a request payload or header.

### Wire protocol and framing

Two strict protocol modes are supported by the broker design (both forbid `CONNECT` tunneling, WebSocket upgrades, HTTP pipelining, and arbitrary host forwarding):

1. **Primary protocol (length-prefixed canonical JSON over UDS):**
   - Matches SAFO's proven framing in `src/safo/broker/`: 4-byte unsigned big-endian frame length (checked before allocation against `max_request_bytes`) followed by UTF-8 JSON parsed with `loads()` in `src/safo/bounded.py` (duplicate-key rejection, depth cap 32, finite numbers only, closed schema).
   - Request envelope fields (closed set; unknown keys rejected):
     - `"schema": 1`
     - `"endpoint_id": "<configured allowlist key>"` (never a raw URL or arbitrary host)
     - `"method": "POST" | "GET"`
     - `"path": "<strict normalized path without '..' or query-smuggled auth>"`
     - `"headers": { ... }` (strictly limited to safe content-negotiation keys such as `content-type` and `accept`)
     - `"body_b64"` or bounded UTF-8 `"body"` (capped by `max_request_bytes`)
   - Response envelope fields:
     - `"ok": true | false`
     - `"status": <int HTTP status or 0 on local refusal>`
     - `"code": "<closed enum error code when ok is false>"`
     - `"headers": { "content-type": "...", "retry-after": "..." }` (strictly allowlisted response headers)
     - `"body"` (capped by `max_response_bytes`)
2. **Optional HTTP/1.1-over-UDS adapter (for worker CLIs requiring an HTTP transport):**
   - Only for CLIs that accept a local Unix-socket HTTP base URL and cannot speak length-prefixed JSON directly.
   - Maps fixed path prefix `/v1/egress/<endpoint_id>/<upstream_path>` onto the exact same policy validator, header scrubber, size cap, and upstream dispatcher as the primary protocol.
   - Refuses `Host` header routing, absolute-URI proxy requests, `CONNECT`, `Transfer-Encoding` smuggling (rejects ambiguous `Content-Length` + `Transfer-Encoding`), and HTTP/1.1 pipelining (`Connection: close` enforced per request).

### Strict per-class HTTPS allowlist and resource caps

Policy lives in `/etc/safo/egress-policy.json` (root-owned, taking strict precedence over `~/.config/safo/egress-policy.json` via `src/safo/system_policy.py` `read_policy_json`). Closed schema with zero defaults that allow arbitrary egress:

| Worker class | Allowed `endpoint_id` examples (configurable) | Allowed methods | Allowed path prefixes | Max req bytes | Max resp bytes | Max requests / run | Max in-flight |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `implementer` | Configured model inference endpoint only | `POST` | Exact inference path(s) | 4 MiB | 16 MiB | 200 | 2 |
| `review` | Configured model inference endpoint only | `POST` | Exact inference path(s) | 4 MiB | 16 MiB | 100 | 2 |
| `research` | Configured model inference endpoint only | `POST` | Exact inference path(s) | 2 MiB | 8 MiB | 60 | 2 |
| `security` | Configured cyber-tier endpoint only | `POST` | Exact inference path(s) | 4 MiB | 16 MiB | 60 | 1 |
| `copy` | Configured general model endpoint only | `POST` | Exact inference path(s) | 2 MiB | 8 MiB | 40 | 1 |

Every configured endpoint entry MUST declare:
- `scheme`: `"https"` only (plain HTTP refused except explicit opt-in for an operator-configured local model endpoint validated through `src/safo/netguard.py`)
- `host`: exact lowercase ASCII hostname (wildcards forbidden)
- `port`: `443` (or explicit integer port for local model endpoint)
- `methods`: non-empty subset of `["GET", "POST"]`
- `path_prefixes`: explicit normalized path prefixes starting with `/` (never `/` wildcard)
- `auth_profile`: named host-side credential profile resolved outside the container (never literal secret values inside policy JSON!)
- `connect_timeout_s`: default `10` (range `1..30`)
- `read_timeout_s`: default `120` (range `5..600`)

### Credential injection, header scrubbing, and upstream hardening

1. **Inbound scrubbing:** Strip every sensitive or hop-by-hop header from worker requests (`authorization`, `proxy-authorization`, `x-api-key`, `x-goog-api-key`, `cookie`, `host`, `x-forwarded-for`, `x-forwarded-host`, `x-forwarded-proto`, `connection`, `transfer-encoding`, `upgrade`). Only an explicit small allowlist (`content-type`, `accept`) passes through.
2. **Host-side credential injection:** The broker resolves the secret value for `auth_profile` from the host secret store or a `0600` credential file at host initialization, injects the required auth header solely onto the outbound TLS request in memory, and never serializes it into logs, exception strings, or worker replies.
3. **DNS pinning and no redirects:** Before opening TCP/TLS, resolve the allowlisted hostname once via `src/safo/netguard.py` (which blocks link-local, cloud metadata, unspecified, and multicast targets while intentionally permitting loopback, private LAN, and CGNAT addresses for local-model endpoints). For non-local HTTPS profiles, the broker additionally enforces public-only destination IPs (rejecting private, loopback, and CGNAT ranges), ignores ambient `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` env vars, verifies TLS certificate and SNI against the system trust store, and **refuses all HTTP 3xx redirects** (`allow_redirects=False`) so credentials can never carry to another host.
4. **Closed fail-closed error mapping:** Upstream 4xx/5xx/redirect/timeout/oversize outcomes return fixed coded JSON responses (`allowlist_denied`, `size_limit_exceeded`, `rate_limited`, `upstream_redirect_refused`, `upstream_timeout`, `upstream_http_error`, `broker_internal_error`). Raw upstream error bodies are never echoed back if they exceed caps or contain secret shapes, and HTTP 429 is returned immediately with zero automatic retry loops.

### `safo-audit-chain` event schema (broker + runner)

Every lifecycle and egress event is appended via `append()` in `src/safo/audit_chain.py` (which verifies the chain prefix, enforces `0700`/`0600` single-link files, rejects secret-shaped keys, and atomically publishes the sibling checkpoint). Outbound egress uses a strict two-phase write-ahead sequence (`egress_attempt` before TCP/TLS connect, `egress_result` after upstream completion) correlated by a broker-generated `request_id`:

| Event name | Ordering | Actor | Allowed `detail` fields (zero secrets, zero prompts) |
| --- | --- | --- | --- |
| `podman_run_start` | Pre-launch (fail-closed) | `codexrun` / `agyrun` / `clauderun` | `run_id`, `worker_class`, `image_digest`, `policy_scope`, `worktree_hash`, `network` |
| `podman_mount_refused` | Pre-start refusal | `safo-podman` | `run_id`, `worker_class`, `reason_code` |
| `egress_attempt` | Pre-egress (write-ahead, fail-closed) | `safo-egress-broker` | `run_id`, `request_id`, `worker_class`, `endpoint_id`, `method`, `path_prefix`, `req_bytes` |
| `egress_result` | Post-egress (closing record) | `safo-egress-broker` | `run_id`, `request_id`, `worker_class`, `endpoint_id`, `method`, `path_prefix`, `outcome`, `http_status`, `resp_bytes`, `duration_ms` |
| `egress_deny` | Pre-egress policy refusal (fail-closed) | `safo-egress-broker` | `run_id`, `request_id`, `worker_class`, `endpoint_id`, `method`, `reason_code`, `req_bytes` |
| `podman_run_finish` | Post-teardown (closing record) | `codexrun` / `agyrun` / `clauderun` | `run_id`, `worker_class`, `exit_code`, `cleanup_verified`, `duration_s` |

Fail-closed audit rules:
- If `append()` raises `AuditChainError` on `podman_run_start`, `egress_attempt`, or `egress_deny`, the runner or broker **aborts before starting the container or opening any outbound socket**.
- If `append()` fails on `egress_result`, the broker returns a coded `broker_audit_failed` error to the worker and refuses all subsequent requests for that run.
- If `append()` fails on `podman_run_finish`, the runner exits `50` (matching existing `EXIT_UNRECORDED` semantics in `codexrun.py`, `agyrun.py`, and `clauderun.py`).

---

## Phase 2D: Runner wiring, worktree boundary hardening, and rollback contract

### Opt-in `--backend {host,podman}` across all three runners

`safo-codex-run` (`src/safo/codexrun.py`), `safo-agy-run` (`src/safo/agyrun.py`), and `safo-claude-run` (`src/safo/clauderun.py`) share one thin adapter module (`src/safo/worker_backend.py`) that adds:
- CLI option `--backend {host,podman}` (optional; default resolved from policy, starting as `host` during staged rollout).
- No flag may select arbitrary container images, network modes, extra mounts, or disable rootless checks.

### `/etc/safo` policy precedence contract

Using `src/safo/system_policy.py` (`read_policy_json` for `worker-policy.json` with user fallback under `~/.config/safo`):

1. **System policy wins:** If `/etc/safo/worker-policy.json` exists, it is authoritative. If `/etc/safo` exists and any entry fails `audit_system_dir()` (wrong owner, symlink, group/world write, extra hard link), the runner **fails closed with exit `2`** without reading `~/.config/safo`.
2. **Monotonic tightening only:** If `/etc/safo/worker-policy.json` sets `"require_podman_classes": ["implementer", "review"]` (or `"default_backend": "podman"`, `"allow_host_downgrade": false`), passing `--backend host` is **refused with exit `2`**. A user CLI flag may upgrade a `host`-default class to `podman`, never downgrade a system-mandated `podman` class to `host`.
3. **Closed schema validation:** Reject unknown keys, non-boolean flags, invalid digest formats, out-of-range CPU/memory/PID/tmpfs/timeout limits, or mutable image tags when `require_digest` is true.
4. **Zero silent fallback:** When resolved backend is `podman`, any failure in `preflight()` (`src/safo/podman.py`), digest validation, worktree boundary scan, broker startup, `podman create`, `podman inspect`, or `podman start` exits `2` (or `124`/`143` on timeout/SIGTERM) and never re-runs on the host.

### Strict worktree boundary scan and `.git` isolation

Stage 1 (`src/safo/podman.py` `_scan_tree`) already walks the worktree without following symlinks, refuses hardlinked regular files (including under `.git/objects`), and bounds scans at 250,000 entries and depth 128. Phase 2D strengthens `_scan_tree` with two additional mandatory checks:

1. **Special-file, symlink, and `.git` pointer integrity checks:** For every directory entry inspected via descriptor-relative `stat` (`follow_symlinks=False`):
   - Reject FIFOs (`S_ISFIFO`), Unix sockets (`S_ISSOCK`), character devices (`S_ISCHR`), and block devices (`S_ISBLK`) unconditionally (`PodmanError("worktree contains disallowed special file")`).
   - Reject symbolic links (`S_ISLNK`) when the resolved link target escapes the worktree root (or unconditionally when `reject_all_symlinks=True` in strict policy).
   - Reject regular files carrying setuid or setgid bits (`S_ISUID` or `S_ISGID`).
   - **Pre-run and post-run `.git` identity snapshot:** Before `podman create`, record whether `<worktree>/.git` exists and, if present, capture its regular-file single-link status, device/inode pair, and exact SHA-256 byte digest (already validated against the linked worktree gitdir by `src/safo/codexrun.py`). After container teardown and before any host-side git command or diff handoff (`P08`), re-run the full boundary scan and verify `<worktree>/.git` is byte-for-byte, inode-for-inode, and type-unchanged (or still absent in `git_mode="none"`). Any mutation, replacement, deletion, or newly planted `.git` file fails closed immediately.
2. **Linked git worktree `.git` object store boundary:**
   - Standard `git worktree add` creates a `.git` file inside the worktree pointing to `<main-repo>/.git/worktrees/<name>` on the host. Mounting `<main-repo>/.git` read-write would expose the host repository's hooks, config, refs, and objects to the container, and leaving `/work/.git` unmasked would let a container replace the host pointer file.
   - Phase 2D defines two safe modes controlled by policy, **both** of which mask `/work/.git` read-only with `/dev/null`:
     - **Detached source mode (`git_mode="detached"`, default for git worktrees):** The container receives the verified `/work` directory with `.git` masked via a read-only `/dev/null` bind mount (`--mount=type=bind,src=/dev/null,dst=/work/.git,ro`, verified as `RW=False` in the 4-mount `_verify_mounts` allowlist) so the worker edits and tests files inside `/work` without seeing or mutating host `.git` admin pointers. Host-side hardened `git` (`src/safo/safegit.py`) handles `git status`, `git diff`, and `git commit` only after the post-run scan and `.git` integrity snapshot check pass.
     - **Read-only git metadata mode (`git_mode="ro-objects"`, optional):** When a worker class explicitly requires read-only `git diff`/`git log`, the runner **still masks `/work/.git` read-only with `/dev/null`** (`RW=False`) so `/work/.git` cannot be overwritten inside the container, and additionally mounts only the verified object store (`<main-repo>/.git/objects`) read-only (`--mount=type=bind,src=<main-repo>/.git/objects,dst=/run/safo/git-objects,ro,nodev,nosuid,noexec`, verified as `RW=False` in the 5-mount `_verify_mounts` allowlist). The runner initializes a sanitized ephemeral gitdir under `/tmp/safo-gitdir` (pointing `objects/info/alternates` at `/run/safo/git-objects`, pinned single `HEAD` ref, hardened git settings with hooks path `/dev/null`, fsmonitor disabled, external protocols disabled) and passes `GIT_DIR=/tmp/safo-gitdir` and `GIT_WORK_TREE=/work`, giving zero write access to host `.git`, `.git/refs`, `.git/hooks`, or `.git/config`.

### Deterministic cleanup and orphan prevention

On normal exit, timeout (`124`), `SIGTERM` (`143`), output overflow, or unexpected exception, the runner executes teardown in strict order:
1. Close the host egress broker listening socket and cancel any in-flight upstream TLS connection (bounded 5-second drain).
2. Kill the Podman client process group (`killpg` with `SIGKILL`) and, for abnormal exits, run `podman kill <container_name>`.
3. Run `podman rm -f <container_name>` and confirm exit status `1` from `podman container exists <container_name>`. Any other status raises `PodmanError("could not verify container cleanup")` and records `cleanup_verified: false` in the audit ledger.
4. Unlink `<run-dir>/broker-ipc` and remove `<run-dir>` (`O_NOFOLLOW` safe unlink/rmdir, never wildcard delete).
5. Append the closing `podman_run_finish` event to `safo-audit-chain` and the runner's JSONL ledger (`exit 50` if closing ledger write fails).

---

## CIA pre-rollout check, live E2E verification, and rollback contract

### CIA impact assessment before enabling Phase 2B-2D

- **Confidentiality:** Eliminates ambient host credential exposure to AI workers by removing host env/home mounts and mediating API auth through the host broker. Risk to watch: broker error messages or audit details must never echo injected headers or prompt text.
- **Integrity:** Prevents untrusted workers from mutating host files outside `/work` or tampering with `/etc/safo` policy. Risk to watch: post-run worktree scan and hardened host git must block poisoned `.git` pointers or special files from affecting host git runs.
- **Availability:** Container startup, memory/PID caps, or broker timeouts can interrupt legitimate builds or stall dispatch if limits are too tight or containers leak. Risk to watch: every limit is configurable, cleanup is verified via `podman container exists`, and Phase 2D starts opt-in (`--backend podman`) before any mandatory policy flip.

### Live E2E verification gates (required before marking Phases 2B-2D live)

Mocks and unit tests are necessary but never sufficient to declare Stage 2 live. Each phase must pass live end-to-end checks on a host with rootless Podman installed:

1. **Phase 2B live gate:**
   - Pull the published worker image by `@sha256:` digest, verify Cosign signature and SPDX SBOM attestation against the GYST workflow OIDC identity, and run `safo-podman-check --json` (must exit `0` with `"rootless": true`).
   - Run the image under `--read-only --cap-drop=ALL --security-opt=no-new-privileges:true --network=none --tmpfs=/tmp:rw,noexec,nosuid,nodev,size=64m` and verify `id -u` is non-zero, `ruff --version` and `mypy --version` succeed, and outbound TCP fails immediately.
2. **Phase 2C live gate:**
   - Start the host egress broker on a real `0600` Unix socket, mount it into a `--network=none` container, and confirm:
     - An allowlisted request succeeds with host-injected auth while `env` and `/proc/self/environ` inside the container hold zero secrets.
     - A disallowed host, disallowed HTTP method, disallowed path, oversized payload, and HTTP 3xx redirect each fail closed with coded refusals.
     - `safo-audit-chain verify --ledger <path> --json` exits `0` and shows the allow/deny events without secret material.
3. **Phase 2D live gate:**
   - Run one real opt-in `--backend podman` worker task on a throwaway worktree, confirm `/etc/safo/worker-policy.json` blocks `--backend host` downgrade, confirm a planted FIFO/symlink/hardlink in the worktree fails closed with exit `2` before launch, confirm `podman ps -a` shows zero leftover `safo-iso-*` containers after both normal exit and forced timeout, and run the Daybreak cyber-tier review to `S1`/`S2` clear.

### Automatic and operator rollback criteria

Rollback is triggered immediately if any of the following occurs during live soak:
- Any `podman container exists` cleanup verification fails or leaves orphaned `safo-iso-*` containers.
- Any secret-shaped string or auth header leaks into container stdout/stderr, broker error replies, or `safo-audit-chain`.
- Any false-positive policy refusal blocks normal Tier-1 host runs when `--backend podman` is not enabled.
- Container startup or broker latency exceeds the soak budget (target < 3 seconds startup overhead) or causes repeated timeouts on standard tasks.

**Rollback procedure (zero data loss):**
1. During opt-in rollout: stop passing `--backend podman` (runners immediately return to existing Tier-1 host execution with zero state migration).
2. If `/etc/safo/worker-policy.json` was enabled: administrator restores the backed-up previous `/etc/safo/worker-policy.json` (or removes the Tier-2 mandate file) and runs `safo-system-policy status --json` to confirm clean state.
3. Preserve all `safo-audit-chain` ledger and checkpoint files intact for post-incident inspection; never delete or truncate audit logs during rollback.

---

## Portable edition parity (`ChiefGyk3D/Strategic-Herding-of-IT-Tasks#408`)

Every component of this Stage 2 architecture is designed for direct portability to the portable edition (SHIT):
- **Zero hard-coded environment details:** Registry paths, image digests, allowlisted model API endpoints, auth profile names, resource limits, and policy file paths are all configuration-driven.
- **Pluggable runtime and runners:** The Unix-domain socket egress broker protocol and `/etc/safo` (or configurable system policy directory) precedence contract are client-neutral and work with any containerized AI CLI or CI worker.
- **Shared validation:** The OWASP Threat Dragon v2 JSON schema test (`tests/test_threat_models.py`) and GYST `threat-model.yml` / `container-release.yml` workflows port directly with zero maintainer-specific constants.
