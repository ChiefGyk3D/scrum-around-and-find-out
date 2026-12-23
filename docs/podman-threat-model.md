# Tier-2 Podman worker isolation threat model

> **Status: Phase 2A living baseline (issue #1227, Part of #1132, companion `ChiefGyk3D/Strategic-Herding-of-IT-Tasks#408`).**
> This document is the human-readable companion to the machine-readable OWASP Threat Dragon v2 model in
> [docs/threat-models/podman-worker-isolation.json](https://github.com/ChiefGyk3D/scrum-around-and-find-out/blob/main/docs/threat-models/podman-worker-isolation.json)
> and the Phase 2B-2D engineering specification in [Tier-2 Podman Stage 2 architecture](podman-stage2-architecture.md).
> Every control below is marked **V** (verified in code/tests on `main` today), **P** (planned for Phases 2B-2D with named verification gates), or **I** (inferred or external to this repository).
> This threat model is a ranked analysis of abuse cases and verification gates, not a complete security audit.

## Scope, method, and limits

**In scope:** Stage 1 rootless Podman execution (`src/safo/podman.py`, `docs/podman-isolation.md`), root-owned system policy resolution (`src/safo/system_policy.py`), append-only audit chaining (`src/safo/audit_chain.py`), host worker runners (`src/safo/codexrun.py`, `src/safo/agyrun.py`, `src/safo/clauderun.py`), and the Stage 2 design for the hardened worker OCI image (Phase 2B), host-side auth and egress broker (Phase 2C), and opt-in `--backend podman` runner wiring (Phase 2D).

**Out of scope:** Linux kernel zero-day isolation (containers share the host kernel), remote model provider internal security, the separate hardware-key billed broker path (modeled in [Gemini broker: threat model](gemini-broker-threat-model.md)), and overall SAFO board/Action controls (modeled in [SAFO threat model](safo-threat-model.md)).

**Method and limits:**
- Ranked by impact and exploit prerequisites (a high-impact risk requiring a heavy prerequisite ranks below a reachable risk with fewer prerequisites).
- Untrusted data (issues, pull request diffs, repository files, logs, model output) is treated strictly as evidence, never as instruction.
- No active probing or penetration testing was performed; all verified claims rest on static code inspection and repository unit tests.
- No secrets, private hostnames, private IP addresses, machine serials, or live credentials appear in this model or its artifacts.
- Approval to execute live tests is never inferred from silence, CI success, or another agent's verdict.

## Architecture and trust boundaries

```mermaid
flowchart LR
    subgraph EXT["Untrusted External Inputs and Remote Services"]
        UNTRUSTED["Untrusted Repo and Issue Content"]
        REMOTE["Remote Model APIs and BladeRunner"]
    end

    subgraph SYS["Root-Owned Host Policy (/etc/safo)"]
        POLICY["/etc/safo Immutable Policy Store"]
    end

    subgraph HOST["Host Workstation (Unprivileged Maintainer Account)"]
        WORKTREE["Bind-Mounted Git Worktree"]
        RUNNER["Host Workstation Runner"]
        BROKER["Host Auth and Egress Broker"]
        AUDIT["safo-audit-chain Append-Only Ledger"]
    end

    subgraph CTR["Rootless Podman Worker Container (--network=none)"]
        WORKER["Rootless Podman Worker Container"]
    end

    UNTRUSTED -->|"Untrusted repo/PR text"| WORKTREE
    POLICY -->|"Worker policy"| RUNNER
    POLICY -->|"Egress allowlist"| BROKER
    WORKTREE -->|"/work RW + RO .git boundary"| WORKER
    RUNNER -->|"Lifecycle and bounded stdio"| WORKER
    WORKER -->|"UDS 0600 (no secrets)"| BROKER
    BROKER -->|"Allowlisted HTTPS + host auth"| REMOTE
    RUNNER -->|"Lifecycle audit"| AUDIT
    BROKER -->|"Egress audit"| AUDIT
```

## Assets

| Id | Asset | Data class | Why it matters |
| --- | --- | --- | --- |
| A1 | Host credentials (model provider API keys, GitHub auth, SSH/GPG/cloud configs) | Secret | Direct unauthorized spend, repository takeover, or identity compromise |
| A2 | Host workstation filesystem outside `/work` and main repository `.git` metadata | Integrity-critical, Confidential | Escape from the worktree exposes private files or poisons git hooks/config |
| A3 | `/etc/safo` immutable policy store | Integrity-critical | Governs mandatory Tier-2 isolation floor and broker egress allowlists |
| A4 | `safo-audit-chain` append-only ledger and checkpoints | Integrity-critical | Tamper-evident record of container launches, policy denials, and egress calls |
| A5 | Mounted git worktree source code (`/work`) | Integrity-critical, Public or Private by repo | Unreviewed or poisoned edits could land in commits or run on the host |
| A6 | Worker OCI image and embedded toolchain | Integrity-critical | Compromised image executes across every Tier-2 worker run |
| A7 | Host workstation compute and model quota headroom | Availability, Cost | Fork bombs, stdout floods, or broker saturation stall work or burn quota |

## Actors

| Actor | Capabilities and constraints |
| --- | --- |
| Outside contributor (attacker-controlled text) | Submits issues, PR diffs, comments, or repository files read by AI workers; holds no host access or credentials |
| Prompt-injected or runaway AI worker inside container | Executes arbitrary commands inside the rootless container namespace with RW access to `/work` and access to one mounted broker UDS |
| Same-user host process | Runs as the maintainer's unprivileged UID on the host; can race user-owned paths and modify `~/.config/safo`, but cannot modify root-owned `/etc/safo` |
| Compromised upstream dependency or OCI image publisher | Controls bytes inside a base image, package, or moving tag unless pinned and verified |
| Compromised or malfunctioning remote API endpoint | Controls HTTP status codes, redirects, headers, and response body streams returned to the host broker |
| Other local unprivileged user | Shares the host OS without ownership of the maintainer's `0700`/`0600` files or sockets |
| Maintainer (owner and administrator) | Controls `/etc/safo` via root, reviews diffs, and holds sole merge authority |

## Trust boundaries

| Boundary ID | Boundary | What crosses it |
| --- | --- | --- |
| `tb-external` | External untrusted inputs and remote services | Untrusted repository/issue text enters worktrees; allowlisted HTTPS requests and untrusted API responses cross to/from remote endpoints |
| `tb-system-policy` | Root-owned `/etc/safo` to unprivileged host processes | Root-owned policy descriptors (`O_NOFOLLOW`, single-link, non-group/world-writable) dictate worker backend and broker allowlists |
| `tb-host` | Host workstation runner and broker to worker container | One RW `/work` bind mount, one `0600` per-run broker Unix socket, allowlisted non-secret env vars, and bounded stdout/stderr |
| `tb-container` | Rootless Podman container boundary (`--network=none`) | Containerized processes isolated by user/mount/PID/network namespaces, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, and cgroup limits |

## Ranked risk register and traceability matrix

Ranked 1 (highest priority) through 14 by impact and exploit prerequisites. All IDs match `docs/threat-models/podman-worker-isolation.json` (`t-p01` through `t-p14`).

| Rank | Id | Abuse case summary | Impact | CIA | STRIDE | MITRE ATT&CK | MITRE ATLAS | Status | Target phase |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | P01 | Indirect prompt injection triggers unauthorized tool abuse inside the worker container | High | C/I/A | Elevation of privilege | T1059 | AML.T0051.001, AML.T0053 | Open | 2A-2C |
| 2 | P02 | Credential exfiltration or secret leakage across the container-to-broker boundary | Critical | C | Information disclosure | T1552 | AML.T0025, AML.T0057 | Open | 2C |
| 3 | P03 | Unauthorized network egress or data leakage through the host auth and egress broker | High | C | Information disclosure | T1041 | AML.T0024, AML.T0057 | Open | 2C |
| 4 | P04 | Worktree mount escape via symlinks, hardlinks, special files, or shared `.git` object tampering | High | C/I | Tampering | T1611 | AML.T0025 | Open | 2D |
| 5 | P05 | Supply chain compromise of the worker OCI image or embedded toolchain | High | I/A | Tampering | T1195 | AML.T0010 | Open | 2B |
| 6 | P06 | Container escape to host via kernel flaw, UID 0 mapping, or retained capabilities | Critical | C/I/A | Elevation of privilege | T1611, T1548 | AML.T0025 | Open | 2D |
| 7 | P07 | Host policy bypass or silent downgrade from Tier-2 Podman to host execution | High | I | Tampering | T1562 | AML.T0053 | Open | 2D |
| 8 | P08 | Poisoned worktree artifacts execute on the host after container exit | High | I | Tampering | T1059 | AML.T0051.001 | Open | 2D |
| 9 | P09 | Resource exhaustion via fork bombs, memory/CPU abuse, stdout floods, or orphaned containers | Medium | A | Denial of service | T1496 | AML.T0029 | Open | 2A-2D |
| 10 | P10 | Host egress broker saturation, slow-client deadlock, or API quota exhaustion | Medium | A | Denial of service | T1496 | AML.T0029 | Open | 2C |
| 11 | P11 | Unauthorized local process connects to the broker socket or spoofs a worker class | Medium | C/I | Spoofing | T1552 | AML.T0040 | Open | 2C |
| 12 | P12 | Audit trail tampering, truncation, or silent omission of container and egress events | Medium | I | Repudiation | T1070 | AML.T0025 | Open | 2C-2D |
| 13 | P13 | Hostile, oversized, or redirect-poisoned upstream API responses corrupt broker or host state | Medium | I | Tampering | T1059 | AML.T0051, AML.T0054 | Open | 2C |
| 14 | P14 | Untrusted Podman binary, ambient environment, or default mounts expand container surface | Low | C/I | Spoofing | T1552 | AML.T0040 | Open | 2A (Verified) |

## Risks in detail

### P01: Indirect prompt injection triggers unauthorized tool abuse inside the worker container

- **Rank:** 1. **Impact:** High. **Status:** Open. **CIA:** C/I/A. **STRIDE:** Elevation of privilege. **ATT&CK:** `T1059`. **ATLAS:** `AML.T0051.001`, `AML.T0053`.
- **Abuse case:** An outside contributor embeds instructions inside a repository file, pull request diff, or issue that cause an AI worker to invoke tools to alter unrelated files, probe container mounts, or attempt unauthorized outbound API calls.
- **Prerequisites:** Any contributor able to author text in a repository or issue processed by the worker.
- **Mitigation:**
  - **V.** Tier-2 container flags (`--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--network=none`, `--env-host=false`) confine tool execution to the single mounted `/work` directory with zero host credentials (`src/safo/podman.py`).
  - **V.** Host-side brief scanning, untrusted-data framing, model output validation, and owner-only merge approval remain enforced (`src/safo/briefscan.py`, `src/safo/modelout.py`).
  - **P.** Phase 2C host auth and egress broker enforces strict per-class API allowlists outside the container.
- **Verification:** `tests/test_podman.py`, `tests/test_briefscan.py`, `tests/test_modelout.py`, and planned Phase 2C broker allowlist refusal tests.
- **Residual risk:** No container control can stop a model from acting on injected instructions within `/work`. Accepted by owner; mitigated downstream by independent review and Daybreak cyber-tier review before merge. Reopen on any unauthorized mutation escaping `/work`.

### P02: Credential exfiltration or secret leakage across the container-to-broker boundary

- **Rank:** 2. **Impact:** Critical. **Status:** Open. **CIA:** C. **STRIDE:** Information disclosure. **ATT&CK:** `T1552`. **ATLAS:** `AML.T0025`, `AML.T0057`.
- **Abuse case:** A compromised or prompt-injected worker attempts to read host credentials from environment variables, mounted home directories, echoed request headers, or broker error replies to exfiltrate API keys or GitHub tokens.
- **Prerequisites:** Code execution inside the worker container.
- **Mitigation:**
  - **V.** `src/safo/podman.py` rejects secret-shaped env keys (`_SECRET`), enforces `--env-host=false` and `--default-mounts-file=/dev/null`, refuses sensitive home subdirectories (`.ssh`, `.gnupg`, `.aws`, `.config`, `.kube`, `.docker`, `.gemini`, `.claude`, `.codex`), and validates exact container mounts via `podman inspect` before `start`.
  - **V.** `src/safo/audit_chain.py` rejects secret-shaped keys in detail objects.
  - **P.** Phase 2C host broker holds all credentials outside the container, scrubs inbound auth headers before injecting host credentials on the outbound TLS hop only, and emits closed coded error responses without raw upstream error bodies.
- **Verification:** `tests/test_podman.py` (`test_disallowed_env_key`, `test_sensitive_home_subdirs_refused`, `test_run_isolated_refuses_injected_mount`), `tests/test_audit_chain.py`, and planned Phase 2C broker credential-isolation tests.
- **Residual risk:** Memory-safety flaws in the host broker process or same-user host compromise sit outside container isolation. Reopen immediately on any credential string appearing in container env, logs, or broker replies.

### P03: Unauthorized network egress or data leakage through the host auth and egress broker

- **Rank:** 3. **Impact:** High. **Status:** Open. **CIA:** C. **STRIDE:** Information disclosure. **ATT&CK:** `T1041`. **ATLAS:** `AML.T0024`, `AML.T0057`.
- **Abuse case:** A worker running with `--network=none` attempts to smuggle worktree secrets or contact arbitrary external hosts by sending non-allowlisted hosts, methods, paths, HTTP redirects, or oversized payloads over the mounted Unix-domain socket.
- **Prerequisites:** Execution inside a Tier-2 worker container with access to the mounted broker Unix-domain socket.
- **Mitigation:**
  - **V.** `src/safo/podman.py` defaults to `--network=none` and rejects `host` and `bridge` networking.
  - **V.** `src/safo/netguard.py` pins DNS resolution once per connect and blocks link-local, cloud metadata, unspecified, and multicast targets (it intentionally permits loopback, private LAN, and CGNAT addresses for local-model endpoints).
  - **P.** Phase 2C broker enforces strict per-class HTTPS host/method/path allowlists, adds public-only IP checks for non-local profiles, refuses all HTTP 3xx redirects (zero credential carry), caps request/response payload sizes, and appends `egress_attempt`, `egress_result`, and `egress_deny` events to `safo-audit-chain`.
- **Verification:** `tests/test_podman.py` (`test_default_command`, `test_network_requires_opt_in`, `test_unsupported_network`), `tests/test_netguard.py`, and planned Phase 2C broker allowlist, redirect-refusal, and payload-cap tests.
- **Residual risk:** Sensitive repository data embedded inside a legitimate prompt to an allowlisted model endpoint cannot be blocked by network policy alone; brief scanning and repo-visibility routing remain the compensating controls.

### P04: Worktree mount escape via symlinks, hardlinks, special files, or shared .git object tampering

- **Rank:** 4. **Impact:** High. **Status:** Open. **CIA:** C/I. **STRIDE:** Tampering. **ATT&CK:** `T1611`. **ATLAS:** `AML.T0025`.
- **Abuse case:** An untrusted repository or same-user filesystem race plants symlinks, hardlinks, FIFOs, sockets, or device nodes in `/work` or abuses a writable `.git` pointer to read or modify host files outside `/work` or corrupt the main repository object store.
- **Prerequisites:** Untrusted checkout content inside the worktree or a same-user filesystem race before launch.
- **Mitigation:**
  - **V.** `src/safo/podman.py` walks every ancestor directory with `O_NOFOLLOW`, refuses `/`, `HOME`, and sensitive home subdirectories, rejects hardlinked regular files (including under `.git/objects`), caps scans at 250,000 entries and depth 128, re-verifies device/inode identity immediately before launch, and verifies exact mounts via `podman inspect`.
  - **P.** Phase 2D extends `_scan_tree` to reject out-of-tree symlinks, FIFOs, sockets, character/block devices, and setuid/setgid files, and enforces a detached or read-only `.git` common object boundary.
- **Verification:** `tests/test_podman.py` (`test_hardlink`, `test_scan_limit`, `test_swap_before_launch`, `test_recheck_worktree`, `test_run_isolated_refuses_injected_mount`), `tests/test_safegit.py`, and planned Phase 2D special-file and `.git` isolation tests.
- **Residual risk:** Podman receives a pathname resolved by the kernel at mount time, leaving a narrow same-user TOCTOU window between host verification and container mount. Owner accepts this residual while worktrees stay in private user-owned directories; reopen on any observed mount escape.

### P05: Supply chain compromise of the worker OCI image or embedded toolchain

- **Rank:** 5. **Impact:** High. **Status:** Open. **CIA:** I/A. **STRIDE:** Tampering. **ATT&CK:** `T1195`. **ATLAS:** `AML.T0010`.
- **Abuse case:** A compromised upstream base image, mutable container tag, or poisoned dependency package inside the worker OCI image runs malicious code across every Tier-2 worker invocation and tampers with `/work`.
- **Prerequisites:** Compromise of an upstream base image, registry tag, or package prior to build or pull.
- **Mitigation:**
  - **V.** `PodmanConfig(require_digest=True)` enforces immutable `@sha256:` image references and rejects `latest` unless explicitly opted in (`src/safo/podman.py`).
  - **P.** Phase 2B `Containerfile` pins its base image by SHA-256 digest, installs only a minimal hash-locked toolchain (`python3`, `git`, `ruff`, `mypy`, `rg`) under a 7-day dependency cooldown, runs as a non-root UID, and builds/publishes exclusively via GYST `container-release.yml` (hadolint, native multi-arch build with no Actions cache on publish, non-root and `--read-only` probes, Trivy SARIF scan, keyless Sigstore Cosign signing, SPDX SBOM attestation, and SLSA provenance).
- **Verification:** `tests/test_podman.py` (`test_image_policy`, `test_invalid_image`) and planned Phase 2B GYST `container-release.yml` + Cosign verification gates.
- **Residual risk:** A backdoor introduced into an upstream base image that survives the 7-day cooldown and Trivy scans remains possible; reopen on any Trivy High/Critical advisory or digest mismatch.

### P06: Container escape to host via kernel flaw, UID 0 mapping, or retained capabilities

- **Rank:** 6. **Impact:** Critical. **Status:** Open. **CIA:** C/I/A. **STRIDE:** Elevation of privilege. **ATT&CK:** `T1611`, `T1548`. **ATLAS:** `AML.T0025`.
- **Abuse case:** A compromised worker exploits retained Linux capabilities, setuid binaries, rootful Podman misconfiguration, or a host Linux kernel vulnerability to escape the container namespace onto the host workstation.
- **Prerequisites:** Arbitrary code execution inside the container plus either runtime misconfiguration or an unpatched host kernel vulnerability.
- **Mitigation:**
  - **V.** `src/safo/podman.py` `preflight` refuses effective UID 0 and requires an explicit boolean `rootless: true` from a verified root-owned system `podman` binary.
  - **V.** Every container launches with `--userns=keep-id`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--read-only`, `--tmpfs=/tmp:rw,noexec,nosuid,nodev`, `--init`, and default Seccomp filtering, with zero host fallback on error.
- **Verification:** `tests/test_podman.py` (`test_preflight`, `test_unverified_engine`, `test_uid_zero`, `test_system_binary`, `test_default_command`, `test_run_stops_on_failed_preflight`) and planned Phase 2D live rootless E2E verification.
- **Residual risk:** Rootless Podman shares the host kernel. Kernel zero-days are outside container isolation; host OS patching and optional VM/microVM isolation (future Tier 3) are the boundary backstops.

### P07: Host policy bypass or silent downgrade from Tier-2 Podman to host execution

- **Rank:** 7. **Impact:** High. **Status:** Open. **CIA:** I. **STRIDE:** Tampering. **ATT&CK:** `T1562`. **ATLAS:** `AML.T0053`.
- **Abuse case:** A same-user process or prompt-injected agent edits `~/.config/safo`, drops a symlink into `/etc/safo`, or triggers a Podman error attempting to force silent fallback to Tier-1 host execution with ambient host access.
- **Prerequisites:** Same-user write access on the host workstation or ability to induce a Podman preflight/launch error.
- **Mitigation:**
  - **V.** `src/safo/system_policy.py` gives root-owned `/etc/safo` strict precedence over `~/.config/safo`, walks every ancestor descriptor with `O_NOFOLLOW`, enforces root ownership, single hard link, non-group/world-writable modes, a 65,536-byte cap, and bounded JSON parsing, failing closed without user fallback on any tamper.
  - **V.** `src/safo/podman.py` `run_isolated` never retries on the host on any failure.
  - **P.** Phase 2D enforces `/etc/safo/worker-policy.json` floor precedence across `codexrun.py`, `agyrun.py`, and `clauderun.py` so CLI flags can only tighten, never downgrade, a mandatory Podman backend.
- **Verification:** `tests/test_system_policy.py`, `tests/test_podman.py` (`test_run_stops_on_failed_preflight`), and planned Phase 2D runner policy-precedence tests.
- **Residual risk:** Root can edit `/etc/safo`. Accepted by owner; reopen on any observed fallback to host execution when Tier 2 is mandated.

### P08: Poisoned worktree artifacts execute on the host after container exit

- **Rank:** 8. **Impact:** High. **Status:** Open. **CIA:** I. **STRIDE:** Tampering. **ATT&CK:** `T1059`. **ATLAS:** `AML.T0051.001`.
- **Abuse case:** A compromised worker plants malicious git hooks, git config keys, helper scripts, or test fixtures inside `/work` that persist after container teardown and execute unsandboxed when the host lead or maintainer inspects, commits, or tests the worktree.
- **Prerequisites:** Write access inside `/work` during a worker run, followed by host-side git or test invocation.
- **Mitigation:**
  - **V.** Host runners invoke git exclusively with hardened flags (hooks path set to `/dev/null`, fsmonitor disabled, external protocols disabled) and repository config allowlists (`src/safo/gitconfig.py`, `src/safo/codexrun.py`).
  - **V.** Heavy test suites for public repositories offload to BladeRunner via `safo-suite` rather than running unsandboxed on the laptop.
  - **V.** Independent code review and Daybreak cyber-tier review gate PRs before owner-approved merge.
  - **P.** Phase 2D masks `/work/.git` read-only in both `detached` and `ro-objects` modes and verifies a pre/post-run worktree boundary and `.git` pointer hash/inode snapshot before host handoff.
- **Verification:** `tests/test_safegit.py`, `tests/test_safegit_families.py`, `tests/test_codexrun.py`, `tests/test_review_gate.py`, and planned Phase 2D post-run worktree tests.
- **Residual risk:** Malicious logic written into ordinary source files that passes automated tests relies on independent review and Daybreak review.

### P09: Resource exhaustion via fork bombs, memory/CPU abuse, stdout floods, or orphaned containers

- **Rank:** 9. **Impact:** Medium. **Status:** Open. **CIA:** A. **STRIDE:** Denial of service. **ATT&CK:** `T1496`. **ATLAS:** `AML.T0029`.
- **Abuse case:** A runaway or hostile worker spawns unbounded processes, exhausts RAM or tmpfs, floods stdout/stderr, or hangs past its deadline to starve the host laptop or leave orphaned containers running.
- **Prerequisites:** Code execution inside the worker container.
- **Mitigation:**
  - **V.** `src/safo/podman.py` enforces `--pids-limit` (default 256, max 4096), `--cpus` (default 2.0, max 16), `--memory` (default 2048m), bounded `/tmp` tmpfs (`size=256m`), hard `timeout_s` (default 900s), and independent stdout/stderr byte caps (1 MiB default, max 64 MiB).
  - **V.** On timeout, output overflow, or abnormal exit, the runner kills the client process group, executes `podman kill` and `podman rm -f`, and confirms removal via `podman container exists` (failing closed if cleanup cannot be verified).
- **Verification:** `tests/test_podman.py` (`test_resource_bounds`, `test_custom_limits`, `test_output_overflow`, `test_timeout`, `test_run_isolated_kills_on_abnormal_exit`, `test_run_isolated_unverified_cleanup`, `test_run_isolated_storage_error_on_exists_fails_closed`).
- **Residual risk:** Tmpfs limits do not cap disk writes into the host-mounted `/work` directory. Accepted by owner; reopen if a runaway worker fills the host partition.

### P10: Host egress broker saturation, slow-client deadlock, or API quota exhaustion

- **Rank:** 10. **Impact:** Medium. **Status:** Open. **CIA:** A. **STRIDE:** Denial of service. **ATT&CK:** `T1496`. **ATLAS:** `AML.T0029`.
- **Abuse case:** A compromised or looping worker opens repeated concurrent connections, stalls reads/writes, or floods model inference calls through the Unix-domain socket to starve other workers or exhaust model subscription quotas.
- **Prerequisites:** Access to the worker's mounted broker Unix-domain socket.
- **Mitigation:**
  - **V.** SAFO's existing broker server and pool-guard implementations establish bounded connection caps, per-frame deadlines, and quota checks (`tests/test_broker_server.py`, `tests/test_broker_deadline.py`, `tests/test_poolguard.py`).
  - **P.** Phase 2C egress broker enforces per-run connection caps, strict read/write/upstream deadlines, request/response byte limits, per-run request budgets integrated with `safo-pool-guard`, and zero retry loops on HTTP 429.
- **Verification:** `tests/test_broker_server.py`, `tests/test_broker_deadline.py`, `tests/test_poolguard.py`, and planned Phase 2C broker concurrency, slow-client, and rate-cap unit tests.
- **Residual risk:** One misbehaving worker can exhaust its own per-run budget until the cap trips; other workers and host stability remain protected.

### P11: Unauthorized local process connects to the broker socket or spoofs a worker class

- **Rank:** 11. **Impact:** Medium. **Status:** Open. **CIA:** C/I. **STRIDE:** Spoofing. **ATT&CK:** `T1552`. **ATLAS:** `AML.T0040`.
- **Abuse case:** Another local user or a lower-privilege worker container connects to a higher-privilege broker socket or sends forged worker-class headers to reach disallowed external API endpoints.
- **Prerequisites:** Local filesystem access to the socket path or shared socket reuse across worker classes.
- **Mitigation:**
  - **V.** `src/safo/podman.py` `_verify_mounts` restricts container mounts strictly to the exact allowlisted set before container start.
  - **P.** Phase 2C broker creates a per-run `0700` directory and `0600` owner-only socket, checks `SO_PEERCRED` peer UID on every `accept()`, bind-mounts only that single socket file (never a shared directory), binds worker class and run ID server-side to the listener, and unlinks the socket on teardown.
- **Verification:** `tests/test_podman.py` (`test_run_isolated_refuses_injected_mount`) and planned Phase 2C `SO_PEERCRED`, socket-permission, per-run socket isolation, and server-bound class tests.
- **Residual risk:** Another host process running under the exact same UID can access the host socket during the run's lifetime. Accepted by owner; same-user host compromise is outside unprivileged container isolation.

### P12: Audit trail tampering, truncation, or silent omission of container and egress events

- **Rank:** 12. **Impact:** Medium. **Status:** Open. **CIA:** I. **STRIDE:** Repudiation. **ATT&CK:** `T1070`. **ATLAS:** `AML.T0025`.
- **Abuse case:** A same-user host process truncates, edits, or rolls back the local audit ledger to hide an unauthorized egress attempt or policy violation, or a crash during teardown omits closing records.
- **Prerequisites:** Same-user write access to the host audit directory or an unhandled crash/storage fault during logging.
- **Mitigation:**
  - **V.** `src/safo/audit_chain.py` pins the `0700` ledger directory under `flock`, enforces `0600` single-link files with `O_NOFOLLOW`, verifies the entire SHA-256 hash chain before every append, publishes an atomic sibling checkpoint, rolls back unanchored appends, and supports external anchor verification (`--anchor-seq` / `--anchor-hash`) plus one-way syslog export.
  - **V.** Host runners write a `started` ledger row before launching workers and fail closed (`exit 50`) when the closing ledger row fails.
  - **P.** Phase 2C/2D wire broker egress decisions and container lifecycle events directly into `safo-audit-chain`.
- **Verification:** `tests/test_audit_chain.py`, `tests/test_codexrun.py`, `tests/test_agyrun.py`, `tests/test_clauderun.py`, and planned Phase 2C/2D broker/container audit integration tests.
- **Residual risk:** A same-user host process can replace both the local ledger and its sibling checkpoint together unless checkpoints are exported or anchored off-host.

### P13: Hostile, oversized, or redirect-poisoned upstream API responses corrupt broker or host state

- **Rank:** 13. **Impact:** Medium. **Status:** Open. **CIA:** I. **STRIDE:** Tampering. **ATT&CK:** `T1059`. **ATLAS:** `AML.T0051`, `AML.T0054`.
- **Abuse case:** A compromised or misbehaving remote API endpoint or TLS-intercepting intermediary returns HTTP 3xx redirects, deeply nested JSON, control characters, or multi-gigabyte response streams to redirect credentials, exhaust host memory, or corrupt host logs.
- **Prerequisites:** Compromise or malfunction of an allowlisted upstream endpoint or CA trust store.
- **Mitigation:**
  - **V.** `src/safo/bounded.py` enforces byte and nesting depth caps with duplicate-key rejection; `src/safo/netguard.py` pins resolved IPs once per connect and blocks link-local, metadata, unspecified, and multicast addresses (while permitting loopback, private LAN, and CGNAT for local-model use); `src/safo/output.py` sanitizes control characters.
  - **P.** Phase 2C broker enforces system-store TLS verification with ambient proxy variables disabled, adds public-only IP checks for non-local HTTPS profiles, refuses all HTTP 3xx redirects, caps streamed response bytes and deadlines, and parses control metadata through bounded loaders.
- **Verification:** `tests/test_schema_caps.py`, `tests/test_duplicate_keys.py`, `tests/test_netguard.py`, `tests/test_output.py`, `tests/test_broker_vendor.py`, and planned Phase 2C hostile-upstream broker tests.
- **Residual risk:** Compromise of a trusted system CA or legitimate upstream model vendor sits outside local broker enforcement.

### P14: Untrusted Podman binary, ambient environment, or default mounts expand container surface

- **Rank:** 14. **Impact:** Low. **Status:** Open. **CIA:** C/I. **STRIDE:** Spoofing. **ATT&CK:** `T1552`. **ATLAS:** `AML.T0040`.
- **Abuse case:** A poisoned user `PATH` directory, ambient host environment variable, or default container mounts file silently injects host directories or secrets into a Tier-2 worker container.
- **Prerequisites:** Local write access to a user `PATH` directory or user container configuration file on the host workstation.
- **Mitigation:**
  - **V.** `src/safo/podman.py` resolves `podman` exclusively from root-owned non-writable system executable directories (`/usr/local/bin`, `/usr/bin`, `/bin`) with zero setuid/setgid bits, supplies a minimal fixed client environment (`PATH`, `HOME`, `XDG_RUNTIME_DIR`), passes `--default-mounts-file=/dev/null` and `--env-host=false`, and enforces two-phase `podman create` -> `podman inspect` exact mount allowlist verification -> `podman start --attach`.
- **Verification:** `tests/test_podman.py` (`test_untrusted_path`, `test_system_binary`, `test_default_mounts_file_disabled`, `test_run_isolated_sequence`, `test_run_isolated_refuses_injected_mount`, `test_run_isolated_refuses_bad_inspect`, `test_run_isolated_refuses_missing_required_mounts`).
- **Residual risk:** Compromise of root-owned system binaries is outside the unprivileged threat model; status moves to `Mitigated` once Phase 2D live rootless E2E verification confirms behavior against the installed engine.

## Residual risks and what was not covered

**Accepted architectural residuals (owner-owned):**
- **Shared host Linux kernel:** Rootless Podman isolates namespaces and capabilities, not kernel zero-days. A kernel escape would require VM-level isolation (future Tier 3).
- **Same-user host TOCTOU and socket access:** Another process running as the maintainer's UID on the host can still race user-owned paths or reach a user-owned host socket during a run.
- **In-worktree prompt injection:** A prompt-injected worker can still write subtle bugs inside `/work`; independent review, Daybreak cyber-tier review, and owner-only merge approval remain mandatory gates.
- **Legitimate API content leakage:** Network allowlists cannot inspect semantic confidentiality inside valid model prompts; brief scanning and repo-visibility routing remain required.

**What was not covered in Phase 2A:**
- No live container build, live UDS broker execution, or live rootless Podman E2E test was run for Phases 2B-2D (those artifacts do not exist yet; only Stage 1 code and tests on `main` were verified).
- No third-party container registry or vendor API infrastructure was audited or actively probed.

## Phase evolution log

This threat model is a **living document** updated as each Stage 2 phase lands:

| Phase | Tracking | Scope | Model update gate |
| --- | --- | --- | --- |
| Phase 1 (Shipped) | `#1132` / PR `#1148` | Standalone `src/safo/podman.py`, `safo-podman-check`, Stage 1 docs and unit tests | Captured as `[V]` verified baseline controls in Phase 2A |
| Phase 2A (Current) | `#1227` (companion SHIT `#408`) | OWASP Threat Dragon v2 model, threat analysis, Stage 2B-2D engineering spec, automated schema test | Establishes `P01`-`P14` baseline and verification contracts |
| Phase 2B (Planned) | Part of `#1132` | Digest-pinned worker `Containerfile` and GYST `container-release.yml` Cosign/SBOM/Trivy pipeline | Update `P05` controls from `[P]` to `[V]` with live Cosign/Trivy verification evidence |
| Phase 2C (Planned) | Part of `#1132` | Host auth and API-egress Unix-domain socket broker with per-class allowlists and `safo-audit-chain` logging | Update `P02`, `P03`, `P10`, `P11`, `P12`, `P13` with concrete test names and Daybreak review evidence |
| Phase 2D (Planned) | Part of `#1132` | Opt-in `--backend podman` in `codexrun.py`, `agyrun.py`, `clauderun.py`, `/etc/safo` precedence, worktree special-file/RO `.git` isolation, live E2E + rollback | Update `P04`, `P06`, `P07`, `P08`, `P14` to `[V]` and record live E2E evidence |
