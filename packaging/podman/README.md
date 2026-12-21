# Tier-2 Podman Worker Base Image

This directory holds the hardened, digest-pinned Tier-2 rootless Podman shared
worker base image (`Containerfile.worker-base`) and its hash-locked Python
toolchain (`requirements-worker.lock`) for SAFO Stage 2B (`#1231`, Part of
`#1132`).

## Security Contract

The image implements the Stage 2B container contract from the Tier-2 Podman
architecture specification and OWASP Threat Dragon v2 threat model (`P01`,
`P04`, `P05`, `P06`, `P08`, `P14`):

- **Immutable base digest (`P05`, STRIDE Tampering, ATT&CK T1195, ATLAS AML.T0010):**
  Every `FROM` stage pins `docker.io/library/python:3.12.15-slim-trixie` by its
  exact multi-arch OCI manifest index SHA-256 digest
  (`sha256:a0f57064cbdcd6285fa45f51237ab0b35ea8ebaed06a1f5973e89e19dfb86704`,
  covering `linux/amd64` and `linux/arm64`). Floating tags (including
  `:latest`), unapproved base repositories/digests, and `ARG`-substituted
  `FROM` references are rejected by `tests/test_podman_containerfile.py`.
  Digest and package updates observe a minimum 7-day dependency cooldown.
- **Minimal deterministic toolchain (`P05`, `P06`):**
  - Multi-stage build installs `ruff` and `mypy` (and their exact runtime
    dependencies) into `/opt/venv` from `requirements-worker.lock` using
    `pip install --no-cache-dir --require-hashes --only-binary=:all: --no-deps`,
    then deletes `pip` and `ensurepip` from the final image.
  - System packages are limited to pinned Debian Trixie versions of
    `ca-certificates`, `git`, and `ripgrep` installed with
    `--no-install-recommends`, followed by immediate apt list and cache removal.
  - `su` is removed and all setuid/setgid bits are stripped across the rootfs
    (`find / -xdev -perm /6000 -type f -exec chmod a-s {} +`).
- **Zero entrypoint collision (`P06`):**
  `ENTRYPOINT []` clears any base entrypoint so `src/safo/podman.py` executes
  the exact verified worker command vector without passing it to an interpreter
  entrypoint.
- **Non-root static default and `--userns=keep-id` compatibility (`P06`, ATT&CK T1611/T1548):**
  Static `USER 10001:10001` passes standalone non-root gates while remaining
  compatible with runtime `--userns=keep-id` and `--user=<euid>:<egid>`.
  `/work`, `/workspace`, `/run/safo` (`0755`), and `/home/worker` (`0750`) are
  pre-created and owned by `10001:10001`.
- **Read-only rootfs and zero embedded secrets (`P01`, `P14`, CIA Confidentiality):**
  `HOME=/tmp`, `XDG_CACHE_HOME=/tmp/.cache`, `RUFF_CACHE_DIR=/tmp/.ruff_cache`,
  `MYPY_CACHE_DIR=/tmp/.mypy_cache`, and `PYTHONDONTWRITEBYTECODE=1` allow every
  tool to run cleanly under `--read-only --cap-drop=ALL
  --security-opt=no-new-privileges:true --network=none
  --tmpfs=/tmp:rw,noexec,nosuid,nodev,size=256m`. Zero credentials, SSH keys,
  tokens, or host config files exist in any layer.

## Local Build and Verification

Build from the repository root with rootless Podman using the minimal
`packaging/podman` build context:

```bash
podman build \
  --file packaging/podman/Containerfile.worker-base \
  --tag safo-worker-base:local \
  packaging/podman
```

Verify the hardened runtime contract locally:

```bash
podman run --rm \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  --network=none \
  --tmpfs=/tmp:rw,noexec,nosuid,nodev,size=64m \
  safo-worker-base:local /bin/sh -eu -c '
    id -u
    /usr/local/bin/python3 -I --version
    git --version
    ruff --version
    mypy --version
    rg --version
  '
podman run --rm \
  --user 0:0 \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  --network=none \
  safo-worker-base:local /usr/bin/find / -xdev -perm /6000 -type f
```

The second probe must print nothing and exit `0` (traversing `/root` and all
rootfs directories without suppressing errors).

## CI Build, Scan, Signing, and Provenance

`.github/workflows/container-worker.yml` invokes the commit-pinned
`ChiefGyk3D/git-your-ship-together` reusable `container-release.yml` workflow
with `egress-policy: block`, `hadolint: true`, `require-non-root: true`,
`probe-read-only: true`, and `trivy: true` (`CRITICAL,HIGH`, `exit-code: 1`).
Pull requests build, lint, test, and scan without pushing. Version tags (`v*`)
publish a multi-arch OCI index (`linux/amd64`, `linux/arm64`) to GHCR with no
Actions build cache, keyless Sigstore Cosign signatures, an SPDX SBOM
attestation, and SLSA build provenance.

Verify a published digest before pinning it in host policy:

```bash
IMAGE="ghcr.io/chiefgyk3d/safo-worker-base@sha256:<64-hex-digest>"
cosign verify "$IMAGE" \
  --certificate-identity-regexp '^https://github\.com/ChiefGyk3D/git-your-ship-together/\.github/workflows/container-release\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
cosign verify-attestation --type spdxjson "$IMAGE" \
  --certificate-identity-regexp '^https://github\.com/ChiefGyk3D/git-your-ship-together/\.github/workflows/container-release\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify "oci://$IMAGE" --owner ChiefGyk3D
```

## Portable Edition Parity

All paths, registry names, base digests, package pins, and runtime limits are
self-contained and free of maintainer-specific hostnames, hardware labels, or
accounts. The `Containerfile.worker-base`, `requirements-worker.lock`, static
validator tests (`tests/test_podman_containerfile.py`), and GYST
`container-release.yml` caller pattern port directly to the portable edition
(`ChiefGyk3D/Strategic-Herding-of-IT-Tasks`).
