# SPDX-License-Identifier: Apache-2.0
"""A pre-clone check around `git-bouncer` (`bouncer`): scan first, clone only the attested commit (issue #736).

1. `run_check()` runs `bouncer scan <url> --ref <ref> --json` (an argument list, no shell, one deadline, capped output,
   an environment of PATH, an empty temporary HOME and the names in `checker_env_passthrough`), validates the exact
   answer (schema 1, the exact field set, verdict, outcome and exit code in agreement, the checker's own target equal to
   the requested one, findings reconciled with the counts) and returns a `Verified`. `Verified` can only be made
   here, in this process: it is the authority `acquire()` accepts.
2. It REFUSES, with a typed `PrecheckRefusal` carrying a short reason code, on anything but a clean pass (see the docs
   page for the list). A warning passes only with a `HumanException` bound to that commit and those operations.
3. `acquire()` fetches ONLY the attested commit with the configured absolute git binary into a fresh directory, with
   hooks, filters, LFS, submodules and every protocol except https off, checks that the commit and the tree equal the
   envelope BEFORE any file is checked out and again after, and removes the remote.
4. OFF by default and loud when off: `run_precheck()` then returns and records `skipped-by-config`.

The `Envelope` is a record of what was checked (finding ids only, never finding text). Its sha256 `content_sha256` is an
INTEGRITY check against accidents and NOT authentication: whoever can write the file can recompute it. So `acquire()`
never trusts an envelope read from disk: it takes a `Verified` from this process, or an `Envelope` whose signature an
injected `SignatureVerifier` accepts (interface only; the signing backends are #738). With no verifier a disk envelope
is refused with `no-signature-verifier`.

JSON from the scanner and from an envelope file is parsed with the repo's strict loader (`safo.bounded.loads`: size
and depth caps, NaN refused, a repeated key at any depth refused with reason `duplicate-json-key`).
"""

from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
import os
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

from safo import bounded, output, trust
from safo.errors import ConfigError, SafoError

SCHEMA_VERSION = 1
KNOWN_OPERATIONS = ("clone", "read", "build", "test", "run")
SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
MAX_OUTPUT_BYTES = 1_048_576
MAX_SCANNER_BINARY_BYTES = 256 * 1024 * 1024
SCANNER_HASH_TIMEOUT_SECONDS = 10.0
MAX_FINDINGS = 10_000
MAX_TTL_SECONDS = 86_400
CLOCK_SKEW_SECONDS = 60

# Reason codes of a refusal. Short, fixed, safe to log.
R_URL = "url-not-allowed"
R_REF = "ref-not-allowed"
R_OPS = "operations-not-allowed"
R_FAILED = "scan-failed"
R_INCOMPLETE = "scan-incomplete"
R_UNVERIFIED_BUILD = "unverified-build"
R_EXIT = "unexpected-exit-code"
R_WARN = "warn-without-exception"
R_TIMEOUT = "timeout"
R_START = "scanner-not-startable"
R_NOT_JSON = "not-json"
R_OVERSIZE = "output-too-large"
R_SCHEMA = "unknown-schema"
R_DUPLICATE_KEY = "duplicate-json-key"
R_MISMATCH = "verdict-exit-mismatch"
R_COMMIT = "missing-commit"
R_TREE = "missing-tree"
R_COUNTS = "bad-counts"
R_FINDINGS = "bad-findings"
R_VERSION = "missing-scanner-version"
R_EXCEPTION = "exception-not-bound"
R_DIGEST = "digest-mismatch"
R_EXPIRED = "expired"
R_POLICY = "policy-version-mismatch"
R_ENVELOPE = "malformed-envelope"
R_ACQUIRE = "acquire-failed"
R_COMMIT_MISMATCH = "commit-mismatch"
R_TREE_MISMATCH = "tree-mismatch"
R_REMOTE_LEFT = "remote-not-removed"
R_FIELDS = "unknown-or-missing-field"
R_TARGET = "target-mismatch"
R_UNSIGNED = "no-signature-verifier"
R_BAD_SIGNATURE = "signature-rejected"
R_AUTH = "unauthorized-input"
R_GIT = "git-not-trusted"

HEX_ID = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
FINDING_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.+-]{0,30}")
POLICY_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}")
SAFE_REF = re.compile(r"[A-Za-z0-9._/-]{1,200}")
SAFE_PATH = re.compile(r"/([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100}?)(?:\.git)?/?")
ASCII_PRINTABLE = re.compile(r"[\x21-\x7e]{1,300}")
ENV_NAME = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
HOST = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+")


class PrecheckRefusal(SafoError):
    """The check refuses to let the repository through. `reason` is one of the short `R_*` codes; the message never
    holds text taken from the scan output or the repository."""

    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"pre-clone check refused: {reason}" + (f" ({detail})" if detail else ""))
        self.reason = reason


@dataclass(frozen=True)
class PrecheckConfig:
    """Settings. Off by default; nothing here is tied to a machine, a host name or a path."""

    enabled: bool = False
    bouncer_command: tuple[str, ...] = ("bouncer",)
    # Absolute path of the git binary used to fetch. Required to acquire; never looked up on PATH.
    git_path: str = ""
    scan_timeout_seconds: int = 900
    git_timeout_seconds: int = 300
    allowed_hosts: tuple[str, ...] = ("github.com",)
    allowed_operations: tuple[str, ...] = ("clone", "read")
    scanner_pin: str = "1.1.2"
    runtime: str = "podman"
    policy_version: str = "1"
    ttl_seconds: int = 3600
    # Names (never values) copied from the caller's environment into the scanner's, which otherwise gets only PATH, an
    # empty temporary HOME and LC_ALL. EACH NAME WIDENS THE TRUST BOUNDARY: a container socket variable lets the
    # scanned repository's sandbox talk to that daemon. Default: none.
    checker_env_passthrough: tuple[str, ...] = ()
    snyk: bool = False
    scanner_sha256: str = ""

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any] | None) -> PrecheckConfig:
        """Build from a `precheck:` mapping (e.g. read from a YAML file by the caller). Unknown keys are an error."""
        raw = dict(raw or {})
        known = {f for f in cls.__dataclass_fields__}
        extra = sorted(set(raw) - known)
        if extra:
            raise ConfigError(f"precheck: unknown key {extra[0]!r}")
        cfg = cls(**{k: _tupled(v) for k, v in raw.items()})
        cfg.validate()
        return cfg

    def validate(self) -> None:
        if not isinstance(self.enabled, bool):
            raise ConfigError("precheck.enabled must be true or false")
        if not isinstance(self.snyk, bool):
            raise ConfigError("precheck.snyk must be true or false")
        _check_str_tuple("bouncer_command", self.bouncer_command, minimum=1)
        for name in ("scan_timeout_seconds", "git_timeout_seconds"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 7200:
                raise ConfigError(f"precheck.{name} must be a whole number of seconds from 1 to 7200")
        if isinstance(self.ttl_seconds, bool) or not isinstance(self.ttl_seconds, int):
            raise ConfigError("precheck.ttl_seconds must be a whole number of seconds")
        if not 1 <= self.ttl_seconds <= MAX_TTL_SECONDS:
            raise ConfigError(f"precheck.ttl_seconds must be from 1 to {MAX_TTL_SECONDS}")
        _check_str_tuple("allowed_hosts", self.allowed_hosts, minimum=1)
        for host in self.allowed_hosts:
            if not HOST.fullmatch(host) or _is_ip(host):
                raise ConfigError("precheck.allowed_hosts holds a name that is not a plain lower-case host name")
        _check_str_tuple("allowed_operations", self.allowed_operations, minimum=1)
        if any(op not in KNOWN_OPERATIONS for op in self.allowed_operations):
            raise ConfigError(f"precheck.allowed_operations: each must be one of {', '.join(KNOWN_OPERATIONS)}")
        if not isinstance(self.scanner_pin, str) or not VERSION.fullmatch(self.scanner_pin):
            raise ConfigError("precheck.scanner_pin must be a version string")
        if not isinstance(self.scanner_sha256, str) or (
            self.scanner_sha256 and not re.fullmatch(r"[0-9a-f]{64}", self.scanner_sha256)
        ):
            raise ConfigError("precheck.scanner_sha256 must be empty or 64 lowercase hexadecimal characters")
        if not isinstance(self.runtime, str) or self.runtime not in ("podman", "docker", "codespace", "auto"):
            raise ConfigError("precheck.runtime must be one of podman, docker, codespace, auto")
        if not isinstance(self.policy_version, str) or not POLICY_VERSION.fullmatch(self.policy_version):
            raise ConfigError("precheck.policy_version must be a short plain string")
        _check_str_tuple("checker_env_passthrough", self.checker_env_passthrough, minimum=0)
        if any(not ENV_NAME.fullmatch(n) for n in self.checker_env_passthrough):
            raise ConfigError("precheck.checker_env_passthrough holds a name that is not an upper-case variable name")
        if not isinstance(self.git_path, str) or (self.git_path and not os.path.isabs(self.git_path)):
            raise ConfigError("precheck.git_path must be an absolute path")


def _tupled(value: Any) -> Any:
    return tuple(value) if isinstance(value, list) else value


def _check_str_tuple(name: str, value: Any, *, minimum: int) -> None:
    if not isinstance(value, tuple) or len(value) < minimum or not all(isinstance(v, str) and v for v in value):
        raise ConfigError(f"precheck.{name} must be a list of non-empty strings")


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class HumanException:
    """A recorded human decision to accept a `warn` verdict: bound to one commit and to the operations it covers."""

    commit: str
    operations: tuple[str, ...]
    exception_id: str
    expires_at: datetime


@dataclass(frozen=True)
class Envelope:
    """What was scanned and what the verdict covers. Finding IDS only; never finding text."""

    source_url: str
    requested_ref: str
    commit: str
    tree: str
    verdict: str
    counts: dict[str, int]
    scanner_version: str
    policy_version: str
    allowed_operations: tuple[str, ...]
    created_at: str
    expires_at: str
    finding_ids: tuple[str, ...]
    exception_id: str | None = None
    exception_expires_at: str | None = None  # a warn is valid only until the human exception ends
    schema: int = SCHEMA_VERSION
    signature: str | None = None  # reserved hook, must be None in schema 1; see the module docstring
    content_sha256: str = field(default="")

    def body(self) -> dict[str, Any]:
        """Every field except the digest, as plain JSON values."""
        return {
            "schema": self.schema,
            "source_url": self.source_url,
            "requested_ref": self.requested_ref,
            "commit": self.commit,
            "tree": self.tree,
            "verdict": self.verdict,
            "counts": dict(self.counts),
            "scanner_version": self.scanner_version,
            "policy_version": self.policy_version,
            "allowed_operations": list(self.allowed_operations),
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "finding_ids": list(self.finding_ids),
            "exception_id": self.exception_id,
            "exception_expires_at": self.exception_expires_at,
            "signature": self.signature,
        }

    def digest(self) -> str:
        """sha256 over the canonical JSON of the body: an integrity check against accidents, NOT authentication (anyone
        who can write the file can recompute it)."""
        blob = json.dumps(self.body(), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(blob.encode("ascii")).hexdigest()

    def signing_payload(self) -> bytes:
        """The bytes a signature covers: the canonical body without the signature field (backends come in #738)."""
        body = {k: v for k, v in self.body().items() if k != "signature"}
        return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")

    def sealed(self) -> Envelope:
        return _replace(self, content_sha256=self.digest())

    def to_json(self) -> str:
        return json.dumps({**self.body(), "content_sha256": self.content_sha256}, sort_keys=True, indent=2) + "\n"


def _replace(env: Envelope, **changes: Any) -> Envelope:
    values = {f: getattr(env, f) for f in Envelope.__dataclass_fields__}
    values.update(changes)
    return Envelope(**values)


class SignatureVerifier(Protocol):
    """The interface a signature backend implements (#738). `payload` is `Envelope.signing_payload()`."""

    def verify(self, payload: bytes, signature: str) -> bool: ...


_MINT = object()


class Verified:
    """Proof that `run_check` ran the scanner in THIS process and it passed. It cannot be built from a dict or a file:
    the constructor needs a private token, and copying or pickling it is refused."""

    __slots__ = ("_envelope",)

    def __init__(self, token: object, envelope: Envelope) -> None:
        if token is not _MINT:
            raise TypeError("Verified is created only by run_check")
        self._envelope = envelope

    @property
    def envelope(self) -> Envelope:
        return self._envelope

    def __reduce_ex__(self, protocol: Any) -> Any:
        raise TypeError("Verified cannot be copied or pickled")


@dataclass(frozen=True)
class PrecheckResult:
    status: str  # "skipped-by-config" or "cleared"
    reason: str
    verified: Verified | None


@dataclass(frozen=True)
class Checkout:
    path: Path
    commit: str
    tree: str


def _utc(now: datetime | None) -> datetime:
    value = now or datetime.now(UTC)
    if value.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    return value.astimezone(UTC).replace(microsecond=0)


def _stamp(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_stamp(text: Any) -> datetime:
    if not isinstance(text, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", text):
        raise PrecheckRefusal(R_ENVELOPE, "time")
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        raise PrecheckRefusal(R_ENVELOPE, "time") from None


# ---------------------------------------------------------------------------------------------- inputs


def canonical_source(url: Any, allowed_hosts: Sequence[str]) -> str:
    """`https://host/owner/repo` for an https URL on an allowlisted host, else a refusal.

    No credentials, port other than 443, query, fragment or extra path; no IP literal; the host must be listed."""
    if not isinstance(url, str) or not ASCII_PRINTABLE.fullmatch(url):
        raise PrecheckRefusal(R_URL)
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise PrecheckRefusal(R_URL) from None
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or parts.username is not None or parts.password is not None:
        raise PrecheckRefusal(R_URL)
    if port not in (None, 443) or parts.query or parts.fragment or "@" in parts.netloc:
        raise PrecheckRefusal(R_URL)
    if not HOST.fullmatch(host) or _is_ip(host) or host not in allowed_hosts:
        raise PrecheckRefusal(R_URL)
    match = SAFE_PATH.fullmatch(parts.path)
    if not match or match.group(1) in (".", "..") or match.group(2) in (".", ".."):
        raise PrecheckRefusal(R_URL)
    return f"https://{host}/{match.group(1)}/{match.group(2)}"


def _check_ref(ref: Any) -> str:
    if not isinstance(ref, str) or not SAFE_REF.fullmatch(ref):
        raise PrecheckRefusal(R_REF)
    if ref.startswith(("-", "/")) or ".." in ref or ref.endswith(("/", ".lock")) or "//" in ref:
        raise PrecheckRefusal(R_REF)
    return ref


def _check_operations(requested: Sequence[str], config: PrecheckConfig) -> tuple[str, ...]:
    if not isinstance(requested, list | tuple) or not requested or not all(isinstance(op, str) for op in requested):
        raise PrecheckRefusal(R_OPS)  # types are checked before anything is hashed or sorted
    ops = tuple(sorted(set(requested)))
    if any(op not in KNOWN_OPERATIONS or op not in config.allowed_operations for op in ops):
        raise PrecheckRefusal(R_OPS)
    return ops


# ---------------------------------------------------------------------------------------------- scanner


def _verify_scanner_digest(fd: int, opened: os.stat_result, sha256: str) -> None:
    if opened.st_size > MAX_SCANNER_BINARY_BYTES:
        raise PrecheckRefusal(R_START, "digest")
    deadline = time.monotonic() + SCANNER_HASH_TIMEOUT_SECONDS
    digest = hashlib.sha256()
    total = 0
    while chunk := os.read(fd, 65536):
        total += len(chunk)
        if total > MAX_SCANNER_BINARY_BYTES or time.monotonic() > deadline:
            raise PrecheckRefusal(R_START, "digest")
        digest.update(chunk)
    final = os.fstat(fd)
    # Reading can update atime. Compare change and modification times at full precision.
    if (
        time.monotonic() > deadline
        or total != opened.st_size
        or not os.path.samestat(opened, final)
        or final.st_size != opened.st_size
        or final.st_mtime_ns != opened.st_mtime_ns
        or final.st_ctime_ns != opened.st_ctime_ns
        or digest.hexdigest() != sha256
    ):
        raise PrecheckRefusal(R_START, "digest")


def _checked_binary(path: str, reason: str, *, sha256: str = "") -> str:
    """Walk from / without symlinks or writable ancestors, including sticky directories."""
    if not isinstance(path, str) or not os.path.isabs(path):
        raise PrecheckRefusal(reason, "path")
    binary = Path(path)
    if ".." in binary.parts or binary.anchor != "/" or binary.parts[1:2] == ("tmp",):
        raise PrecheckRefusal(reason, "path")
    owners = {0, trust.effective_uid()}
    unsafe = trust.GROUP_OR_OTHER_WRITE | stat.S_ISUID | stat.S_ISGID
    try:
        for component in reversed(binary.parents):
            info = component.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid not in owners or info.st_mode & trust.GROUP_OR_OTHER_WRITE:
                raise PrecheckRefusal(reason, "type, owner or mode")
        info = binary.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in owners or info.st_mode & unsafe:
            raise PrecheckRefusal(reason, "type, owner or mode")
        if binary.resolve(strict=True) != binary or not os.access(binary, os.X_OK):
            raise PrecheckRefusal(reason, "executable")
        if sha256:
            if info.st_size > MAX_SCANNER_BINARY_BYTES:
                raise PrecheckRefusal(R_START, "digest")
            fd = os.open(binary, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as handle:
                opened = os.fstat(handle.fileno())
                if (
                    not os.path.samestat(info, opened)
                    or not stat.S_ISREG(opened.st_mode)
                    or opened.st_uid not in owners
                    or opened.st_mode & unsafe
                ):
                    raise PrecheckRefusal(reason, "type, owner or mode")
                _verify_scanner_digest(fd, opened, sha256)
    except (OSError, ValueError, RuntimeError):
        raise PrecheckRefusal(reason, "path") from None
    return str(binary)


def scanner_env(config: PrecheckConfig, home: str, environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """Use a fixed system PATH and reserve SNYK_TOKEN for explicit host scans."""
    source = os.environ if environ is None else environ
    env = {n: source[n] for n in config.checker_env_passthrough if n != "SNYK_TOKEN" and n in source}
    if config.snyk is True and "SNYK_TOKEN" in source:
        env["SNYK_TOKEN"] = source["SNYK_TOKEN"]
    env["PATH"] = os.pathsep.join(trust.SYSTEM_EXECUTABLE_DIRS)
    env["HOME"] = home
    env["LC_ALL"] = "C"
    return env


def _run_bounded(argv: list[str], env: dict[str, str], timeout: int) -> tuple[int, bytes]:
    """Run an argument list with no stdin; read stdout and stderr incrementally under one deadline.

    At most MAX_OUTPUT_BYTES + 1 bytes of stdout are ever held, and stderr is counted and thrown away; the moment either
    stream passes the cap, or the deadline passes, the whole process group is killed and the call is refused."""
    try:
        proc = subprocess.Popen(  # noqa: S603 - an argument list, never a shell string
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            start_new_session=True,
        )
    except OSError:
        raise PrecheckRefusal(R_START) from None

    def kill() -> None:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(proc.pid, signal.SIGKILL)
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                pipe.close()
        proc.wait()

    if proc.stdout is None or proc.stderr is None:  # not reachable: both were requested as pipes
        kill()
        raise PrecheckRefusal(R_START)
    deadline = time.monotonic() + timeout
    chunks: list[bytes] = []
    held = 0
    seen_err = 0
    reaped = False
    with selectors.DefaultSelector() as sel:
        sel.register(proc.stdout, selectors.EVENT_READ, ("out", proc.stdout.fileno()))
        sel.register(proc.stderr, selectors.EVENT_READ, ("err", proc.stderr.fileno()))
        while sel.get_map():
            left = deadline - time.monotonic()
            if left <= 0:
                kill()
                raise PrecheckRefusal(R_TIMEOUT)
            if proc.poll() is not None and not reaped:
                # The scanner has exited: anything still holding its pipes is a descendant, and is killed now.
                reaped = True
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(proc.pid, signal.SIGKILL)
            for key, _ in sel.select(timeout=min(left, 1.0)):
                name, fd = key.data
                data = os.read(fd, 65536)
                if not data:
                    sel.unregister(key.fileobj)
                    continue
                if name == "out":
                    chunks.append(data)
                    held += len(data)
                else:
                    seen_err += len(data)
                if held > MAX_OUTPUT_BYTES or seen_err > MAX_OUTPUT_BYTES:
                    kill()
                    raise PrecheckRefusal(R_OVERSIZE)
    try:
        proc.wait(timeout=max(deadline - time.monotonic(), 0.1))
    except subprocess.TimeoutExpired:
        kill()
        raise PrecheckRefusal(R_TIMEOUT) from None
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(proc.pid, signal.SIGKILL)  # a grandchild that outlived the scanner
    return proc.returncode, b"".join(chunks)


_CHECKER_FIELDS = frozenset(
    {
        "schema", "outcome", "verdict", "sandbox_only", "reason_codes", "target", "commit", "tree",
        "scanner_version", "counts", "problems", "findings",
    }
)  # fmt: skip


def _parse_json(out: bytes) -> dict[str, Any]:
    lines = [ln for ln in out.decode("utf-8", "replace").splitlines() if ln.strip()]
    if not lines:
        raise PrecheckRefusal(R_NOT_JSON)
    try:
        document = bounded.loads(lines[-1], MAX_OUTPUT_BYTES)
    except bounded.DuplicateKeyError:
        raise PrecheckRefusal(R_DUPLICATE_KEY) from None
    except ValueError:
        raise PrecheckRefusal(R_NOT_JSON) from None
    if not isinstance(document, dict):
        raise PrecheckRefusal(R_NOT_JSON)
    return document


def _parse_document(out: bytes) -> dict[str, Any]:
    document = _parse_json(out)
    if "schema" not in document or document["schema"] != SCHEMA_VERSION or isinstance(document["schema"], bool):
        raise PrecheckRefusal(R_SCHEMA)
    if set(document) != _CHECKER_FIELDS:
        raise PrecheckRefusal(R_FIELDS)
    return document


def _unverified(reasons: Any) -> bool:
    return isinstance(reasons, list) and any(
        isinstance(reason, str) and ("BUILD-UNVERIFIED" in reason or reason in {"SCAN-INCOMPLETE", "SANDBOX-ERROR"})
        for reason in reasons
    )


def _declared_counts(document: Mapping[str, Any]) -> dict[str, int]:
    raw = document.get("counts")
    if not isinstance(raw, dict) or set(raw) != set(SEVERITIES):
        raise PrecheckRefusal(R_COUNTS)
    for value in raw.values():
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 10_000_000:
            raise PrecheckRefusal(R_COUNTS)
    return {k: int(raw[k]) for k in SEVERITIES}


def _reconciled(document: Mapping[str, Any]) -> tuple[dict[str, int], tuple[str, ...]]:
    """The counts recomputed from the findings themselves, which must equal the declared counts exactly, and the ids."""
    declared = _declared_counts(document)
    findings = document.get("findings")
    if not isinstance(findings, list) or len(findings) > MAX_FINDINGS:
        raise PrecheckRefusal(R_FINDINGS)
    counted = dict.fromkeys(SEVERITIES, 0)
    ids: set[str] = set()
    for finding in findings:
        if not isinstance(finding, dict):
            raise PrecheckRefusal(R_FINDINGS)
        fid, severity = finding.get("id"), finding.get("severity")
        if not isinstance(fid, str) or not FINDING_ID.fullmatch(fid) or not isinstance(severity, str):
            raise PrecheckRefusal(R_FINDINGS)
        counted[severity if severity in SEVERITIES[:-1] else "unknown"] += 1
        ids.add(fid)
    if counted != declared:
        raise PrecheckRefusal(R_COUNTS)
    return counted, tuple(sorted(ids))


def _bind_exception(exception: HumanException, commit: str, ops: tuple[str, ...], now: datetime) -> None:
    covered = set(exception.operations)
    if (
        exception.commit != commit
        or not ops
        or not set(ops) <= covered
        or not FINDING_ID.fullmatch(exception.exception_id)
        or exception.expires_at.tzinfo is None
        or _utc(exception.expires_at) <= now
    ):
        raise PrecheckRefusal(R_EXCEPTION)


def run_check(
    config: PrecheckConfig,
    url: str,
    ref: str,
    operations: Sequence[str] = ("clone",),
    *,
    exception: HumanException | None = None,
    now: datetime | None = None,
    environ: Mapping[str, str] | None = None,
) -> Verified:
    """Run the scanner; return a `Verified` for a pass (or a warn with a bound human exception), else refuse."""
    config.validate()
    moment = _utc(now)
    source = canonical_source(url, config.allowed_hosts)
    requested_ref = _check_ref(ref)
    ops = _check_operations(operations, config)

    scanner, *args = config.bouncer_command
    if scanner == "bouncer":
        scanner = str(Path.home() / ".local/bin/bouncer")
    argv = [
        _checked_binary(scanner, R_START, sha256=config.scanner_sha256),
        *args,
        "scan",
        source,
        "--ref",
        requested_ref,
    ]
    if config.runtime != "auto":
        argv.extend(["--runtime", config.runtime])
    argv.append("--json")
    if config.snyk:
        argv.append("--snyk")
    home = tempfile.mkdtemp(prefix="safo-precheck-")  # an empty HOME, removed below: the scanner never sees ours
    try:
        code, out = _run_bounded(argv, scanner_env(config, home, environ), config.scan_timeout_seconds)
    finally:
        shutil.rmtree(home, ignore_errors=True)
    if code == 1:
        raise PrecheckRefusal(R_FAILED)
    if code == 2:
        early = _parse_json(out)
        if _unverified(early.get("reason_codes")):
            raise PrecheckRefusal(R_UNVERIFIED_BUILD)
        raise PrecheckRefusal(R_INCOMPLETE)
    if code == 3 and exception is None:
        raise PrecheckRefusal(R_WARN)
    if code not in (0, 3):
        raise PrecheckRefusal(R_EXIT)

    document = _parse_document(out)
    reasons = document["reason_codes"]
    if _unverified(reasons):
        raise PrecheckRefusal(R_UNVERIFIED_BUILD)
    if not isinstance(document["sandbox_only"], bool) or document["sandbox_only"]:
        raise PrecheckRefusal(R_INCOMPLETE)
    if document["scanner_version"] != config.scanner_pin:
        raise PrecheckRefusal(R_VERSION)
    verdict = document["verdict"]
    if (code, verdict, document["outcome"]) not in ((0, "pass", "pass"), (3, "warn", "warn")):
        raise PrecheckRefusal(R_MISMATCH)
    if document["target"] != source.removeprefix("https://"):
        raise PrecheckRefusal(R_TARGET)
    counts, ids = _reconciled(document)
    reasons = document["reason_codes"]
    if not isinstance(reasons, list) or reasons or document["problems"] != []:
        raise PrecheckRefusal(R_INCOMPLETE)
    expires = moment + timedelta(seconds=config.ttl_seconds)
    if verdict == "warn":
        if exception is None:  # unreachable: exit 3 without one was refused above; kept so it can never pass
            raise PrecheckRefusal(R_WARN)
        _bind_exception(exception, document["commit"], ops, moment)
        expires = min(expires, _utc(exception.expires_at))
    envelope = Envelope(
        source_url=source,
        requested_ref=requested_ref,
        commit=document["commit"],
        tree=document["tree"],
        verdict=verdict,
        counts=counts,
        scanner_version=document["scanner_version"],
        policy_version=config.policy_version,
        allowed_operations=ops,
        created_at=_stamp(moment),
        expires_at=_stamp(expires),
        finding_ids=ids,
        exception_id=exception.exception_id if verdict == "warn" and exception else None,
        exception_expires_at=_stamp(_utc(exception.expires_at)) if verdict == "warn" and exception else None,
    )
    check_attestation(envelope, config)  # the same rules `verify` applies to any envelope
    envelope = envelope.sealed()
    return Verified(_MINT, envelope)


def run_precheck(
    config: PrecheckConfig,
    url: str,
    ref: str,
    operations: Sequence[str] = ("clone",),
    *,
    exception: HumanException | None = None,
    now: datetime | None = None,
    record: Callable[[dict[str, str]], None] | None = None,
) -> PrecheckResult:
    """The entry point. Off by default: then it returns (and records, loudly) a skipped-by-config result."""
    if not config.enabled:
        result = PrecheckResult("skipped-by-config", "precheck.enabled is false: this source was NOT checked", None)
        _record(record, {"check": "skipped", "reason": "disabled-by-config", "status": result.status})
        return result
    verified = run_check(config, url, ref, operations, exception=exception, now=now)
    envelope = verified.envelope
    _record(record, {"check": "cleared", "verdict": envelope.verdict, "commit": envelope.commit})
    return PrecheckResult("cleared", "scanned and attested", verified)


def _record(record: Callable[[dict[str, str]], None] | None, entry: dict[str, str]) -> None:
    if record is not None:
        record(entry)
        return
    output.write(sys.stderr, "safo precheck: " + " ".join(f"{k}={v}" for k, v in sorted(entry.items())))


# ---------------------------------------------------------------------------------------------- envelope


_ENVELOPE_KEYS = frozenset(Envelope.__dataclass_fields__)


def envelope_from_json(text: str) -> Envelope:
    """Parse an envelope strictly: exact keys, exact types. Does not check the digest or expiry (see `verify`)."""
    if not isinstance(text, str) or len(text) > MAX_OUTPUT_BYTES:
        raise PrecheckRefusal(R_ENVELOPE)
    try:
        raw = bounded.loads(text, MAX_OUTPUT_BYTES)
    except bounded.DuplicateKeyError:
        raise PrecheckRefusal(R_DUPLICATE_KEY) from None
    except ValueError:
        raise PrecheckRefusal(R_ENVELOPE) from None
    if not isinstance(raw, dict) or set(raw) != _ENVELOPE_KEYS:
        raise PrecheckRefusal(R_ENVELOPE)
    if raw["schema"] != SCHEMA_VERSION or isinstance(raw["schema"], bool):
        raise PrecheckRefusal(R_SCHEMA)
    strings = ("source_url", "requested_ref", "commit", "tree", "verdict", "scanner_version", "policy_version")
    stamps = ("created_at", "expires_at", "content_sha256")
    if not all(isinstance(raw[k], str) for k in (*strings, *stamps)):
        raise PrecheckRefusal(R_ENVELOPE)
    for key in ("exception_id", "exception_expires_at"):
        if raw[key] is not None and not isinstance(raw[key], str):
            raise PrecheckRefusal(R_ENVELOPE)
    if raw["signature"] is not None and not isinstance(raw["signature"], str):
        raise PrecheckRefusal(R_ENVELOPE)
    for key in ("allowed_operations", "finding_ids"):
        if not isinstance(raw[key], list) or not all(isinstance(v, str) for v in raw[key]):
            raise PrecheckRefusal(R_ENVELOPE)
    if not isinstance(raw["counts"], dict):
        raise PrecheckRefusal(R_ENVELOPE)
    counts = _declared_counts({"counts": raw["counts"]})
    return Envelope(
        source_url=raw["source_url"],
        requested_ref=raw["requested_ref"],
        commit=raw["commit"],
        tree=raw["tree"],
        verdict=raw["verdict"],
        counts=counts,
        scanner_version=raw["scanner_version"],
        policy_version=raw["policy_version"],
        allowed_operations=tuple(raw["allowed_operations"]),
        created_at=raw["created_at"],
        expires_at=raw["expires_at"],
        finding_ids=tuple(raw["finding_ids"]),
        exception_id=raw["exception_id"],
        exception_expires_at=raw["exception_expires_at"],
        schema=raw["schema"],
        signature=raw["signature"],
        content_sha256=raw["content_sha256"],
    )


def _str_tuple(value: Any) -> bool:
    return isinstance(value, tuple) and all(isinstance(v, str) for v in value)


_STRING_FIELDS = (
    "source_url",
    "requested_ref",
    "commit",
    "tree",
    "verdict",
    "scanner_version",
    "policy_version",
    "created_at",
    "expires_at",
    "content_sha256",
)


def check_attestation(envelope: Envelope, config: PrecheckConfig) -> None:
    """The ONE place that says what a pass or a warn means. `run_check` builds an envelope from the checker's answer
    and calls this; `verify` calls it on any envelope handed to `acquire`. No clock here: time rules are in `verify`."""
    e = envelope
    for name, reason in (("commit", R_COMMIT), ("tree", R_TREE), ("scanner_version", R_VERSION)):
        if not isinstance(getattr(e, name), str):
            raise PrecheckRefusal(reason)
    if not (
        isinstance(e.schema, int)
        and not isinstance(e.schema, bool)
        and all(isinstance(getattr(e, n), str) for n in _STRING_FIELDS)
        and isinstance(e.counts, dict)
        and _str_tuple(e.allowed_operations)
        and _str_tuple(e.finding_ids)
        and all(isinstance(v, str) or v is None for v in (e.exception_id, e.exception_expires_at, e.signature))
    ):
        raise PrecheckRefusal(R_ENVELOPE, "field types")
    if e.schema != SCHEMA_VERSION:
        raise PrecheckRefusal(R_SCHEMA)
    if canonical_source(e.source_url, config.allowed_hosts) != e.source_url:
        raise PrecheckRefusal(R_URL)
    _check_ref(e.requested_ref)
    if not HEX_ID.fullmatch(e.commit):
        raise PrecheckRefusal(R_COMMIT)
    if not HEX_ID.fullmatch(e.tree):
        raise PrecheckRefusal(R_TREE)
    if HEX_ID.fullmatch(e.requested_ref) and e.requested_ref != e.commit:
        raise PrecheckRefusal(R_COMMIT_MISMATCH)
    counts = _declared_counts({"counts": e.counts})
    if counts["critical"] or counts["high"] or counts["unknown"]:
        raise PrecheckRefusal(R_FAILED)
    if e.verdict not in ("pass", "warn"):
        raise PrecheckRefusal(R_ENVELOPE, "verdict")
    if (e.verdict == "pass") == bool(counts["medium"]):  # a pass has no medium finding, a warn has at least one
        raise PrecheckRefusal(R_COUNTS)
    if not VERSION.fullmatch(e.scanner_version) or e.scanner_version != config.scanner_pin:
        raise PrecheckRefusal(R_VERSION)
    if not POLICY_VERSION.fullmatch(e.policy_version):
        raise PrecheckRefusal(R_ENVELOPE, "policy version")
    if not all(FINDING_ID.fullmatch(f) for f in e.finding_ids):
        raise PrecheckRefusal(R_FINDINGS)
    # One id may name many findings (the checker repeats an id per file), so ids are a unique set that must be there
    # when there are findings, and cannot be more than the findings the counts declare.
    if len(set(e.finding_ids)) != len(e.finding_ids) or (sum(counts.values()) == 0) != (not e.finding_ids):
        raise PrecheckRefusal(R_FINDINGS)
    if len(e.finding_ids) > sum(counts.values()):
        raise PrecheckRefusal(R_FINDINGS)
    if _check_operations(e.allowed_operations, config) != e.allowed_operations:
        raise PrecheckRefusal(R_OPS)
    created, expires = _parse_stamp(e.created_at), _parse_stamp(e.expires_at)
    if expires <= created or (expires - created).total_seconds() > MAX_TTL_SECONDS:
        raise PrecheckRefusal(R_ENVELOPE, "lifetime")
    if e.verdict == "pass":
        if e.exception_id is not None or e.exception_expires_at is not None:
            raise PrecheckRefusal(R_ENVELOPE, "exception on a pass")
    else:
        if e.exception_id is None or e.exception_expires_at is None:
            raise PrecheckRefusal(R_WARN)
        if not FINDING_ID.fullmatch(e.exception_id):
            raise PrecheckRefusal(R_EXCEPTION)
        if expires > _parse_stamp(e.exception_expires_at):
            raise PrecheckRefusal(R_ENVELOPE, "outlives its exception")


def verify(
    envelope: Envelope,
    config: PrecheckConfig,
    operations: Sequence[str],
    *,
    now: datetime | None = None,
) -> None:
    """Refuse unless the envelope is intact, valid, unexpired, for this policy and covers every operation asked for."""
    moment = _utc(now)
    check_attestation(envelope, config)
    if envelope.content_sha256 != envelope.digest():
        raise PrecheckRefusal(R_DIGEST)
    created, expires = _parse_stamp(envelope.created_at), _parse_stamp(envelope.expires_at)
    if created > moment + timedelta(seconds=CLOCK_SKEW_SECONDS):
        raise PrecheckRefusal(R_ENVELOPE, "created in the future")
    if moment >= expires:
        raise PrecheckRefusal(R_EXPIRED)
    if envelope.exception_expires_at is not None and moment >= _parse_stamp(envelope.exception_expires_at):
        raise PrecheckRefusal(R_EXPIRED)
    if envelope.policy_version != config.policy_version:
        raise PrecheckRefusal(R_POLICY)
    if not set(_check_operations(operations, config)) <= set(envelope.allowed_operations):
        raise PrecheckRefusal(R_OPS)


# ---------------------------------------------------------------------------------------------- acquisition

_GIT_HARDENING = (
    "core.hooksPath=/dev/null",
    "core.fsmonitor=false",
    "core.symlinks=false",
    "core.protectNTFS=true",
    "core.protectHFS=true",
    "protocol.allow=never",
    "protocol.https.allow=always",
    "filter.lfs.required=false",
    "filter.lfs.smudge=",
    "filter.lfs.process=",
    "filter.lfs.clean=",
    "submodule.recurse=false",
    "http.followRedirects=false",
    "fetch.recurseSubmodules=false",
    "transfer.fsckObjects=true",
    "advice.detachedHead=false",
)
_REF = "refs/precheck/attested"


# Test seams, never parameters of the public API: a test replaces these to reach a local bare repository.
_PROTOCOLS = "https"


def _remote_url(envelope: Envelope) -> str:
    return envelope.source_url


def _git_env(git: str) -> dict[str, str]:
    return {
        "PATH": os.path.dirname(git),
        "HOME": "/nonexistent",
        "XDG_CONFIG_HOME": "/nonexistent",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ALLOW_PROTOCOL": _PROTOCOLS,
        "GIT_LFS_SKIP_SMUDGE": "1",
        "LC_ALL": "C",
    }


def check_git(path: str) -> str:
    """Validate the configured git executable without a PATH lookup."""
    return _checked_binary(path, R_GIT)


def acquire(
    authority: Verified | Envelope,
    config: PrecheckConfig,
    dest: Path,
    operations: Sequence[str] = ("clone",),
    *,
    now: datetime | None = None,
    signature_verifier: SignatureVerifier | None = None,
) -> Checkout:
    """Fetch only the attested commit into the fresh directory `dest`, verify it, remove the remote.

    `authority` is either a `Verified` made by `run_check` in this process, or an `Envelope` read from somewhere else,
    which is accepted only if `signature_verifier` accepts its signature. A disk envelope with no verifier is refused:
    the digest alone proves nothing about who wrote it. `dest` must not exist; this function creates it (mode 0700) and
    removes it again on any failure, so a refused checkout leaves nothing behind."""
    git_path = check_git(config.git_path)
    if isinstance(authority, Verified):
        envelope = authority.envelope
    elif isinstance(authority, Envelope):
        envelope = authority
        if signature_verifier is None:
            raise PrecheckRefusal(R_UNSIGNED)
        if not envelope.signature or not signature_verifier.verify(envelope.signing_payload(), envelope.signature):
            raise PrecheckRefusal(R_BAD_SIGNATURE)
    else:
        raise PrecheckRefusal(R_AUTH)
    verify(envelope, config, operations, now=now)
    url = _remote_url(envelope)
    dest = Path(dest)
    if not dest.is_absolute() or dest.exists() or dest.is_symlink() or not dest.parent.is_dir():
        raise PrecheckRefusal(R_ACQUIRE, "destination")
    env = _git_env(git_path)
    prefix = [git_path]
    for setting in _GIT_HARDENING:
        prefix += ["-c", setting]
    if "file" in _PROTOCOLS.split(":"):
        prefix += ["-c", "protocol.file.allow=always"]

    parent = dest.parent
    owners = {0, trust.effective_uid()}
    try:
        for anc in (*reversed(parent.parents), parent):
            ainfo = anc.lstat()
            if (
                not stat.S_ISDIR(ainfo.st_mode)
                or ainfo.st_uid not in owners
                or (ainfo.st_mode & trust.GROUP_OR_OTHER_WRITE and not trust._private_group_dir(ainfo, allowed=True))
            ):
                raise PrecheckRefusal(R_ACQUIRE, "untrusted or writable destination ancestor")
        if parent.resolve(strict=True) != parent:
            raise PrecheckRefusal(R_ACQUIRE, "symlinked destination parent")
        parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        raise PrecheckRefusal(R_ACQUIRE, "parent unavailable") from exc

    try:
        os.mkdir(dest.name, 0o700, dir_fd=parent_fd)
        created = os.stat(dest.name, dir_fd=parent_fd, follow_symlinks=False)
        dest_id = (created.st_dev, created.st_ino)
    finally:
        os.close(parent_fd)

    def _same_dest(expected_id: tuple[int, int]) -> bool:
        try:
            st = dest.lstat()
        except OSError:
            return False
        return stat.S_ISDIR(st.st_mode) and (st.st_dev, st.st_ino) == expected_id

    start_mono = time.monotonic()

    def git(*args: str, inside: bool = True) -> str:
        if not _same_dest(dest_id):
            raise PrecheckRefusal(R_ACQUIRE, "destination replaced")
        argv = [*prefix, *(["-C", str(dest)] if inside else []), *args]
        code, out = _run_bounded(argv, env, config.git_timeout_seconds)
        if not _same_dest(dest_id):
            raise PrecheckRefusal(R_ACQUIRE, "destination replaced")
        if code != 0:
            raise PrecheckRefusal(R_ACQUIRE, args[0])
        return out.decode("utf-8", "replace").strip()

    def check(name: str, expected: str, reason: str) -> None:
        if git("rev-parse", "--verify", "--quiet", name) != expected:
            raise PrecheckRefusal(reason)

    ok = False
    try:
        git("init", "--quiet", "--template=", str(dest), inside=False)
        git("remote", "add", "origin", url)
        git(
            "fetch",
            "--depth=1",
            "--no-tags",
            "--no-recurse-submodules",
            "--no-write-fetch-head",
            "origin",
            f"{envelope.commit}:{_REF}",
        )
        # Re-check envelope expiry using elapsed wall time after fetch before checking out files.
        elapsed = time.monotonic() - start_mono
        post_now = (now + timedelta(seconds=elapsed)) if now is not None else None
        verify(envelope, config, operations, now=post_now)
        # Before a single file is checked out: the fetched commit and its tree are the attested ones.
        check(f"{_REF}^{{commit}}", envelope.commit, R_COMMIT_MISMATCH)
        check(f"{envelope.commit}^{{tree}}", envelope.tree, R_TREE_MISMATCH)
        # Re-check envelope expiry immediately before checkout.
        elapsed = time.monotonic() - start_mono
        verify(envelope, config, operations, now=(now + timedelta(seconds=elapsed)) if now is not None else None)
        git("checkout", "--quiet", "--detach", envelope.commit)
        check("HEAD^{commit}", envelope.commit, R_COMMIT_MISMATCH)
        check("HEAD^{tree}", envelope.tree, R_TREE_MISMATCH)
        git("remote", "remove", "origin")
        if git("remote"):
            raise PrecheckRefusal(R_REMOTE_LEFT)
        # Final expiry verification before accepting checkout (otherwise finally cleans up dest).
        elapsed = time.monotonic() - start_mono
        verify(envelope, config, operations, now=(now + timedelta(seconds=elapsed)) if now is not None else None)
        ok = True
    finally:
        if not ok and _same_dest(dest_id):
            shutil.rmtree(dest, ignore_errors=True)  # only remove the exact directory inode this call created
    return Checkout(path=dest, commit=envelope.commit, tree=envelope.tree)
