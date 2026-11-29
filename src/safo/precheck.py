# SPDX-License-Identifier: Apache-2.0
"""A pre-clone check around `git-bouncer` (`bouncer`): scan first, clone only the attested commit (issue #736).

What it does, in order:

1. `scan()` runs `bouncer scan <url> --ref <ref> --json` (an argument list, no shell, a bounded time, a minimal
   environment), reads the one JSON answer and builds an `Envelope` that records exactly what was scanned: canonical
   source, requested ref, commit, tree, verdict, counts, scanner and policy version, the operations the verdict
   covers, a creation and an expiry time, and the finding IDS (never finding text: that text comes from the scanned
   repository and is hostile).
2. It REFUSES, with a typed `PrecheckRefusal` carrying a short reason code, on anything but a clean pass: a failed,
   incomplete or errored run (exit 1, 2 or any other code), a warning with no recorded human exception, a timeout,
   output that is not JSON, a missing or malformed commit or tree, an unknown schema, an unknown severity, a URL that
   is not https on an allowlisted host (IP literals and private names are never allowed), and an envelope that has
   expired, was edited, or does not cover the operation asked for. A warning passes only with a `HumanException`
   bound to that commit and those operations.
3. `acquire()` fetches ONLY the attested commit into a fresh directory with hooks, filters, LFS, submodules and every
   protocol except https switched off, checks that the commit and the tree equal the envelope BEFORE any file is
   checked out and again after, and removes the remote. A branch that moved after the scan has no effect: the fetch is
   by commit id.
4. The whole thing is OFF by default and loud when off: `run_precheck()` then returns a recorded
   `skipped-by-config` result and calls the `record` hook with it, so a skipped check is never silent.

The envelope carries a sha256 CONTENT DIGEST. That detects accidental or careless edits. It is NOT a signature and
proves nothing about who wrote the envelope: whoever can write the file can recompute the digest. The `signature`
field is a reserved hook that must stay None in schema 1 (an envelope with a signature is refused so that nobody
mistakes an unchecked value for a checked one). TODO(ChiefGyk3D/scrum-around-and-find-out#736): a detached signature,
tracked as a follow-up issue; no cryptography is invented here.

JSON from the scanner and from an envelope file is parsed with the repo's strict loader (`safo.bounded.loads`: size
and depth caps, NaN refused, a repeated key at any depth refused with reason `duplicate-json-key`), so no other reader
can see a different `verdict` or `commit` than this one.

Known limit (upstream, bouncer 1.1.0): the `--json` output of `bouncer scan` carries the commit but NOT the tree, the
scanner version or a schema field. The tree and the version are required here, so until upstream adds them (the
scanner's own report already holds the tree) a stock 1.1.0 result is refused with reason `missing-tree`. The scanner
version falls back to `bouncer --version`.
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
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from safo import bounded, output
from safo.errors import ConfigError, SafoError

SCHEMA_VERSION = 1
KNOWN_OPERATIONS = ("clone", "read", "build", "test", "run")
SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
MAX_OUTPUT_BYTES = 1_048_576
MAX_FINDINGS = 10_000
MAX_TTL_SECONDS = 86_400
CLOCK_SKEW_SECONDS = 60

# Reason codes of a refusal. Short, fixed, safe to log.
R_URL = "url-not-allowed"
R_REF = "ref-not-allowed"
R_OPS = "operations-not-allowed"
R_FAILED = "scan-failed"
R_INCOMPLETE = "scan-incomplete"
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
R_SIGNATURE = "signature-not-supported"
R_ENVELOPE = "malformed-envelope"
R_ACQUIRE = "acquire-failed"
R_COMMIT_MISMATCH = "commit-mismatch"
R_TREE_MISMATCH = "tree-mismatch"
R_REMOTE_LEFT = "remote-not-removed"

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
    scan_timeout_seconds: int = 900
    git_timeout_seconds: int = 300
    allowed_hosts: tuple[str, ...] = ("github.com",)
    allowed_operations: tuple[str, ...] = ("clone", "read")
    policy_version: str = "1"
    ttl_seconds: int = 3600
    # Names copied from the caller's environment into the scanner's. PATH and HOME are always copied.
    env_passthrough: tuple[str, ...] = ("DOCKER_HOST", "XDG_RUNTIME_DIR")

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
        if not isinstance(self.policy_version, str) or not POLICY_VERSION.fullmatch(self.policy_version):
            raise ConfigError("precheck.policy_version must be a short plain string")
        _check_str_tuple("env_passthrough", self.env_passthrough, minimum=0)
        if any(not ENV_NAME.fullmatch(n) for n in self.env_passthrough):
            raise ConfigError("precheck.env_passthrough holds a name that is not an upper-case variable name")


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
        """sha256 over the canonical JSON of the body. Tamper EVIDENCE only; it is not a signature."""
        blob = json.dumps(self.body(), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(blob.encode("ascii")).hexdigest()

    def sealed(self) -> Envelope:
        return _replace(self, content_sha256=self.digest())

    def to_json(self) -> str:
        return json.dumps({**self.body(), "content_sha256": self.content_sha256}, sort_keys=True, indent=2) + "\n"


def _replace(env: Envelope, **changes: Any) -> Envelope:
    values = {f: getattr(env, f) for f in Envelope.__dataclass_fields__}
    values.update(changes)
    return Envelope(**values)


@dataclass(frozen=True)
class PrecheckResult:
    status: str  # "skipped-by-config" or "cleared"
    reason: str
    envelope: Envelope | None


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
    if isinstance(requested, str) or not requested:
        raise PrecheckRefusal(R_OPS)
    ops = tuple(sorted(set(requested)))
    if any(op not in KNOWN_OPERATIONS or op not in config.allowed_operations for op in ops):
        raise PrecheckRefusal(R_OPS)
    return ops


# ---------------------------------------------------------------------------------------------- scanner


def scanner_env(config: PrecheckConfig, environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """The minimum environment: PATH, HOME and the configured names. No token, no proxy, no git variable."""
    source = os.environ if environ is None else environ
    names = ("PATH", "HOME", *config.env_passthrough)
    env = {n: source[n] for n in names if n in source}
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
    with selectors.DefaultSelector() as sel:
        sel.register(proc.stdout, selectors.EVENT_READ, ("out", proc.stdout.fileno()))
        sel.register(proc.stderr, selectors.EVENT_READ, ("err", proc.stderr.fileno()))
        while sel.get_map():
            left = deadline - time.monotonic()
            if left <= 0:
                kill()
                raise PrecheckRefusal(R_TIMEOUT)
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


def _scanner_version(config: PrecheckConfig, env: dict[str, str], document: Mapping[str, Any]) -> str:
    claimed = document.get("scanner_version")
    if claimed is None:
        code, out = _run_bounded([*config.bouncer_command, "--version"], env, 60)
        if code != 0:
            raise PrecheckRefusal(R_VERSION)
        claimed = out.decode("utf-8", "replace").strip().split()[-1] if out.strip() else None
    if not isinstance(claimed, str) or not VERSION.fullmatch(claimed):
        raise PrecheckRefusal(R_VERSION)
    return claimed


def _parse_document(out: bytes) -> dict[str, Any]:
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
    if "schema" in document and (document["schema"] != SCHEMA_VERSION or isinstance(document["schema"], bool)):
        raise PrecheckRefusal(R_SCHEMA)
    return document


def _counts(document: Mapping[str, Any]) -> dict[str, int]:
    raw = document.get("counts")
    if not isinstance(raw, dict) or set(raw) != set(SEVERITIES):
        raise PrecheckRefusal(R_COUNTS)
    for value in raw.values():
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 10_000_000:
            raise PrecheckRefusal(R_COUNTS)
    return {k: int(raw[k]) for k in SEVERITIES}


def _finding_ids(document: Mapping[str, Any]) -> tuple[str, ...]:
    findings = document.get("findings")
    if not isinstance(findings, list) or len(findings) > MAX_FINDINGS:
        raise PrecheckRefusal(R_FINDINGS)
    ids: set[str] = set()
    for finding in findings:
        fid = finding.get("id") if isinstance(finding, dict) else None
        if not isinstance(fid, str) or not FINDING_ID.fullmatch(fid):
            raise PrecheckRefusal(R_FINDINGS)
        ids.add(fid)
    return tuple(sorted(ids))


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


def scan(
    config: PrecheckConfig,
    url: str,
    ref: str,
    operations: Sequence[str] = ("clone",),
    *,
    exception: HumanException | None = None,
    now: datetime | None = None,
    environ: Mapping[str, str] | None = None,
) -> Envelope:
    """Run the scanner and return a sealed envelope for a pass (or a warn with a bound human exception), else refuse."""
    config.validate()
    moment = _utc(now)
    source = canonical_source(url, config.allowed_hosts)
    requested_ref = _check_ref(ref)
    ops = _check_operations(operations, config)

    env = scanner_env(config, environ)
    argv = [*config.bouncer_command, "scan", source, "--ref", requested_ref, "--json"]
    code, out = _run_bounded(argv, env, config.scan_timeout_seconds)
    if code == 1:
        raise PrecheckRefusal(R_FAILED)
    if code == 2:
        raise PrecheckRefusal(R_INCOMPLETE)
    if code == 3 and exception is None:
        raise PrecheckRefusal(R_WARN)
    if code not in (0, 3):
        raise PrecheckRefusal(R_EXIT)

    document = _parse_document(out)
    verdict = document.get("verdict")
    if (code, verdict) not in ((0, "pass"), (3, "warn")):
        raise PrecheckRefusal(R_MISMATCH)
    commit = document.get("commit")
    if not isinstance(commit, str) or not HEX_ID.fullmatch(commit):
        raise PrecheckRefusal(R_COMMIT)
    if HEX_ID.fullmatch(requested_ref) and requested_ref != commit:
        raise PrecheckRefusal(R_COMMIT_MISMATCH)
    tree = document.get("tree")
    if not isinstance(tree, str) or not HEX_ID.fullmatch(tree):
        raise PrecheckRefusal(R_TREE)
    counts = _counts(document)
    if counts["critical"] or counts["high"] or counts["unknown"]:
        raise PrecheckRefusal(R_FAILED)
    if (verdict == "pass") == bool(counts["medium"]):
        raise PrecheckRefusal(R_COUNTS)
    problems = document.get("problems", [])
    if not isinstance(problems, list) or problems:
        raise PrecheckRefusal(R_INCOMPLETE)
    ids = _finding_ids(document)
    version = _scanner_version(config, env, document)
    if verdict == "warn":
        if exception is None:  # unreachable: exit 3 without one was refused above; kept so it can never pass
            raise PrecheckRefusal(R_WARN)
        _bind_exception(exception, commit, ops, moment)

    expires = moment + timedelta(seconds=config.ttl_seconds)
    if verdict == "warn" and exception is not None:
        expires = min(expires, _utc(exception.expires_at))
    return Envelope(
        source_url=source,
        requested_ref=requested_ref,
        commit=commit,
        tree=tree,
        verdict=str(verdict),
        counts=counts,
        scanner_version=version,
        policy_version=config.policy_version,
        allowed_operations=ops,
        created_at=_stamp(moment),
        expires_at=_stamp(expires),
        finding_ids=ids,
        exception_id=exception.exception_id if verdict == "warn" and exception else None,
        exception_expires_at=_stamp(_utc(exception.expires_at)) if verdict == "warn" and exception else None,
    ).sealed()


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
    envelope = scan(config, url, ref, operations, exception=exception, now=now)
    _record(record, {"check": "cleared", "verdict": envelope.verdict, "commit": envelope.commit})
    return PrecheckResult("cleared", "scanned and attested", envelope)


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
    counts = _counts({"counts": raw["counts"]})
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


def verify(
    envelope: Envelope,
    config: PrecheckConfig,
    operations: Sequence[str],
    *,
    now: datetime | None = None,
) -> None:
    """Refuse unless the envelope is intact, unexpired, for this policy and covers every operation asked for."""
    moment = _utc(now)
    if envelope.schema != SCHEMA_VERSION:
        raise PrecheckRefusal(R_SCHEMA)
    if envelope.signature is not None:
        raise PrecheckRefusal(R_SIGNATURE)
    if envelope.content_sha256 != envelope.digest():
        raise PrecheckRefusal(R_DIGEST)
    if canonical_source(envelope.source_url, config.allowed_hosts) != envelope.source_url:
        raise PrecheckRefusal(R_URL)
    if not HEX_ID.fullmatch(envelope.commit):
        raise PrecheckRefusal(R_COMMIT)
    if not HEX_ID.fullmatch(envelope.tree):
        raise PrecheckRefusal(R_TREE)
    if envelope.verdict not in ("pass", "warn") or (envelope.verdict == "warn") != (envelope.exception_id is not None):
        raise PrecheckRefusal(R_WARN if envelope.verdict == "warn" else R_ENVELOPE)
    if not FINDING_ID.fullmatch(envelope.exception_id or "x") or not VERSION.fullmatch(envelope.scanner_version):
        raise PrecheckRefusal(R_ENVELOPE)
    if not all(FINDING_ID.fullmatch(f) for f in envelope.finding_ids):
        raise PrecheckRefusal(R_FINDINGS)
    created = _parse_stamp(envelope.created_at)
    expires = _parse_stamp(envelope.expires_at)
    if expires <= created or (expires - created).total_seconds() > MAX_TTL_SECONDS:
        raise PrecheckRefusal(R_ENVELOPE)
    if created > moment + timedelta(seconds=CLOCK_SKEW_SECONDS):
        raise PrecheckRefusal(R_ENVELOPE, "created in the future")
    if moment >= expires:
        raise PrecheckRefusal(R_EXPIRED)
    if (envelope.exception_id is None) != (envelope.exception_expires_at is None):
        raise PrecheckRefusal(R_ENVELOPE)
    if envelope.exception_expires_at is not None:
        exception_ends = _parse_stamp(envelope.exception_expires_at)
        if expires > exception_ends:
            raise PrecheckRefusal(R_ENVELOPE, "outlives its exception")
        if moment >= exception_ends:
            raise PrecheckRefusal(R_EXPIRED)
    if envelope.policy_version != config.policy_version:
        raise PrecheckRefusal(R_POLICY)
    ops = _check_operations(operations, config)
    if not set(ops) <= set(envelope.allowed_operations):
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
    "fetch.recurseSubmodules=false",
    "transfer.fsckObjects=true",
    "advice.detachedHead=false",
)
_REF = "refs/precheck/attested"


def _git_env(allow_file: bool) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "XDG_CONFIG_HOME": "/nonexistent",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ALLOW_PROTOCOL": "https:file" if allow_file else "https",
        "GIT_LFS_SKIP_SMUDGE": "1",
        "LC_ALL": "C",
    }


def acquire(
    envelope: Envelope,
    config: PrecheckConfig,
    dest: Path,
    operations: Sequence[str] = ("clone",),
    *,
    now: datetime | None = None,
    allow_file_transport: bool = False,
    source_override: str | None = None,
) -> Checkout:
    """Fetch only the attested commit into the fresh directory `dest`, verify it, remove the remote.

    `dest` must not exist; this function creates it (mode 0700) and removes it again on any failure, so a refused
    checkout leaves nothing behind. `allow_file_transport` and `source_override` exist for tests against a local bare
    repository and are refused unless both are given together."""
    verify(envelope, config, operations, now=now)
    if (source_override is None) != (not allow_file_transport):
        raise PrecheckRefusal(R_ACQUIRE, "file transport needs both parameters")
    url = source_override if source_override is not None else envelope.source_url
    dest = Path(dest)
    if not dest.is_absolute() or dest.exists() or dest.is_symlink() or not dest.parent.is_dir():
        raise PrecheckRefusal(R_ACQUIRE, "destination")
    env = _git_env(allow_file_transport)
    prefix = ["git"]
    for setting in _GIT_HARDENING:
        prefix += ["-c", setting]
    if allow_file_transport:
        prefix += ["-c", "protocol.file.allow=always"]
    timeout = config.git_timeout_seconds

    def git(*args: str, inside: bool = True) -> str:
        argv = [*prefix, *(["-C", str(dest)] if inside else []), *args]
        try:
            done = subprocess.run(  # noqa: S603 - an argument list, never a shell string
                argv, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, check=False
            )
        except (OSError, subprocess.SubprocessError):
            raise PrecheckRefusal(R_ACQUIRE) from None
        if done.returncode != 0:
            raise PrecheckRefusal(R_ACQUIRE, args[0])
        return done.stdout.decode("utf-8", "replace").strip()

    def check(name: str, expected: str, reason: str) -> None:
        if git("rev-parse", "--verify", "--quiet", name) != expected:
            raise PrecheckRefusal(reason)

    os.mkdir(dest, 0o700)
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
        # Before a single file is checked out: the fetched commit and its tree are the attested ones.
        check(f"{_REF}^{{commit}}", envelope.commit, R_COMMIT_MISMATCH)
        check(f"{envelope.commit}^{{tree}}", envelope.tree, R_TREE_MISMATCH)
        git("checkout", "--quiet", "--detach", envelope.commit)
        check("HEAD^{commit}", envelope.commit, R_COMMIT_MISMATCH)
        check("HEAD^{tree}", envelope.tree, R_TREE_MISMATCH)
        git("remote", "remove", "origin")
        if git("remote"):
            raise PrecheckRefusal(R_REMOTE_LEFT)
        ok = True
    finally:
        if not ok:
            shutil.rmtree(dest, ignore_errors=True)  # the exact directory this call created
    return Checkout(path=dest, commit=envelope.commit, tree=envelope.tree)
