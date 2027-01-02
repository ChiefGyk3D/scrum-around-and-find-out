# SPDX-License-Identifier: Apache-2.0
"""Pure-Python Tier-0 MCP JSON-RPC protocol security core (#1308).

Offline, zero-dependency defenses composing with `safo.mcp_confine`: tool-schema
SHA-256 pinning, fail-closed allowlist/argument validation, and response DLP quarantine.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from safo import bounded, unicode_quarantine
from safo.errors import SafoError

DEFAULT_MAX_PIN_BYTES, DEFAULT_MAX_CALL_BYTES, DEFAULT_MAX_STRING_LEN = 262_144, 65_536, 8_192
DEFAULT_CALL_MAX_DEPTH, DEFAULT_CALL_MAX_NODES = 8, 1_024

_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")
_PIN_FILE_ALLOWED_KEYS = frozenset({"version", "tools"})

_B = r"(?<![A-Za-z0-9])"
_AWS_PREFIX = "AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA"
_PEM_RE = re.compile(r"-{3,10}[ \t]{0,5}BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?[ \t]{0,5}-{3,10}", re.I)
_AUTH_RE = re.compile(
    r"(?i)\bauthorization[ \t]{0,3}[:=][ \t]{0,3}(?:bearer|basic|token|digest)[ \t]{1,3}[^\s'\"`]{8,}"
)
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("pem-private-key", _PEM_RE),
    ("github-token", re.compile(rf"{_B}(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{{20,}}")),
    ("github-pat", re.compile(rf"{_B}github_pat_[A-Za-z0-9_]{{20,}}")),
    ("gitlab-pat", re.compile(rf"{_B}glpat-[A-Za-z0-9_-]{{16,}}")),
    ("aws-access-key", re.compile(rf"{_B}(?:{_AWS_PREFIX})[A-Z0-9]{{16}}(?![A-Z0-9])")),
    ("doppler-token", re.compile(rf"{_B}dp\.(?:pt|st|sa|ct)\.[A-Za-z0-9]{{20,}}")),
    ("slack-token", re.compile(rf"{_B}xox[abprs]-[A-Za-z0-9-]{{10,}}")),
    ("openai-key", re.compile(rf"{_B}sk-[A-Za-z0-9_-]{{20,}}")),
    ("jwt-token", re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}")),
    ("auth-header", _AUTH_RE),
)

JsonTypeName = Literal["string", "integer", "number", "boolean", "array", "object", "null"]
MismatchReason = Literal["unpinned", "removed", "hash_mismatch", "duplicate_tool", "invalid_schema"]
TIER0_PROTOCOL_CAPABILITY: dict[str, Any] = {"tier": 0, "offline": True, "external_deps": (), "state": "library_only"}


class McpProtocolError(SafoError):
    """MCP protocol policy, pin file, or schema validation failure."""


@dataclass(frozen=True)
class ToolPinMismatch:
    tool_name: str
    reason: MismatchReason
    expected_hash: str | None = None
    actual_hash: str | None = None


@dataclass(frozen=True)
class PinVerificationResult:
    ok: bool
    verified_tools: tuple[str, ...]
    added_tools: tuple[str, ...]
    removed_tools: tuple[str, ...]
    mutated_tools: tuple[str, ...]
    mismatches: tuple[ToolPinMismatch, ...]


@dataclass(frozen=True)
class ArgumentRule:
    expected_type: JsonTypeName
    required: bool = False
    max_length: int | None = None
    nullable: bool = False


@dataclass(frozen=True)
class ToolPolicy:
    allowed_tools: frozenset[str]
    schemas: Mapping[str, Mapping[str, ArgumentRule]]
    max_string_length: int = DEFAULT_MAX_STRING_LEN
    max_depth: int = DEFAULT_CALL_MAX_DEPTH
    max_payload_bytes: int = DEFAULT_MAX_CALL_BYTES
    max_nodes: int = DEFAULT_CALL_MAX_NODES


@dataclass(frozen=True)
class ToolCallValidationResult:
    allowed: bool
    tool_name: str
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class ResponseInspectionResult:
    quarantined: bool
    reason: str | None
    payload: Mapping[str, Any] | None
    jsonrpc_id: str | int | None
    unicode_stripped_tags: int
    unicode_stripped_bidi: int
    unicode_stripped_zero_width: int
    unicode_stripped_ansi: int
    secret_classes: tuple[str, ...]


def _require_pos_ints(*pairs: tuple[int, str]) -> None:
    for value, name in pairs:
        if type(value) is not int or value <= 0:
            raise McpProtocolError(f"{name} must be a positive integer")


def _normalize_json_tree(value: Any, *, max_depth: int, max_nodes: int, max_string_len: int | None = None) -> Any:
    nodes = 0

    def _check_str(text: str, kind: str) -> str:
        try:
            text.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise McpProtocolError(f"invalid Unicode surrogate in JSON {kind}") from exc
        if max_string_len is not None and len(text) > max_string_len:
            raise McpProtocolError(f"{kind} exceeds maximum length")
        return text

    def _walk(node: Any, depth: int) -> Any:
        nonlocal nodes
        if depth > max_depth:
            raise McpProtocolError("JSON value exceeds max nesting depth")
        nodes += 1
        if nodes > max_nodes:
            raise McpProtocolError("JSON value exceeds max node count")
        if node is None or isinstance(node, bool | int):
            return node
        if isinstance(node, float):
            if not math.isfinite(node):
                raise McpProtocolError("non-finite float is not allowed")
            return node
        if isinstance(node, str):
            return _check_str(node, "string")
        if isinstance(node, list | tuple):
            return [_walk(item, depth + 1) for item in node]
        if isinstance(node, Mapping):
            out: dict[str, Any] = {}
            for k, v in node.items():
                if not isinstance(k, str):
                    raise McpProtocolError("JSON object keys must be strings")
                out[_check_str(k, "key")] = _walk(v, depth + 1)
            return out
        raise McpProtocolError(f"unsupported non-JSON type: {type(node).__name__}")

    return _walk(value, 0)


def canonical_tool_hash(
    tool_schema: Mapping[str, Any] | str | bytes,
    *,
    max_depth: int = unicode_quarantine.DEFAULT_MAX_DEPTH,
    max_nodes: int = 4_096,
    max_bytes: int = DEFAULT_MAX_PIN_BYTES,
) -> str:
    """Compute a deterministic SHA-256 digest of a canonicalized MCP tool definition."""
    _require_pos_ints((max_depth, "max_depth"), (max_nodes, "max_nodes"), (max_bytes, "max_bytes"))
    if isinstance(tool_schema, str | bytes):
        try:
            schema_obj: Any = bounded.loads(tool_schema, limit=max_bytes)
        except (ValueError, UnicodeError) as exc:
            raise McpProtocolError(f"invalid tool schema JSON: {exc}") from exc
    else:
        schema_obj = tool_schema
    if not isinstance(schema_obj, Mapping):
        raise McpProtocolError("tool schema must be a JSON object")
    name = schema_obj.get("name")
    if not isinstance(name, str) or not _TOOL_NAME_RE.fullmatch(name):
        raise McpProtocolError("tool schema requires a valid tool name")
    for field, kind in (("description", str), ("inputSchema", Mapping), ("annotations", Mapping)):
        if field in schema_obj and not isinstance(schema_obj[field], kind):
            raise McpProtocolError(f"tool schema {field} has invalid type")
    normalized = _normalize_json_tree(schema_obj, max_depth=max_depth, max_nodes=max_nodes)
    encoded = json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()
    if len(encoded) > max_bytes:
        raise McpProtocolError("canonical tool schema exceeds byte limit")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def _validate_pins_map(pins: Mapping[str, str]) -> dict[str, str]:
    if not isinstance(pins, Mapping):
        raise McpProtocolError("pinned_hashes must be a mapping")
    out: dict[str, str] = {}
    for name, digest in pins.items():
        if not isinstance(name, str) or not _TOOL_NAME_RE.fullmatch(name):
            raise McpProtocolError("invalid tool name in pin store")
        if not isinstance(digest, str) or not _DIGEST_RE.fullmatch(digest):
            raise McpProtocolError(f"invalid SHA-256 digest pin for tool {name!r}")
        out[name] = digest
    return out


def verify_tool_manifest(
    tools: Sequence[Mapping[str, Any]],
    pinned_hashes: Mapping[str, str],
    *,
    allow_removed: bool = False,
) -> PinVerificationResult:
    """Fail-closed verification of advertised MCP tools against pinned SHA-256 digests."""
    pins = _validate_pins_map(pinned_hashes)
    if isinstance(tools, str | bytes) or not isinstance(tools, Sequence):
        raise McpProtocolError("tools manifest must be a sequence of tool mappings")

    verified, added, mutated, mismatches = [], [], [], []
    seen: set[str] = set()
    for idx, tool in enumerate(tools):
        raw_name = tool.get("name") if isinstance(tool, Mapping) else None
        if not isinstance(raw_name, str) or not _TOOL_NAME_RE.fullmatch(raw_name):
            mismatches.append(ToolPinMismatch(f"<index:{idx}>", "invalid_schema"))
            continue
        if raw_name in seen:
            mismatches.append(ToolPinMismatch(raw_name, "duplicate_tool"))
            continue
        seen.add(raw_name)
        try:
            actual = canonical_tool_hash(tool)
        except McpProtocolError:
            mismatches.append(ToolPinMismatch(raw_name, "invalid_schema"))
            continue
        expected = pins.get(raw_name)
        if expected is None:
            added.append(raw_name)
            mismatches.append(ToolPinMismatch(raw_name, "unpinned", actual_hash=actual))
        elif not hmac.compare_digest(actual, expected):
            mutated.append(raw_name)
            mismatches.append(ToolPinMismatch(raw_name, "hash_mismatch", expected, actual))
        else:
            verified.append(raw_name)

    removed = [name for name in sorted(pins) if name not in seen]
    if not allow_removed:
        mismatches.extend(ToolPinMismatch(name, "removed", pins[name]) for name in removed)
    return PinVerificationResult(
        not mismatches, tuple(verified), tuple(added), tuple(removed), tuple(mutated), tuple(mismatches)
    )


def _read_regular_pin_file(path: Path | str, max_bytes: int) -> bytes:
    """Read a regular pin file via component-by-component O_NOFOLLOW walk and fstat."""
    _require_pos_ints((max_bytes, "max_bytes"))
    raw_str = str(path)
    raw_path = Path(raw_str)
    if "\x00" in raw_str or ".." in raw_path.parts:
        raise McpProtocolError("pin file path contains NUL byte or parent traversal")
    parts = raw_path.absolute().parts
    if len(parts) < 2 or parts[0] != "/":
        raise McpProtocolError("pin file must be a regular file")
    cloexec = getattr(os, "O_CLOEXEC", 0)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | cloexec
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | cloexec
    dir_fd = -1
    fd = -1
    try:
        dir_fd = os.open("/", dir_flags)
        for comp in parts[1:-1]:
            child = os.open(comp, dir_flags, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = child
        fd = os.open(parts[-1], file_flags, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise McpProtocolError("pin file must be a regular file")
        if st.st_size > max_bytes:
            raise McpProtocolError("pin file exceeds maximum byte limit")
        chunks: list[bytes] = []
        total, cap = 0, max_bytes + 1
        while total < cap:
            chunk = os.read(fd, min(65_536, cap - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        data = b"".join(chunks)
    except McpProtocolError:
        raise
    except OSError as exc:
        raise McpProtocolError(f"cannot safely open pin file: {exc.strerror or exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)
        if dir_fd >= 0:
            os.close(dir_fd)
    if len(data) > max_bytes:
        raise McpProtocolError("pin file exceeds maximum byte limit")
    return data


class ToolPinStore:
    """Immutable store of pinned MCP tool schema hashes."""

    def __init__(self, pins: Mapping[str, str]) -> None:
        self._pins = _validate_pins_map(pins)

    @property
    def pins(self) -> Mapping[str, str]:
        return dict(self._pins)

    def expected_hash(self, tool_name: str) -> str | None:
        return self._pins.get(tool_name)

    def verify(self, tools: Sequence[Mapping[str, Any]], *, allow_removed: bool = False) -> PinVerificationResult:
        return verify_tool_manifest(tools, self._pins, allow_removed=allow_removed)

    @classmethod
    def from_file(cls, path: Path | str, *, max_bytes: int = DEFAULT_MAX_PIN_BYTES) -> ToolPinStore:
        raw = _read_regular_pin_file(path, max_bytes=max_bytes)
        try:
            doc = bounded.loads(raw, limit=max_bytes)
        except (ValueError, UnicodeError) as exc:
            raise McpProtocolError(f"invalid pin file JSON: {exc}") from exc
        if not isinstance(doc, Mapping) or set(doc.keys()) - _PIN_FILE_ALLOWED_KEYS:
            raise McpProtocolError("pin file must be a JSON object without unknown top-level keys")
        if doc.get("version") != 1 or type(doc.get("version")) is not int or not isinstance(doc.get("tools"), Mapping):
            raise McpProtocolError("pin file requires integer version 1 and a 'tools' mapping")
        return cls(doc["tools"])


def _matches_json_type(value: Any, expected: JsonTypeName, *, nullable: bool) -> bool:
    if value is None:
        return nullable or expected == "null"
    if expected == "boolean":
        return type(value) is bool
    if expected == "integer":
        return type(value) is int
    if expected == "number":
        return type(value) is int or (type(value) is float and math.isfinite(value))
    if expected == "string":
        return isinstance(value, str)
    return isinstance(value, list) if expected == "array" else (isinstance(value, Mapping) and expected == "object")


def validate_tool_call(tool_name: str, arguments: Mapping[str, Any], policy: ToolPolicy) -> ToolCallValidationResult:
    """Fail-closed validation of an MCP tool call against allowlist, schema, and bounds."""
    safe_name = tool_name if isinstance(tool_name, str) else "<non-string>"
    if not isinstance(tool_name, str) or not _TOOL_NAME_RE.fullmatch(tool_name):
        return ToolCallValidationResult(False, safe_name, ("invalid tool name",))
    if tool_name not in policy.allowed_tools:
        return ToolCallValidationResult(False, tool_name, ("tool not in allowlist",))
    if not isinstance(arguments, Mapping):
        return ToolCallValidationResult(False, tool_name, ("arguments must be an object",))
    schema = policy.schemas.get(tool_name)
    if schema is None:
        return ToolCallValidationResult(False, tool_name, ("no argument schema configured for tool",))

    reasons: list[str] = []
    try:
        _require_pos_ints(
            (policy.max_string_length, "max_string_length"),
            (policy.max_depth, "max_depth"),
            (policy.max_payload_bytes, "max_payload_bytes"),
            (policy.max_nodes, "max_nodes"),
        )
        norm = _normalize_json_tree(
            arguments, max_depth=policy.max_depth, max_nodes=policy.max_nodes, max_string_len=policy.max_string_length
        )
        if len(json.dumps(norm, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()) > (
            policy.max_payload_bytes
        ):
            reasons.append("arguments payload exceeds max_payload_bytes")
    except McpProtocolError as exc:
        reasons.append(str(exc))
    except ValueError:
        reasons.append("arguments payload cannot be serialized safely")

    for key in arguments:
        if not isinstance(key, str):
            reasons.append("argument key must be a string")
        elif key not in schema:
            reasons.append(f"unexpected argument {key!r}")
    for arg_name, rule in schema.items():
        if arg_name not in arguments:
            if rule.required:
                reasons.append(f"missing required argument {arg_name!r}")
            continue
        val = arguments[arg_name]
        if not _matches_json_type(val, rule.expected_type, nullable=rule.nullable):
            reasons.append(f"argument {arg_name!r} has wrong type (expected {rule.expected_type})")
        elif rule.max_length is not None and isinstance(val, str | list) and len(val) > rule.max_length:
            reasons.append(f"argument {arg_name!r} exceeds max_length")
    return ToolCallValidationResult(len(reasons) == 0, tool_name, tuple(reasons))


def _scan_secrets_in_tree(value: Any, canary_tokens: Sequence[str]) -> set[str]:
    if isinstance(canary_tokens, str | bytes):
        raise TypeError("canary_tokens must be a sequence of strings, not str or bytes")
    hits: set[str] = set()
    active_canaries = tuple(c for c in canary_tokens if isinstance(c, str) and c)
    leaf_vals: list[str] = []
    by_key: dict[str, list[str]] = {}

    def _check(text: str) -> None:
        hits.update(name for name, pat in _SECRET_PATTERNS if pat.search(text))
        if any(c in text for c in active_canaries):
            hits.add("canary-token")

    def _check_seq(items: list[str]) -> None:
        if len(items) > 1:
            _check("".join(items))
            _check("\n".join(items))

    def _walk(node: Any, parent_key: str | None = None) -> None:
        if isinstance(node, str):
            _check(node)
            leaf_vals.append(node)
            if parent_key is not None:
                by_key.setdefault(parent_key, []).append(node)
        elif isinstance(node, list | tuple):
            _check_seq([x for x in node if isinstance(x, str)])
            for item in node:
                _walk(item, parent_key)
        elif isinstance(node, Mapping):
            _check_seq([v for v in node.values() if isinstance(v, str)])
            for k, v in node.items():
                if isinstance(k, str):
                    _check(k)
                _walk(v, k if isinstance(k, str) else None)

    _walk(value)
    for seq in (leaf_vals, *by_key.values()):
        _check_seq(seq)
    return hits


def _q_response(
    reason: str,
    rpc_id: str | int | None = None,
    counts: tuple[int, int, int, int] = (0, 0, 0, 0),
    sec: tuple[str, ...] = (),
) -> ResponseInspectionResult:
    return ResponseInspectionResult(True, reason, None, rpc_id, *counts, sec)


def inspect_mcp_response(
    raw_bytes: bytes,
    *,
    max_bytes: int = unicode_quarantine.DEFAULT_MAX_TEXT_BYTES,
    max_depth: int = unicode_quarantine.DEFAULT_MAX_DEPTH,
    max_nodes: int = unicode_quarantine.DEFAULT_MAX_NODES,
    canary_tokens: Sequence[str] = (),
) -> ResponseInspectionResult:
    """Parse, quarantine, and DLP-screen a raw MCP JSON-RPC 2.0 response fail-closed."""
    if isinstance(canary_tokens, str | bytes):
        raise TypeError("canary_tokens must be a sequence of strings, not str or bytes")
    if not isinstance(raw_bytes, bytes) or type(max_bytes) is not int or max_bytes <= 0:
        return _q_response("response must be bytes with positive integer max_bytes")
    if len(raw_bytes) > max_bytes:
        return _q_response("response exceeds byte limit")
    try:
        parsed = bounded.loads(raw_bytes.decode("utf-8"), limit=max_bytes)
    except (UnicodeDecodeError, ValueError):
        return _q_response("unsafe or malformed JSON-RPC payload")
    if not isinstance(parsed, Mapping) or parsed.get("jsonrpc") != "2.0" or "id" not in parsed:
        return _q_response("missing or invalid JSON-RPC 2.0 envelope")
    if ("result" in parsed) == ("error" in parsed):
        return _q_response("JSON-RPC response must contain exactly one of result or error")
    if "error" in parsed:
        err = parsed["error"]
        if not isinstance(err, Mapping) or type(err.get("code")) is not int or not isinstance(err.get("message"), str):
            return _q_response("JSON-RPC error object must have integer code and string message")
    raw_id = parsed["id"]
    if raw_id is not None and (type(raw_id) is bool or not isinstance(raw_id, str | int)):
        return _q_response("JSON-RPC response id must be string, integer, or null")
    try:
        qres = unicode_quarantine.quarantine_json_value(
            parsed, max_depth=max_depth, max_nodes=max_nodes, max_text_bytes=max_bytes
        )
    except unicode_quarantine.QuarantineError:
        return _q_response("quarantine rejected response")
    clean_payload = qres.value
    clean_id = clean_payload.get("id") if isinstance(clean_payload, Mapping) else raw_id
    counts = (qres.stripped_tags, qres.stripped_bidi, qres.stripped_zero_width, qres.stripped_ansi)
    if clean_id != raw_id:
        return _q_response("corrupted_jsonrpc_id", None, counts)
    secret_hits = _scan_secrets_in_tree(clean_payload, canary_tokens)
    if secret_hits:
        return _q_response("secret or canary detected in response", None, counts, tuple(sorted(secret_hits)))
    return ResponseInspectionResult(False, None, clean_payload, clean_id, *counts, ())
