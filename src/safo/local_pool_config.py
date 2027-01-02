# SPDX-License-Identifier: Apache-2.0
"""Fail-closed configuration schema and loader for the multi-node local LLM pool.

Reads `local-llm.yaml` (default `~/.config/safo/local-llm.yaml`) through SAFO's trusted-file
and strict-YAML loaders: no symlinks, no FIFOs, strict ownership/mode checks, size cap,
nesting depth cap, and rejection of duplicate keys, aliases, anchors, and merge keys.
Zero hostnames, LAN IPs, GPUs, or model names are hardcoded in this module.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from safo.errors import ConfigError
from safo.schema import _safe_load
from safo.trust import read_trusted_regular_file

MAX_CONFIG_BYTES = 256 * 1024
MAX_NODES = 64
MAX_MODELS_PER_NODE = 64
MAX_TAGS_PER_NODE = 32
MAX_CONCURRENCY = 64
MAX_NUM_CTX = 2_097_152
MIN_PRIORITY = -1000
MAX_PRIORITY = 1000
MAX_FAILURE_THRESHOLD = 20
MAX_COOLDOWN_SECONDS = 3600.0
MAX_URL_LENGTH = 256
MAX_MODEL_NAME_LENGTH = 128

NodeBackend = Literal["ollama", "llama-cpp", "llama-swap"]
VALID_BACKENDS: frozenset[str] = frozenset({"ollama", "llama-cpp", "llama-swap"})
UNLOAD_CAPABLE_BACKENDS: frozenset[str] = frozenset({"ollama", "llama-swap"})
GAMING_YIELD_TAG = "gaming-yield"

_NODE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_MODEL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_ALLOWED_TOP_KEYS = frozenset({"nodes", "failure_threshold", "cooldown_seconds", "prefer_warm_model"})
_ALLOWED_NODE_KEYS = frozenset({"name", "url", "backend", "models", "priority", "max_concurrency", "tags", "enabled"})
_ALLOWED_MODEL_KEYS = frozenset({"name", "num_ctx"})


class NodeAvailability(StrEnum):
    """Explicit 6-state availability for a local LLM node."""

    DISABLED = "disabled"
    UNCONFIGURED = "unconfigured"
    READY = "ready"
    BUSY = "busy"
    UNAVAILABLE = "unavailable"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ModelSpec:
    """One model and context-window pair served by a node."""

    name: str
    num_ctx: int


@dataclass(frozen=True)
class LocalNodeConfig:
    """Validated configuration for a single local LLM node."""

    name: str
    url: str
    backend: NodeBackend
    models: tuple[ModelSpec, ...]
    priority: int = 0
    max_concurrency: int = 1
    tags: frozenset[str] = frozenset()
    enabled: bool = True

    def supports(self, model: str, num_ctx: int) -> bool:
        """Return True when this node is configured to serve the exact (model, num_ctx) pair."""
        return any(spec.name == model and spec.num_ctx == num_ctx for spec in self.models)


@dataclass(frozen=True)
class LocalPoolConfig:
    """Validated configuration for the multi-node local LLM pool."""

    nodes: tuple[LocalNodeConfig, ...]
    failure_threshold: int = 3
    cooldown_seconds: float = 30.0
    prefer_warm_model: bool = True

    @property
    def is_configured(self) -> bool:
        """Return True when at least one node is configured."""
        return bool(self.nodes)


def default_pool_config_path(home: Path | None = None) -> Path:
    """Return the default user-level path for local-llm.yaml."""
    base = home if home is not None else Path.home()
    return base / ".config" / "safo" / "local-llm.yaml"


def _has_control_or_whitespace(text: str) -> bool:
    return any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def _require_int(value: object, *, field: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{field}: must be an integer")
    if value < minimum or value > maximum:
        raise ConfigError(f"{field}: must be between {minimum} and {maximum}")
    return value


def _require_bool(value: object, *, field: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{field}: must be a boolean")
    return value


def _require_positive_float(value: object, *, field: str, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ConfigError(f"{field}: must be a number")
    result = float(value)
    if not math.isfinite(result) or result <= 0.0 or result > maximum:
        raise ConfigError(f"{field}: must be finite, > 0, and <= {maximum}")
    return result


def _parse_backend(raw: object, *, field: str) -> NodeBackend:
    if raw == "ollama":
        return "ollama"
    if raw == "llama-cpp":
        return "llama-cpp"
    if raw == "llama-swap":
        return "llama-swap"
    raise ConfigError(f"{field}: must be one of ollama, llama-cpp, llama-swap")


def validate_node_url(raw: object, *, field: str = "url") -> str:
    """Validate an http/https node endpoint URL with no credentials or control characters."""
    if not isinstance(raw, str) or not raw:
        raise ConfigError(f"{field}: must be a non-empty string")
    if len(raw) > MAX_URL_LENGTH:
        raise ConfigError(f"{field}: exceeds maximum length ({MAX_URL_LENGTH})")
    if _has_control_or_whitespace(raw):
        raise ConfigError(f"{field}: must not contain whitespace or control characters")
    try:
        parsed = urlsplit(raw)
    except ValueError:
        raise ConfigError(f"{field}: malformed URL") from None
    if parsed.scheme not in ("http", "https"):
        raise ConfigError(f"{field}: scheme must be http or https")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ConfigError(f"{field}: credentials/userinfo in URL are not allowed")
    if not parsed.hostname:
        raise ConfigError(f"{field}: must include a host")
    try:
        port = parsed.port
    except ValueError:
        raise ConfigError(f"{field}: invalid port") from None
    if port is not None and not (1 <= port <= 65535):
        raise ConfigError(f"{field}: invalid port")
    if "?" in raw or "#" in raw or parsed.query or parsed.fragment:
        raise ConfigError(f"{field}: query and fragment are not allowed")
    return raw.rstrip("/")


def _parse_model(raw: object, *, field: str) -> ModelSpec:
    if not isinstance(raw, dict):
        raise ConfigError(f"{field}: must be a mapping")
    unknown = sorted(str(k) for k in (set(raw.keys()) - _ALLOWED_MODEL_KEYS))
    if unknown:
        raise ConfigError(f"{field}: unknown key(s): {', '.join(unknown)}")
    if "name" not in raw or "num_ctx" not in raw:
        raise ConfigError(f"{field}: requires 'name' and 'num_ctx'")
    name = raw["name"]
    if not isinstance(name, str) or len(name) > MAX_MODEL_NAME_LENGTH or not _MODEL_NAME_RE.fullmatch(name):
        raise ConfigError(f"{field}.name: invalid model name")
    num_ctx = _require_int(raw["num_ctx"], field=f"{field}.num_ctx", minimum=1, maximum=MAX_NUM_CTX)
    return ModelSpec(name=name, num_ctx=num_ctx)


def _parse_tags(raw: object, *, field: str) -> frozenset[str]:
    if not isinstance(raw, list):
        raise ConfigError(f"{field}: must be a list")
    if len(raw) > MAX_TAGS_PER_NODE:
        raise ConfigError(f"{field}: exceeds maximum tag count ({MAX_TAGS_PER_NODE})")
    tags: set[str] = set()
    for idx, item in enumerate(raw):
        if not isinstance(item, str) or not _TAG_RE.fullmatch(item):
            raise ConfigError(f"{field}[{idx}]: invalid tag")
        if item in tags:
            raise ConfigError(f"{field}[{idx}]: duplicate tag")
        tags.add(item)
    return frozenset(tags)


def _parse_node(raw: object, *, index: int) -> LocalNodeConfig:
    field = f"nodes[{index}]"
    if not isinstance(raw, dict):
        raise ConfigError(f"{field}: must be a mapping")
    unknown = sorted(str(k) for k in (set(raw.keys()) - _ALLOWED_NODE_KEYS))
    if unknown:
        raise ConfigError(f"{field}: unknown key(s): {', '.join(unknown)}")
    for required in ("name", "url", "backend", "models"):
        if required not in raw:
            raise ConfigError(f"{field}: missing required key '{required}'")

    name = raw["name"]
    if not isinstance(name, str) or not _NODE_NAME_RE.fullmatch(name):
        raise ConfigError(f"{field}.name: invalid node name")

    url = validate_node_url(raw["url"], field=f"{field}.url")
    backend = _parse_backend(raw["backend"], field=f"{field}.backend")

    models_raw = raw["models"]
    if not isinstance(models_raw, list) or not models_raw:
        raise ConfigError(f"{field}.models: must be a non-empty list")
    if len(models_raw) > MAX_MODELS_PER_NODE:
        raise ConfigError(f"{field}.models: exceeds maximum count ({MAX_MODELS_PER_NODE})")
    models: list[ModelSpec] = []
    seen_models: set[tuple[str, int]] = set()
    for midx, mraw in enumerate(models_raw):
        spec = _parse_model(mraw, field=f"{field}.models[{midx}]")
        key = (spec.name, spec.num_ctx)
        if key in seen_models:
            raise ConfigError(f"{field}.models[{midx}]: duplicate (name, num_ctx) entry")
        seen_models.add(key)
        models.append(spec)

    priority = _require_int(
        raw.get("priority", 0), field=f"{field}.priority", minimum=MIN_PRIORITY, maximum=MAX_PRIORITY
    )
    max_concurrency = _require_int(
        raw.get("max_concurrency", 1),
        field=f"{field}.max_concurrency",
        minimum=1,
        maximum=MAX_CONCURRENCY,
    )
    tags = _parse_tags(raw.get("tags", []), field=f"{field}.tags")
    if GAMING_YIELD_TAG in tags and backend not in UNLOAD_CAPABLE_BACKENDS:
        raise ConfigError(f"{field}.tags: '{GAMING_YIELD_TAG}' requires an unload-capable backend (ollama, llama-swap)")
    enabled = _require_bool(raw.get("enabled", True), field=f"{field}.enabled")

    return LocalNodeConfig(
        name=name,
        url=url,
        backend=backend,
        models=tuple(models),
        priority=priority,
        max_concurrency=max_concurrency,
        tags=tags,
        enabled=enabled,
    )


def parse_pool_config(data: object, *, source: str = "local-llm.yaml") -> LocalPoolConfig:
    """Validate an already-parsed YAML structure into a LocalPoolConfig."""
    if not isinstance(data, dict):
        raise ConfigError(f"{source}: top-level document must be a mapping")
    unknown = sorted(str(k) for k in (set(data.keys()) - _ALLOWED_TOP_KEYS))
    if unknown:
        raise ConfigError(f"{source}: unknown top-level key(s): {', '.join(unknown)}")
    if "nodes" not in data:
        raise ConfigError(f"{source}: missing required key 'nodes'")
    nodes_raw = data["nodes"]
    if not isinstance(nodes_raw, list):
        raise ConfigError(f"{source}: 'nodes' must be a list")
    if len(nodes_raw) > MAX_NODES:
        raise ConfigError(f"{source}: 'nodes' exceeds maximum count ({MAX_NODES})")

    nodes: list[LocalNodeConfig] = []
    seen_names: set[str] = set()
    for idx, nraw in enumerate(nodes_raw):
        node = _parse_node(nraw, index=idx)
        if node.name in seen_names:
            raise ConfigError(f"{source}: duplicate node name '{node.name}'")
        seen_names.add(node.name)
        nodes.append(node)

    failure_threshold = _require_int(
        data.get("failure_threshold", 3),
        field=f"{source}: failure_threshold",
        minimum=1,
        maximum=MAX_FAILURE_THRESHOLD,
    )
    cooldown_seconds = _require_positive_float(
        data.get("cooldown_seconds", 30.0),
        field=f"{source}: cooldown_seconds",
        maximum=MAX_COOLDOWN_SECONDS,
    )
    prefer_warm_model = _require_bool(
        data.get("prefer_warm_model", True),
        field=f"{source}: prefer_warm_model",
    )

    return LocalPoolConfig(
        nodes=tuple(nodes),
        failure_threshold=failure_threshold,
        cooldown_seconds=cooldown_seconds,
        prefer_warm_model=prefer_warm_model,
    )


def load_pool_config(path: Path | None = None) -> LocalPoolConfig:
    """Fail-closed load of local-llm.yaml with descriptor trust and strict YAML checks."""
    target = path if path is not None else default_pool_config_path()
    raw_bytes = read_trusted_regular_file(target, limit=MAX_CONFIG_BYTES)
    if b"\x00" in raw_bytes:
        raise ConfigError("local-llm.yaml: NUL bytes are not allowed")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise ConfigError("local-llm.yaml: file must be valid UTF-8") from None
    parsed = _safe_load(text, source="local-llm.yaml")
    return parse_pool_config(parsed, source="local-llm.yaml")
