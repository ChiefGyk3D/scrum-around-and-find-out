# SPDX-License-Identifier: Apache-2.0
"""3-axis decoupled DLP policy, sub-repo path confinement, and data_class drift checks (#1291).

Axis 1: Per-class provider allowlist matrix (`public`, `internal`, `private`, `sensitive`).
        Fail-closed defaults keep `private` and `sensitive` strictly local-only; `sensitive`
        never permits cloud providers, and free/overflow tiers (`gemini-free`, `kimi`, `subq`)
        are restricted to `public` only. Unbound sessions and unlisted repositories are
        unclassified and fail closed to local-only regardless of `private` allowlist settings.
Axis 2: Per-class rule strictness (`block` | `warn` | `off`) for non-immutable policy rules only.
        `ALWAYS_BLOCK`, approval, unknown/missing-model, secret-shape, private-term, and
        unclassified fail-closed rules can never be downgraded to `warn` or `off`.
Axis 3: Sub-repo path overrides (`private_paths`, `sensitive_paths`, `public_paths`) using
        segment-aware confined globs. `..`, absolute paths, backslashes, symlinks, special
        files, and multi-link hardlinks on `public_paths` fail closed to `sensitive`.
        Prompt headers may only downgrade trust, never upgrade it.

Hardware-agnostic constraint:
- Tier-0 deterministic evaluation (schema, provider matrix, strictness, confined path globs,
  secret/private-term checks) runs 100% offline with zero GPU assumption.
- Optional model-backed classifier configuration tracks explicit 6-state availability
  (`disabled`, `unconfigured`, `ready`, `busy`, `unavailable`, `unknown`) and explicit
  `on_unavailable` policy (`degrade_to_deterministic`, `fail_closed`, `prompt_owner`).
"""

from __future__ import annotations

import errno
import fnmatch
import os
import re
import stat
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from safo.errors import ConfigError
from safo.schema import Reader, show

DATA_CLASSES: tuple[str, ...] = ("public", "internal", "private", "sensitive")
DEFAULT_DATA_CLASS_CHOICES: tuple[str, ...] = ("private", "sensitive")
CLASS_RANK: Mapping[str, int] = {"public": 0, "internal": 1, "private": 2, "sensitive": 3}

VALID_PROVIDERS: tuple[str, ...] = (
    "local",
    "claude",
    "codex",
    "antigravity",
    "gemini-free",
    "kimi",
    "subq",
    "copilot",
    "chatgpt",
)
PUBLIC_ONLY_PROVIDERS: frozenset[str] = frozenset({"gemini-free", "kimi", "subq"})
DEFAULT_PROVIDER_ALLOWLIST: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("public", VALID_PROVIDERS),
    ("internal", ("local", "claude", "codex", "antigravity", "copilot", "chatgpt")),
    ("private", ("local",)),
    ("sensitive", ("local",)),
)

STRICTNESS_LEVELS: tuple[str, ...] = ("block", "warn", "off")
# Rules that must never be weakened to warn or off via Axis 2 configuration.
IMMUTABLE_BLOCK_RULES: frozenset[str] = frozenset(
    {
        "local-only",
        "gemini-paid",
        "gemini-material",
        "approval",
        "approval-unavailable",
        "approval-required",
        "no-model",
        "unknown-model",
        "secret-shape",
        "private-term",
        "unclassified",
    }
)
# Policy rules eligible for per-class strictness overrides (block | warn | off).
CONFIGURABLE_RULES: frozenset[str] = frozenset(
    {
        "no-local-step",
        "no-issue",
        "issue-unusable",
        "issue-unverified",
        "lead-waits",
        "research-route",
        "research-ladder",
        "pace-route",
    }
)

CLASSIFIER_STATES: tuple[str, ...] = (
    "disabled",
    "unconfigured",
    "ready",
    "busy",
    "unavailable",
    "unknown",
)
ON_UNAVAILABLE_POLICIES: tuple[str, ...] = (
    "degrade_to_deterministic",
    "fail_closed",
    "prompt_owner",
)

MAX_PATH_PATTERNS = 64
MAX_GLOB_LENGTH = 256
MAX_GLOB_STARS = 4
MAX_GLOB_WILDCARDS = 16
MAX_PATH_SEGMENTS = 32
MAX_TARGET_PATHS = 256
MAX_CLASSIFIER_ENDPOINTS = 16
MAX_EXPECTED_CLASSES = 500

SENSITIVE_PATH_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        ".ssh",
        ".env",
        ".aws",
        ".gnupg",
        ".kube",
        ".docker",
        ".config",
        ".claude",
        ".codex",
        ".gemini",
        "secrets",
        "credentials",
    }
)
_WINDOWS_DRIVE = re.compile(r"^[A-Za-z]:")
_REPO_SLUG = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}")
_PROMPT_DOWNGRADE_RE = re.compile(
    r"(?im)^[ \t]*(?:data[-_ ]class|sensitivity|classification)[ \t]*:[ \t]*(private|sensitive)\b"
)
_WILDCARD_CHARS = frozenset("*?[]")
_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


@dataclass(frozen=True)
class ClassifierConfig:
    """Optional model-backed DLP classifier capability chain (Tier-0 works 100% offline)."""

    enabled: bool = False
    endpoints: tuple[str, ...] = ()
    on_unavailable: str = "degrade_to_deterministic"


@dataclass(frozen=True)
class ClassifierStatus:
    """6-state availability and resulting policy action for an optional DLP classifier."""

    state: str
    action: str  # "deterministic", "ready", "deny", "prompt_owner"
    audit_note: str = ""


@dataclass(frozen=True)
class PathPolicy:
    """Per-repository confined sub-repo path overrides (Axis 3)."""

    private_paths: tuple[str, ...] = ()
    sensitive_paths: tuple[str, ...] = ()
    public_paths: tuple[str, ...] = ()

    @property
    def configured(self) -> bool:
        return bool(self.private_paths or self.sensitive_paths or self.public_paths)


@dataclass(frozen=True)
class PathClassification:
    """Result of classifying one or more repo-relative paths against a PathPolicy."""

    data_class: str
    matched_rule: str
    confined: bool
    reason: str = ""


@dataclass(frozen=True)
class DlpPolicy:
    """3-axis DLP configuration parsed from agents.yaml / agents.local.yaml."""

    default_data_class: str = "private"
    provider_allowlist: tuple[tuple[str, tuple[str, ...]], ...] = DEFAULT_PROVIDER_ALLOWLIST
    rule_strictness: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = ()
    classifier: ClassifierConfig = field(default_factory=ClassifierConfig)

    def allowed_providers(self, data_class: str) -> tuple[str, ...]:
        """Return allowed providers for `data_class`; unknown classes fail closed to local-only."""
        if data_class not in CLASS_RANK:
            return ("local",)
        for cls_name, providers in self.provider_allowlist:
            if cls_name == data_class:
                return providers
        return ("local",)

    def allows_all_providers(self, data_class: str) -> bool:
        return set(self.allowed_providers(data_class)) == set(VALID_PROVIDERS)

    def provider_allowed(
        self,
        data_class: str,
        provider: str | None,
        *,
        unclassified: bool = False,
    ) -> bool:
        """True iff `provider` is permitted for `data_class`. Fails closed on unknown/unclassified."""
        if provider is None or provider not in VALID_PROVIDERS:
            return False
        if unclassified or data_class not in CLASS_RANK:
            return provider == "local"
        if data_class == "sensitive":
            return provider == "local"
        if data_class != "public" and provider in PUBLIC_ONLY_PROVIDERS:
            return False
        return provider in self.allowed_providers(data_class)

    def strictness_for(self, data_class: str, rule: str) -> str | None:
        """Return configured strictness (`block`, `warn`, `off`) or None if unconfigured.

        Immutable rules always return `"block"` and can never be weakened.
        """
        if rule in IMMUTABLE_BLOCK_RULES:
            return "block"
        if data_class not in CLASS_RANK or rule not in CONFIGURABLE_RULES:
            return None
        for cls_name, overrides in self.rule_strictness:
            if cls_name == data_class:
                for rule_id, level in overrides:
                    if rule_id == rule:
                        return level
        return None


@dataclass(frozen=True)
class DriftFinding:
    """One read-only `data_class` drift finding for `safo doctor` / config validation."""

    repo: str
    kind: str  # "unlisted-tracking-repo", "missing-data-class", "missing-repo", "classification-mismatch"
    actual: str | None
    expected: str | None
    explicit: bool
    message: str


def stricter_class(left: str, right: str) -> str:
    """Return the stricter of two data classes; unknown values fail closed to `sensitive`."""
    left_rank = CLASS_RANK.get(left, 3)
    right_rank = CLASS_RANK.get(right, 3)
    if left not in CLASS_RANK or right not in CLASS_RANK:
        return "sensitive"
    return left if left_rank >= right_rank else right


def prompt_downgrade_class(prompt: str) -> str | None:
    """Parse one-way sensitivity downgrade headers from prompt text.

    Only `private` and `sensitive` are recognized; a prompt header can never upgrade trust
    to `public` or `internal`. When multiple downgrade headers appear, the strictest wins.
    """
    if not isinstance(prompt, str) or not prompt:
        return None
    strictest: str | None = None
    for match in _PROMPT_DOWNGRADE_RE.finditer(prompt):
        found = match.group(1).lower()
        strictest = found if strictest is None else stricter_class(strictest, found)
    return strictest


def _has_forbidden_chars(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code < 32 or code == 127 or unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp"):
            return True
    return False


def _is_sensitive_segment(segment: str) -> bool:
    low = unicodedata.normalize("NFKC", segment).casefold()
    return low in SENSITIVE_PATH_NAMES or low.startswith((".env.", "credentials.", "secrets."))


def _check_bracket_syntax(segment: str) -> bool:
    """Validate `[...]` glob character classes inside one segment. False on unbalanced or empty classes."""
    i = 0
    n = len(segment)
    while i < n:
        ch = segment[i]
        if ch == "]":
            return False
        if ch == "[":
            j = i + 1
            if j < n and segment[j] in ("!", "^"):
                j += 1
            if j >= n or segment[j] == "]":
                return False
            close = segment.find("]", j)
            if close == -1:
                return False
            i = close + 1
            continue
        i += 1
    return True


def validate_path_glob(r: Reader, value: object, path: str, *, public_asset: bool = False) -> str:
    """Validate one repo-relative confined glob pattern."""
    raw = r.string(value, path)
    if raw != raw.strip():
        raise r.fail(path, "glob must not have leading or trailing whitespace")
    if len(raw) > MAX_GLOB_LENGTH:
        raise r.fail(path, f"glob exceeds maximum length ({MAX_GLOB_LENGTH})")
    if _has_forbidden_chars(raw):
        raise r.fail(path, "glob must not contain control, format, or newline characters")
    if "\\" in raw:
        raise r.fail(path, "glob must use POSIX forward slashes and no backslashes")
    if raw.startswith(("/", "~")) or _WINDOWS_DRIVE.match(raw):
        raise r.fail(path, "glob must be repo-relative, not absolute or home-relative")
    nfkc = unicodedata.normalize("NFKC", raw)
    if nfkc != raw:
        raise r.fail(path, "glob must be NFKC-normalized (no Unicode compatibility lookalikes)")
    if "\\" in nfkc or nfkc.startswith(("/", "~")) or _WINDOWS_DRIVE.match(nfkc):
        raise r.fail(path, "glob contains disallowed Unicode path separators or prefixes")
    if any(seg in ("", ".", "..") for seg in nfkc.split("/")):
        raise r.fail(path, "glob must not contain empty, '.', or '..' traversal segments")

    segments = raw.split("/")
    if len(segments) > MAX_PATH_SEGMENTS:
        raise r.fail(path, f"glob exceeds maximum segment count ({MAX_PATH_SEGMENTS})")

    double_stars = 0
    wildcards = 0
    for idx, seg in enumerate(segments):
        if seg in ("", ".", "..") or "~" in seg:
            raise r.fail(path, "glob must not contain empty, '.', '..', or '~' segments")
        if "**" in seg:
            if seg != "**":
                raise r.fail(path, "'**' is only allowed as a whole path segment")
            double_stars += 1
            if double_stars > MAX_GLOB_STARS:
                raise r.fail(path, f"glob exceeds maximum '**' segments ({MAX_GLOB_STARS})")
            continue
        if not _check_bracket_syntax(seg):
            raise r.fail(path, "glob contains unbalanced or empty bracket expression")
        wildcards += sum(1 for ch in seg if ch in "*?[")
        if wildcards > MAX_GLOB_WILDCARDS:
            raise r.fail(path, f"glob exceeds maximum wildcard count ({MAX_GLOB_WILDCARDS})")
        if public_asset:
            if idx == 0 and any(ch in _WILDCARD_CHARS for ch in seg):
                raise r.fail(
                    path,
                    "public_paths must start with a literal path segment (catch-all root globs are not allowed)",
                )
            if _is_sensitive_segment(seg):
                raise r.fail(path, f"public_paths cannot target sensitive path segment {show(seg)}")
    if public_asset and segments[0] == "**":
        raise r.fail(path, "public_paths must start with a literal path segment (catch-all root globs are not allowed)")
    return raw


def parse_repo_paths(r: Reader, mapping: Mapping[str, Any], repo_path: str, data_class: str) -> PathPolicy:
    """Parse and validate optional `private_paths`, `sensitive_paths`, and `public_paths` on a repo entry."""

    def _read_list(key: str, *, public_asset: bool = False) -> tuple[str, ...]:
        raw_list = mapping.get(key)
        if raw_list is None:
            return ()
        items = r.seq(raw_list, f"{repo_path}.{key}")
        if len(items) > MAX_PATH_PATTERNS:
            raise r.fail(f"{repo_path}.{key}", f"at most {MAX_PATH_PATTERNS} path patterns are allowed")
        seen: set[str] = set()
        parsed: list[str] = []
        for idx, item in enumerate(items):
            pattern = validate_path_glob(r, item, f"{repo_path}.{key}[{idx}]", public_asset=public_asset)
            if pattern in seen:
                raise r.fail(f"{repo_path}.{key}[{idx}]", f"duplicate pattern {show(pattern)}")
            seen.add(pattern)
            parsed.append(pattern)
        return tuple(parsed)

    private_paths = _read_list("private_paths")
    sensitive_paths = _read_list("sensitive_paths")
    public_paths = _read_list("public_paths", public_asset=True)
    if data_class == "sensitive" and public_paths:
        raise r.fail(
            f"{repo_path}.public_paths",
            "a sensitive repository cannot declare public_paths",
        )
    return PathPolicy(private_paths, sensitive_paths, public_paths)


def _parse_provider_allowlist(r: Reader, value: object) -> tuple[tuple[str, tuple[str, ...]], ...]:
    defaults = dict(DEFAULT_PROVIDER_ALLOWLIST)
    if value is None:
        return DEFAULT_PROVIDER_ALLOWLIST
    m = r.mapping(value, "dlp.provider_allowlist", set(DATA_CLASSES), bounded=True)
    result: dict[str, tuple[str, ...]] = dict(defaults)
    for cls_name in DATA_CLASSES:
        if cls_name not in m:
            continue
        path = f"dlp.provider_allowlist.{cls_name}"
        raw_list = r.seq(m[cls_name], path)
        if not raw_list:
            raise r.fail(path, "needs at least one provider (for example: [local])")
        seen: set[str] = set()
        providers: list[str] = []
        for idx, item in enumerate(raw_list):
            provider = r.choice_bounded(item, f"{path}[{idx}]", VALID_PROVIDERS)
            if provider in seen:
                raise r.fail(f"{path}[{idx}]", f"provider {show(provider)} is listed twice")
            if cls_name == "sensitive" and provider != "local":
                raise r.fail(f"{path}[{idx}]", "sensitive data_class allows only 'local' providers")
            if cls_name != "public" and provider in PUBLIC_ONLY_PROVIDERS:
                raise r.fail(
                    f"{path}[{idx}]",
                    f"public-only provider {show(provider)} is not allowed for {cls_name} data_class",
                )
            seen.add(provider)
            providers.append(provider)
        result[cls_name] = tuple(providers)
    return tuple((cls_name, result[cls_name]) for cls_name in DATA_CLASSES)


def _parse_rule_strictness(r: Reader, value: object) -> tuple[tuple[str, tuple[tuple[str, str], ...]], ...]:
    if value is None:
        return ()
    m = r.mapping(value, "dlp.rule_strictness", set(DATA_CLASSES), bounded=True)
    allowed_rules = CONFIGURABLE_RULES | IMMUTABLE_BLOCK_RULES
    out: list[tuple[str, tuple[tuple[str, str], ...]]] = []
    for cls_name in DATA_CLASSES:
        if cls_name not in m:
            continue
        cls_path = f"dlp.rule_strictness.{cls_name}"
        raw_rules = r.mapping(m[cls_name], cls_path, set(allowed_rules), bounded=True)
        parsed_rules: list[tuple[str, str]] = []
        for rule_id in sorted(raw_rules):
            rule_path = f"{cls_path}.{rule_id}"
            level = r.choice_bounded(raw_rules[rule_id], rule_path, STRICTNESS_LEVELS)
            if rule_id in IMMUTABLE_BLOCK_RULES and level != "block":
                raise r.fail(
                    rule_path,
                    f"immutable rule {show(rule_id)} cannot be downgraded to {show(level)} (must remain 'block')",
                )
            if rule_id in CONFIGURABLE_RULES:
                parsed_rules.append((rule_id, level))
        if parsed_rules:
            out.append((cls_name, tuple(parsed_rules)))
    return tuple(out)


def _parse_classifier(
    r: Reader,
    value: object,
    known_ollama_endpoints: frozenset[str] | None,
) -> ClassifierConfig:
    default = ClassifierConfig()
    if value is None:
        return default
    m = r.mapping(value, "dlp.classifier", {"enabled", "endpoints", "on_unavailable"}, bounded=True)
    enabled = m.get("enabled", default.enabled)
    if type(enabled) is not bool:
        raise r.fail("dlp.classifier.enabled", "expected true or false")
    raw_endpoints = r.seq(m.get("endpoints", []), "dlp.classifier.endpoints")
    if len(raw_endpoints) > MAX_CLASSIFIER_ENDPOINTS:
        raise r.fail("dlp.classifier.endpoints", f"at most {MAX_CLASSIFIER_ENDPOINTS} endpoints are allowed")
    seen: set[str] = set()
    endpoints: list[str] = []
    for idx, item in enumerate(raw_endpoints):
        ep = r.string(item, f"dlp.classifier.endpoints[{idx}]")
        if ep in seen:
            raise r.fail(f"dlp.classifier.endpoints[{idx}]", f"endpoint {show(ep)} is listed twice")
        if known_ollama_endpoints is not None and ep not in known_ollama_endpoints:
            raise r.fail(
                f"dlp.classifier.endpoints[{idx}]",
                f"{show(ep)} is not a configured ollama endpoint id",
            )
        seen.add(ep)
        endpoints.append(ep)
    on_unavailable = r.choice_bounded(
        m.get("on_unavailable", default.on_unavailable),
        "dlp.classifier.on_unavailable",
        ON_UNAVAILABLE_POLICIES,
    )
    return ClassifierConfig(enabled, tuple(endpoints), on_unavailable)


def parse_dlp(
    r: Reader,
    value: object,
    *,
    known_ollama_endpoints: frozenset[str] | None = None,
) -> DlpPolicy:
    """Parse and validate the optional top-level `dlp:` block in agents.yaml."""
    if value is None:
        return DlpPolicy()
    m = r.mapping(
        value,
        "dlp",
        {"default_data_class", "provider_allowlist", "rule_strictness", "classifier"},
        bounded=True,
    )
    default_class = r.choice_bounded(
        m.get("default_data_class", "private"),
        "dlp.default_data_class",
        DEFAULT_DATA_CLASS_CHOICES,
    )
    allowlist = _parse_provider_allowlist(r, m.get("provider_allowlist"))
    strictness = _parse_rule_strictness(r, m.get("rule_strictness"))
    classifier = _parse_classifier(r, m.get("classifier"), known_ollama_endpoints)
    return DlpPolicy(default_class, allowlist, strictness, classifier)


def glob_match(rel_path: str, pattern: str) -> bool:
    """Segment-aware POSIX glob matcher (`*`/`?`/`[...]` stay in one segment; `**` matches 0+ segments).

    Uses an O(N * M) memoized table so nested `**` patterns cannot backtrack exponentially.
    """
    parts = rel_path.split("/")
    pats = pattern.split("/")
    n_parts = len(parts)
    n_pats = len(pats)
    memo: dict[tuple[int, int], bool] = {}

    def _match(pi: int, si: int) -> bool:
        key = (pi, si)
        cached = memo.get(key)
        if cached is not None:
            return cached
        if si == n_pats:
            ans = pi == n_parts
        elif pats[si] == "**":
            ans = True if si + 1 == n_pats else _match(pi, si + 1) or (pi < n_parts and _match(pi + 1, si))
        elif pi < n_parts and fnmatch.fnmatchcase(parts[pi], pats[si]):
            ans = _match(pi + 1, si + 1)
        else:
            ans = False
        memo[key] = ans
        return ans

    return _match(0, 0)


def confine_repo_path(
    rel_path: object,
    repo_root: Path | None = None,
    *,
    reject_multi_hardlink: bool = False,
    require_regular_file: bool = False,
    reject_directory: bool = False,
) -> str | None:
    """Validate and confine `rel_path` strictly inside `repo_root`.

    Returns the normalized repo-relative POSIX path on success, or None on any invalid syntax,
    traversal (`..`), absolute/home path, symlink component, special file (FIFO/device/socket),
    or escape outside `repo_root`. When `require_regular_file=True`, the leaf must exist and be
    a regular file (never a directory or non-existent path).
    """
    if type(rel_path) is not str or not rel_path or rel_path != rel_path.strip():
        return None
    if len(rel_path) > MAX_GLOB_LENGTH or _has_forbidden_chars(rel_path) or "\\" in rel_path:
        return None
    if rel_path.startswith(("/", "~")) or _WINDOWS_DRIVE.match(rel_path):
        return None
    nfkc = unicodedata.normalize("NFKC", rel_path)
    if nfkc != rel_path:
        return None
    if "\\" in nfkc or nfkc.startswith(("/", "~")) or _WINDOWS_DRIVE.match(nfkc):
        return None
    if any(seg in ("", ".", "..") for seg in nfkc.split("/")):
        return None

    segments = rel_path.split("/")
    if len(segments) > MAX_PATH_SEGMENTS or any(seg in ("", ".", "..") for seg in segments):
        return None

    if repo_root is None:
        return "/".join(segments)

    try:
        resolved_root = repo_root.resolve(strict=True)
        root_stat = os.lstat(resolved_root)
        if not stat.S_ISDIR(root_stat.st_mode):
            return None
        dir_fd = os.open(resolved_root, _DIR_OPEN_FLAGS)
    except OSError:
        return None

    try:
        for idx, seg in enumerate(segments):
            is_last = idx == len(segments) - 1
            try:
                info = os.lstat(seg, dir_fd=dir_fd)
            except FileNotFoundError:
                if require_regular_file:
                    return None
                # Non-existent leaf/descendant under verified non-symlink ancestors is confined.
                break
            except OSError:
                return None

            if stat.S_ISLNK(info.st_mode):
                return None
            if is_last:
                if require_regular_file or reject_directory:
                    if not stat.S_ISREG(info.st_mode):
                        return None
                elif not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
                    return None
                if reject_multi_hardlink and stat.S_ISREG(info.st_mode) and info.st_nlink != 1:
                    return None
            else:
                if not stat.S_ISDIR(info.st_mode):
                    return None
                try:
                    nxt = os.open(seg, _DIR_OPEN_FLAGS, dir_fd=dir_fd)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        return None
                    return None
                os.close(dir_fd)
                dir_fd = nxt
    finally:
        os.close(dir_fd)

    try:
        candidate = resolved_root.joinpath(*segments)
        if not candidate.resolve(strict=False).is_relative_to(resolved_root):
            return None
    except (OSError, ValueError):
        return None

    return "/".join(segments)


def classify_path(
    base_class: str,
    policy: PathPolicy,
    candidate: object,
    *,
    repo_root: Path | None = None,
) -> PathClassification:
    """Classify one repo-relative path against `policy` and `base_class`.

    Precedence (strictest always wins):
    1. Unconfined / invalid / symlink path -> `sensitive` (fail closed).
    2. `sensitive_paths` match -> `sensitive`.
    3. `private_paths` match -> `private`.
    4. `public_paths` match on a `private` or `internal` repo ONLY when `repo_root` is supplied
       and every component is verified non-symlink and single-link regular/directory with no
       sensitive segment -> `public`.
    5. Repository default `base_class` (unknown `base_class` fails closed to `sensitive`).
    """
    if base_class not in CLASS_RANK:
        return PathClassification("sensitive", "invalid-base-class", False, "unknown base data_class; fail-closed")

    has_tightening = bool(policy.sensitive_paths or policy.private_paths)
    confined = confine_repo_path(candidate, repo_root=repo_root, reject_multi_hardlink=has_tightening)
    if confined is None:
        return PathClassification(
            "sensitive",
            "path-unconfined",
            False,
            "path failed confinement, symlink, or hardlink check; fail-closed sensitive",
        )

    if any(glob_match(confined, pattern) for pattern in policy.sensitive_paths):
        return PathClassification("sensitive", "sensitive_paths", True, "matched sensitive_paths")
    if policy.sensitive_paths:
        if repo_root is None:
            return PathClassification(
                "sensitive",
                "unverified-sensitive_paths",
                False,
                "sensitive_paths configured but repo_root was not provided; fail-closed sensitive",
            )
        if (
            base_class != "sensitive"
            and confine_repo_path(
                candidate,
                repo_root=repo_root,
                reject_multi_hardlink=True,
                reject_directory=True,
            )
            is None
        ):
            return PathClassification(
                "sensitive",
                "unverified-sensitive_paths",
                False,
                "directory or non-regular target cannot bypass sensitive_paths; fail-closed sensitive",
            )
    if any(glob_match(confined, pattern) for pattern in policy.private_paths):
        return PathClassification(
            stricter_class(base_class, "private"),
            "private_paths",
            True,
            "matched private_paths",
        )
    if (
        base_class in ("internal", "private")
        and repo_root is not None
        and policy.public_paths
        and not any(_is_sensitive_segment(seg) for seg in confined.split("/"))
        and any(glob_match(confined, pattern) for pattern in policy.public_paths)
    ):
        # Re-verify that the target is an existing single-link regular file (never a directory,
        # non-existent path, symlink, or multi-link hardlink) before relaxing to public.
        if (
            confine_repo_path(
                candidate,
                repo_root=repo_root,
                reject_multi_hardlink=True,
                require_regular_file=True,
            )
            is None
        ):
            if confine_repo_path(candidate, repo_root=repo_root, reject_multi_hardlink=True) is None:
                return PathClassification(
                    "sensitive",
                    "path-unconfined",
                    False,
                    "public_paths target failed hardlink/symlink confinement; fail-closed sensitive",
                )
            return PathClassification(
                base_class,
                "public-paths-requires-regular-file",
                True,
                "public_paths relaxation requires an existing single-link regular file",
            )
        return PathClassification("public", "public_paths", True, "matched operator-configured public_paths")
    if policy.private_paths and repo_root is None:
        downgraded = stricter_class(base_class, "private")
        return PathClassification(
            downgraded,
            "unverified-private_paths",
            False,
            f"private_paths configured but repo_root was not provided; fail-closed {downgraded}",
        )
    if (
        policy.private_paths
        and repo_root is not None
        and base_class in ("public", "internal")
        and confine_repo_path(
            candidate,
            repo_root=repo_root,
            reject_multi_hardlink=True,
            reject_directory=True,
        )
        is None
    ):
        downgraded = stricter_class(base_class, "private")
        return PathClassification(
            downgraded,
            "unverified-private_paths",
            False,
            f"directory or non-regular target cannot bypass private_paths; fail-closed {downgraded}",
        )
    return PathClassification(base_class, "repo-default", True)


def classify_paths(
    base_class: str,
    policy: PathPolicy,
    candidates: Sequence[object],
    *,
    repo_root: Path | None = None,
) -> PathClassification:
    """Classify a set of target paths; strictest classification across all paths always wins."""
    if base_class not in CLASS_RANK:
        return PathClassification("sensitive", "invalid-base-class", False, "unknown base data_class; fail-closed")
    if isinstance(candidates, (str, bytes, bytearray)):
        return PathClassification(
            "sensitive",
            "invalid-target-paths",
            False,
            "target_paths must be a sequence of path strings, not a bare string or bytes; fail-closed sensitive",
        )
    if not candidates:
        return PathClassification(base_class, "repo-default", True)
    if len(candidates) > MAX_TARGET_PATHS:
        return PathClassification(
            "sensitive",
            "path-limit",
            False,
            f"more than {MAX_TARGET_PATHS} target paths; fail-closed sensitive",
        )
    worst: PathClassification | None = None
    for item in candidates:
        result = classify_path(base_class, policy, item, repo_root=repo_root)
        if not result.confined:
            return result
        if worst is None or CLASS_RANK[result.data_class] > CLASS_RANK[worst.data_class]:
            worst = result
    if worst is None:
        return PathClassification(base_class, "repo-default", True)
    return worst


def provider_for_agent(agent_id: str, kind: str, *, free_tier: bool = False) -> str | None:
    """Map an agents.yaml agent entry to its canonical Axis-1 provider pool."""
    if kind in ("ollama", "rag", "human"):
        return "local"
    if kind == "claude":
        return "claude"
    if kind == "codex":
        return "codex"
    if kind == "copilot":
        return "copilot"
    if kind == "chatgpt":
        return "chatgpt"
    if kind == "gemini":
        if agent_id == "gemini" or free_tier:
            return "gemini-free"
        return "antigravity"
    return None


def resolve_dispatch_providers(
    agents: Sequence[Any],
    client: str,
    *,
    concrete_gemini: bool = False,
) -> tuple[str, ...]:
    """Resolve canonical Axis-1 provider pool(s) for a dispatch call. Empty tuple means unknown.

    Only registered agents (from agents.yaml) or verified concrete Antigravity Gemini models on
    the antigravity-cli client resolve to a provider; unregistered model strings always return ()
    so non-public and restricted allowlists fail closed.
    """
    providers: list[str] = []
    for agent in agents:
        free_tier = agent.limit("free_tier") is not None if hasattr(agent, "limit") else False
        prov = provider_for_agent(agent.id, agent.kind, free_tier=free_tier)
        if prov is None:
            return ()
        if prov not in providers:
            providers.append(prov)
    if providers:
        return tuple(providers)
    if client == "antigravity-cli" and concrete_gemini:
        return ("antigravity",)
    return ()


def apply_rule_strictness(
    policy: DlpPolicy,
    data_class: str,
    rules: Sequence[str],
    reasons: Sequence[str],
    *,
    skip_rules: frozenset[str] = frozenset(),
) -> tuple[list[str], list[str], tuple[str, ...], tuple[str, ...]]:
    """Apply Axis-2 per-class rule strictness (`block` | `warn` | `off`) to non-immutable rules.

    Immutable rules (`IMMUTABLE_BLOCK_RULES`) and `skip_rules` (such as fail-closed error rules)
    are never suppressed or downgraded. Fails closed (drops nothing) if `rules` and `reasons`
    lengths disagree.
    """
    if len(rules) != len(reasons):
        return list(rules), list(reasons), (), ()
    kept_rules: list[str] = []
    kept_reasons: list[str] = []
    block_rules: list[str] = []
    warn_rules: list[str] = []
    for rule, reason in zip(rules, reasons, strict=True):
        if rule in IMMUTABLE_BLOCK_RULES or rule in skip_rules:
            kept_rules.append(rule)
            kept_reasons.append(reason)
            continue
        strictness = policy.strictness_for(data_class, rule)
        if strictness == "off":
            continue
        kept_rules.append(rule)
        kept_reasons.append(reason)
        if strictness == "block" and rule not in block_rules:
            block_rules.append(rule)
        elif strictness == "warn" and rule not in warn_rules:
            warn_rules.append(rule)
    return kept_rules, kept_reasons, tuple(block_rules), tuple(warn_rules)


def evaluate_classifier(
    cfg: ClassifierConfig,
    probes: Mapping[str, Any] | None = None,
) -> ClassifierStatus:
    """Evaluate the hardware-agnostic 6-state classifier availability and on_unavailable action."""
    if not cfg.enabled:
        return ClassifierStatus("disabled", "deterministic", "")
    if not cfg.endpoints:
        state = "unconfigured"
    elif probes is None:
        state = "unknown"
    else:
        seen_any = False
        seen_busy = False
        ready = False
        for ep_id in cfg.endpoints:
            probe = probes.get(ep_id)
            if probe is None:
                continue
            seen_any = True
            reachable = getattr(probe, "reachable", None)
            if reachable is None and isinstance(probe, Mapping):
                reachable = probe.get("reachable")
            error = getattr(probe, "error", "")
            if not error and isinstance(probe, Mapping):
                error = str(probe.get("error", ""))
            if reachable is True:
                ready = True
                break
            if isinstance(error, str) and "busy" in error.lower():
                seen_busy = True
        if ready:
            state = "ready"
        elif seen_busy:
            state = "busy"
        elif seen_any:
            state = "unavailable"
        else:
            state = "unknown"

    if state == "ready":
        return ClassifierStatus("ready", "ready", "")

    if cfg.on_unavailable == "fail_closed":
        return ClassifierStatus(
            state,
            "deny",
            f"dlp classifier state={state} (on_unavailable=fail_closed): dispatch blocked",
        )
    if cfg.on_unavailable == "prompt_owner":
        return ClassifierStatus(
            state,
            "prompt_owner",
            f"dlp classifier state={state} (on_unavailable=prompt_owner): owner decision required",
        )
    return ClassifierStatus(
        state,
        "deterministic",
        f"dlp classifier state={state}: degraded to Tier-0 deterministic DLP baseline (cloud policy unchanged)",
    )


def check_data_class_drift(
    doc: Any,
    *,
    expected_classes: Mapping[str, str] | None = None,
) -> tuple[DriftFinding, ...]:
    """Read-only, offline check for missing or mismatched `data_class` entries in agents.yaml.

    Flags:
    1. Repositories listed in `hooks.tracking_repos` that have no `repos:` entry (they fail closed
       to `private`/`local-only` unless explicitly classified).
    2. Repositories listed in `repos:` that omit an explicit `data_class:` field.
    3. Repositories in optional `expected_classes` (`owner/repo -> data_class`) that are missing
       from `repos:` or do not match the expected classification.
    """
    by_lower: dict[str, Any] = {entry.repo.lower(): entry for entry in doc.repos}
    expected_map: dict[str, tuple[str, str]] = {}
    if expected_classes is not None:
        if len(expected_classes) > MAX_EXPECTED_CLASSES:
            raise ConfigError(f"expected_classes exceeds maximum size ({MAX_EXPECTED_CLASSES})")
        for raw_repo, raw_cls in expected_classes.items():
            if type(raw_repo) is not str or not _REPO_SLUG.fullmatch(raw_repo):
                raise ConfigError(f"expected_classes: invalid repository slug {show(raw_repo)}")
            if type(raw_cls) is not str or raw_cls not in DATA_CLASSES:
                raise ConfigError(
                    f"expected_classes.{raw_repo}: {show(raw_cls)} is not one of {', '.join(DATA_CLASSES)}"
                )
            key = raw_repo.lower()
            if key in expected_map:
                raise ConfigError(f"expected_classes: duplicate repository {show(raw_repo)}")
            expected_map[key] = (raw_repo, raw_cls)

    findings: list[DriftFinding] = []
    seen: set[tuple[str, str]] = set()

    def _add(finding: DriftFinding) -> None:
        key = (finding.repo.lower(), finding.kind)
        if key not in seen:
            seen.add(key)
            findings.append(finding)

    for tracked in doc.hooks.tracking_repos:
        key = tracked.lower()
        if key not in by_lower:
            exp = expected_map[key][1] if key in expected_map else None
            suffix = f" (expected data_class: {exp})" if exp else " (fails closed as private/local-only)"
            _add(
                DriftFinding(
                    tracked,
                    "unlisted-tracking-repo",
                    None,
                    exp,
                    False,
                    f"tracked in hooks.tracking_repos but missing from repos:{suffix}",
                )
            )

    for entry in doc.repos:
        key = entry.repo.lower()
        exp = expected_map[key][1] if key in expected_map else None
        if not entry.data_class_explicit:
            hint = f"expected {exp}" if exp else f"defaults to {entry.data_class}"
            _add(
                DriftFinding(
                    entry.repo,
                    "missing-data-class",
                    entry.data_class,
                    exp,
                    False,
                    f"omits explicit data_class ({hint}; set data_class explicitly)",
                )
            )
        elif exp is not None and entry.data_class != exp:
            _add(
                DriftFinding(
                    entry.repo,
                    "classification-mismatch",
                    entry.data_class,
                    exp,
                    True,
                    f"configured as data_class={entry.data_class} but expected {exp}",
                )
            )

    for key, (repo_name, exp) in sorted(expected_map.items()):
        if key not in by_lower and (key, "unlisted-tracking-repo") not in seen:
            _add(
                DriftFinding(
                    repo_name,
                    "missing-repo",
                    None,
                    exp,
                    False,
                    f"missing from repos: (expected data_class: {exp})",
                )
            )

    findings.sort(key=lambda item: (item.repo.lower(), item.kind))
    return tuple(findings)


def format_drift_findings(findings: Sequence[DriftFinding]) -> list[str]:
    """Render drift findings as concise single-line warnings for `safo doctor`."""
    return [f"WARN: data_class drift: {item.repo}: {item.message}" for item in findings]
