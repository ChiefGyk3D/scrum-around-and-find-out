# SPDX-License-Identifier: Apache-2.0
"""Tier-0 deterministic per-role file-glob write confinement and ASI01 scope alignment auditor (#1308)."""

from __future__ import annotations

import os
import re
import secrets
import stat
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import BinaryIO, Literal

from safo import bounded
from safo.errors import ConfigError

CapabilityStatus = Literal["ready", "library_only", "degraded", "unavailable", "disabled", "unsupported"]


@dataclass(frozen=True)
class CapabilityMarker:
    name: str
    tier: int
    status: CapabilityStatus
    hardware_agnostic: bool
    summary: str


TIER0_CONFINEMENT_CAPABILITY = CapabilityMarker(
    name="role-confinement",
    tier=0,
    status="library_only",
    hardware_agnostic=True,
    summary="Pure-Python Tier-0 per-role write confinement and ASI01 scope auditor (library only).",
)

MAX_POLICY_BYTES, MAX_PATTERN_LENGTH, MAX_PATTERN_SEGMENTS = 65_536, 256, 32
MAX_WILDCARDS_PER_SEGMENT, MAX_GLOBS_PER_LIST = 8, 64
MAX_PATH_LENGTH, MAX_PATH_SEGMENTS, MAX_SEGMENT_LENGTH = 4096, 64, 255
MAX_FILES_HARD_CAP, MAX_BATCH_INPUT = 1000, 2000

_ISSUE_REF_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#[1-9][0-9]*$")
_ROLE_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_ALLOWED_POLICY_KEYS = frozenset({"roles", "protected_deny_globs", "default_max_files"})
_ALLOWED_ROLE_KEYS = frozenset({"allow_globs", "deny_globs", "read_only"})
DEFAULT_PROTECTED_DENY_GLOBS: tuple[str, ...] = (
    ".github/workflows/**",
    "**/.github/workflows/**",
    ".git",
    ".git/**",
    "**/.git",
    "**/.git/**",
    "~/.config/safo/**",
    "**/.config/safo/**",
    "settings.json",
    "**/settings.json",
)


class PolicyConfigError(ConfigError):
    """Malformed or unsafe confinement policy."""


class PathConfinementError(ValueError):
    """Syntactically unsafe path or repo_root escape."""


def _bad_chars(text: str) -> bool:
    return "\x00" in text or "\\" in text or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def _win_drive(text: str) -> bool:
    return len(text) >= 2 and text[0].isascii() and text[0].isalpha() and text[1] == ":"


def validate_glob_pattern(pattern: object) -> str:
    """Validate a POSIX segment-aware glob pattern with strict ReDoS and traversal bounds."""
    if not isinstance(pattern, str) or not pattern or len(pattern) > MAX_PATTERN_LENGTH:
        raise PolicyConfigError("glob pattern must be a bounded non-empty string")
    if _bad_chars(pattern) or pattern.startswith("/") or _win_drive(pattern):
        raise PolicyConfigError("glob pattern contains forbidden characters or root prefix")
    segments = pattern.split("/")
    if len(segments) > MAX_PATTERN_SEGMENTS:
        raise PolicyConfigError("glob pattern exceeds maximum segment depth")
    for idx, seg in enumerate(segments):
        if seg in ("", ".", "..") or len(seg) > MAX_SEGMENT_LENGTH or (seg == "~" and idx != 0):
            raise PolicyConfigError("glob pattern contains invalid segment")
        if seg != "**" and ("**" in seg or seg.count("*") + seg.count("?") > MAX_WILDCARDS_PER_SEGMENT):
            raise PolicyConfigError("glob segment has invalid or excessive wildcards")
    return pattern


def _match_segment(pattern_seg: str, text_seg: str) -> bool:
    p_idx = t_idx = match_idx = 0
    star_idx = -1
    p_len, t_len = len(pattern_seg), len(text_seg)
    while t_idx < t_len:
        if p_idx < p_len and pattern_seg[p_idx] in ("?", text_seg[t_idx]):
            p_idx, t_idx = p_idx + 1, t_idx + 1
        elif p_idx < p_len and pattern_seg[p_idx] == "*":
            star_idx, match_idx, p_idx = p_idx, t_idx, p_idx + 1
        elif star_idx != -1:
            p_idx, match_idx = star_idx + 1, match_idx + 1
            t_idx = match_idx
        else:
            return False
    while p_idx < p_len and pattern_seg[p_idx] == "*":
        p_idx += 1
    return p_idx == p_len


def match_glob(pattern: str, rel_path: str) -> bool:
    """Segment-aware glob matching: '*' stays in one segment, '**' spans segments."""
    validate_glob_pattern(pattern)
    if not rel_path or len(rel_path) > MAX_PATH_LENGTH or _bad_chars(rel_path):
        return False
    pat_segs, path_segs = pattern.split("/"), rel_path.split("/")
    if len(path_segs) > MAX_PATH_SEGMENTS or any(
        seg in ("", ".", "..") or len(seg) > MAX_SEGMENT_LENGTH for seg in path_segs
    ):
        return False
    p_len, t_len = len(pat_segs), len(path_segs)
    dp: list[list[bool]] = [[False] * (t_len + 1) for _ in range(p_len + 1)]
    dp[0][0] = True
    for i in range(1, p_len + 1):
        p_seg = pat_segs[i - 1]
        trailing = p_seg == "**" and i == p_len and p_len > 1
        if p_seg == "**" and not trailing:
            dp[i][0] = dp[i - 1][0]
        for j in range(1, t_len + 1):
            if p_seg == "**":
                dp[i][j] = (dp[i - 1][j - 1] if trailing else dp[i - 1][j]) or dp[i][j - 1]
            elif dp[i - 1][j - 1] and _match_segment(p_seg, path_segs[j - 1]):
                dp[i][j] = True
    return dp[p_len][t_len]


def _open_ancestors(ancestors: tuple[str, ...], repo_root: Path, *, allow_missing: bool) -> list[int]:
    fds: list[int] = []
    try:
        try:
            fds.append(os.open(os.path.realpath(repo_root), os.O_RDONLY | os.O_DIRECTORY))
        except OSError:
            raise PathConfinementError("repository root is not an accessible directory") from None
        for ancestor in ancestors:
            try:
                fds.append(os.open(ancestor, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fds[-1]))
            except FileNotFoundError:
                if allow_missing:
                    return fds
                raise PathConfinementError("parent directory does not exist") from None
            except OSError:
                raise PathConfinementError("unsafe or symlinked ancestor directory") from None
        return fds
    except BaseException:
        for fd in reversed(fds):
            os.close(fd)
        raise


def _check_fs_confinement(rel_parts: tuple[str, ...], repo_root: Path) -> None:
    fds = _open_ancestors(rel_parts[:-1], repo_root, allow_missing=True)
    try:
        if len(fds) < len(rel_parts):
            return
        try:
            st = os.lstat(rel_parts[-1], dir_fd=fds[-1])
        except FileNotFoundError:
            return
        except OSError:
            raise PathConfinementError("target path cannot be inspected safely") from None
    finally:
        for fd in reversed(fds):
            os.close(fd)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
        raise PathConfinementError("target path is a symlink, hard link, or non-regular file")


def normalize_repo_path(raw_path: object, *, repo_root: Path | None = None, check_fs: bool | None = None) -> str:
    """Normalize and confine a write path to repo_root; fail closed on any unsafe form."""
    if not isinstance(raw_path, str) or not raw_path.strip() or len(raw_path) > MAX_PATH_LENGTH:
        raise PathConfinementError("path must be a bounded non-empty string")
    if _bad_chars(raw_path) or _win_drive(raw_path) or raw_path.startswith("~"):
        raise PathConfinementError("path contains forbidden characters or external prefix")
    parts, is_abs = raw_path.split("/"), raw_path.startswith("/")
    if any(seg in ("", ".", "..") or len(seg) > MAX_SEGMENT_LENGTH for seg in (parts[1:] if is_abs else parts)):
        raise PathConfinementError("path contains invalid or traversal segment")
    if is_abs:
        if repo_root is None:
            raise PathConfinementError("absolute path requires repo_root")
        root_parts = Path(os.path.realpath(repo_root)).as_posix().rstrip("/").split("/")
        if len(parts) <= len(root_parts) or parts[: len(root_parts)] != root_parts:
            raise PathConfinementError("absolute path escapes repository root")
        rel_parts = tuple(parts[len(root_parts) :])
    else:
        rel_parts = tuple(parts)
    if not rel_parts or len(rel_parts) > MAX_PATH_SEGMENTS:
        raise PathConfinementError("path exceeds segment bounds")
    if (repo_root is not None) if check_fs is None else check_fs:
        if repo_root is None:
            raise PathConfinementError("filesystem confinement check requires repo_root")
        _check_fs_confinement(rel_parts, repo_root)
    return "/".join(rel_parts)


@dataclass(frozen=True)
class RolePolicy:
    name: str
    allow_globs: tuple[str, ...] = ()
    deny_globs: tuple[str, ...] = ()
    read_only: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _ROLE_NAME_RE.fullmatch(self.name):
            raise PolicyConfigError("invalid role name")
        if not isinstance(self.read_only, bool):
            raise PolicyConfigError("read_only must be a boolean")
        if len(self.allow_globs) > MAX_GLOBS_PER_LIST or len(self.deny_globs) > MAX_GLOBS_PER_LIST:
            raise PolicyConfigError("role glob list exceeds limit")
        for pat in (*self.allow_globs, *self.deny_globs):
            validate_glob_pattern(pat)
        if self.read_only and self.allow_globs:
            raise PolicyConfigError("read-only role cannot declare allow_globs")


@dataclass(frozen=True)
class ConfinementPolicy:
    roles: Mapping[str, RolePolicy]
    protected_deny_globs: tuple[str, ...] = DEFAULT_PROTECTED_DENY_GLOBS
    default_max_files: int = 20

    def __post_init__(self) -> None:
        valid_max = isinstance(self.default_max_files, int) and not isinstance(self.default_max_files, bool)
        if not valid_max or not (1 <= self.default_max_files <= MAX_FILES_HARD_CAP):
            raise PolicyConfigError("default_max_files out of bounds")
        extra = tuple(validate_glob_pattern(p) for p in self.protected_deny_globs)
        merged = tuple(dict.fromkeys((*DEFAULT_PROTECTED_DENY_GLOBS, *extra)))
        if len(merged) > MAX_GLOBS_PER_LIST:
            raise PolicyConfigError("protected_deny_globs exceeds limit")
        if any(not isinstance(rp, RolePolicy) or rp.name != k for k, rp in self.roles.items()):
            raise PolicyConfigError("role mapping key must match RolePolicy.name")
        object.__setattr__(self, "protected_deny_globs", merged)
        object.__setattr__(self, "roles", MappingProxyType(dict(self.roles)))


@dataclass(frozen=True)
class IssueScope:
    issue_ref: str
    role: str
    allowed_paths: tuple[str, ...] = ()
    max_files: int = 20


@dataclass(frozen=True)
class ConfinementDecision:
    allowed: bool
    reason: str
    denied_paths: tuple[str, ...] = ()
    matched_rule: str = ""


DEFAULT_ROLE_POLICIES: Mapping[str, RolePolicy] = MappingProxyType(
    {
        "docs": RolePolicy("docs", ("docs/**", "README.md", "CHANGELOG.md")),
        "tests": RolePolicy("tests", ("tests/**",)),
        "reviewer": RolePolicy("reviewer", (), read_only=True),
        "research": RolePolicy("research", (), read_only=True),
        "implementer": RolePolicy("implementer", ("**",)),
    }
)
_DEFAULT_POLICY = ConfinementPolicy(DEFAULT_ROLE_POLICIES, DEFAULT_PROTECTED_DENY_GLOBS)


def default_policy() -> ConfinementPolicy:
    return _DEFAULT_POLICY


def _as_glob_tuple(value: object, field_name: str) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > MAX_GLOBS_PER_LIST:
        raise PolicyConfigError(f"{field_name} must be a bounded list of strings")
    return tuple(validate_glob_pattern(item) for item in value)


def load_policy_dict(data: object) -> ConfinementPolicy:
    """Validate and merge a policy dictionary over the built-in defaults (fail-closed)."""
    if not isinstance(data, dict) or (set(data) - _ALLOWED_POLICY_KEYS):
        raise PolicyConfigError("policy root must be an object with allowed keys only")
    protected = DEFAULT_PROTECTED_DENY_GLOBS
    if "protected_deny_globs" in data:
        protected += _as_glob_tuple(data["protected_deny_globs"], "protected_deny_globs")
    max_files = data.get("default_max_files", 20)
    if isinstance(max_files, bool) or not isinstance(max_files, int):
        raise PolicyConfigError("default_max_files must be an integer")
    roles = dict(DEFAULT_ROLE_POLICIES)
    if "roles" in data:
        if not isinstance(data["roles"], dict):
            raise PolicyConfigError("roles must be an object")
        for name, cfg in data["roles"].items():
            if not isinstance(name, str) or not _ROLE_NAME_RE.fullmatch(name):
                raise PolicyConfigError("invalid role name in policy")
            if not isinstance(cfg, dict) or (set(cfg) - _ALLOWED_ROLE_KEYS):
                raise PolicyConfigError("role entry must be an object with allowed keys only")
            ro = cfg.get("read_only", False)
            if not isinstance(ro, bool):
                raise PolicyConfigError("read_only must be a boolean")
            allow = _as_glob_tuple(cfg.get("allow_globs", []), "allow_globs")
            deny = _as_glob_tuple(cfg.get("deny_globs", []), "deny_globs")
            roles[name] = RolePolicy(name, allow, deny, ro)
    return ConfinementPolicy(roles=roles, protected_deny_globs=protected, default_max_files=max_files)


def load_policy_file(path: Path) -> ConfinementPolicy:
    """Safely load a confinement policy JSON file (O_NOFOLLOW, O_NONBLOCK, S_ISREG, size cap, bounded.loads)."""
    try:
        raw = bounded.read_bounded(path, MAX_POLICY_BYTES + 1)
    except OSError:
        raise PolicyConfigError("policy file cannot be read safely as a regular file") from None
    if len(raw) > MAX_POLICY_BYTES:
        raise PolicyConfigError("policy file exceeds size limit")
    try:
        parsed = bounded.loads(raw, limit=MAX_POLICY_BYTES)
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise PolicyConfigError("policy file is not valid bounded JSON") from None
    return load_policy_dict(parsed)


def _match_ci(pat: str, text: str) -> bool:
    return match_glob(pat, text) or match_glob(pat.lower(), text.lower())


def _is_protected_home(raw_path: object, policy: ConfinementPolicy) -> bool:
    if not isinstance(raw_path, str) or not raw_path.startswith("~/") or len(raw_path) > MAX_PATH_LENGTH:
        return False
    if _bad_chars(raw_path) or any(seg in ("", ".", "..") for seg in raw_path.split("/")):
        return False
    return any(pat.startswith("~/") and _match_ci(pat, raw_path) for pat in policy.protected_deny_globs)


def _eval_path(
    raw_path: object,
    role_policy: RolePolicy,
    policy: ConfinementPolicy,
    *,
    repo_root: Path | None,
    check_fs: bool | None,
    scope_globs: tuple[str, ...] | None,
) -> tuple[str | None, str | None, str]:
    if _is_protected_home(raw_path, policy):
        return ("<protected-path>", "path matches global protected deny glob", "protected_deny")
    try:
        norm = normalize_repo_path(raw_path, repo_root=repo_root, check_fs=check_fs)
    except PathConfinementError:
        return ("<invalid-path>", "path failed confinement normalization", "invalid_path")
    if any(_match_ci(pat, norm) for pat in policy.protected_deny_globs):
        return ("<protected-path>", "path matches global protected deny glob", "protected_deny")
    if role_policy.read_only or not role_policy.allow_globs:
        return ("<denied-path>", "role is read-only and cannot write files", "role_read_only")
    if any(match_glob(pat, norm) for pat in role_policy.deny_globs):
        return ("<denied-path>", "path matches role deny glob", "role_deny")
    if not any(match_glob(pat, norm) for pat in role_policy.allow_globs):
        return ("<denied-path>", "path is outside role write allowlist", "role_allow_mismatch")
    if scope_globs is not None and (not scope_globs or not any(match_glob(pat, norm) for pat in scope_globs)):
        return ("<denied-path>", "path is outside bound issue scope allowlist", "scope_allow_mismatch")
    return (norm, None, "role_allow")


def check_write_path(
    raw_path: object,
    role: str,
    *,
    policy: ConfinementPolicy | None = None,
    repo_root: Path | None = None,
    check_fs: bool | None = None,
) -> ConfinementDecision:
    """Check whether a single file write is permitted for the given role."""
    active = policy if policy is not None else _DEFAULT_POLICY
    if not isinstance(role, str) or role not in active.roles:
        return ConfinementDecision(False, "unknown role denied by default", ("<denied-path>",), "unknown_role")
    label, deny_reason, rule = _eval_path(
        raw_path, active.roles[role], active, repo_root=repo_root, check_fs=check_fs, scope_globs=None
    )
    if deny_reason is not None:
        return ConfinementDecision(False, deny_reason, (label or "<invalid-path>",), rule)
    return ConfinementDecision(True, "write permitted by role policy", (), rule)


@contextmanager
def open_confined_write(
    raw_path: object,
    role: str,
    *,
    repo_root: Path,
    policy: ConfinementPolicy | None = None,
    mode: int = stat.S_IRUSR | stat.S_IWUSR,
) -> Iterator[BinaryIO]:
    """Atomically write a new inode via a single pinned repo_root/parent dir_fd (no TOCTOU or hard-link bypass)."""
    decision = check_write_path(raw_path, role, policy=policy, repo_root=repo_root, check_fs=False)
    if not decision.allowed:
        raise PathConfinementError(decision.reason)
    rel_parts = tuple(normalize_repo_path(raw_path, repo_root=repo_root, check_fs=False).split("/"))
    leaf = rel_parts[-1]
    fds = _open_ancestors(rel_parts[:-1], repo_root, allow_missing=False)
    parent_fd = fds[-1]
    tmp_name = f".safo-tmp-{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK
    created_tmp = False
    try:
        try:
            st = os.lstat(leaf, dir_fd=parent_fd)
        except FileNotFoundError:
            st = None
        except OSError:
            raise PathConfinementError("target path cannot be inspected safely") from None
        if st is not None and (stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_nlink > 1):
            raise PathConfinementError("target path is a symlink, hard link, or non-regular file")
        try:
            tmp_fd = os.open(tmp_name, flags, mode, dir_fd=parent_fd)
        except OSError:
            raise PathConfinementError("temporary target cannot be created safely") from None
        created_tmp = True
        with os.fdopen(tmp_fd, "wb") as handle:
            yield handle
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        created_tmp = False
    finally:
        if created_tmp:
            with suppress(OSError):
                os.unlink(tmp_name, dir_fd=parent_fd)
        for fd in reversed(fds):
            os.close(fd)


def _deny(reason: str, rule: str, denied: tuple[str, ...] = ()) -> ConfinementDecision:
    return ConfinementDecision(False, reason, denied, rule)


def audit_action_scope(
    scope: IssueScope,
    proposed_paths: Sequence[object],
    *,
    policy: ConfinementPolicy | None = None,
    repo_root: Path | None = None,
    check_fs: bool | None = None,
) -> ConfinementDecision:
    """Audit a proposed batch of file writes against a bound IssueScope (OWASP Agentic ASI01)."""
    active = policy if policy is not None else _DEFAULT_POLICY
    if not isinstance(scope, IssueScope):
        return _deny("missing or invalid issue scope", "invalid_scope")
    valid_ref = isinstance(scope.issue_ref, str) and len(scope.issue_ref) <= 128
    if not valid_ref or not _ISSUE_REF_RE.fullmatch(scope.issue_ref):
        return _deny("missing or malformed issue reference", "invalid_issue_ref")
    if not isinstance(scope.role, str) or scope.role not in active.roles:
        return _deny("unknown role denied by default", "unknown_role")
    valid_cap = isinstance(scope.max_files, int) and not isinstance(scope.max_files, bool)
    if not valid_cap or not (1 <= scope.max_files <= MAX_FILES_HARD_CAP):
        return _deny("invalid max_files bound", "invalid_scope")
    if not isinstance(scope.allowed_paths, tuple | list) or len(scope.allowed_paths) > MAX_GLOBS_PER_LIST:
        return _deny("invalid scope allowed_paths", "invalid_scope")
    try:
        scope_globs = tuple(validate_glob_pattern(pat) for pat in scope.allowed_paths)
    except PolicyConfigError:
        return _deny("invalid glob pattern in issue scope", "invalid_scope")
    if not isinstance(proposed_paths, Sequence) or isinstance(proposed_paths, str | bytes):
        return _deny("proposed_paths must be a sequence of paths", "invalid_scope")
    if len(proposed_paths) > MAX_BATCH_INPUT:
        return _deny("proposed write batch exceeds input cap", "max_files_exceeded")

    role_policy = active.roles[scope.role]
    denied: list[str] = []
    first_reason = first_rule = ""
    unique_allowed: dict[str, None] = {}
    for raw_path in proposed_paths:
        label, deny_reason, rule = _eval_path(
            raw_path, role_policy, active, repo_root=repo_root, check_fs=check_fs, scope_globs=scope_globs
        )
        if deny_reason is not None:
            denied.append(label or "<invalid-path>")
            if not first_reason:
                first_reason, first_rule = deny_reason, rule
        elif label is not None:
            unique_allowed[label] = None
    if denied:
        return _deny(first_reason, first_rule, tuple(denied))
    effective_max = min(scope.max_files, active.default_max_files)
    if len(unique_allowed) > effective_max:
        overflow = tuple("<denied-path>" for _ in range(len(unique_allowed) - effective_max))
        return _deny("proposed write batch exceeds max_files cap", "max_files_exceeded", overflow)
    return ConfinementDecision(True, "all proposed writes conform to scope", (), "scope_ok")
