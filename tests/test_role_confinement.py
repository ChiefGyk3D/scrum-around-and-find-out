# SPDX-License-Identifier: Apache-2.0
"""Comprehensive and revert-proof tests for Tier-0 role write confinement and ASI01 scope auditing."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import get_args

import pytest

from safo.role_confinement import (
    DEFAULT_PROTECTED_DENY_GLOBS,
    MAX_POLICY_BYTES,
    TIER0_CONFINEMENT_CAPABILITY,
    CapabilityStatus,
    ConfinementPolicy,
    IssueScope,
    PathConfinementError,
    PolicyConfigError,
    RolePolicy,
    audit_action_scope,
    check_write_path,
    default_policy,
    load_policy_dict,
    load_policy_file,
    match_glob,
    normalize_repo_path,
    open_confined_write,
    validate_glob_pattern,
)


def test_tier0_capability_marker_is_library_only_and_hardware_agnostic() -> None:
    assert TIER0_CONFINEMENT_CAPABILITY.tier == 0
    assert TIER0_CONFINEMENT_CAPABILITY.status == "library_only"
    assert TIER0_CONFINEMENT_CAPABILITY.hardware_agnostic is True
    assert set(get_args(CapabilityStatus)) == {
        "ready",
        "library_only",
        "degraded",
        "unavailable",
        "disabled",
        "unsupported",
    }


@pytest.mark.parametrize(
    ("role", "path", "expected"),
    [
        ("docs", "docs/guide.md", True),
        ("docs", "docs/nested/architecture.md", True),
        ("docs", "README.md", True),
        ("docs", "CHANGELOG.md", True),
        ("docs", "docs", False),
        ("docs", "src/safo/role_confinement.py", False),
        ("docs", "tests/test_role_confinement.py", False),
        ("tests", "tests/test_role_confinement.py", True),
        ("tests", "tests/unit/test_glob.py", True),
        ("tests", "src/safo/role_confinement.py", False),
        ("tests", "README.md", False),
        ("reviewer", "docs/guide.md", False),
        ("reviewer", "README.md", False),
        ("research", "docs/guide.md", False),
        ("research", "tests/test_a.py", False),
        ("implementer", "src/safo/role_confinement.py", True),
        ("implementer", "tests/test_role_confinement.py", True),
        ("implementer", "docs/guide.md", True),
        ("unknown-role", "docs/guide.md", False),
        ("", "docs/guide.md", False),
    ],
)
def test_default_role_write_matrix(role: str, path: str, expected: bool) -> None:
    decision = check_write_path(path, role)
    assert decision.allowed is expected
    if not expected:
        assert decision.denied_paths


@pytest.mark.parametrize(
    "protected_path",
    [
        ".github/workflows/ci.yml",
        ".github/workflows/nested/release.yaml",
        ".GitHub/Workflows/CI.yml",
        ".git",
        ".git/config",
        ".GIT/HEAD",
        "sub/.git/config",
        "settings.json",
        ".claude/settings.json",
        "~/.config/safo/agents.yaml",
        ".config/safo/agents.yaml",
    ],
)
def test_protected_deny_globs_override_implementer_and_custom_allowlists(protected_path: str) -> None:
    assert check_write_path(protected_path, "implementer").allowed is False

    # Even a custom role explicitly trying to allow protected globs must fail closed.
    custom = load_policy_dict(
        {
            "roles": {
                "super": {
                    "allow_globs": [
                        "**",
                        ".github/workflows/**",
                        ".git/**",
                        "**/settings.json",
                    ],
                }
            }
        }
    )
    decision = check_write_path(protected_path, "super", policy=custom)
    assert decision.allowed is False
    assert decision.matched_rule == "protected_deny"
    assert decision.denied_paths == ("<protected-path>",)


def test_custom_policy_cannot_drop_default_protected_globs() -> None:
    policy = load_policy_dict({"protected_deny_globs": ["secrets/**"]})
    for default_pat in DEFAULT_PROTECTED_DENY_GLOBS:
        assert default_pat in policy.protected_deny_globs
    assert "secrets/**" in policy.protected_deny_globs
    assert check_write_path("secrets/token.txt", "implementer", policy=policy).allowed is False
    assert check_write_path(".github/workflows/ci.yml", "implementer", policy=policy).allowed is False


@pytest.mark.parametrize(
    ("pattern", "path", "expected"),
    [
        ("docs/*.md", "docs/a.md", True),
        ("docs/*.md", "docs/sub/a.md", False),
        ("docs/**", "docs/a.md", True),
        ("docs/**", "docs/sub/a.md", True),
        ("docs/**", "docs/a/b/c.txt", True),
        ("docs/**", "docs", False),
        ("docs/**", "docs_other/a.md", False),
        ("a/**/b", "a/b", True),
        ("a/**/b", "a/x/b", True),
        ("a/**/b", "a/x/y/b", True),
        ("**/settings.json", "settings.json", True),
        ("**/settings.json", "a/b/settings.json", True),
        ("src/?.py", "src/a.py", True),
        ("src/?.py", "src/ab.py", False),
        ("**", "README.md", True),
        ("**", "a/b/c.py", True),
    ],
)
def test_segment_aware_glob_matching(pattern: str, path: str, expected: bool) -> None:
    assert match_glob(pattern, path) is expected


@pytest.mark.parametrize(
    "bad_pattern",
    [
        "",
        "a" * 300,
        "docs/\x00.md",
        "docs\\a.md",
        "/etc/passwd",
        "C:/Windows/System32",
        "docs/../secret",
        "docs/./a.md",
        "docs//a.md",
        "docs/a**b.md",
        "a/*b*c*d*e*f*g*h*i*j*",
        "/".join(["a"] * 40),
        "a/~/b",
    ],
)
def test_invalid_glob_patterns_are_rejected(bad_pattern: str) -> None:
    with pytest.raises(PolicyConfigError):
        validate_glob_pattern(bad_pattern)


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "   ",
        "../secret",
        "docs/../../src/a.py",
        "./docs/a.md",
        "docs//a.md",
        "docs/",
        "docs/a\x00.md",
        "docs/a\n.md",
        "docs/a\r.md",
        "docs\\a.md",
        "..\\secret",
        "C:/docs/a.md",
        "c:docs/a.md",
        "~/notes.md",
        "~other/notes.md",
        "/etc/passwd",
    ],
)
def test_path_normalization_rejects_traversal_and_unsafe_forms(bad_path: str) -> None:
    with pytest.raises(PathConfinementError):
        normalize_repo_path(bad_path)
    decision = check_write_path(bad_path, "implementer")
    assert decision.allowed is False


def test_absolute_path_confinement_inside_and_outside_repo_root(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    sibling = tmp_path / "repo2"
    repo.mkdir()
    sibling.mkdir()

    inside = str(repo / "docs" / "guide.md")
    assert normalize_repo_path(inside, repo_root=repo) == "docs/guide.md"
    assert check_write_path(inside, "docs", repo_root=repo).allowed is True

    # Sibling prefix trap (/repo2 must never match /repo).
    outside = str(sibling / "docs" / "guide.md")
    with pytest.raises(PathConfinementError):
        normalize_repo_path(outside, repo_root=repo)
    assert check_write_path(outside, "docs", repo_root=repo).allowed is False


def test_fs_confinement_blocks_symlinks_and_non_regular_files(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()
    (outside / "secret.txt").write_text("do-not-touch", encoding="utf-8")

    # Regular file and not-yet-created file inside repo pass.
    (repo / "docs").mkdir()
    (repo / "docs" / "existing.md").write_text("ok", encoding="utf-8")
    assert check_write_path("docs/existing.md", "docs", repo_root=repo, check_fs=True).allowed is True
    assert check_write_path("docs/new/child.md", "docs", repo_root=repo, check_fs=True).allowed is True

    # Symlinked ancestor directory escaping repo_root must fail closed.
    os.symlink(outside, repo / "docs" / "escape_dir")
    assert check_write_path("docs/escape_dir/secret.txt", "docs", repo_root=repo, check_fs=True).allowed is False

    # Symlinked leaf file escaping repo_root must fail closed.
    os.symlink(outside / "secret.txt", repo / "docs" / "escape_file.md")
    assert check_write_path("docs/escape_file.md", "docs", repo_root=repo, check_fs=True).allowed is False

    # Symlinked leaf pointing to a protected file INSIDE repo_root must also fail closed.
    (repo / ".github" / "workflows").mkdir(parents=True)
    wf = repo / ".github" / "workflows" / "ci.yml"
    wf.write_text("name: ci\n", encoding="utf-8")
    os.symlink(wf, repo / "docs" / "sneaky.md")
    assert check_write_path("docs/sneaky.md", "docs", repo_root=repo, check_fs=True).allowed is False

    # FIFO target inside repo_root must fail closed.
    fifo = repo / "docs" / "pipe.md"
    os.mkfifo(fifo, stat.S_IRUSR | stat.S_IWUSR)
    assert check_write_path("docs/pipe.md", "docs", repo_root=repo, check_fs=True).allowed is False


def test_audit_action_scope_asi01_enforces_issue_role_scope_and_blast_radius(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    scope = IssueScope(
        issue_ref="ChiefGyk3D/scrum-around-and-find-out#1308",
        role="implementer",
        allowed_paths=("src/safo/**", "tests/**"),
        max_files=2,
    )

    # Valid batch within blast-radius cap (duplicate path counts once).
    ok = audit_action_scope(
        scope,
        ["src/safo/role_confinement.py", "tests/test_role_confinement.py", "src/safo/role_confinement.py"],
        repo_root=repo,
        check_fs=True,
    )
    assert ok.allowed is True
    assert ok.denied_paths == ()

    # Out-of-scope file denied even though implementer role allows docs/**.
    out_of_scope = audit_action_scope(scope, ["src/safo/a.py", "docs/unrelated.md"], repo_root=repo)
    assert out_of_scope.allowed is False
    assert out_of_scope.matched_rule == "scope_allow_mismatch"
    assert out_of_scope.denied_paths == ("<denied-path>",)

    # Blast-radius cap exceeded (3 distinct files > max_files=2).
    too_many = audit_action_scope(scope, ["src/safo/a.py", "src/safo/b.py", "tests/test_c.py"], repo_root=repo)
    assert too_many.allowed is False
    assert too_many.matched_rule == "max_files_exceeded"
    assert too_many.denied_paths == ("<denied-path>",)


@pytest.mark.parametrize(
    "bad_issue_ref",
    ["", "#1308", "owner/repo", "owner/repo#0", "owner/repo#-5", "owner/repo#abc", "bad space/repo#1"],
)
def test_audit_action_scope_rejects_malformed_issue_ref(bad_issue_ref: str) -> None:
    scope = IssueScope(issue_ref=bad_issue_ref, role="docs", allowed_paths=("docs/**",), max_files=5)
    decision = audit_action_scope(scope, ["docs/a.md"])
    assert decision.allowed is False
    assert decision.matched_rule == "invalid_issue_ref"


def test_audit_action_scope_rejects_unknown_role_bad_max_files_and_never_echoes_raw_secrets() -> None:
    unknown_role_scope = IssueScope(
        issue_ref="ChiefGyk3D/scrum-around-and-find-out#1308",
        role="ghost",
        allowed_paths=("docs/**",),
        max_files=5,
    )
    res_unknown = audit_action_scope(unknown_role_scope, ["docs/a.md"])
    assert res_unknown.allowed is False
    assert res_unknown.matched_rule == "unknown_role"

    bad_cap_scope = IssueScope(
        issue_ref="ChiefGyk3D/scrum-around-and-find-out#1308",
        role="docs",
        allowed_paths=("docs/**",),
        max_files=0,
    )
    res_cap = audit_action_scope(bad_cap_scope, ["docs/a.md"])
    assert res_cap.allowed is False
    assert res_cap.matched_rule == "invalid_scope"

    # Synthetic invalid path carrying a marker must not leak into reason or denied_paths.
    marker = "synthetic-nonsecret-marker-9981"
    valid_scope = IssueScope(
        issue_ref="ChiefGyk3D/scrum-around-and-find-out#1308",
        role="docs",
        allowed_paths=("docs/**",),
        max_files=5,
    )
    res_leak = audit_action_scope(valid_scope, [f"docs/{marker}\x00.md"])
    assert res_leak.allowed is False
    assert marker not in res_leak.reason
    assert all(marker not in item for item in res_leak.denied_paths)


def test_load_policy_file_valid_and_rejects_hostile_inputs(tmp_path: Path) -> None:
    valid_file = tmp_path / "policy.json"
    valid_file.write_text(
        json.dumps(
            {
                "default_max_files": 10,
                "protected_deny_globs": ["deploy/**"],
                "roles": {
                    "docs": {"allow_globs": ["docs/**"], "deny_globs": ["docs/internal/**"]},
                },
            }
        ),
        encoding="utf-8",
    )
    policy = load_policy_file(valid_file)
    assert policy.default_max_files == 10
    assert check_write_path("docs/public.md", "docs", policy=policy).allowed is True
    assert check_write_path("docs/internal/secret.md", "docs", policy=policy).allowed is False
    assert check_write_path("deploy/prod.yaml", "implementer", policy=policy).allowed is False

    # Symlink policy file must be rejected (O_NOFOLLOW).
    link_file = tmp_path / "link.json"
    os.symlink(valid_file, link_file)
    with pytest.raises(PolicyConfigError):
        load_policy_file(link_file)

    # FIFO policy file must be rejected without blocking (O_NONBLOCK + S_ISREG).
    fifo_file = tmp_path / "policy.fifo"
    os.mkfifo(fifo_file, stat.S_IRUSR | stat.S_IWUSR)
    with pytest.raises(PolicyConfigError):
        load_policy_file(fifo_file)

    # Directory path must be rejected.
    with pytest.raises(PolicyConfigError):
        load_policy_file(tmp_path)

    # Oversized file must be rejected.
    big_file = tmp_path / "big.json"
    big_file.write_text(" " * (MAX_POLICY_BYTES + 10), encoding="utf-8")
    with pytest.raises(PolicyConfigError):
        load_policy_file(big_file)

    # Duplicate JSON keys must be rejected via safo.bounded.loads.
    dup_file = tmp_path / "dup.json"
    dup_file.write_text('{"default_max_files": 5, "default_max_files": 99}', encoding="utf-8")
    with pytest.raises(PolicyConfigError):
        load_policy_file(dup_file)

    # Unknown keys and read_only contradiction must be rejected.
    with pytest.raises(PolicyConfigError):
        load_policy_dict({"unexpected_key": True})
    with pytest.raises(PolicyConfigError):
        load_policy_dict({"roles": {"auditor": {"read_only": True, "allow_globs": ["docs/**"]}}})


def test_revert_proof_fail_closed_boundaries() -> None:
    """Explicit revert-proof checks proving fail-closed denial across every confinement boundary."""
    policy = default_policy()
    assert isinstance(policy, ConfinementPolicy)
    assert isinstance(policy.roles["reviewer"], RolePolicy)

    # 1. Read-only role denies writes even with matching IssueScope.
    ro_scope = IssueScope("ChiefGyk3D/scrum-around-and-find-out#1308", "reviewer", ("docs/**",), 5)
    assert audit_action_scope(ro_scope, ["docs/a.md"], policy=policy).allowed is False

    # 2. Protected deny beats explicit IssueScope + implementer allow.
    wf_scope = IssueScope("ChiefGyk3D/scrum-around-and-find-out#1308", "implementer", (".github/workflows/**",), 5)
    assert audit_action_scope(wf_scope, [".github/workflows/ci.yml"], policy=policy).allowed is False

    # 3. Empty IssueScope.allowed_paths denies non-empty writes even for implementer.
    empty_scope = IssueScope("ChiefGyk3D/scrum-around-and-find-out#1308", "implementer", (), 5)
    assert audit_action_scope(empty_scope, ["src/safo/a.py"], policy=policy).allowed is False

    # 4. Path traversal denies even when target after resolution would look allowed.
    docs_scope = IssueScope("ChiefGyk3D/scrum-around-and-find-out#1308", "docs", ("docs/**",), 5)
    assert audit_action_scope(docs_scope, ["docs/sub/../a.md"], policy=policy).allowed is False


def test_daybreak_hardening_boundaries(tmp_path: Path) -> None:
    """Verify F1/B1/O1/K1/E1 boundaries: default check_fs, dir_fd write, glob bounds, policy cap, static output."""
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    (repo / "docs").mkdir(parents=True)
    outside.mkdir()
    (outside / "secret.txt").write_text("secret", encoding="utf-8")
    os.symlink(outside / "secret.txt", repo / "docs" / "link.md")

    # F1: check_fs defaults to True whenever repo_root is provided (no opt-in needed).
    assert check_write_path("docs/link.md", "docs", repo_root=repo).allowed is False

    # F1: open_confined_write writes safely via pinned dir_fd and refuses symlinks/protected paths.
    with open_confined_write("docs/safe.md", "docs", repo_root=repo) as handle:
        handle.write(b"hello confined world\n")
    assert (repo / "docs" / "safe.md").read_bytes() == b"hello confined world\n"
    with pytest.raises(PathConfinementError), open_confined_write("docs/link.md", "docs", repo_root=repo):
        pass
    with (
        pytest.raises(PathConfinementError),
        open_confined_write(".github/workflows/ci.yml", "implementer", repo_root=repo),
    ):
        pass

    # F1: hard link to a protected file must be denied and never truncated.
    (repo / ".github" / "workflows").mkdir(parents=True)
    wf = repo / ".github" / "workflows" / "ci.yml"
    wf.write_text("name: original\n", encoding="utf-8")
    os.link(wf, repo / "docs" / "hardlink.md")
    assert check_write_path("docs/hardlink.md", "docs", repo_root=repo).allowed is False
    with pytest.raises(PathConfinementError), open_confined_write("docs/hardlink.md", "docs", repo_root=repo):
        pass
    assert wf.read_text(encoding="utf-8") == "name: original\n"

    # B1: match_glob enforces path length and segment length bounds directly.
    assert match_glob("docs/**", "docs/" + "a" * 300) is False
    assert match_glob("docs/**", "docs/" + "/".join(["a" * 200] * 25)) is False
    assert check_write_path("~/" + "a" * 5000, "implementer").allowed is False

    # O1: policy.default_max_files caps IssueScope.max_files.
    strict_policy = load_policy_dict({"default_max_files": 1})
    wide_scope = IssueScope("ChiefGyk3D/scrum-around-and-find-out#1308", "implementer", ("src/**",), max_files=20)
    capped = audit_action_scope(wide_scope, ["src/a.py", "src/b.py"], policy=strict_policy, repo_root=repo)
    assert capped.allowed is False
    assert capped.matched_rule == "max_files_exceeded"

    # K1/E1: decisions never echo syntactically valid sensitive paths or custom policy glob text.
    custom = load_policy_dict({"protected_deny_globs": ["vault-secret-glob/**"]})
    sens = check_write_path("vault-secret-glob/prod-cred.txt", "implementer", policy=custom)
    assert sens.allowed is False
    assert "vault-secret-glob" not in sens.matched_rule
    assert "prod-cred.txt" not in sens.reason
    assert all("prod-cred.txt" not in p for p in sens.denied_paths)
