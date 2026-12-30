# SPDX-License-Identifier: Apache-2.0
"""Unit and adversarial tests for `safo context-index` read-only shared bundles (Gap 29, #1305)."""

from __future__ import annotations

import datetime as dt
import io
import json
import os
import stat
from pathlib import Path

import pytest

from safo import cli, context_index
from safo.dlp_policy import PathPolicy
from safo.errors import ConfigError
from safo.modes import hooks as hooks_mode
from safo.modes import load_all

FAKE_SECRET = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


def _make_sample_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "docs").mkdir(parents=True)
    (repo / "src" / "app.py").write_text(
        "class Widget:\n"
        "    def render(self) -> str:\n"
        "        return 'ok'\n\n"
        "def helper_fn(x: int) -> int:\n"
        "    return x + 1\n",
        encoding="utf-8",
    )
    (repo / "docs" / "guide.md").write_text("# Main Guide\n\n## Setup Steps\n\nHello N0CALL.\n", encoding="utf-8")
    (repo / "src" / "leaked.py").write_text(f"TOKEN = '{FAKE_SECRET}'\n", encoding="utf-8")
    (repo / "src" / "bin.dat").write_bytes(b"\x00\x01\x02binary")
    (repo / ".env").write_text("SECRET=should_never_be_indexed\n", encoding="utf-8")
    return repo


def test_context_index_mode_is_registered_and_in_top_level_commands() -> None:
    assert "context-index" in load_all()
    assert "context-index" in hooks_mode.TOP_LEVEL_COMMANDS


def test_build_verify_read_and_symbol_search_skips_secrets(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    bundle = tmp_path / "bundle_out"
    issues = tmp_path / "issues.json"
    issues.write_text(
        json.dumps(
            [
                {"number": 1305, "title": "Swarm budgets and context index"},
                {"number": 9999, "title": f"Leaked {FAKE_SECRET}"},
            ]
        ),
        encoding="utf-8",
    )

    report = context_index.build_bundle(
        repo,
        bundle,
        swarm_id="swarm-alpha",
        data_class="private",
        issues_json=issues,
        now=dt.datetime(2026, 12, 29, 12, 0, 0, tzinfo=dt.UTC),
    )
    assert report.file_count == 2  # src/app.py and docs/guide.md only
    assert report.skipped_dlp_count == 2  # src/leaked.py + issues_cache[1]
    assert report.issues_count == 1
    assert report.file_mode == "0400"

    # Check read-only 0400 permissions on manifest and every blob
    manifest_path = bundle / "manifest.json"
    assert stat.S_IMODE(manifest_path.stat().st_mode) == 0o400
    assert stat.S_IMODE(bundle.stat().st_mode) == 0o700
    blobs = list((bundle / "blobs").iterdir())
    assert len(blobs) == 2
    for blob in blobs:
        assert stat.S_IMODE(blob.stat().st_mode) == 0o400

    # Raw secret must NEVER appear anywhere in manifest or blobs
    manifest_text = manifest_path.read_text(encoding="utf-8")
    assert FAKE_SECRET not in manifest_text
    assert ".env" not in manifest_text

    # Verification passes cleanly
    vreport = context_index.verify_bundle(bundle)
    assert vreport.verified and vreport.exit_code == 0 and vreport.file_count == 2

    # Reading file content and searching symbols work on verified bundle
    content = context_index.read_bundle_file(bundle, "src/app.py")
    assert "class Widget:" in content

    syms = context_index.search_bundle_symbols(bundle, "render")
    assert syms == [{"path": "src/app.py", "kind": "method", "name": "Widget.render", "line": 2}]

    md_syms = context_index.search_bundle_symbols(bundle, "setup")
    assert md_syms == [{"path": "docs/guide.md", "kind": "h2", "name": "Setup Steps", "line": 3}]


def test_path_policy_and_world_readable_data_class_boundaries(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    (repo / "src" / "internal_only.py").write_text("x = 1\n", encoding="utf-8")

    # Non-public bundle cannot request --world-readable (0444)
    with pytest.raises(ConfigError, match="public"):
        context_index.build_bundle(
            repo,
            tmp_path / "b_bad",
            swarm_id="sw-pub",
            data_class="private",
            world_readable=True,
        )

    # Public bundle with PathPolicy skips private_paths and writes 0444
    policy = PathPolicy(private_paths=("src/internal_only.py",))
    bundle = tmp_path / "b_pub"
    rep = context_index.build_bundle(
        repo,
        bundle,
        swarm_id="sw-pub",
        data_class="public",
        path_policy=policy,
        world_readable=True,
    )
    assert rep.file_mode == "0444"
    manifest = context_index.load_verified_manifest(bundle)
    indexed_paths = {f["path"] for f in manifest["files"]}
    assert "src/internal_only.py" not in indexed_paths
    assert "src/app.py" in indexed_paths


def test_adversarial_confinement_rejects_traversal_symlink_fifo_and_hardlink(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("outside secret text\n", encoding="utf-8")

    # 1. Path traversal via --include
    with pytest.raises(context_index.ContextIndexError, match="confinement"):
        context_index.build_bundle(
            repo,
            tmp_path / "b1",
            swarm_id="sw-1",
            include_paths=("../outside.txt",),
        )

    # 2. Symlink inside repo targeting outside file via --include
    sym = repo / "src" / "escape.py"
    sym.symlink_to(outside)
    with pytest.raises(context_index.ContextIndexError, match="refused"):
        context_index.build_bundle(
            repo,
            tmp_path / "b2",
            swarm_id="sw-2",
            include_paths=("src/escape.py",),
        )
    sym.unlink()

    # 3. FIFO inside repo via --include (must not hang!)
    fifo = repo / "src" / "pipe.py"
    os.mkfifo(fifo, 0o600)
    with pytest.raises(context_index.ContextIndexError, match="refused"):
        context_index.build_bundle(
            repo,
            tmp_path / "b3",
            swarm_id="sw-3",
            include_paths=("src/pipe.py",),
        )
    fifo.unlink()

    # 4. Multi-link hardlink inside repo via --include
    hard = repo / "src" / "hard.py"
    os.link(outside, hard)
    with pytest.raises(context_index.ContextIndexError, match="refused"):
        context_index.build_bundle(
            repo,
            tmp_path / "b4",
            swarm_id="sw-4",
            include_paths=("src/hard.py",),
        )
    hard.unlink()

    # 5. Bundle output inside repo root is refused
    with pytest.raises(ConfigError, match="outside"):
        context_index.build_bundle(repo, repo / "inside_bundle", swarm_id="sw-5")


def test_adversarial_bundle_tamper_detection_on_verify_and_read(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    bundle = tmp_path / "bundle_tamper"
    context_index.build_bundle(repo, bundle, swarm_id="sw-tamper", data_class="private")

    manifest_path = bundle / "manifest.json"
    blob_path = next((bundle / "blobs").iterdir())
    original_blob = blob_path.read_bytes()

    # 1. Making a blob writable (0600 instead of 0400) fails verify AND read
    os.chmod(blob_path, 0o600)
    assert not context_index.verify_bundle(bundle).verified
    with pytest.raises(context_index.BundleIntegrityError, match="write permission"):
        context_index.load_verified_manifest(bundle)
    os.chmod(blob_path, 0o400)
    assert context_index.verify_bundle(bundle).verified

    # 2. Flipping a byte in a blob (and restoring 0400) fails SHA-256 verification
    os.chmod(blob_path, 0o600)
    flipped = bytes([original_blob[0] ^ 0x01]) + original_blob[1:]
    blob_path.write_bytes(flipped)
    os.chmod(blob_path, 0o400)
    v_flip = context_index.verify_bundle(bundle)
    assert not v_flip.verified and "SHA-256" in v_flip.error
    # Restore original blob
    os.chmod(blob_path, 0o600)
    blob_path.write_bytes(original_blob)
    os.chmod(blob_path, 0o400)
    assert context_index.verify_bundle(bundle).verified

    # 3. Injecting an extra untracked blob fails verify
    rogue = bundle / "blobs" / ("0" * 64)
    rogue.write_bytes(b"rogue")
    os.chmod(rogue, 0o400)
    assert not context_index.verify_bundle(bundle).verified
    os.chmod(rogue, 0o600)
    rogue.unlink()
    assert context_index.verify_bundle(bundle).verified

    # 4. Making manifest writable or tampering manifest fails verify
    os.chmod(manifest_path, 0o600)
    assert not context_index.verify_bundle(bundle).verified
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    data["swarm_id"] = "evil-swarm"
    manifest_path.write_text(json.dumps(data), encoding="utf-8")
    os.chmod(manifest_path, 0o400)
    v_man = context_index.verify_bundle(bundle)
    assert not v_man.verified and "SHA-256" in v_man.error


def test_cli_context_index_build_verify_show_and_double_colon_safe_json(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    (repo / "docs" / "colons.md").write_text("# Note ::error::marker\n", encoding="utf-8")
    bundle = tmp_path / "cli_bundle"
    out = io.StringIO()
    err = io.StringIO()
    t0 = dt.datetime(2026, 12, 29, 12, 0, 0, tzinfo=dt.UTC)

    rc = cli.main(
        [
            "context-index",
            "build",
            "--swarm-id",
            "cli-sw",
            "--repo",
            str(repo),
            "--out",
            str(bundle),
            "--json",
        ],
        env={},
        out=out,
        err=err,
        now=t0,
    )
    assert rc == 0
    assert json.loads(out.getvalue())["status"] == "built"

    out_v = io.StringIO()
    rc_v = cli.main(
        ["context-index", "verify", "--bundle", str(bundle), "--json"],
        env={},
        out=out_v,
        err=err,
        now=t0,
    )
    assert rc_v == 0 and json.loads(out_v.getvalue())["verified"] is True

    # Reading file with `::` inside content via `--json` must emit valid JSON with no raw `::`
    out_s = io.StringIO()
    rc_s = cli.main(
        ["context-index", "show", "--bundle", str(bundle), "--path", "docs/colons.md", "--json"],
        env={},
        out=out_s,
        err=err,
        now=t0,
    )
    assert rc_s == 0
    raw = out_s.getvalue().strip()
    assert "::" not in raw
    parsed = json.loads(raw)
    assert "::error::marker" in parsed["content"]


def test_world_readable_requires_path_policy_or_explicit_include(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    # Public --world-readable without PathPolicy and without --include fails closed
    with pytest.raises(ConfigError, match="PathPolicy"):
        context_index.build_bundle(
            repo,
            tmp_path / "b_unscoped",
            swarm_id="sw-unscoped",
            data_class="public",
            world_readable=True,
        )
    # Explicit --include allows --world-readable on public bundle
    rep = context_index.build_bundle(
        repo,
        tmp_path / "b_scoped",
        swarm_id="sw-scoped",
        data_class="public",
        include_paths=("src/app.py",),
        world_readable=True,
    )
    assert rep.file_count == 1 and rep.file_mode == "0444"


def test_filename_and_repo_name_dlp_never_leak_into_manifest(tmp_path: Path) -> None:
    repo = tmp_path / f"repo_{FAKE_SECRET}"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "clean.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "src" / f"leak_{FAKE_SECRET}.py").write_text("y = 2\n", encoding="utf-8")
    bundle = tmp_path / "b_fn_dlp"

    rep = context_index.build_bundle(repo, bundle, swarm_id="sw-fn", data_class="private")
    assert rep.file_count == 1 and rep.skipped_dlp_count == 1
    manifest_text = (bundle / "manifest.json").read_text(encoding="utf-8")
    assert FAKE_SECRET not in manifest_text
    manifest = context_index.load_verified_manifest(bundle)
    assert manifest["repo_name"].startswith("repo-")
    assert manifest["skipped_dlp"][0]["path"].startswith("<redacted-path:")


def test_read_bundle_file_rejects_sibling_tamper_and_private_dir_mode_and_cleans_partial_build(
    tmp_path: Path,
) -> None:
    repo = _make_sample_repo(tmp_path)
    bundle = tmp_path / "b_full"
    context_index.build_bundle(repo, bundle, swarm_id="sw-full", data_class="private")

    # 1. Tampering a SIBLING blob (or adding a rogue file) must fail read_bundle_file on an untouched file!
    rogue = bundle / "blobs" / ("f" * 64)
    rogue.write_bytes(b"rogue")
    os.chmod(rogue, 0o400)
    with pytest.raises(context_index.BundleIntegrityError, match="blobs directory entries"):
        context_index.read_bundle_file(bundle, "src/app.py")
    os.chmod(rogue, 0o600)
    rogue.unlink()
    assert "class Widget:" in context_index.read_bundle_file(bundle, "src/app.py")

    # 2. Existing empty non-0700 directory (0740) is refused for private bundle at build time
    perm_dir = tmp_path / "existing_0740"
    perm_dir.mkdir(mode=0o700)
    perm_dir.chmod(0o740)
    with pytest.raises(context_index.BundleIntegrityError, match="0700"):
        context_index.build_bundle(repo, perm_dir, swarm_id="sw-perm", data_class="private")
    perm_dir.chmod(0o700)

    # 3. Partial build cleanup: if build fails mid-way (bad issues_json), --out is cleaned up for retry
    bad_issues = tmp_path / "bad_issues.json"
    bad_issues.write_text("{not-an-array}", encoding="utf-8")
    retry_out = tmp_path / "retry_bundle"
    with pytest.raises(context_index.ContextIndexError):
        context_index.build_bundle(repo, retry_out, swarm_id="sw-retry", issues_json=bad_issues)
    assert not retry_out.exists()
    # Retry on the exact same --out now succeeds cleanly
    ok_rep = context_index.build_bundle(repo, retry_out, swarm_id="sw-retry")
    assert ok_rep.file_count == 2

    # 4. Path with '..' rejected lexically before abspath resolution
    with pytest.raises(context_index.ContextIndexError, match=r"\.\."):
        context_index.build_bundle(repo, Path(f"{tmp_path}/sub/../dotdot_bundle"), swarm_id="sw-dd")


def test_empty_path_policy_does_not_bypass_world_readable_guard(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    with pytest.raises(ConfigError, match="configured PathPolicy"):
        context_index.build_bundle(
            repo,
            tmp_path / "b_empty_policy",
            swarm_id="sw-empty-pol",
            data_class="public",
            path_policy=PathPolicy(),
            world_readable=True,
        )


def test_manifest_fsync_failure_cleans_up_manifest_and_allows_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_sample_repo(tmp_path)
    out_dir = tmp_path / "b_fsync_fail"

    real_fsync = os.fsync
    failed_once = False

    def fail_bundle_dir_fsync(fd: int) -> None:
        nonlocal failed_once
        # Trigger on manifest.json's parent directory fsync after os.replace.
        if not failed_once and stat.S_ISDIR(os.fstat(fd).st_mode) and (out_dir / "manifest.json").exists():
            failed_once = True
            raise OSError("simulated manifest dir fsync failure")
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", fail_bundle_dir_fsync)
    with pytest.raises(OSError, match="simulated manifest dir fsync failure"):
        context_index.build_bundle(repo, out_dir, swarm_id="sw-fsync")
    monkeypatch.setattr(os, "fsync", real_fsync)

    # Partial manifest.json and bundle dir must be fully cleaned up so retry succeeds.
    assert not (out_dir / "manifest.json").exists()
    assert not out_dir.exists()
    rep = context_index.build_bundle(repo, out_dir, swarm_id="sw-fsync")
    assert rep.file_count == 2


def test_world_readable_refuses_issues_json_and_verifies_exact_root_and_blobs_modes(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    issues = tmp_path / "issues.json"
    issues.write_text(json.dumps([{"number": 42, "title": "Private note", "state": "open"}]), encoding="utf-8")

    # 1. --issues-json is refused on --world-readable (0444) public bundles
    with pytest.raises(ConfigError, match="--issues-json"):
        context_index.build_bundle(
            repo,
            tmp_path / "b_pub_issues",
            swarm_id="sw-pub-iss",
            data_class="public",
            include_paths=["src/app.py"],
            issues_json=issues,
            world_readable=True,
        )

    # 2. Public world-readable bundle must verify exact 0755 on root and blobs dirs
    pub_bundle = tmp_path / "b_pub_modes"
    context_index.build_bundle(
        repo,
        pub_bundle,
        swarm_id="sw-pub-modes",
        data_class="public",
        include_paths=["src/app.py"],
        world_readable=True,
    )
    assert context_index.verify_bundle(pub_bundle).verified is True

    for bad_mode in (0o777, 0o750, 0o700):
        pub_bundle.chmod(bad_mode)
        bad_rep = context_index.verify_bundle(pub_bundle)
        assert bad_rep.verified is False
        with pytest.raises(context_index.BundleIntegrityError):
            context_index.read_bundle_file(pub_bundle, "src/app.py")
    pub_bundle.chmod(0o755)
    assert context_index.verify_bundle(pub_bundle).verified is True

    blobs_dir = pub_bundle / "blobs"
    for bad_mode in (0o777, 0o750, 0o700):
        blobs_dir.chmod(bad_mode)
        assert context_index.verify_bundle(pub_bundle).verified is False
    blobs_dir.chmod(0o755)
    assert context_index.verify_bundle(pub_bundle).verified is True

    # 3. Tampered signed manifest with world_readable=True and non-empty issues_cache fails closed
    manifest_path = pub_bundle / "manifest.json"
    m_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    m_data["issues_cache"] = [{"number": 42, "title": "Leaked"}]
    m_data["manifest_sha256"] = context_index._manifest_digest(m_data)
    manifest_path.chmod(0o600)
    manifest_path.write_text(context_index._canonical_json(m_data) + "\n", encoding="utf-8")
    manifest_path.chmod(0o444)
    tampered_rep = context_index.verify_bundle(pub_bundle)
    assert tampered_rep.verified is False
    assert "issues_cache" in tampered_rep.error

    # 4. Private bundle root directory widened to 0755 fails closed (must be exact 0700)
    priv_bundle = tmp_path / "b_priv_modes"
    context_index.build_bundle(repo, priv_bundle, swarm_id="sw-priv-modes", data_class="private")
    assert context_index.verify_bundle(priv_bundle).verified is True
    priv_bundle.chmod(0o755)
    priv_rep = context_index.verify_bundle(priv_bundle)
    assert priv_rep.verified is False
    assert "0700" in priv_rep.error
    priv_bundle.chmod(0o700)


def test_issues_json_key_value_secret_pair_skipped_by_dlp(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    secret_val = "A1b2C3d4" + "E5f6G7h8"
    zwsp = chr(0x200B)
    issues = tmp_path / "issues_kv.json"
    issues.write_text(
        json.dumps(
            [
                {"number": 1, "title": "Clean issue", "state": "open"},
                {"number": 2, "password": secret_val},
                {"number": 3, "meta": {"api_key": secret_val}},
                {"number": 4, "password": {"value": secret_val}},
                {"number": 5, "token": [secret_val]},
                {"number": 6, "password": {"value": "    " + secret_val}},
                {"number": 7, "password: ": zwsp + "   " + secret_val},
                {"number": 8, "secret": f"see ({secret_val}), rotate"},
                {"number": 9, "password": f"see({secret_val}), rotate"},
            ]
        ),
        encoding="utf-8",
    )
    bundle = tmp_path / "b_issues_kv"
    rep = context_index.build_bundle(repo, bundle, swarm_id="sw-kv", issues_json=issues)
    assert rep.issues_count == 1
    manifest_text = (bundle / "manifest.json").read_text(encoding="utf-8")
    assert secret_val not in manifest_text
    manifest = json.loads(manifest_text)
    skipped_paths = {item["path"]: item["classes"] for item in manifest["skipped_dlp"]}
    for idx in range(1, 9):
        assert "assignment" in skipped_paths[f"issues_cache[{idx}]"]


def test_issues_json_deep_nonsecret_keys_do_not_evict_password_or_amplify_memory(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    secret_val = "A1b2C3d4" + "E5f6G7h8"

    # 1. residual-1305-R4-1b: 70 non-secret ancestor key tokens in an outer key (shallow JSON depth,
    # valid for safo.bounded.loads) must NOT evict an inner `password` key.
    outer_70_key = " ".join(f"outer_key_{i:02d}" for i in range(70))
    deep_secret: dict[str, object] = {outer_70_key: {"password": {"value": secret_val}}}

    # 2. R1-issues-expansion: 70 distinct outer key tokens + 100 distinct >=12-char value tokens must stay O(N),
    # never emitting a 64 * 100 Cartesian product.
    many_tokens = " ".join(f"tokvalue{i:04d}XYZ" for i in range(100))
    nested_nonsecret: dict[str, object] = {outer_70_key: {"body": many_tokens}}
    nonsecret_walked = list(context_index._walk_json_strings(nested_nonsecret))
    assert len(nonsecret_walked) == 3  # 2 keys + 1 raw body, zero synthetic pairs

    nested_under_secret: dict[str, object] = {outer_70_key: {"secret": {"body": many_tokens}}}
    secret_walked = list(context_index._walk_json_strings(nested_under_secret))
    # 3 keys + 1 raw body + 100 single synthetic secret=<tok> entries (never 64 * 100 = 6400)
    assert len(secret_walked) == 104

    issues = tmp_path / "issues_deep.json"
    issues.write_text(
        json.dumps([{"number": 1, "title": "Clean issue"}, deep_secret]),
        encoding="utf-8",
    )
    bundle = tmp_path / "b_issues_deep"
    rep = context_index.build_bundle(repo, bundle, swarm_id="sw-deep", issues_json=issues)
    assert rep.issues_count == 1
    manifest_text = (bundle / "manifest.json").read_text(encoding="utf-8")
    assert secret_val not in manifest_text
    manifest = json.loads(manifest_text)
    skipped_paths = {item["path"]: item["classes"] for item in manifest["skipped_dlp"]}
    assert "assignment" in skipped_paths["issues_cache[1]"]
