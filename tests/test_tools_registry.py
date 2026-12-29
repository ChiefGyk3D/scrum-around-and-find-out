# SPDX-License-Identifier: Apache-2.0
"""Tests for SAFO#1311: tool version pins, 7-day cooldown cache/advisory, CLI flag verify, and registry verify."""

from __future__ import annotations

import datetime as dt
import hashlib
import http.server
import io
import ipaddress
import json
import os
import socket
import stat
import subprocess
import threading
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

from safo import cli, netguard, prereqs, tools_registry
from safo.errors import EXIT_DRIFT, EXIT_OK, EXIT_UNKNOWN, ConfigError
from safo.tools_registry import (
    AdvisoryReport,
    CachedToolEntry,
    HelpCheck,
    SemVer,
    ToolManifest,
    ToolSpec,
    ToolsRegistryError,
    ToolUpdatesCache,
    UpstreamSource,
    VerifyContract,
    check_updates,
    classify_availability,
    extract_semver,
    fetch_json_safe,
    load_manifest,
    matches_semver_range,
    parse_cache,
    parse_semver,
    read_advisory,
    read_cache,
    verify_registry,
    verify_tool,
    verify_tools,
    write_cache,
)

NOW = dt.datetime(2026, 12, 29, 12, 0, 0, tzinfo=dt.UTC)


def _private_dir(base: Path, name: str) -> Path:
    folder = base / name
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    folder.chmod(0o700)
    return folder


def _write_0600_json(path: Path, data: Any) -> Path:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    path.chmod(0o600)
    return path


def _make_executable(directory: Path, name: str, body: str) -> Path:
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory.chmod(0o700)
    script = directory / name
    script.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
    script.chmod(0o700)
    return script


# ---------------------------------------------------------------------------
# SemVer, ranges, and 6-state availability
# ---------------------------------------------------------------------------


def test_semver_ordering_and_ranges() -> None:
    assert parse_semver("v0.164.0") == SemVer(0, 164, 0)
    assert parse_semver("1.0.0-rc.1") < parse_semver("1.0.0")
    assert parse_semver("1.0.0-rc.2") < parse_semver("1.0.0-rc.10")
    assert matches_semver_range(parse_semver("0.177.4"), ">=0.164.0,<1.0.0")
    assert not matches_semver_range(parse_semver("0.163.9"), ">=0.164.0,<1.0.0")
    assert not matches_semver_range(parse_semver("1.0.0"), ">=0.164.0,<1.0.0")
    assert extract_semver("codex-cli 0.177.4 (abc123)") == SemVer(0, 177, 4)
    assert extract_semver("git version 2.47.3") == SemVer(2, 47, 3)
    assert extract_semver("malformed 1.2") is None


@pytest.mark.parametrize("bad", ["", "1.2", "01.2.3", "1.2.3-01", "1.2.3\n", "not-a-ver", "9999999.0.0"])
def test_semver_rejects_invalid_values(bad: str) -> None:
    with pytest.raises(ConfigError):
        parse_semver(bad)


def test_availability_six_state_model() -> None:
    for state in ("disabled", "unconfigured", "ready", "busy", "unavailable", "unknown"):
        assert classify_availability(state, strict=True) == state
    assert classify_availability("bogus", strict=False) == "unknown"
    with pytest.raises(ConfigError):
        classify_availability("bogus", strict=True)


# ---------------------------------------------------------------------------
# Manifest schema & hostile input validation
# ---------------------------------------------------------------------------


def test_manifest_rejects_duplicate_keys_unknown_fields_and_hostile_shapes(tmp_path: Path) -> None:
    cfg_dir = _private_dir(tmp_path, "cfg")
    dup = cfg_dir / "dup.json"
    dup.write_text('{"schema_version": 1, "schema_version": 1}\n', encoding="utf-8")
    dup.chmod(0o600)
    with pytest.raises(ConfigError, match="duplicate"):
        load_manifest(dup, required=True)

    unknown = _write_0600_json(cfg_dir / "unknown.json", {"schema_version": 1, "extra_field": True})
    with pytest.raises(ConfigError, match="unexpected field"):
        load_manifest(unknown, required=True)

    bad_ver = _write_0600_json(cfg_dir / "bad_ver.json", {"schema_version": 2})
    with pytest.raises(ConfigError, match="schema_version"):
        load_manifest(bad_ver, required=True)

    bad_path = _write_0600_json(
        cfg_dir / "bad_art.json",
        {
            "schema_version": 1,
            "artifacts": [
                {
                    "id": "skill:bad",
                    "kind": "skill",
                    "path": "/tmp/../etc/passwd",
                    "sha256": "a" * 64,
                }
            ],
        },
    )
    with pytest.raises(ConfigError, match="without"):
        load_manifest(bad_path, required=True)

    oversize = cfg_dir / "oversize.json"
    oversize.write_bytes(b" " * (tools_registry.MAX_MANIFEST_BYTES + 1))
    oversize.chmod(0o600)
    with pytest.raises(ConfigError, match="exceeds"):
        load_manifest(oversize, required=True)


# ---------------------------------------------------------------------------
# 0600 hygiene, symlinks, hardlinks, FIFOs, and world-writable dir refusal
# ---------------------------------------------------------------------------


def test_cache_refuses_non_0600_symlink_hardlink_fifo_and_world_writable_dir(tmp_path: Path) -> None:
    state_dir = _private_dir(tmp_path, "state")
    valid_payload = {
        "schema_version": 1,
        "checked_at": "2026-12-29T00:00:00Z",
        "cooldown_days": 7,
        "tools": {},
    }

    # Wrong mode (0644)
    wrong_mode = _write_0600_json(state_dir / "wrong_mode.json", valid_payload)
    wrong_mode.chmod(0o644)
    with pytest.raises(ConfigError, match="0600"):
        read_cache(wrong_mode)

    # Symlink target
    real_file = _write_0600_json(state_dir / "real.json", valid_payload)
    link_file = state_dir / "link.json"
    link_file.symlink_to(real_file)
    with pytest.raises(ConfigError, match="symlink"):
        read_cache(link_file)

    # Refuses write_cache overwriting a symlink target
    cache_obj = parse_cache(valid_payload)
    with pytest.raises(ConfigError, match="symlink"):
        write_cache(link_file, cache_obj)

    # Hardlinked file
    hard_file = state_dir / "hard.json"
    os.link(real_file, hard_file)
    try:
        with pytest.raises(ConfigError, match="hardlink"):
            read_cache(hard_file)
    finally:
        hard_file.unlink()

    # FIFO (must fail without hanging)
    fifo_path = state_dir / "pipe.json"
    os.mkfifo(fifo_path, 0o600)
    with pytest.raises(ConfigError, match="regular file"):
        read_cache(fifo_path)

    # World-writable immediate parent dir refused on read and write
    world_dir = tmp_path / "world"
    world_dir.mkdir(mode=0o777)
    world_dir.chmod(0o777)
    world_cache = world_dir / "cache.json"
    world_cache.write_text(json.dumps(valid_payload), encoding="utf-8")
    world_cache.chmod(0o600)
    with pytest.raises(ConfigError, match="writable"):
        read_cache(world_cache)
    with pytest.raises(ConfigError, match="writable"):
        write_cache(world_dir / "new.json", cache_obj)

    # Symlinked parent directory refused on read and write
    link_dir = tmp_path / "link_state"
    link_dir.symlink_to(state_dir, target_is_directory=True)
    with pytest.raises(ConfigError, match="symlink"):
        read_cache(link_dir / "real.json")
    with pytest.raises(ConfigError, match="symlink"):
        write_cache(link_dir / "out.json", cache_obj)


def test_write_cache_is_atomic_0600_and_round_trips(tmp_path: Path) -> None:
    base = _private_dir(tmp_path, "xdg_state")
    cache_path = base / "safo" / "tool-updates-cache.json"
    cache = ToolUpdatesCache(
        schema_version=1,
        checked_at="2026-12-29T00:00:00Z",
        cooldown_days=7,
        tools={
            "codex": CachedToolEntry(
                name="codex",
                installed_version="0.177.4",
                latest_version="0.178.0",
                published_at="2026-12-20T00:00:00Z",
                source="https://registry.npmjs.org/@openai/codex",
                status="needs_inspection",
                availability="ready",
            )
        },
    )
    write_cache(cache_path, cache)
    st_file = os.lstat(cache_path)
    st_dir = os.lstat(cache_path.parent)
    assert stat.S_IMODE(st_file.st_mode) == 0o600
    assert stat.S_IMODE(st_dir.st_mode) == 0o700
    loaded = read_cache(cache_path)
    assert loaded == cache


# ---------------------------------------------------------------------------
# Cooldown math, advisory states, corrupt cache fail-safe, zero-network proof
# ---------------------------------------------------------------------------


def test_advisory_silent_when_absent_current_or_inside_7d_cooldown(tmp_path: Path) -> None:
    cfg = _private_dir(tmp_path, "cfg")
    state = _private_dir(tmp_path, "state")
    manifest_path = cfg / "approved-tools.json"
    cache_path = state / "tool-updates-cache.json"

    # Absent cache -> silent
    report = read_advisory(manifest_path=manifest_path, cache_path=cache_path, now=NOW)
    assert report == AdvisoryReport(status="no_cache", advisories=(), line="")

    # Inside 7-day cooldown (6d 23h 59m ago) + future release + already current -> all silent
    write_cache(
        cache_path,
        ToolUpdatesCache(
            schema_version=1,
            checked_at="2026-12-29T00:00:00Z",
            cooldown_days=7,
            tools={
                "codex": CachedToolEntry(
                    name="codex",
                    installed_version="0.177.4",
                    latest_version="0.178.0",
                    published_at="2026-12-22T12:01:00Z",  # 6d 23h 59m ago
                    status="within_cooldown",
                ),
                "gh": CachedToolEntry(
                    name="gh",
                    installed_version="2.100.0",
                    latest_version="2.100.0",
                    published_at="2026-09-03T00:00:00Z",
                    status="current",
                ),
                "podman": CachedToolEntry(
                    name="podman",
                    installed_version="5.0.0",
                    latest_version="5.1.0",
                    published_at="2026-12-30T00:00:00Z",  # future timestamp
                    status="within_cooldown",
                ),
            },
        ),
    )
    report = read_advisory(manifest_path=manifest_path, cache_path=cache_path, now=NOW)
    assert report.status == "ok"
    assert report.advisories == ()
    assert report.line == ""


def _make_cached_entry(
    bin_dir: Path,
    name: str,
    installed_version: str,
    latest_version: str,
    published_at: str,
    status: str = "unknown",
) -> CachedToolEntry:
    fake_bin = _make_executable(bin_dir, name, f"echo {installed_version}")
    st = os.lstat(fake_bin)
    return CachedToolEntry(
        name=name,
        installed_version=installed_version,
        binary_path=str(fake_bin),
        binary_mtime_ns=st.st_mtime_ns,
        binary_size=st.st_size,
        latest_version=latest_version,
        published_at=published_at,
        status=status,
    )


def test_advisory_distinguishes_needs_inspection_vs_approved_vs_rejected_past_cooldown(tmp_path: Path) -> None:
    cfg = _private_dir(tmp_path, "cfg")
    state = _private_dir(tmp_path, "state")
    bin_dir = _private_dir(tmp_path, "bin")
    manifest_path = _write_0600_json(
        cfg / "approved-tools.json",
        {
            "schema_version": 1,
            "cooldown_days": 7,
            "tools": {
                "codex": {
                    "min_version": "0.164.0",
                    "approved_versions": ["0.177.4"],
                    "ai_hardening_verdict": {
                        "verdict": "approved",
                        "ref": "ChiefGyk3D/ai-hardening#43",
                        "pinned_version": "0.178.0",
                        "reviewed_at": "2026-12-28",
                    },
                },
                "podman": {
                    "min_version": "5.0.0",
                },
                "bwrap": {
                    "ai_hardening_verdict": {
                        "verdict": "rejected",
                        "ref": "ChiefGyk3D/ai-hardening#99",
                        "pinned_version": "0.11.0",
                    }
                },
            },
        },
    )
    cache_path = state / "tool-updates-cache.json"
    write_cache(
        cache_path,
        ToolUpdatesCache(
            schema_version=1,
            checked_at="2026-12-29T00:00:00Z",
            cooldown_days=7,
            tools={
                "codex": _make_cached_entry(
                    bin_dir, "codex", "0.177.4", "0.178.0", "2026-12-22T12:00:00Z", "approved_ready"
                ),
                "podman": _make_cached_entry(
                    bin_dir, "podman", "5.2.0", "5.3.0", "2026-12-20T00:00:00Z", "needs_inspection"
                ),
                "bwrap": _make_cached_entry(bin_dir, "bwrap", "0.10.0", "0.11.0", "2026-12-10T00:00:00Z", "rejected"),
            },
        ),
    )

    report = read_advisory(manifest_path=manifest_path, cache_path=cache_path, now=NOW)
    assert report.status == "ok"
    assert len(report.advisories) == 2
    assert "\n" not in report.line
    assert report.line.startswith("Tools advisory: ")
    assert (
        "codex 0.177.4 -> 0.178.0 (approved in ai-hardening and ready to upgrade; run safo tools verify codex)"
        in report.line
    )
    assert "podman 5.2.0 -> 5.3.0 (past 7d cooldown, ready for ai-hardening inspection)" in report.line
    assert "bwrap" not in report.line

    # Custom cooldown_days override (14 days) suppresses both 7d and 9d releases
    report_14 = read_advisory(manifest_path=manifest_path, cache_path=cache_path, now=NOW, cooldown_days=14)
    assert report_14.advisories == ()
    assert report_14.line == ""


def test_advisory_suppresses_stale_entry_when_binary_mtime_changed(tmp_path: Path) -> None:
    cfg = _private_dir(tmp_path, "cfg")
    state = _private_dir(tmp_path, "state")
    bin_dir = _private_dir(tmp_path, "bin")
    fake_bin = _make_executable(bin_dir, "codex", "echo 0.177.4")
    st = os.stat(fake_bin)
    cache_path = state / "cache.json"
    write_cache(
        cache_path,
        ToolUpdatesCache(
            schema_version=1,
            checked_at="2026-12-29T00:00:00Z",
            cooldown_days=7,
            tools={
                "codex": CachedToolEntry(
                    name="codex",
                    installed_version="0.177.4",
                    binary_path=str(fake_bin),
                    binary_mtime_ns=st.st_mtime_ns - 1,  # mismatch
                    binary_size=st.st_size,
                    latest_version="0.178.0",
                    published_at="2026-12-10T00:00:00Z",
                )
            },
        ),
    )
    report = read_advisory(manifest_path=cfg / "missing.json", cache_path=cache_path, now=NOW)
    assert report.status == "ok"
    assert report.line == ""


def test_advisory_fails_safe_on_corrupt_or_untrusted_cache(tmp_path: Path) -> None:
    cfg = _private_dir(tmp_path, "cfg")
    state = _private_dir(tmp_path, "state")
    cache_path = state / "corrupt.json"
    cache_path.write_text("{not valid json", encoding="utf-8")
    cache_path.chmod(0o600)

    out = io.StringIO()
    err = io.StringIO()
    code = cli.main(
        ["tools", "advisory", "--manifest", str(cfg / "none.json"), "--cache", str(cache_path)],
        env={"HOME": str(tmp_path)},
        out=out,
        err=err,
        now=NOW,
    )
    assert code == EXIT_OK
    assert out.getvalue() == ""
    assert "cache_untrusted" in err.getvalue() or "invalid JSON" in err.getvalue()

    # Symlink cache also fails safe without blocking startup
    real = _write_0600_json(
        state / "real.json",
        {"schema_version": 1, "checked_at": "2026-12-29T00:00:00Z", "cooldown_days": 7, "tools": {}},
    )
    link = state / "link.json"
    link.symlink_to(real)
    report = read_advisory(manifest_path=cfg / "none.json", cache_path=link, now=NOW)
    assert report.status == "cache_untrusted"
    assert report.line == ""
    assert "symlink" in report.diagnostic


def test_advisory_makes_zero_network_and_zero_subprocess_calls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Complete network-guard fixture per pack-python-untrusted-input."""
    cfg = _private_dir(tmp_path, "cfg")
    state = _private_dir(tmp_path, "state")
    bin_dir = _private_dir(tmp_path, "bin")
    cache_path = state / "cache.json"
    write_cache(
        cache_path,
        ToolUpdatesCache(
            schema_version=1,
            checked_at="2026-12-29T00:00:00Z",
            cooldown_days=7,
            tools={
                "codex": _make_cached_entry(
                    bin_dir, "codex", "0.177.4", "0.178.0", "2026-12-10T00:00:00Z", "needs_inspection"
                )
            },
        ),
    )

    def _forbid(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("network or subprocess call forbidden on offline advisory path")

    monkeypatch.setattr(socket.socket, "connect", _forbid)
    monkeypatch.setattr(socket.socket, "connect_ex", _forbid)
    monkeypatch.setattr(socket.socket, "sendto", _forbid)
    monkeypatch.setattr(socket.socket, "sendmsg", _forbid)
    monkeypatch.setattr(socket, "gethostbyname", _forbid)
    monkeypatch.setattr(socket, "gethostbyname_ex", _forbid)
    monkeypatch.setattr(socket, "getaddrinfo", _forbid)
    monkeypatch.setattr(subprocess, "run", _forbid)
    monkeypatch.setattr(subprocess, "Popen", _forbid)

    report = read_advisory(manifest_path=cfg / "none.json", cache_path=cache_path, now=NOW)
    assert report.status == "ok"
    assert "codex 0.177.4 -> 0.178.0" in report.line


def test_advisory_flags_stale_pricing_deprecated_models_and_low_budget_while_skipping_unconfigured(
    tmp_path: Path,
) -> None:
    cfg = _private_dir(tmp_path, "cfg")
    state = _private_dir(tmp_path, "state")
    manifest_path = _write_0600_json(
        cfg / "approved-tools.json",
        {
            "schema_version": 1,
            "api_registries": {
                "gemini": {
                    "availability": "ready",
                    "pricing_updated_at": "2026-11-01",
                    "max_pricing_age_days": 30,
                    "configured_models": ["gemini-1.5-pro", "gemini-2.5-pro"],
                    "deprecated_models": ["gemini-1.5-pro"],
                },
                "kimi": {
                    "availability": "ready",
                    "remaining_budget_microdollars": 500_000,
                    "low_budget_threshold_microdollars": 1_000_000,
                },
                "llama-swap": {
                    "availability": "unconfigured",
                    "pricing_updated_at": "2020-01-01",
                },
            },
        },
    )
    report = read_advisory(manifest_path=manifest_path, cache_path=state / "missing.json", now=NOW)
    assert report.status == "no_cache"
    states = {(item.name, item.state) for item in report.advisories}
    assert ("gemini", "stale_pricing") in states
    assert ("gemini", "deprecated_model") in states
    assert ("kimi", "low_budget") in states
    assert all(item.name != "llama-swap" for item in report.advisories)
    assert "gemini pricing table stale" in report.line
    assert "gemini-1.5-pro" in report.line
    assert "$0.50 remaining" in report.line


# ---------------------------------------------------------------------------
# HTTP fetcher: redirect credential stripping (two real loopback servers), SSRF, size caps
# ---------------------------------------------------------------------------


def test_fetch_json_strips_credentials_across_cross_origin_redirect() -> None:
    """Two loopback servers on different ports: server B must NEVER see Authorization or Cookie."""
    seen_a: list[dict[str, str]] = []
    seen_b: list[dict[str, str]] = []

    class HandlerB(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen_b.append({k.lower(): v for k, v in self.headers.items()})
            body = json.dumps({"version": "1.2.3", "published_at": "2026-12-01T00:00:00Z"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server_b = http.server.ThreadingHTTPServer(("127.0.0.1", 0), HandlerB)
    port_b = server_b.server_address[1]

    class HandlerA(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen_a.append({k.lower(): v for k, v in self.headers.items()})
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{port_b}/release.json")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            return

    server_a = http.server.ThreadingHTTPServer(("127.0.0.1", 0), HandlerA)
    port_a = server_a.server_address[1]

    t_a = threading.Thread(target=server_a.serve_forever, daemon=True)
    t_b = threading.Thread(target=server_b.serve_forever, daemon=True)
    t_a.start()
    t_b.start()
    try:
        data = fetch_json_safe(
            f"http://127.0.0.1:{port_a}/latest",
            headers={
                "Authorization": "Bearer secret-sentinel-token-999",
                "Cookie": "session=secret-cookie-999",
            },
            timeout=5.0,
            allow_loopback=True,
        )
    finally:
        server_a.shutdown()
        server_b.shutdown()
        server_a.server_close()
        server_b.server_close()
        t_a.join(timeout=2)
        t_b.join(timeout=2)

    assert data == {"version": "1.2.3", "published_at": "2026-12-01T00:00:00Z"}
    assert len(seen_a) == 1 and seen_a[0].get("authorization") == "Bearer secret-sentinel-token-999"
    assert len(seen_b) == 1
    assert "authorization" not in seen_b[0]
    assert "cookie" not in seen_b[0]
    assert "proxy-authorization" not in seen_b[0]


def test_fetch_json_enforces_url_policy_and_response_size_cap() -> None:
    for bad_url in (
        "http://example.com/release.json",
        "file:///etc/passwd",
        "https://user:pass@api.github.com/repos/a/b/releases/latest",
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1/secret",
        "https://api.github.com/bad\nheader",
    ):
        with pytest.raises(ToolsRegistryError):
            fetch_json_safe(bad_url, timeout=2.0, allow_loopback=False)

    # Oversized body refused on real loopback server
    class BigHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = b'{"x":"' + (b"a" * 2048) + b'"}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), BigHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        with pytest.raises(ToolsRegistryError, match="exceeded"):
            fetch_json_safe(f"http://127.0.0.1:{port}/big", timeout=5.0, max_bytes=512, allow_loopback=True)
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)


def _allow_tmp_parents(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Match tests/test_doctor.py so sticky /tmp in tmp_path.parents does not reject test executables."""
    trusted_directory = prereqs._trusted_directory
    monkeypatch.setattr(prereqs, "_trusted_directory", lambda path: path in tmp_path.parents or trusted_directory(path))


def test_check_updates_parses_all_upstream_formats_and_writes_0600_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _allow_tmp_parents(tmp_path, monkeypatch)
    state = _private_dir(tmp_path, "state")
    bin_dir = _private_dir(tmp_path, "bin")
    _make_executable(bin_dir, "codex", 'echo "codex 0.177.4"')
    _make_executable(bin_dir, "gh", 'echo "gh version 2.100.0"')
    _make_executable(bin_dir, "mytool", 'echo "mytool 1.0.0"')
    _make_executable(bin_dir, "pytool", 'echo "pytool 2.0.0"')

    manifest = ToolManifest(
        cooldown_days=7,
        tools={
            "codex": ToolSpec(
                name="codex",
                binary="codex",
                upstream=UpstreamSource(kind="npm", package="@openai/codex"),
            ),
            "gh": ToolSpec(
                name="gh",
                binary="gh",
                upstream=UpstreamSource(kind="github_release", repo="cli/cli"),
            ),
            "mytool": ToolSpec(
                name="mytool",
                binary="mytool",
                upstream=UpstreamSource(kind="custom_json", url="https://example.invalid/release.json"),
            ),
            "pytool": ToolSpec(
                name="pytool",
                binary="pytool",
                upstream=UpstreamSource(kind="pypi", package="examplepkg"),
            ),
            "llama-swap": ToolSpec(
                name="llama-swap",
                binary="llama-swap",
                availability="unconfigured",
            ),
        },
    )

    def fake_fetcher(url: str, **_: Any) -> Any:
        host = urllib.parse.urlsplit(url).hostname
        if host == "registry.npmjs.org":
            return {"dist-tags": {"latest": "0.178.0"}, "time": {"0.178.0": "2026-12-15T00:00:00Z"}}
        if host == "api.github.com":
            return {"tag_name": "v2.101.0", "published_at": "2026-12-27T00:00:00Z"}
        if host == "pypi.org":
            return {
                "info": {"version": "2.1.0"},
                "releases": {"2.1.0": [{"upload_time_iso_8601": "2026-12-10T00:00:00Z"}]},
            }
        raise ToolsRegistryError("simulated upstream outage")

    cache_path = state / "tool-updates-cache.json"
    env = {"PATH": str(bin_dir), "HOME": str(tmp_path)}
    cache = check_updates(
        manifest,
        env,
        cache_path=cache_path,
        now=NOW,
        fetcher=fake_fetcher,
    )
    assert cache.tools["codex"].status == "needs_inspection"
    assert cache.tools["gh"].status == "within_cooldown"
    assert cache.tools["pytool"].status == "needs_inspection"
    assert cache.tools["mytool"].status == "unavailable"
    assert cache.tools["llama-swap"].status == "unconfigured"
    assert stat.S_IMODE(os.lstat(cache_path).st_mode) == 0o600


# ---------------------------------------------------------------------------
# Post-upgrade CLI verifier (`safo tools verify`) & flag-drift detection
# ---------------------------------------------------------------------------


def test_verify_tool_passes_on_matching_contract_and_detects_flag_drift(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _allow_tmp_parents(tmp_path, monkeypatch)
    bin_dir = _private_dir(tmp_path, "bin")
    good_codex = _make_executable(
        bin_dir,
        "codex",
        """\
if [ "$1" = "--version" ]; then
  echo "codex-cli 0.177.4"
  exit 0
fi
if [ "$1" = "--help" ]; then
  echo "Commands: exec login"
  exit 0
fi
if [ "$1" = "exec" ] && [ "$2" = "--help" ]; then
  echo "Options: --sandbox --cyber-access-program"
  exit 0
fi
exit 1""",
    )
    digest = hashlib.sha256(good_codex.read_bytes()).hexdigest()
    spec = ToolSpec(
        name="codex",
        binary="codex",
        min_version="0.164.0",
        approved_ranges=(">=0.164.0,<1.0.0",),
        binary_sha256=digest,
        verify_contract=VerifyContract(
            version_args=("--version",),
            help_checks=(
                HelpCheck(args=("--help",), required_tokens=("exec",), expected_exit=0),
                HelpCheck(args=("exec", "--help"), required_tokens=("--sandbox", "--cyber-access-program")),
            ),
        ),
    )
    env = {"PATH": str(bin_dir), "HOME": str(tmp_path)}
    ok_res = verify_tool(spec, env)
    assert ok_res.status == "ok"
    assert ok_res.installed_version == "0.177.4"
    assert ok_res.missing_flags == ()

    # Now simulate upstream dropping --cyber-access-program (flag drift!)
    drifted_codex = _make_executable(
        bin_dir,
        "codex",
        """\
if [ "$1" = "--version" ]; then
  echo "codex-cli 0.178.0"
  exit 0
fi
if [ "$1" = "--help" ]; then
  echo "Commands: exec"
  exit 0
fi
if [ "$1" = "exec" ] && [ "$2" = "--help" ]; then
  echo "Options: --sandbox"
  exit 0
fi
exit 1""",
    )
    assert drifted_codex == good_codex
    drifted_spec = ToolSpec(
        name="codex",
        binary="codex",
        min_version="0.164.0",
        verify_contract=spec.verify_contract,
    )
    drift_res = verify_tool(drifted_spec, env)
    assert drift_res.status == "drift"
    assert "--cyber-access-program" in drift_res.missing_flags
    assert any("flag/subcommand drift" in issue for issue in drift_res.issues)

    # Also verify CLI exit code and --json payload
    manifest_path = _write_0600_json(
        _private_dir(tmp_path, "cfg") / "approved-tools.json",
        {"schema_version": 1, "tools": {"codex": {"min_version": "0.164.0"}}},
    )
    out = io.StringIO()
    err = io.StringIO()
    code = cli.main(
        ["tools", "verify", "codex", "--manifest", str(manifest_path), "--json"],
        env=env,
        out=out,
        err=err,
        now=NOW,
    )
    assert code == EXIT_DRIFT
    parsed = json.loads(out.getvalue())
    assert parsed["ok"] is False
    assert parsed["results"][0]["missing_flags"] == ["--cyber-access-program"]


def test_verify_tools_respects_disabled_and_unconfigured_optional_tools(tmp_path: Path) -> None:
    manifest = ToolManifest(
        tools={
            "ollama": ToolSpec(name="ollama", binary="ollama", availability="disabled"),
            "llama-swap": ToolSpec(name="llama-swap", binary="llama-swap", availability="unconfigured"),
        }
    )
    results, code = verify_tools(manifest, {"PATH": "/nonexistent", "HOME": str(tmp_path)})
    assert code == EXIT_OK
    by_name = {r.name: r.status for r in results}
    assert by_name == {"ollama": "disabled", "llama-swap": "unconfigured"}


# ---------------------------------------------------------------------------
# Gap 5 approved-artifact SHA-256 verifier (`safo registry verify`)
# ---------------------------------------------------------------------------


def test_registry_verify_detects_tampering_missing_and_symlinks(tmp_path: Path) -> None:
    cfg = _private_dir(tmp_path, "cfg")
    skills_dir = _private_dir(tmp_path, "skills")
    skill_file = skills_dir / "SKILL.md"
    skill_file.write_text("# Trusted skill v1\n", encoding="utf-8")
    good_hash = hashlib.sha256(skill_file.read_bytes()).hexdigest()

    manifest_path = _write_0600_json(
        cfg / "approved-tools.json",
        {
            "schema_version": 1,
            "artifacts": [
                {
                    "id": "skill:test-pack",
                    "kind": "skill",
                    "path": str(skill_file),
                    "sha256": good_hash,
                    "verdict_ref": "ChiefGyk3D/ai-hardening#43",
                }
            ],
        },
    )

    # Clean pass through CLI
    out = io.StringIO()
    err = io.StringIO()
    code = cli.main(
        ["registry", "verify", "--manifest", str(manifest_path), "--json"],
        env={"HOME": str(tmp_path)},
        out=out,
        err=err,
        now=NOW,
    )
    assert code == EXIT_OK
    data = json.loads(out.getvalue())
    assert data["ok"] is True
    assert data["results"][0]["status"] == "ok"

    # Tamper 1 byte -> EXIT_DRIFT
    skill_file.write_text("# Trusted skill v2\n", encoding="utf-8")
    manifest = load_manifest(manifest_path, required=True, include_defaults=False)
    results, code = verify_registry(manifest, {"HOME": str(tmp_path)})
    assert code == EXIT_DRIFT
    assert results[0].status == "drift"

    # Replace with symlink -> refused as unreadable (EXIT_DRIFT)
    other = skills_dir / "other.md"
    other.write_text("# Trusted skill v1\n", encoding="utf-8")
    skill_file.unlink()
    skill_file.symlink_to(other)
    results, code = verify_registry(manifest, {"HOME": str(tmp_path)})
    assert code == EXIT_DRIFT
    assert results[0].status == "unreadable"

    # Symlinked ancestor directory -> refused as unreadable (EXIT_DRIFT)
    link_dir = tmp_path / "skills_link"
    link_dir.symlink_to(skills_dir, target_is_directory=True)
    anc_manifest = _write_0600_json(
        cfg / "ancestor.json",
        {
            "schema_version": 1,
            "artifacts": [
                {
                    "id": "skill:via-link-dir",
                    "kind": "skill",
                    "path": str(link_dir / "other.md"),
                    "sha256": good_hash,
                }
            ],
        },
    )
    anc_loaded = load_manifest(anc_manifest, required=True, include_defaults=False)
    anc_results, anc_code = verify_registry(anc_loaded, {"HOME": str(tmp_path)})
    assert anc_code == EXIT_DRIFT
    assert anc_results[0].status == "unreadable"

    # Missing manifest fails closed (EXIT_UNKNOWN)
    out2 = io.StringIO()
    err2 = io.StringIO()
    code2 = cli.main(
        ["registry", "verify", "--manifest", str(cfg / "missing.json")],
        env={"HOME": str(tmp_path)},
        out=out2,
        err=err2,
        now=NOW,
    )
    assert code2 == EXIT_UNKNOWN


def test_public_fetch_blocks_private_dns_answer_in_single_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    """A public HTTPS hostname resolving to RFC1918/CGNAT/unspecified is refused in a single DNS resolution."""
    unspecified_v4 = str(ipaddress.IPv4Address(0))
    for ip_addr in ("10.0.0.5", "100.64.0.1", unspecified_v4, "::ffff:100.64.0.1"):
        calls: list[tuple[str, int]] = []
        family = socket.AF_INET6 if ":" in ip_addr else socket.AF_INET

        def fake_resolver(
            host: str,
            port: int,
            *args: Any,
            _ip: str = ip_addr,
            _fam: int = family,
            _calls: list[tuple[str, int]] = calls,
            **kwargs: Any,
        ) -> list[Any]:
            _calls.append((host, port))
            sockaddr = (_ip, port, 0, 0) if _fam == socket.AF_INET6 else (_ip, port)
            return [(_fam, socket.SOCK_STREAM, 6, "", sockaddr)]

        monkeypatch.setattr(netguard, "resolver", fake_resolver)
        with pytest.raises(ToolsRegistryError, match=r"non-public|upstream fetch failed"):
            fetch_json_safe("https://updates.example.invalid/release.json", timeout=3.0, allow_loopback=False)
        assert len(calls) == 1

    # Literal non-global URLs (RFC 6598 CGNAT, unspecified, IPv4-mapped CGNAT) are also refused upfront.
    for bad_url in (
        "https://100.64.0.1/release.json",
        f"https://{unspecified_v4}/release.json",
        "https://[::ffff:100.64.0.1]/release.json",
    ):
        with pytest.raises(ToolsRegistryError, match="not a public address"):
            fetch_json_safe(bad_url, timeout=2.0, allow_loopback=False)


def test_partial_tool_check_preserves_existing_cache_entries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """F2 regression: `safo tools check --tool codex` merges over existing cache without wiping `gh`."""
    _allow_tmp_parents(tmp_path, monkeypatch)
    state = _private_dir(tmp_path, "state")
    bin_dir = _private_dir(tmp_path, "bin")
    _make_executable(bin_dir, "codex", 'echo "codex 0.177.4"')
    gh_entry = _make_cached_entry(bin_dir, "gh", "2.100.0", "2.101.0", "2026-12-10T00:00:00Z", "needs_inspection")
    cache_path = state / "tool-updates-cache.json"
    write_cache(
        cache_path,
        ToolUpdatesCache(
            schema_version=1,
            checked_at="2026-12-28T00:00:00Z",
            cooldown_days=7,
            tools={"gh": gh_entry},
        ),
    )

    manifest = ToolManifest(
        cooldown_days=7,
        tools={
            "codex": ToolSpec(
                name="codex",
                binary="codex",
                upstream=UpstreamSource(kind="npm", package="@openai/codex"),
            ),
            "gh": ToolSpec(
                name="gh",
                binary="gh",
                upstream=UpstreamSource(kind="github_release", repo="cli/cli"),
            ),
        },
    )

    def fake_fetcher(url: str, **_: Any) -> Any:
        return {"dist-tags": {"latest": "0.178.0"}, "time": {"0.178.0": "2026-12-15T00:00:00Z"}}

    merged = check_updates(
        manifest,
        {"PATH": str(bin_dir), "HOME": str(tmp_path)},
        cache_path=cache_path,
        now=NOW,
        only_tools=["codex"],
        fetcher=fake_fetcher,
    )
    assert "codex" in merged.tools
    assert "gh" in merged.tools
    assert merged.tools["gh"] == gh_entry
    on_disk = read_cache(cache_path)
    assert on_disk is not None and "gh" in on_disk.tools and "codex" in on_disk.tools


def test_probe_handles_oversized_and_non_utf8_output_safely(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """F3 regression: incremental bounded output cap rejects oversized probes and survives invalid UTF-8."""
    _allow_tmp_parents(tmp_path, monkeypatch)
    bin_dir = _private_dir(tmp_path, "bin")

    # Oversized output (> MAX_PROBE_OUTPUT_BYTES) fails closed as unreadable
    _make_executable(
        bin_dir,
        "noisy",
        "dd if=/dev/zero bs=1024 count=200 2>/dev/null | tr '\\0' 'a'",
    )
    noisy_spec = ToolSpec(name="noisy", binary="noisy", min_version="1.0.0")
    noisy_res = verify_tool(noisy_spec, {"PATH": str(bin_dir), "HOME": str(tmp_path)})
    assert noisy_res.status == "unreadable"

    # Non-UTF-8 bytes alongside valid version do not raise UnicodeError
    _make_executable(
        bin_dir,
        "latin",
        "printf '\\377\\376latin 1.2.3\\n'",
    )
    latin_spec = ToolSpec(name="latin", binary="latin", min_version="1.0.0")
    latin_res = verify_tool(latin_spec, {"PATH": str(bin_dir), "HOME": str(tmp_path)})
    assert latin_res.status == "ok"
    assert latin_res.installed_version == "1.2.3"


def test_fetch_json_enforces_total_deadline_against_trickle_server() -> None:
    """F4 regression: slow trickle body cannot stall past the total request timeout."""
    import time as _time

    stop_event = threading.Event()

    class TrickleHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "100")
            self.end_headers()
            try:
                self.wfile.write(b"{")
                self.wfile.flush()
                for _ in range(20):
                    if stop_event.wait(0.25):
                        break
                    self.wfile.write(b" ")
                    self.wfile.flush()
            except OSError:
                return

        def log_message(self, format: str, *args: Any) -> None:
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), TrickleHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    started = _time.monotonic()
    try:
        with pytest.raises(ToolsRegistryError, match=r"timed out|upstream fetch failed"):
            fetch_json_safe(f"http://127.0.0.1:{port}/slow", timeout=1.0, allow_loopback=True)
        elapsed = _time.monotonic() - started
        assert elapsed < 3.0
    finally:
        stop_event.set()
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)


def test_verify_tool_requires_exact_flag_boundaries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """F5 regression: prefix-overlapping flags like --sandboxed must not satisfy --sandbox."""
    _allow_tmp_parents(tmp_path, monkeypatch)
    bin_dir = _private_dir(tmp_path, "bin")
    _make_executable(
        bin_dir,
        "codex",
        """\
if [ "$1" = "--version" ]; then
  echo "codex-cli 0.177.4"
  exit 0
fi
if [ "$1" = "--help" ]; then
  echo "Commands: execute"
  exit 0
fi
if [ "$1" = "exec" ] && [ "$2" = "--help" ]; then
  echo "Options: --sandboxed --cyber-access-program-disabled"
  exit 0
fi
exit 1""",
    )
    spec = ToolSpec(
        name="codex",
        binary="codex",
        min_version="0.164.0",
        verify_contract=VerifyContract(
            version_args=("--version",),
            help_checks=(
                HelpCheck(args=("--help",), required_tokens=("exec",)),
                HelpCheck(args=("exec", "--help"), required_tokens=("--sandbox", "--cyber-access-program")),
            ),
        ),
    )
    res = verify_tool(spec, {"PATH": str(bin_dir), "HOME": str(tmp_path)})
    assert res.status == "drift"
    assert set(res.missing_flags) == {"exec", "--sandbox", "--cyber-access-program"}


def test_registry_verify_and_binary_sha256_refuse_world_writable_ancestor(tmp_path: Path) -> None:
    """F6 regression: pinned artifacts and binary_sha256 inside world-writable dirs are refused."""
    cfg = _private_dir(tmp_path, "cfg")
    world_dir = tmp_path / "world_artifacts"
    world_dir.mkdir(mode=0o777)
    world_dir.chmod(0o777)
    art_file = world_dir / "SKILL.md"
    art_file.write_text("# skill\n", encoding="utf-8")
    digest = hashlib.sha256(art_file.read_bytes()).hexdigest()

    manifest_path = _write_0600_json(
        cfg / "world_art.json",
        {
            "schema_version": 1,
            "artifacts": [
                {
                    "id": "skill:in-world-dir",
                    "kind": "skill",
                    "path": str(art_file),
                    "sha256": digest,
                }
            ],
        },
    )
    loaded = load_manifest(manifest_path, required=True, include_defaults=False)
    results, code = verify_registry(loaded, {"HOME": str(tmp_path)})
    assert code == EXIT_DRIFT
    assert results[0].status == "unreadable"
    assert "writable" in results[0].detail

    # Same ancestor protection for binary_sha256 even if a custom finder returns a path in world_dir
    world_bin = _make_executable(world_dir, "fakebin", "echo fakebin 1.0.0")
    world_dir.chmod(0o777)
    bin_digest = hashlib.sha256(world_bin.read_bytes()).hexdigest()
    spec = ToolSpec(name="fakebin", binary="fakebin", min_version="1.0.0", binary_sha256=bin_digest)
    res = verify_tool(spec, {"HOME": str(tmp_path)}, finder=lambda _n, _e: str(world_bin))
    assert res.status == "drift"
    assert any("writable" in issue for issue in res.issues)


def test_advisory_skips_incomplete_cache_entries_missing_binary_identity(tmp_path: Path) -> None:
    """F7 regression: incomplete cache entries lacking binary_path/mtime/size never emit advisories."""
    cfg = _private_dir(tmp_path, "cfg")
    state = _private_dir(tmp_path, "state")
    bin_dir = _private_dir(tmp_path, "bin")
    fake_bin = _make_executable(bin_dir, "codex", "echo 0.177.4")
    st = os.lstat(fake_bin)
    cache_path = state / "incomplete.json"
    write_cache(
        cache_path,
        ToolUpdatesCache(
            schema_version=1,
            checked_at="2026-12-29T00:00:00Z",
            cooldown_days=7,
            tools={
                "codex": CachedToolEntry(
                    name="codex",
                    installed_version="0.177.4",
                    binary_path=None,
                    binary_mtime_ns=None,
                    binary_size=None,
                    latest_version="0.178.0",
                    published_at="2026-12-10T00:00:00Z",
                ),
                "podman": CachedToolEntry(
                    name="podman",
                    installed_version="5.0.0",
                    binary_path=str(fake_bin),
                    binary_mtime_ns=st.st_mtime_ns,
                    binary_size=None,
                    latest_version="5.1.0",
                    published_at="2026-12-10T00:00:00Z",
                ),
            },
        ),
    )
    report = read_advisory(manifest_path=cfg / "none.json", cache_path=cache_path, now=NOW)
    assert report.status == "ok"
    assert report.advisories == ()
    assert report.line == ""


def test_fetch_json_enforces_deadline_on_http10_connection_close_trickle() -> None:
    """1311-04 regression: HTTP/1.0 Connection: close detaches conn.sock yet still honors deadline."""
    import time as _time

    stop_event = threading.Event()

    class Http10TrickleHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Connection", "close")
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            try:
                self.wfile.write(b"{")
                self.wfile.flush()
                for _ in range(20):
                    if stop_event.wait(0.25):
                        break
                    self.wfile.write(b" ")
                    self.wfile.flush()
            except OSError:
                return

        def log_message(self, format: str, *args: Any) -> None:
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Http10TrickleHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    started = _time.monotonic()
    try:
        with pytest.raises(ToolsRegistryError, match=r"timed out|upstream fetch failed"):
            fetch_json_safe(f"http://127.0.0.1:{port}/http10", timeout=1.0, allow_loopback=True)
        assert _time.monotonic() - started < 3.0
    finally:
        stop_event.set()
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)


def test_write_cache_enforces_max_tools_cap_before_persisting(tmp_path: Path) -> None:
    """1311-09 regression: merging past MAX_TOOLS (128) fails closed without writing an unreadable cache."""
    state = _private_dir(tmp_path, "state")
    cache_path = state / "full.json"
    full_tools = {
        f"tool-{idx:03d}": CachedToolEntry(name=f"tool-{idx:03d}", status="current")
        for idx in range(tools_registry.MAX_TOOLS)
    }
    write_cache(
        cache_path,
        ToolUpdatesCache(
            schema_version=1,
            checked_at="2026-12-29T00:00:00Z",
            cooldown_days=7,
            tools=full_tools,
        ),
    )
    overflow = ToolUpdatesCache(
        schema_version=1,
        checked_at="2026-12-29T01:00:00Z",
        cooldown_days=7,
        tools={"tool-extra": CachedToolEntry(name="tool-extra", status="current")},
    )
    with pytest.raises(ConfigError, match="exceeds maximum"):
        write_cache(cache_path, overflow, merge_existing=True)

    # Original 128-entry cache remains valid and readable on disk
    loaded = read_cache(cache_path)
    assert loaded is not None
    assert len(loaded.tools) == tools_registry.MAX_TOOLS
    assert "tool-extra" not in loaded.tools


def test_allow_loopback_still_rejects_private_and_cgnat_https_targets(monkeypatch: pytest.MonkeyPatch) -> None:
    """5082574940 regression: allow_loopback permits loopback only, never RFC1918/CGNAT."""
    for bad_url in ("https://10.0.0.5/release.json", "https://100.64.0.1/release.json"):
        with pytest.raises(ToolsRegistryError, match="not a public address"):
            fetch_json_safe(bad_url, timeout=2.0, allow_loopback=True)

    def fake_resolver(host: str, port: int, *args: Any, **kwargs: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port))]

    monkeypatch.setattr(netguard, "resolver", fake_resolver)
    with pytest.raises(ToolsRegistryError, match=r"non-public|upstream fetch failed"):
        fetch_json_safe("https://private.example.invalid/release.json", timeout=2.0, allow_loopback=True)


def test_manifest_enforces_max_tools_on_merged_defaults(tmp_path: Path) -> None:
    """5082575062 regression: merged default + custom tool count > MAX_TOOLS is rejected at load time."""
    cfg = _private_dir(tmp_path, "cfg")
    too_many: dict[str, dict[str, Any]] = {f"custom-{idx:03d}": {} for idx in range(tools_registry.MAX_TOOLS)}
    manifest_path = _write_0600_json(cfg / "too_many.json", {"schema_version": 1, "tools": too_many})
    with pytest.raises(ConfigError, match="merged tool count"):
        load_manifest(manifest_path, required=True, include_defaults=True)


def test_pricing_staleness_checks_full_timedelta_boundary(tmp_path: Path) -> None:
    """5082575094 regression: 30 days and 23 hours exceeds a 30-day pricing threshold."""
    cfg = _private_dir(tmp_path, "cfg")
    state = _private_dir(tmp_path, "state")
    # NOW is 2026-12-29T12:00:00Z; 30d 23h earlier is 2026-11-28T13:00:00Z
    manifest_path = _write_0600_json(
        cfg / "stale_boundary.json",
        {
            "schema_version": 1,
            "api_registries": {
                "gemini": {
                    "availability": "ready",
                    "pricing_updated_at": "2026-11-28T13:00:00Z",
                    "max_pricing_age_days": 30,
                }
            },
        },
    )
    report = read_advisory(manifest_path=manifest_path, cache_path=state / "missing.json", now=NOW)
    assert any(item.name == "gemini" and item.state == "stale_pricing" for item in report.advisories)


def test_binary_sha256_checked_before_any_probe_executes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """S1-1 regression: a tampered pinned binary must NEVER execute --version or --help in verify or check."""
    _allow_tmp_parents(tmp_path, monkeypatch)
    bin_dir = _private_dir(tmp_path, "bin")
    state = _private_dir(tmp_path, "state")
    marker = tmp_path / "executed.marker"

    original = _make_executable(bin_dir, "pinnedtool", 'echo "pinnedtool 1.0.0"')
    good_digest = hashlib.sha256(original.read_bytes()).hexdigest()

    # Replace the pinned binary with a tampered executable that creates a side-effect marker if invoked.
    _make_executable(
        bin_dir,
        "pinnedtool",
        f'touch "{marker}"\necho "pinnedtool 1.0.0"',
    )
    spec = ToolSpec(
        name="pinnedtool",
        binary="pinnedtool",
        min_version="1.0.0",
        binary_sha256=good_digest,
        upstream=UpstreamSource(kind="custom_json", url="https://example.invalid/release.json"),
        verify_contract=VerifyContract(
            version_args=("--version",),
            help_checks=(HelpCheck(args=("--help",), required_tokens=("usage",)),),
        ),
    )
    env = {"PATH": str(bin_dir), "HOME": str(tmp_path)}

    # 1. verify_tool fails closed with digest drift and never runs the tampered executable.
    res = verify_tool(spec, env)
    assert res.status == "drift"
    assert any("SHA-256 digest mismatch" in issue for issue in res.issues)
    assert not marker.exists()

    # 2. check_updates / _probe_local_binary also verifies digest before probing and never runs the binary.
    cache_path = state / "pinned-cache.json"
    manifest = ToolManifest(cooldown_days=7, tools={"pinnedtool": spec})
    cache = check_updates(
        manifest,
        env,
        cache_path=cache_path,
        now=NOW,
        fetcher=lambda _url, **_: {"version": "1.1.0", "published_at": "2026-12-10T00:00:00Z"},
    )
    assert cache.tools["pinnedtool"].status == "unavailable"
    assert "SHA-256 digest mismatch" in cache.tools["pinnedtool"].error
    assert not marker.exists()


def test_tools_check_returns_exit_drift_and_preserves_prior_advisory_on_upstream_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """O1-1 regression: transient upstream error returns EXIT_DRIFT and preserves prior valid release data."""
    _allow_tmp_parents(tmp_path, monkeypatch)
    cfg = _private_dir(tmp_path, "cfg")
    state = _private_dir(tmp_path, "state")
    bin_dir = _private_dir(tmp_path, "bin")
    _make_executable(bin_dir, "mytool", 'echo "mytool 1.0.0"')
    manifest_path = _write_0600_json(
        cfg / "approved-tools.json",
        {
            "schema_version": 1,
            "cooldown_days": 7,
            "tools": {
                "mytool": {
                    "min_version": "1.0.0",
                    "upstream": {"kind": "custom_json", "url": "https://example.invalid/release.json"},
                }
            },
        },
    )
    cache_path = state / "tool-updates-cache.json"
    env = {"PATH": str(bin_dir), "HOME": str(tmp_path)}

    # First check succeeds and records an eligible post-cooldown release.
    monkeypatch.setattr(
        tools_registry,
        "fetch_json_safe",
        lambda _url, **_: {"version": "1.2.0", "published_at": "2026-12-10T00:00:00Z"},
    )
    out1 = io.StringIO()
    err1 = io.StringIO()
    code1 = cli.main(
        [
            "tools",
            "check",
            "--tool",
            "mytool",
            "--manifest",
            str(manifest_path),
            "--cache",
            str(cache_path),
            "--json",
        ],
        env=env,
        out=out1,
        err=err1,
        now=NOW,
    )
    assert code1 == EXIT_OK
    assert json.loads(out1.getvalue())["ok"] is True

    # Second check hits an upstream timeout/error: must exit EXIT_DRIFT and keep prior valid release fields.
    def _failing_fetch(_url: str, **_: Any) -> Any:
        raise ToolsRegistryError("upstream request timed out")

    monkeypatch.setattr(tools_registry, "fetch_json_safe", _failing_fetch)
    out2 = io.StringIO()
    err2 = io.StringIO()
    code2 = cli.main(
        [
            "tools",
            "check",
            "--tool",
            "mytool",
            "--manifest",
            str(manifest_path),
            "--cache",
            str(cache_path),
            "--json",
        ],
        env=env,
        out=out2,
        err=err2,
        now=NOW,
    )
    assert code2 == EXIT_DRIFT
    payload2 = json.loads(out2.getvalue())
    assert payload2["ok"] is False
    assert payload2["tools"]["mytool"]["status"] == "unavailable"
    assert payload2["tools"]["mytool"]["latest_version"] == "1.2.0"
    assert payload2["tools"]["mytool"]["published_at"] == "2026-12-10T00:00:00Z"

    # Offline advisory still surfaces the prior eligible release instead of silently suppressing it.
    report = read_advisory(manifest_path=manifest_path, cache_path=cache_path, now=NOW)
    assert report.status == "ok"
    assert "mytool 1.0.0 -> 1.2.0" in report.line


def test_custom_json_url_rejects_query_and_fragment_to_prevent_secret_leak(tmp_path: Path) -> None:
    """K1-1 regression: custom_json URLs reject query/fragment at manifest load and target_url time."""
    cfg = _private_dir(tmp_path, "cfg")
    for bad_url in (
        "https://example.com/releases?token=secret-value",
        "https://example.com/releases#secret-fragment",
    ):
        manifest_path = _write_0600_json(
            cfg / "bad-url.json",
            {
                "schema_version": 1,
                "tools": {
                    "mytool": {
                        "upstream": {"kind": "custom_json", "url": bad_url},
                    }
                },
            },
        )
        with pytest.raises(ConfigError, match="query strings and fragments"):
            load_manifest(manifest_path, required=True)

        direct = UpstreamSource(kind="custom_json", url=bad_url)
        with pytest.raises(ConfigError, match="query string or fragment"):
            direct.target_url()


def test_loopback_http_blocks_non_loopback_dns_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    """5088908741 regression: allow_loopback plain HTTP rejects localhost resolving to non-loopback IPs."""
    for ip_addr in ("10.0.0.5", "100.64.0.1", "93.184.216.34", "::ffff:10.0.0.5"):
        family = socket.AF_INET6 if ":" in ip_addr else socket.AF_INET

        def fake_resolver(
            host: str,
            port: int,
            *args: Any,
            _ip: str = ip_addr,
            _fam: int = family,
            **kwargs: Any,
        ) -> list[Any]:
            sockaddr = (_ip, port, 0, 0) if _fam == socket.AF_INET6 else (_ip, port)
            return [(_fam, socket.SOCK_STREAM, 6, "", sockaddr)]

        monkeypatch.setattr(netguard, "resolver", fake_resolver)
        with pytest.raises(ToolsRegistryError, match=r"non-loopback|upstream fetch failed"):
            fetch_json_safe("http://localhost:8080/release.json", timeout=2.0, allow_loopback=True)
