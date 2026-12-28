# SPDX-License-Identifier: Apache-2.0
"""Tests for `safo agy-sync` work-directory allowlist synchronization."""

from __future__ import annotations

import datetime as dt
import io
import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest
import yaml

from agentsdata import agents_dict
from safo import agysync, bounded
from safo.cli import main
from safo.errors import EXIT_DRIFT, EXIT_OK, EXIT_UNKNOWN, ConfigError
from safo.guardlog import write_text as guard_write_text

NOW = dt.datetime(2026, 12, 28, 6, 30, 0, tzinfo=dt.UTC)


def _sample_settings(allow: list[str] | None = None) -> dict[str, Any]:
    return {
        "permissions": {
            "allow": list(allow) if allow is not None else ["command(git status)"],
            "ask": ["command(safo merge)", "command(ssh)"],
            "deny": ["command(sudo)", "command(rm -rf)", "write_file(~/.config/safo)"],
        },
        "theme": "dark",
    }


def _write_settings(path: Path, data: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def _write_agents(path: Path, tracking_repos: list[str]) -> Path:
    data = agents_dict()
    data["hooks"] = {"tracking_repos": list(tracking_repos)}
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    os.chmod(path, 0o600)
    return path


@pytest.mark.parametrize(
    "bad_name",
    [
        "",
        ".",
        "..",
        ".hidden",
        "../escape",
        "a/b",
        "a\\b",
        "foo..bar",
        "bad name",
        "repo\x00name",
        "-leading-dash",
        "caf\u00e9",
        "repo;id",
    ],
)
def test_validate_repo_name_rejects_unsafe_inputs(bad_name: str) -> None:
    with pytest.raises(ConfigError):
        agysync.validate_repo_name(bad_name)


@pytest.mark.parametrize(
    "bad_slug",
    [
        "no-slash",
        "a/b/c",
        "owner/..",
        "owner/.",
        "owner/.hidden",
        "../repo",
        "owner/foo..bar",
        "/leading",
        "owner/repo\\bad",
    ],
)
def test_repo_name_from_slug_rejects_unsafe_inputs(bad_slug: str) -> None:
    with pytest.raises(ConfigError):
        agysync.repo_name_from_slug(bad_slug)


def test_collect_repos_merges_and_deduplicates() -> None:
    repos = agysync.collect_repos(
        tracking_repos=["example-org/beta-svc", "example-org/alpha-app"],
        board_repos=["alpha-app", "gamma.tool"],
        extra_repos=["delta_1"],
    )
    assert repos == ("alpha-app", "beta-svc", "delta_1", "gamma.tool")


def test_check_dry_run_and_apply_preserve_deny_and_ask_with_0600_backup(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    settings_path = _write_settings(home / ".gemini" / "antigravity-cli" / "settings.json", _sample_settings())
    original_bytes = settings_path.read_bytes()
    backup_dir = home / ".local" / "share" / "safo-dev" / "backups"
    agents_file = _write_agents(tmp_path / "agents.yaml", ["example-org/alpha-app", "example-org/beta-svc"])
    env = {"HOME": str(home), "PATH": ""}

    # Default --check detects drift and exits 1 without modifying settings.json
    out = io.StringIO()
    err = io.StringIO()
    code = main(
        ["agy-sync", "--agents", str(agents_file), "--settings", str(settings_path), "--home", str(home)],
        env=env,
        out=out,
        err=err,
        now=NOW,
    )
    assert code == EXIT_DRIFT, err.getvalue()
    resolved_home = home.resolve()
    expected_alpha = f"write_file({resolved_home / '.local' / 'share' / 'alpha-app-dev'})"
    expected_beta = f"write_file({resolved_home / '.local' / 'share' / 'beta-svc-dev'})"
    assert expected_alpha in out.getvalue()
    assert expected_beta in out.getvalue()
    assert settings_path.read_bytes() == original_bytes
    assert not backup_dir.exists()

    # --dry-run prints only added allowlist entries without modifying settings.json or creating backups
    out_dry = io.StringIO()
    code_dry = main(
        [
            "agy-sync",
            "--agents",
            str(agents_file),
            "--settings",
            str(settings_path),
            "--home",
            str(home),
            "--dry-run",
        ],
        env=env,
        out=out_dry,
        err=io.StringIO(),
        now=NOW,
    )
    assert code_dry == EXIT_OK
    assert out_dry.getvalue().splitlines() == [f"+ {expected_alpha}", f"+ {expected_beta}"]
    assert settings_path.read_bytes() == original_bytes
    assert not backup_dir.exists()

    # --apply creates 0700 backup dir, 0600 backup, prints added entries only, updates settings.json with 0600
    out_apply = io.StringIO()
    code_apply = main(
        [
            "agy-sync",
            "--agents",
            str(agents_file),
            "--settings",
            str(settings_path),
            "--home",
            str(home),
            "--backup-dir",
            str(backup_dir),
            "--apply",
        ],
        env=env,
        out=out_apply,
        err=io.StringIO(),
        now=NOW,
    )
    assert code_apply == EXIT_OK
    assert "backup written to" in out_apply.getvalue()
    assert f"+ {expected_alpha}" in out_apply.getvalue()
    assert f"+ {expected_beta}" in out_apply.getvalue()

    assert stat.S_IMODE(os.lstat(backup_dir).st_mode) == 0o700
    backups = list(backup_dir.glob("agy-settings-*.json"))
    assert len(backups) == 1
    assert stat.S_IMODE(os.lstat(backups[0]).st_mode) == 0o600
    assert backups[0].read_bytes() == original_bytes

    assert stat.S_IMODE(os.lstat(settings_path).st_mode) == 0o600
    updated = json.loads(settings_path.read_text(encoding="utf-8"))
    original = json.loads(original_bytes.decode("utf-8"))
    assert updated["permissions"]["deny"] == original["permissions"]["deny"]
    assert updated["permissions"]["ask"] == original["permissions"]["ask"]
    assert updated["theme"] == "dark"
    assert updated["permissions"]["allow"] == ["command(git status)", expected_alpha, expected_beta]

    # Re-running --check now exits 0, and re-running --apply is an idempotent no-op
    out_check2 = io.StringIO()
    code_check2 = main(
        ["agy-sync", "--agents", str(agents_file), "--settings", str(settings_path), "--home", str(home)],
        env=env,
        out=out_check2,
        err=io.StringIO(),
        now=NOW,
    )
    assert code_check2 == EXIT_OK
    assert "synced" in out_check2.getvalue()

    out_apply2 = io.StringIO()
    code_apply2 = main(
        [
            "agy-sync",
            "--agents",
            str(agents_file),
            "--settings",
            str(settings_path),
            "--home",
            str(home),
            "--backup-dir",
            str(backup_dir),
            "--apply",
        ],
        env=env,
        out=out_apply2,
        err=io.StringIO(),
        now=NOW,
    )
    assert code_apply2 == EXIT_OK
    assert "nothing changed" in out_apply2.getvalue()
    assert len(list(backup_dir.glob("agy-settings-*.json"))) == 1


def test_security_invariant_blocks_deny_or_ask_mutation() -> None:
    original = _sample_settings()
    tampered_deny = _sample_settings()
    tampered_deny["permissions"]["deny"].pop()
    with pytest.raises(ConfigError, match=r"permissions\.deny"):
        agysync._assert_security_invariants(original, tampered_deny, ())

    tampered_ask = _sample_settings()
    tampered_ask["permissions"]["ask"] = []
    with pytest.raises(ConfigError, match=r"permissions\.ask"):
        agysync._assert_security_invariants(original, tampered_ask, ())


def test_fail_closed_on_symlink_missing_malformed_and_non_list_allow(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)

    # Missing file
    with pytest.raises(ConfigError, match="does not exist"):
        agysync.plan_sync(tmp_path / "missing.json", ["alpha-app"], home)

    # Symlinked settings file
    real = _write_settings(tmp_path / "real.json", _sample_settings())
    link = tmp_path / "link.json"
    link.symlink_to(real)
    with pytest.raises(ConfigError, match="symlink"):
        agysync.plan_sync(link, ["alpha-app"], home)
    with pytest.raises(ConfigError, match="symlink"):
        agysync.apply_sync(link, ["alpha-app"], home, now=NOW)

    # Malformed JSON
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ConfigError, match="malformed JSON"):
        agysync.plan_sync(bad_json, ["alpha-app"], home)

    # Duplicate keys rejected
    dup_json = tmp_path / "dup.json"
    dup_json.write_text('{"permissions": {"allow": []}, "permissions": {"allow": []}}', encoding="utf-8")
    with pytest.raises(ConfigError, match="malformed JSON"):
        agysync.plan_sync(dup_json, ["alpha-app"], home)

    # Non-list permissions.allow
    non_list = _write_settings(tmp_path / "nonlist.json", {"permissions": {"allow": "write_file(/tmp)"}})
    with pytest.raises(ConfigError, match=r"permissions\.allow"):
        agysync.plan_sync(non_list, ["alpha-app"], home)


def test_cli_supports_work_root_and_repo_override_and_rejects_bad_repo(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    custom_root = tmp_path / "workdirs"
    custom_root.mkdir()
    settings_path = _write_settings(tmp_path / "settings.json", _sample_settings())
    env = {"HOME": str(home), "PATH": ""}

    out = io.StringIO()
    code = main(
        [
            "agy-sync",
            "--repo",
            "solo-app",
            "--work-root",
            str(custom_root),
            "--settings",
            str(settings_path),
            "--apply",
        ],
        env=env,
        out=out,
        err=io.StringIO(),
        now=NOW,
    )
    assert code == EXIT_OK
    updated = json.loads(settings_path.read_text(encoding="utf-8"))
    assert f"write_file({custom_root.resolve() / 'solo-app-dev'})" in updated["permissions"]["allow"]

    err = io.StringIO()
    bad_code = main(
        ["agy-sync", "--repo", "../escape", "--settings", str(settings_path)],
        env=env,
        out=io.StringIO(),
        err=err,
        now=NOW,
    )
    assert bad_code == EXIT_UNKNOWN
    assert "invalid repository name" in err.getvalue()


def test_missing_allowlist_notice_behavior(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    resolved_home = home.resolve()
    settings_path = _write_settings(
        home / ".gemini" / "antigravity-cli" / "settings.json",
        _sample_settings([f"write_file({resolved_home / '.local' / 'share' / 'alpha-app-dev'})"]),
    )

    # One missing repo -> concise one-line notice
    notice = agysync.missing_allowlist_notice(
        settings_path,
        ["example-org/alpha-app", "example-org/beta-svc"],
        home,
    )
    assert "beta-svc" in notice
    assert "alpha-app" not in notice
    assert "safo agy-sync --apply" in notice
    assert "\n" not in notice

    # Already synced -> empty string
    assert agysync.missing_allowlist_notice(settings_path, ["example-org/alpha-app"], home) == ""

    # Missing or symlinked settings -> graceful empty string
    assert agysync.missing_allowlist_notice(tmp_path / "nope.json", ["example-org/alpha-app"], home) == ""
    link = tmp_path / "sym.json"
    link.symlink_to(settings_path)
    assert agysync.missing_allowlist_notice(link, ["example-org/beta-svc"], home) == ""


def test_cli_includes_board_repositories(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    settings_path = _write_settings(tmp_path / "settings.json", _sample_settings())
    board_path = Path(__file__).parent / "data" / "board.yaml"
    env = {"HOME": str(home), "PATH": ""}

    out = io.StringIO()
    code = main(
        [
            "agy-sync",
            "--board",
            str(board_path),
            "--settings",
            str(settings_path),
            "--home",
            str(home),
            "--apply",
        ],
        env=env,
        out=out,
        err=io.StringIO(),
        now=NOW,
    )
    assert code == EXIT_OK
    updated = json.loads(settings_path.read_text(encoding="utf-8"))
    assert any(entry.endswith("-dev)") and entry.startswith("write_file(") for entry in updated["permissions"]["allow"])


def test_apply_sync_rejects_concurrent_modification_before_replace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    home.chmod(0o700)
    settings_path = _write_settings(home / ".gemini" / "antigravity-cli" / "settings.json", _sample_settings())
    backup_dir = home / ".local" / "share" / "safo-dev" / "backups"

    real_write_text = guard_write_text
    concurrent_data = _sample_settings(["command(concurrent-edit)"])
    concurrent_text = json.dumps(concurrent_data, indent=2) + "\n"

    def mutating_write_text(path: Path, text: str, **kwargs: Any) -> None:
        # Simulate another process modifying settings.json right before atomic replace.
        path.write_text(concurrent_text, encoding="utf-8")
        real_write_text(path, text, **kwargs)

    monkeypatch.setattr(agysync, "write_text", mutating_write_text)
    with pytest.raises(ConfigError, match="changed concurrently"):
        agysync.apply_sync(settings_path, ["alpha-app"], home, backup_dir=backup_dir, now=NOW)
    assert settings_path.read_text(encoding="utf-8") == concurrent_text


def test_refuses_fifo_directory_untrusted_parent_and_creates_no_lock(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    home.chmod(0o700)

    trusted = tmp_path / "trusted"
    trusted.mkdir(mode=0o700)
    trusted.chmod(0o700)

    # FIFO
    fifo = trusted / "fifo.json"
    os.mkfifo(fifo)
    with pytest.raises(ConfigError, match="regular file"):
        agysync.plan_sync(fifo, ["alpha-app"], home)
    with pytest.raises(ConfigError, match="regular file"):
        agysync.apply_sync(fifo, ["alpha-app"], home, now=NOW)
    assert not (trusted / "fifo.json.safo.lock").exists()

    # Directory as settings_path
    dir_target = trusted / "dir.json"
    dir_target.mkdir(mode=0o700)
    with pytest.raises(ConfigError, match="regular file"):
        agysync.plan_sync(dir_target, ["alpha-app"], home)
    with pytest.raises(ConfigError, match="regular file"):
        agysync.apply_sync(dir_target, ["alpha-app"], home, now=NOW)
    assert not (trusted / "dir.json.safo.lock").exists()

    # Missing file in existing trusted dir -> no lock created
    missing = trusted / "missing.json"
    with pytest.raises(ConfigError, match="does not exist"):
        agysync.apply_sync(missing, ["alpha-app"], home, now=NOW)
    assert not (trusted / "missing.json.safo.lock").exists()

    # Missing parent dir -> neither parent dir nor lock created
    missing_parent = tmp_path / "never-created" / "settings.json"
    with pytest.raises(ConfigError, match="does not exist"):
        agysync.apply_sync(missing_parent, ["alpha-app"], home, now=NOW)
    assert not missing_parent.parent.exists()

    # Symlink target -> no lock created
    real = _write_settings(trusted / "real.json", _sample_settings())
    link = trusted / "link.json"
    link.symlink_to(real)
    with pytest.raises(ConfigError, match="symlink"):
        agysync.apply_sync(link, ["alpha-app"], home, now=NOW)
    assert not (trusted / "link.json.safo.lock").exists()

    # Group-writable parent dir -> refused before lock creation
    shared = tmp_path / "shared"
    shared.mkdir(mode=0o775)
    shared.chmod(0o775)
    shared_settings = shared / "settings.json"
    shared_settings.write_text(json.dumps(_sample_settings()) + "\n", encoding="utf-8")
    os.chmod(shared_settings, 0o600)
    with pytest.raises(ConfigError, match="not trusted"):
        agysync.apply_sync(shared_settings, ["alpha-app"], home, now=NOW)
    assert not (shared / "settings.json.safo.lock").exists()

    # Symlinked parent dir -> refused before lock creation
    link_parent = tmp_path / "link-parent"
    link_parent.symlink_to(trusted)
    with pytest.raises(ConfigError, match="symlinked settings directory"):
        agysync.apply_sync(link_parent / "real.json", ["alpha-app"], home, now=NOW)
    assert not (trusted / "real.json.safo.lock").exists()


def test_max_repos_and_max_bytes_enforcement(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    home.chmod(0o700)
    settings_path = _write_settings(home / ".gemini" / "antigravity-cli" / "settings.json", _sample_settings())
    backup_dir = home / ".local" / "share" / "safo-dev" / "backups"

    too_many = [f"repo-{i}" for i in range(agysync.MAX_REPOS + 1)]
    with pytest.raises(ConfigError, match="too many repositories"):
        agysync.collect_repos(extra_repos=too_many)
    with pytest.raises(ConfigError, match="too many repositories"):
        agysync.plan_sync(settings_path, too_many, home)
    with pytest.raises(ConfigError, match="too many repositories"):
        agysync.apply_sync(settings_path, too_many, home, backup_dir=backup_dir, now=NOW)

    # Output size cap enforcement: input fits under MAX_BYTES, adding entry exceeds MAX_BYTES.
    original_bytes = settings_path.read_bytes()
    tight_limit = len(original_bytes) + 10
    monkeypatch.setattr(bounded, "MAX_BYTES", tight_limit)
    with pytest.raises(ConfigError, match="exceed size limit"):
        agysync.plan_sync(settings_path, ["alpha-app"], home)
    with pytest.raises(ConfigError, match="exceed size limit"):
        agysync.apply_sync(settings_path, ["alpha-app"], home, backup_dir=backup_dir, now=NOW)
    assert settings_path.read_bytes() == original_bytes
    assert not backup_dir.exists()


@pytest.mark.parametrize(
    "bad_segment",
    [
        "paren(open",
        "paren)close",
        "glob?mark",
        "glob*star",
        "bracket[open",
        "bracket]close",
        "has space",
        "has\ttab",
    ],
)
def test_resolve_work_root_rejects_rule_metacharacters_and_whitespace(tmp_path: Path, bad_segment: str) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    with pytest.raises(ConfigError, match="invalid characters"):
        agysync.resolve_work_root(home, tmp_path / bad_segment)


def test_missing_allowlist_notice_truncates_at_max_notice_repos(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    home.chmod(0o700)
    settings_path = _write_settings(home / ".gemini" / "antigravity-cli" / "settings.json", _sample_settings([]))
    repos = [f"example-org/repo-{i:02d}" for i in range(agysync.MAX_NOTICE_REPOS + 2)]

    notice = agysync.missing_allowlist_notice(settings_path, repos, home)
    assert "repo-00, repo-01, repo-02, repo-03, repo-04 (+2 more)" in notice
    assert "repo-05" not in notice
    assert "\n" not in notice


def test_cli_global_dry_run_with_apply_makes_no_edits_or_backups(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    home.chmod(0o700)
    settings_path = _write_settings(home / ".gemini" / "antigravity-cli" / "settings.json", _sample_settings())
    original_bytes = settings_path.read_bytes()
    backup_dir = home / ".local" / "share" / "safo-dev" / "backups"
    agents_file = _write_agents(tmp_path / "agents.yaml", ["example-org/alpha-app"])

    out = io.StringIO()
    err = io.StringIO()
    code = main(
        [
            "--dry-run",
            "agy-sync",
            "--agents",
            str(agents_file),
            "--settings",
            str(settings_path),
            "--home",
            str(home),
            "--backup-dir",
            str(backup_dir),
            "--apply",
        ],
        env={"HOME": str(home), "PATH": ""},
        out=out,
        err=err,
        now=NOW,
    )
    assert code == EXIT_OK, err.getvalue()
    assert "alpha-app-dev" in out.getvalue()
    assert settings_path.read_bytes() == original_bytes
    assert not backup_dir.exists()
    assert not settings_path.with_name(settings_path.name + ".safo.lock").exists()


def test_backup_refuses_symlink_dir_and_closes_fd_on_fchmod_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_dir = tmp_path / "real-backups"
    real_dir.mkdir(mode=0o700)
    real_dir.chmod(0o700)
    link_dir = tmp_path / "link-backups"
    link_dir.symlink_to(real_dir)

    with pytest.raises(ConfigError, match="symlinked backup directory"):
        agysync._write_timestamped_backup(link_dir, b"{}\n", NOW)

    # Verify fd is closed and partial candidate unlinked if fchmod fails.
    closed_fds: list[int] = []
    real_close = os.close

    def tracking_close(fd: int) -> None:
        closed_fds.append(fd)
        real_close(fd)

    def failing_fchmod(_fd: int, _mode: int) -> None:
        raise OSError("fchmod failed")

    monkeypatch.setattr(os, "fchmod", failing_fchmod)
    monkeypatch.setattr(os, "close", tracking_close)
    with pytest.raises(OSError, match="fchmod failed"):
        agysync._write_timestamped_backup(real_dir, b"{}\n", NOW)
    assert len(closed_fds) == 1
    assert list(real_dir.iterdir()) == []


def test_dry_run_and_apply_never_leak_neighboring_settings_from_settings_json(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    home.chmod(0o700)
    neighbor_settings = {
        "privateNote": "unchanged-setting-value",
        "permissions": {
            "allow": ["command(git status)"],
            "ask": ["command(ssh)"],
            "deny": ["command(sudo)"],
        },
        "otherSetting": "keep-out-of-output",
    }
    settings_path = _write_settings(home / ".gemini" / "antigravity-cli" / "settings.json", neighbor_settings)
    backup_dir = home / ".local" / "share" / "safo-dev" / "backups"
    env = {"HOME": str(home), "PATH": ""}

    # plan_sync diff contains ONLY added allowlist lines, zero surrounding JSON context.
    plan = agysync.plan_sync(settings_path, ["alpha-app"], home)
    expected = f"write_file({home.resolve() / '.local' / 'share' / 'alpha-app-dev'})"
    assert plan.diff == f"+ {expected}\n"
    for forbidden in (
        "unchanged-setting-value",
        "keep-out-of-output",
        "privateNote",
        "otherSetting",
        "command(git status)",
        "sudo",
    ):
        assert forbidden not in plan.diff

    # --dry-run stdout leaks zero surrounding JSON or neighboring setting values.
    out_dry = io.StringIO()
    code_dry = main(
        ["agy-sync", "--repo", "alpha-app", "--settings", str(settings_path), "--home", str(home), "--dry-run"],
        env=env,
        out=out_dry,
        err=io.StringIO(),
        now=NOW,
    )
    assert code_dry == EXIT_OK
    assert out_dry.getvalue() == f"+ {expected}\n"
    assert "unchanged-setting-value" not in out_dry.getvalue()
    assert "keep-out-of-output" not in out_dry.getvalue()

    # --apply stdout leaks zero surrounding JSON or neighboring setting values while preserving them in settings.json.
    out_apply = io.StringIO()
    code_apply = main(
        [
            "agy-sync",
            "--repo",
            "alpha-app",
            "--settings",
            str(settings_path),
            "--home",
            str(home),
            "--backup-dir",
            str(backup_dir),
            "--apply",
        ],
        env=env,
        out=out_apply,
        err=io.StringIO(),
        now=NOW,
    )
    assert code_apply == EXIT_OK
    assert f"+ {expected}" in out_apply.getvalue()
    for forbidden in (
        "unchanged-setting-value",
        "keep-out-of-output",
        "privateNote",
        "otherSetting",
        "command(git status)",
    ):
        assert forbidden not in out_apply.getvalue()
    saved = json.loads(settings_path.read_text(encoding="utf-8"))
    assert saved["privateNote"] == "unchanged-setting-value"
    assert saved["otherSetting"] == "keep-out-of-output"


def test_apply_sync_detects_content_hash_change_even_with_identical_stat_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    home.chmod(0o700)
    settings_path = _write_settings(home / ".gemini" / "antigravity-cli" / "settings.json", _sample_settings())
    backup_dir = home / ".local" / "share" / "safo-dev" / "backups"

    fixed_ident = agysync._file_identity(settings_path)
    original_text = settings_path.read_text(encoding="utf-8")
    same_len_mutated = original_text.replace("dark", "lite")
    assert len(same_len_mutated) == len(original_text)

    real_write_text = guard_write_text

    def mutating_write_text(path: Path, text: str, **kwargs: Any) -> None:
        path.write_text(same_len_mutated, encoding="utf-8")
        # Simulate coarse filesystem mtime / identical stat tuple while content hash changed.
        monkeypatch.setattr(agysync, "_file_identity", lambda _p: fixed_ident)
        real_write_text(path, text, **kwargs)

    monkeypatch.setattr(agysync, "write_text", mutating_write_text)
    with pytest.raises(ConfigError, match="changed concurrently"):
        agysync.apply_sync(settings_path, ["alpha-app"], home, backup_dir=backup_dir, now=NOW)
    assert settings_path.read_text(encoding="utf-8") == same_len_mutated
