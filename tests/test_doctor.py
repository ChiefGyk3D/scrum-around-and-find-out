# SPDX-License-Identifier: Apache-2.0
"""`safo doctor`: each prerequisite is present, missing or too old; exit 0 only when every required one is present.

Hermetic: the tools are fake scripts in a temporary directory that is the whole PATH, HOME is a temporary directory,
and the run is in-process. Nothing real is probed, so a machine that has (or lacks) gh cannot change the result.
"""

from __future__ import annotations

import io
import json
import os
import re
import stat
from collections.abc import Mapping
from pathlib import Path

import pytest

from agentsdata import agents_with
from safo import prereqs, trust
from safo.cli import main
from safo.modes import doctor as doctor_mode

ROOT = Path(__file__).parent.parent
SECRET = "-".join(["planted", "marker", "never", "printed"])  # a fake, built at run time; never printed

GOOD = {
    "git": "git version 2.47.3",
    "gh": "gh version 2.100.0 (2026-09-03)\nhttps://github.com/cli/cli/releases/tag/v2.100.0",
    "jq": "jq-1.7",
    "doppler": "v3.77.1",
    "codex": "codex-cli 0.164.0",
    "claude": "2.1.312 (Claude Code)",
}


def fake(bindir: Path, name: str, text: str, *, code: int = 0, log: Path | None = None) -> None:
    body = "#!/bin/sh\n"
    if log is not None:
        body += f'echo "$@" >> "{log}"\n'
    quoted = "'" + text.replace("'", "'\\''") + "'"
    body += f"printf '%s\\n' {quoted}\nexit {code}\n"  # builtins only: the child's PATH holds nothing else
    path = bindir / name
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    bindir, home = tmp_path / "bin", tmp_path / "home"
    bindir.mkdir()
    home.mkdir()
    # Treat the fixture as the trust boundary. Host ancestors may include a shared /tmp
    # or unmapped UIDs in a user namespace. Every component in the fixture is checked.
    trusted_directory = prereqs._trusted_directory
    monkeypatch.setattr(prereqs, "_trusted_directory", lambda path: path in tmp_path.parents or trusted_directory(path))
    # Doctor ignores tools under cwd, including when TMPDIR is inside the checkout.
    monkeypatch.chdir(home)
    return bindir, home


def doctor(bindir: Path, home: Path, *extra: str, env: Mapping[str, str] | None = None) -> tuple[int, str]:
    out, err = io.StringIO(), io.StringIO()
    environment = {"PATH": str(bindir), "HOME": str(home), **(env or {})}
    code = main(["doctor", *extra], env=environment, out=out, err=err)
    assert err.getvalue() == ""
    return code, out.getvalue()


def stock(bindir: Path, **override: str) -> None:
    for name, text in {**GOOD, **override}.items():
        fake(bindir, name, text)


def line_for(out: str, name: str) -> str:
    return next(
        x for x in out.splitlines() if re.match(rf"(?:present|missing|too old|unreadable)\s+{re.escape(name)}\b", x)
    )


def test_everything_present_and_new_enough_exits_0(world: tuple[Path, Path]) -> None:
    bindir, home = world
    stock(bindir)
    code, out = doctor(bindir, home)
    assert code == 0, out
    assert line_for(out, "gh").startswith("present")
    assert "2.100.0" in line_for(out, "gh")


def test_a_gh_below_the_minimum_is_too_old_and_exits_1(world: tuple[Path, Path]) -> None:
    bindir, home = world
    stock(bindir, gh="gh version 2.56.0 (2024-08-01)")
    code, out = doctor(bindir, home)
    assert code == 1
    assert line_for(out, "gh").startswith("too old")
    assert "2.57.0" in line_for(out, "gh")


def test_the_minimum_itself_passes(world: tuple[Path, Path]) -> None:
    bindir, home = world
    stock(bindir, gh="gh version 2.57.0 (2024-09-16)")
    assert doctor(bindir, home)[0] == 0


def test_a_missing_required_tool_exits_1(world: tuple[Path, Path]) -> None:
    bindir, home = world
    stock(bindir)
    (bindir / "git").unlink()
    code, out = doctor(bindir, home)
    assert code == 1
    assert line_for(out, "git").startswith("missing")


@pytest.mark.parametrize("name", ["jq", "doppler", "codex", "claude"])
def test_a_missing_optional_tool_is_reported_and_exits_0(world: tuple[Path, Path], name: str) -> None:
    bindir, home = world
    stock(bindir)
    (bindir / name).unlink()
    code, out = doctor(bindir, home)
    assert code == 0, out
    assert line_for(out, name).startswith("missing")
    assert "optional" in line_for(out, name)


def test_configured_safo_local_satisfies_local_step_without_wrapper(
    world: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    bindir, home = world
    stock(bindir)
    doc = agents_with()
    monkeypatch.setattr(doctor_mode, "load_agents_for", lambda ctx, args: doc)
    code, out = doctor(bindir, home)
    assert code == 0
    assert line_for(out, "safo local").startswith("present")
    assert "llm-local" not in out


def test_local_wrapper_is_presence_only_and_bad_config_stays_private(world: tuple[Path, Path]) -> None:
    bindir, home = world
    stock(bindir)
    agents = home / SECRET
    agents.write_text(SECRET)
    env = {"SAFO_AGENTS": str(agents)}
    code, out = doctor(bindir, home, env=env)
    assert code == 0 and SECRET not in out
    assert line_for(out, "llm-local").startswith("missing")
    log = home / "ran"
    fake(bindir, "llm-local", SECRET, log=log)
    _, out = doctor(bindir, home, env=env)
    assert line_for(out, "llm-local").startswith("present")
    assert not log.exists()


def test_sandbox_hidden_config_qualifies_cli_results_but_keeps_required_failures(world: tuple[Path, Path]) -> None:
    bindir, home = world
    stock(bindir, codex="codex-cli 0.1.0", gh="gh 2.1.0")
    (bindir / "claude").unlink()
    env = {"CODEX_SANDBOX_NETWORK_DISABLED": "1", "XDG_CONFIG_HOME": str(home / SECRET)}
    code, out = doctor(bindir, home, env=env)
    assert code == 1 and line_for(out, "gh").startswith("too old")
    assert "sandbox" in out and SECRET not in out
    for name in ("claude", "codex"):
        assert line_for(out, name).startswith("unreadable")
    (home / SECRET / "safo").mkdir(parents=True)
    _, out = doctor(bindir, home, env=env)
    assert "sandbox" not in out
    assert line_for(out, "claude").startswith("missing")
    assert line_for(out, "codex").startswith("too old")


def test_sandbox_config_permission_error_is_nonfatal(world: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch) -> None:
    bindir, home = world
    stock(bindir)
    original = Path.is_dir

    def denied(path: Path) -> bool:
        if path == home / ".config" / "safo":
            raise PermissionError(SECRET)
        return original(path)

    monkeypatch.setattr(Path, "is_dir", denied)
    code, out = doctor(bindir, home, env={"CODEX_SANDBOX": "1"})
    assert code == 0 and "sandbox" in out and SECRET not in out
    assert line_for(out, "codex").startswith("present")


def test_a_required_tool_whose_version_cannot_be_read_does_not_pass(world: tuple[Path, Path]) -> None:
    bindir, home = world
    stock(bindir, gh="no digits here")
    code, out = doctor(bindir, home)
    assert code == 1
    assert line_for(out, "gh").startswith("unreadable")


def test_a_failing_version_probe_is_unreadable_not_a_crash(world: tuple[Path, Path]) -> None:
    bindir, home = world
    stock(bindir)
    fake(bindir, "git", "boom", code=3)
    code, out = doctor(bindir, home)
    assert code == 1 and line_for(out, "git").startswith("unreadable")


def test_only_a_version_probe_is_ever_run_and_no_secret_is_printed(world: tuple[Path, Path]) -> None:
    bindir, home = world
    log = home / "argv.log"
    for name, text in GOOD.items():
        fake(bindir, name, f"{text}\ntoken: {SECRET}", log=log)
    code, out = doctor(bindir, home, env={"SAFO_TOKEN": SECRET, "GH_TOKEN": SECRET})
    assert code == 0
    assert SECRET not in out
    calls = log.read_text(encoding="utf-8").splitlines()
    assert calls and set(calls) == {"--version"}


def test_a_tool_in_a_relative_path_entry_is_never_run(
    world: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    bindir, home = world
    marker = home / "ran"
    fake(bindir, "git", GOOD["git"])
    hostile = home / "cwd"
    hostile.mkdir()
    (hostile / "gh").write_text(f"#!/bin/sh\ntouch '{marker}'\necho 'gh version 9.9.9'\n", encoding="utf-8")
    (hostile / "gh").chmod(0o755)
    monkeypatch.chdir(hostile)
    code, out = doctor(bindir, home, env={"PATH": f"{bindir}:.:"})
    assert not marker.exists()
    assert code == 1 and line_for(out, "gh").startswith("missing")


@pytest.mark.parametrize("unsafe", ["directory", "ancestor", "target", "file"])
def test_untrusted_absolute_tool_is_never_run(world: tuple[Path, Path], unsafe: str) -> None:
    bindir, home = world
    marker = home / "ran"
    fake(bindir, "git", GOOD["git"])
    outside = bindir.parent / "outside"
    tools = outside / "tools"
    tools.mkdir(parents=True)
    fake(tools, "gh", GOOD["gh"], log=marker)
    if unsafe == "target":
        (bindir / "gh").symlink_to(tools / "gh")
    component = {"ancestor": outside, "file": tools / "gh"}.get(unsafe, tools)
    component.chmod(0o777)
    search = str(bindir) if unsafe == "target" else f"{tools}:{bindir}"
    code, out = doctor(bindir, home, env={"PATH": search})
    assert not marker.exists()
    assert line_for(out, "git").startswith("present")
    assert code == 1 and line_for(out, "gh").startswith("missing")


def test_private_group_write_requires_verified_membership(
    world: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    bindir, _ = world
    fake(bindir, "gh", GOOD["gh"])
    bindir.chmod(0o775)
    env = {"PATH": str(bindir)}
    monkeypatch.setattr(trust, "private_group", lambda gid: False)
    assert prereqs.find_tool("gh", env) is None
    monkeypatch.setattr(trust, "private_group", lambda gid: gid == os.getegid())
    assert prereqs.find_tool("gh", env) == str((bindir / "gh").resolve())


def test_python_is_checked_without_running_anything() -> None:
    assert prereqs.check_python((3, 13, 0)).status == "present"
    assert prereqs.check_python((3, 12, 15)).status == "too old"
    assert prereqs.check_python((3, 12, 15)).required


def test_python_minimum_matches_pyproject_and_prerequisites_doc() -> None:
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    min_str = f"{prereqs.PYTHON_MINIMUM[0]}.{prereqs.PYTHON_MINIMUM[1]}"
    assert prereqs.PYTHON_MINIMUM == (3, 13, 0)
    assert f'requires-python = ">={min_str}"' in pyproject
    assert f"| Python | {min_str} |" in PAGE


def test_version_parsing_covers_every_tool_format() -> None:
    for text, want in [
        ("git version 2.47.3", (2, 47, 3)),
        ("jq-1.7", (1, 7, 0)),
        ("v3.77.1", (3, 77, 1)),
        ("2.1.312 (Claude Code)", (2, 1, 312)),
        ("gh version 2.100.0 (2026-09-03)", (2, 100, 0)),
    ]:
        assert prereqs.parse_version(text) == want, text
    assert prereqs.parse_version("nothing") is None
    assert prereqs.parse_version("") is None


def test_plugins_and_skills_are_read_from_home_and_never_change_the_exit_code(world: tuple[Path, Path]) -> None:
    bindir, home = world
    stock(bindir)
    plugins = home / ".claude" / "plugins"
    plugins.mkdir(parents=True)
    (plugins / "installed_plugins.json").write_text(
        json.dumps({"plugins": {"superpowers@claude-plugins-official": [{"version": "7.0.0"}]}}), encoding="utf-8"
    )
    skill = home / ".claude" / "skills" / "pack-threat-model"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("---\nname: pack-threat-model\n---\n", encoding="utf-8")
    code, out = doctor(bindir, home)
    assert code == 0
    assert line_for(out, "superpowers").startswith("present")
    assert line_for(out, "codex-plugin").startswith("missing")
    assert line_for(out, "pack-threat-model").startswith("present")
    assert line_for(out, "pack-rf-emcomm").startswith("missing")


@pytest.mark.parametrize("content", ["{not json", "[]", '{"plugins": 3}', ""])
def test_a_damaged_plugin_file_is_missing_not_a_crash(world: tuple[Path, Path], content: str) -> None:
    bindir, home = world
    stock(bindir)
    plugins = home / ".claude" / "plugins"
    plugins.mkdir(parents=True)
    (plugins / "installed_plugins.json").write_text(content, encoding="utf-8")
    code, out = doctor(bindir, home)
    assert code == 0 and line_for(out, "superpowers").startswith("missing")


def test_no_home_is_not_a_crash(world: tuple[Path, Path]) -> None:
    bindir, _ = world
    stock(bindir)
    out, err = io.StringIO(), io.StringIO()
    assert main(["doctor"], env={"PATH": str(bindir)}, out=out, err=err) == 0
    assert "missing" in line_for(out.getvalue(), "superpowers")


def test_the_summary_line_counts_what_is_wrong(world: tuple[Path, Path]) -> None:
    bindir, home = world
    stock(bindir, gh="gh version 2.1.0")
    _, out = doctor(bindir, home)
    assert out.splitlines()[-1].startswith("FAIL")
    stock(bindir)
    _, out = doctor(bindir, home)
    assert out.splitlines()[-1].startswith("OK")


# the page and the code state the same minimums
PAGE = (ROOT / "docs" / "prerequisites.md").read_text(encoding="utf-8")


def page_minimums(text: str) -> dict[str, str]:
    rows = re.finditer(r"^\| `([a-z-]+)` \| (required|optional) \| ([0-9.]+|none) \|", text, re.MULTILINE)
    return {m[1]: m[3] for m in rows}


def code_minimums() -> dict[str, str]:
    return {t.name: ".".join(map(str, t.minimum)) if t.minimum else "none" for t in prereqs.TOOLS}


def test_the_page_lists_every_tool_with_the_minimum_the_code_enforces() -> None:
    assert code_minimums()
    assert page_minimums(PAGE) == code_minimums()


def test_the_page_guard_bites() -> None:
    changed = PAGE.replace("| `gh` | required | 2.57.0 |", "| `gh` | required | 2.40.0 |")
    assert changed != PAGE and page_minimums(changed) != code_minimums()
    dropped = "\n".join(x for x in PAGE.splitlines() if not x.startswith("| `jq` |"))
    assert page_minimums(dropped) != code_minimums()
    assert page_minimums("no table") == {}


def test_the_probe_child_gets_no_token_or_account_setting(world: tuple[Path, Path]) -> None:
    bindir, home = world
    stock(bindir)
    seen = home / "seen"
    dump = """printf '%s|%s|%s|%s' "$SAFO_TOKEN" "$GH_TOKEN" "$GH_HOST" "$PATH" """
    body = f"#!/bin/sh\n{dump} > '{seen}'\necho 'gh version 2.100.0'\n"
    (bindir / "gh").write_text(body, encoding="utf-8")
    (bindir / "gh").chmod(0o755)
    env = {"SAFO_TOKEN": SECRET, "GH_TOKEN": SECRET, "GH_HOST": "example.invalid"}
    assert doctor(bindir, home, env=env)[0] == 0
    assert seen.read_text(encoding="utf-8") == f"|||{os.defpath}"


def test_a_tool_that_needs_home_to_print_its_version_is_given_it(world: tuple[Path, Path]) -> None:
    bindir, home = world
    stock(bindir)
    body = '#!/bin/sh\n[ -n "$HOME" ] || exit 1\necho "v3.77.1"\n'
    (bindir / "doppler").write_text(body, encoding="utf-8")
    (bindir / "doppler").chmod(0o755)
    _, out = doctor(bindir, home)
    assert line_for(out, "doppler").startswith("present")


AGY_TOOLS = ("agy", "safo-agy-hook", "safo-agy-run")


def agy_files(home: Path) -> tuple[Path, Path]:
    hooks = home / ".gemini/config/hooks.json"
    config = home / ".config/safo/agy-run.json"
    hooks.parent.mkdir(parents=True)
    config.parent.mkdir(parents=True)
    handler = {"type": "command", "command": f"/bin/safo-agy-hook --event pre-tool -- {SECRET}"}
    hooks.write_text(json.dumps({"safo": {"PreToolUse": [{"matcher": ".*", "hooks": [handler]}]}}))
    config.write_text(json.dumps({"agy": f"/{SECRET}/agy"}))
    config.chmod(0o600)
    return hooks, config


def test_antigravity_is_optional_and_never_launched(world: tuple[Path, Path]) -> None:
    bindir, home = world
    stock(bindir)
    (bindir / "agy").touch()
    names = (*AGY_TOOLS, "hooks.json", "agy-run.json")
    code, out = doctor(bindir, home)
    assert code == 0
    for name in names:
        assert line_for(out, name).startswith("missing") and "optional" in line_for(out, name)
    log = home / "called"
    for name in AGY_TOOLS:
        fake(bindir, name, SECRET, log=log)
    agy_files(home)
    code, out = doctor(bindir, home)
    assert code == 0 and SECRET not in out and not log.exists()
    for name in names:
        assert line_for(out, name).startswith("present") and "optional" in line_for(out, name)


@pytest.mark.parametrize("problem", ["public", "readonly", "hardlink", "symlink", "invalid", "duplicate", "relative"])
def test_antigravity_unsafe_config_is_advisory(world: tuple[Path, Path], problem: str) -> None:
    bindir, home = world
    stock(bindir)
    hooks, config = agy_files(home)
    hooks.write_text("{" + SECRET)
    if problem == "public":
        config.chmod(0o644)
    elif problem == "readonly":
        config.chmod(0o400)
    elif problem == "hardlink":
        (home / "other").hardlink_to(config)
    elif problem == "symlink":
        config.symlink_to(config.rename(home / "other"))
    elif problem == "invalid":
        config.write_text("{" + SECRET)
    elif problem == "duplicate":
        config.write_text('{"agy":"/first","agy":"/second"}')
    else:
        config.write_text(json.dumps({"agy": SECRET}))
    code, out = doctor(bindir, home)
    assert code == 0 and SECRET not in out
    for name in ("hooks.json", "agy-run.json"):
        assert line_for(out, name).startswith("unreadable")


def test_antigravity_hook_must_be_the_command(world: tuple[Path, Path]) -> None:
    bindir, home = world
    stock(bindir)
    hooks, _ = agy_files(home)
    hooks.write_text(json.dumps({"safo": {"Stop": [{"command": f"echo safo-agy-hook {SECRET}"}]}}))
    code, out = doctor(bindir, home)
    assert code == 0 and SECRET not in out
    assert line_for(out, "hooks.json").startswith("missing")


def test_doctor_prefers_antigravity_cli_hooks_and_agents_skills_with_legacy_fallback(world: tuple[Path, Path]) -> None:
    bindir, home = world
    stock(bindir)
    # Primary Antigravity CLI hooks.json takes precedence over broken legacy .gemini/config/hooks.json.
    legacy_hooks = home / ".gemini/config/hooks.json"
    legacy_hooks.parent.mkdir(parents=True)
    legacy_hooks.write_text("{broken", encoding="utf-8")
    primary_hooks = home / ".gemini/antigravity-cli/hooks.json"
    primary_hooks.parent.mkdir(parents=True)
    primary_hooks.write_text(
        json.dumps({"safo": {"PreToolUse": [{"matcher": ".*", "hooks": [{"command": "/bin/safo-agy-hook"}]}]}}),
        encoding="utf-8",
    )
    # Primary ~/.agents/skills/<pack>/SKILL.md satisfies pack checks without ~/.claude/skills/.
    agents_skill = home / ".agents" / "skills" / "pack-local-llm-routing"
    agents_skill.mkdir(parents=True)
    (agents_skill / "SKILL.md").write_text("---\nname: pack-local-llm-routing\n---\n", encoding="utf-8")
    code, out = doctor(bindir, home)
    assert code == 0
    assert line_for(out, "hooks.json").startswith("present")
    assert line_for(out, "pack-local-llm-routing").startswith("present")
    # Removing primary hooks falls back to legacy hooks.json (which is unreadable).
    primary_hooks.unlink()
    code, out = doctor(bindir, home)
    assert code == 0
    assert line_for(out, "hooks.json").startswith("unreadable")


def test_doctor_checks_runtime_and_dev_tools_and_never_runs_presence_only_binaries(world: tuple[Path, Path]) -> None:
    bindir, home = world
    stock(bindir)
    probed = {
        "safo": "safo 0.2.0",
        "podman": "podman version 5.4.1",
        "bwrap": "bubblewrap 0.12.0",
        "ruff": "ruff 0.16.8",
        "mypy": "mypy 1.15.0 (compiled: yes)",
        "shellcheck": "ShellCheck - shell script analysis tool\nversion: 0.10.0\n",
    }
    for name, text in probed.items():
        fake(bindir, name, text)
    log = home / "presence-ran.log"
    for name in ("git-bouncer", "ssh-keygen"):
        fake(bindir, name, SECRET, log=log)
    code, out = doctor(bindir, home)
    assert code == 0 and SECRET not in out and not log.exists()
    for name in (*probed, "git-bouncer", "ssh-keygen"):
        assert line_for(out, name).startswith("present"), name
        assert "optional" in line_for(out, name), name
    assert "0.2.0" in line_for(out, "safo")
    assert "0.12.0" in line_for(out, "bwrap")
    assert "0.10.0" in line_for(out, "shellcheck")
    # Older installed safo CLI is flagged against package __version__.
    fake(bindir, "safo", "safo 0.1.0")
    code, out = doctor(bindir, home)
    assert code == 0
    assert line_for(out, "safo").startswith("too old")
    assert "package is" in line_for(out, "safo")


def _heavy_yaml(home: Path, body: str, mode: int = 0o600) -> None:
    folder = home / ".config" / "safo"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "heavy.yaml"
    path.write_text(body, encoding="utf-8")
    path.chmod(mode)


def test_doctor_reports_a_local_heavy_work_machine_cleanly(world: tuple[Path, Path]) -> None:
    bindir, home = world
    stock(bindir)
    _heavy_yaml(home, "version: 1\nheavy_work:\n  enabled: false\n")
    code, out = doctor(bindir, home)
    assert code == 0, out
    assert "Heavy-work offload: local mode (heavy.yaml); runner not probed, no outage alarm." in out
    assert "FAIL" not in out and "NOT SEEN" not in out


def test_doctor_names_the_remote_default_without_a_heavy_yaml(world: tuple[Path, Path]) -> None:
    bindir, home = world
    stock(bindir)
    code, out = doctor(bindir, home)
    assert code == 0, out
    assert "Heavy-work offload: remote mode (default)" in out


@pytest.mark.parametrize("mode", [0o666, 0o660])
def test_doctor_fails_visibly_on_an_untrusted_heavy_yaml(world: tuple[Path, Path], mode: int) -> None:
    bindir, home = world
    stock(bindir)
    _heavy_yaml(home, "version: 1\nheavy_work:\n  enabled: false\n", mode=mode)
    code, out = doctor(bindir, home)
    assert code == 1, out
    assert "FAIL: heavy-work config:" in out and "local mode is not applied" in out
    assert "Heavy-work offload: local mode" not in out


def test_doctor_fails_visibly_on_a_malformed_heavy_yaml_and_a_bad_override(world: tuple[Path, Path]) -> None:
    bindir, home = world
    stock(bindir)
    _heavy_yaml(home, "version: 1\nheavy_work:\n  enabled: [false\n")
    code, out = doctor(bindir, home)
    assert code == 1 and "FAIL: heavy-work config:" in out
    _heavy_yaml(home, "version: 1\nheavy_work:\n  enabled: false\n")
    code, out = doctor(bindir, home, env={"SAFO_HEAVY_MODE": "LOCAL"})
    assert code == 1 and "FAIL: heavy-work config: SAFO_HEAVY_MODE must be" in out


@pytest.fixture
def preflight_world(world: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    from safo import rmguard

    bindir, home = world
    stock(bindir)
    # Sandbox ancestors may be unmapped. Check every directory in the fixture.
    ancestors = {(p.stat().st_dev, p.stat().st_ino) for p in home.parent.parents}
    check = trust._check_directory

    def check_directory(fd: int, allow_private_group: bool = False) -> None:
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino) not in ancestors:
            check(fd, allow_private_group)

    monkeypatch.setattr(trust, "_check_directory", check_directory)
    monkeypatch.setattr(rmguard, "SYSTEM_GITCONFIG", str(home / "system"))
    return bindir, home


def test_preflight_rejects_unlisted_helpers_and_redacts_all_sources(preflight_world: tuple[Path, Path]) -> None:
    bindir, home = preflight_world
    marker = home / "ran"
    config = home / ".gitconfig"
    config.write_text(f'[credential "https://{SECRET}"]\nhelper = !touch {marker}\n[include]\npath = other\n')
    (home / "other").write_text(f"[credential]\nhelper = cache --arg={SECRET}\n")
    (home / ".git").mkdir()
    (home / ".git/config").write_text("[credential]\nhelper = cache\n")
    env = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "credential.helper", "GIT_CONFIG_VALUE_0": SECRET}
    before = config.read_bytes()
    code, out = doctor(bindir, home, env=env)
    assert code == 0 and SECRET not in out and str(home) not in out
    assert "~/.gitconfig credential.helper rejected" in out and "~/.gitconfig include credential.helper rejected" in out
    assert "remove repository credential.helper" in out and "Git environment credential.helper rejected" in out
    assert not marker.exists() and config.read_bytes() == before


@pytest.mark.parametrize("key", ["include.path", f"includeIf.gitdir:/{SECRET}/.path", "INCLUDE.PATH"])
def test_preflight_warns_on_env_include(preflight_world: tuple[Path, Path], key: str) -> None:
    bindir, home = preflight_world
    target = home / SECRET
    target.write_text("[credential]\nhelper = unlisted\n")
    env = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": key, "GIT_CONFIG_VALUE_0": str(target)}
    _, out = doctor(bindir, home, env=env)
    assert "WARN Git credential.helper unverified via env include" in out
    assert "Git credential.helper preflight: PASS" not in out
    assert SECRET not in out and str(home) not in out and key not in out


@pytest.mark.parametrize("parameters", ["", f"'include.path=/{SECRET}'"])
def test_preflight_warns_on_git_parameters(preflight_world: tuple[Path, Path], parameters: str) -> None:
    bindir, home = preflight_world
    _, out = doctor(bindir, home, env={"GIT_CONFIG_PARAMETERS": parameters})
    assert "WARN Git credential.helper unverified via GIT_CONFIG_PARAMETERS" in out
    assert "Git credential.helper preflight: PASS" not in out and SECRET not in out


@pytest.mark.parametrize("source", ["GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"])
def test_preflight_checks_env_config_includes(preflight_world: tuple[Path, Path], source: str) -> None:
    bindir, home = preflight_world
    config = home / "override"
    config.write_text(f"[include]\npath = {SECRET}\n")
    (home / SECRET).write_text("[credential]\nhelper = unlisted\n")
    _, out = doctor(bindir, home, env={source: str(config)})
    assert f"{source} include credential.helper rejected" in out
    assert "Git credential.helper preflight: PASS" not in out and SECRET not in out and str(home) not in out


def test_preflight_honors_configured_global_and_rejects_untrusted_path(preflight_world: tuple[Path, Path]) -> None:
    bindir, home = preflight_world
    global_config = home / SECRET
    global_config.write_text("[credential]\nhelper = cache\n")
    fake(bindir, "git-credential-cache", SECRET, log=home / "called")
    (bindir / "git-credential-cache").chmod(0o777)
    _, out = doctor(bindir, home, env={"GIT_CONFIG_GLOBAL": str(global_config)})
    assert "GIT_CONFIG_GLOBAL credential.helper rejected" in out
    assert SECRET not in out and not (home / "called").exists()


@pytest.mark.parametrize(
    "path", [".agents/hooks.json", ".claude/settings.json", ".codex/hooks.json", ".config/safo/hooks.json"]
)
def test_preflight_checks_direct_and_wrapped_binaries(preflight_world: tuple[Path, Path], path: str) -> None:
    bindir, home = preflight_world
    hooks = home / path
    hooks.parent.mkdir(parents=True)
    log = home / "launched"
    fake(bindir, "safo-agy-hook", SECRET, log=log)
    fake(bindir, "target", SECRET, log=log)
    commands = [
        {"command": f"safo-agy-hook --event stop -- {bindir}/target {SECRET}"},
        {"command": f"{bindir}/target {SECRET}"},
    ]
    hooks.write_text(json.dumps({"hooks": {"Stop": [{"hooks": commands}]}}))
    (home / ".gitconfig").write_text('[credential]\nhelper = ""\n')
    code, out = doctor(bindir, home)
    assert code == 0 and "Git credential.helper preflight: PASS" in out and "Hook binaries preflight: PASS" in out
    assert not log.exists() and SECRET not in out
    (bindir / "target").chmod(0o600)
    _, out = doctor(bindir, home)
    assert "command 1 binary 2" in out and "command 2 binary 1" in out and "+x" in out
    assert SECRET not in out and str(bindir) not in out and not log.exists()


@pytest.mark.parametrize("problem", ["missing", "directory", "unsafe-parent", "link", "shared", "private"])
def test_preflight_verifies_hook_trust(
    preflight_world: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, problem: str
) -> None:
    bindir, home = preflight_world
    hooks = home / ".codex/hooks.json"
    hooks.parent.mkdir()
    folder = home / "tools"
    folder.mkdir()
    target = folder / SECRET
    command = target
    if problem == "directory":
        target.mkdir()
    elif problem != "missing":
        target.touch(mode=0o700)
    if problem in ("unsafe-parent", "link"):
        folder.chmod(0o777)
    if problem == "link":
        command = home / "link"
        command.symlink_to(target)
    if problem in ("private", "shared"):
        folder.chmod(0o770)
        monkeypatch.setattr(trust, "private_group", lambda gid: problem == "private")
    hooks.write_text(json.dumps({"hooks": {"Stop": [{"command": str(command)}]}}))
    _, out = doctor(bindir, home)
    expected = {
        "private": "Hook binaries preflight: PASS",
        "shared": "unsafe directory",
        "unsafe-parent": "unsafe directory",
        "link": "unsafe link target directory",
        "directory": "not a regular file",
        "missing": "binary 1 missing",
    }
    assert expected[problem] in out
    assert SECRET not in out


def test_preflight_reports_bad_entries_and_continues(preflight_world: tuple[Path, Path]) -> None:
    bindir, home = preflight_world
    hooks = home / ".codex/hooks.json"
    hooks.parent.mkdir()
    hooks.write_text(json.dumps({"Stop": [{"command": "'" + SECRET}, {"command": SECRET}]}))
    (home / ".gitconfig").write_text("[" + SECRET)
    _, out = doctor(bindir, home)
    assert "~/.gitconfig check Git config syntax" in out
    assert "command 1 unverified" in out and "command 2 binary 1" in out
    assert SECRET not in out


def test_preflight_timeout_and_error_do_not_expose_values(monkeypatch: pytest.MonkeyPatch) -> None:
    from safo import doctor_preflight
    from safo.modes import hooks

    def bounded(work: object, timeout: float) -> tuple[bool, None]:
        assert 0 < timeout <= 3
        return False, None

    monkeypatch.setattr(hooks, "run_bounded", bounded)
    env = {"HOME": "/" + SECRET}
    lines = list(doctor_preflight.report(env))
    assert len(lines) == 2 and all("timed out" in line and SECRET not in line for line in lines)

    def failed(work: object, timeout: float) -> None:
        raise OSError(SECRET)

    monkeypatch.setattr(hooks, "run_bounded", failed)
    lines = list(doctor_preflight.report(env))
    assert len(lines) == 2 and all("check failed" in line and SECRET not in line for line in lines)


@pytest.mark.parametrize(
    "document",
    [
        {"hooks": SECRET},
        {"hooks": None},
        {"hooks": []},
        {"hooks": {"Stop": SECRET}},
        {"hooks": {"Stop": [{"hooks": SECRET}]}},
        {"hooks": {"Stop": [{"hooks": [SECRET]}]}},
    ],
)
def test_preflight_warns_on_malformed_hook_containers(
    preflight_world: tuple[Path, Path], document: dict[str, object]
) -> None:
    bindir, home = preflight_world
    hooks = home / ".codex/hooks.json"
    hooks.parent.mkdir()
    hooks.write_text(json.dumps(document))
    code, out = doctor(bindir, home)
    assert code == 0
    assert "WARN Hook binaries Codex check hook command syntax" in out
    assert "Hook binaries preflight: PASS" not in out
    assert SECRET not in out
