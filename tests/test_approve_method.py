# SPDX-License-Identifier: Apache-2.0
"""Method selection uses the effective configuration."""

import io
import stat
from pathlib import Path

import pytest

from safo import agentsfile, cli, hooks

pytestmark = pytest.mark.usefixtures("no_fd_leak")


def test_method_creates_overlay(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    base = tmp_path / "agents.yaml"
    overlay = tmp_path / "agents.local.yaml"
    base.write_text("version: 1\nagents: {}\nshapes: {}\n")
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    out = io.StringIO()
    err = io.StringIO()
    code = cli.main(
        ["approve", "method", "key", "--agents", str(base), "--agents-local", str(overlay)],
        env={"HOME": str(tmp_path)},
        out=out,
        err=err,
    )
    assert code == 0, err.getvalue()
    assert (
        "note: no root policy floor is set; a program running as you can still edit this file; see docs/key-approval.md"
        in out.getvalue()
    )
    assert overlay.read_text() == "hooks:\n  approval_method: key\n"
    assert base.read_text() == "version: 1\nagents: {}\nshapes: {}\n"


def test_method_edits_and_guard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 1)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "agents.yaml"
    overlay = tmp_path / "agents.local.yaml"
    base.write_bytes(b"version: 1\r\nagents: {}\r\nshapes: {}\r\nhooks:\r\n  approval_method: key # base\r\n")
    overlay.write_bytes(b"hooks:\r\n  approval_method: key # keep\r\n")
    env = {"HOME": str(tmp_path)}
    argv = ["approve", "method", "token", "--agents", str(base), "--agents-local", str(overlay)]
    original = overlay.read_bytes()
    out, err = io.StringIO(), io.StringIO()
    assert cli.main([*argv, "--check"], env=env, out=out, err=err) == 0
    assert overlay.read_bytes() == original and not (tmp_path / "safo-config-backup").exists()
    assert cli.main(argv, env=env, out=io.StringIO(), err=err) != 0
    assert overlay.read_bytes() == original
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    out = io.StringIO()
    assert cli.main(argv, env=env, out=out, err=err) == 0, err.getvalue()
    assert overlay.read_bytes() == b"hooks:\r\n  approval_method: token # keep\r\n"
    assert b"approval_method: key # base" in base.read_bytes()
    assert "SHA-256:" in out.getvalue()
    assert next((tmp_path / "safo-config-backup").iterdir()).read_bytes() == original
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("key", frozenset()))
    assert cli.main([*argv, "--accept-weaker"], env=env, out=io.StringIO(), err=err) != 0


def test_method_readback_restores(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    from safo.modes import approve

    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "agents.yaml"
    original = b"version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: token # keep\n"
    base.write_bytes(original)
    real_write = approve._atomic_method_write
    real_replace = os.replace
    replacements: list[str] = []

    def record_replace(src: object, dst: object, *args: object, **kwargs: object) -> None:
        replacements.append(str(dst))
        real_replace(src, dst, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "replace", record_replace)
    calls = 0

    def corrupt(path: Path, content: bytes, mode: int, expected: bytes | None = None) -> None:
        nonlocal calls
        calls += 1
        real_write(path, content, mode, expected)
        if calls == 1:
            raise OSError("read-back failed")

    monkeypatch.setattr(approve, "_atomic_method_write", corrupt)
    code = cli.main(
        ["approve", "method", "key", "--agents", str(base), "--agents-local", str(tmp_path / "local")],
        env={"HOME": str(tmp_path)},
        out=io.StringIO(),
        err=io.StringIO(),
    )
    assert code != 0 and base.read_bytes() == original and calls == 2
    assert base.name not in replacements and str(base) not in replacements


def test_method_default_overlay_is_in_home_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    config = tmp_path / "config"
    config.mkdir()
    (tmp_path / ".config" / "safo").mkdir(parents=True)
    base = config / "agents.yaml"
    base.write_text("version: 1\nagents: {}\nshapes: {}\n")
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(["approve", "method", "key", "--agents", str(base)], env={"HOME": str(tmp_path)}, out=out, err=err)
    assert code == 0, err.getvalue()
    overlay = tmp_path / ".config" / "safo" / "agents.local.yaml"
    assert overlay.read_text() == "hooks:\n  approval_method: key\n"
    assert stat.S_IMODE(overlay.stat().st_mode) == 0o600


@pytest.mark.parametrize("answer,expected", [("wrong\n", 2), ("use the weaker token method\n", 0)])
def test_method_terminal_confirmation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, answer: str, expected: int
) -> None:
    import builtins

    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 1)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "agents.yaml"
    original = b"version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: key\n"
    base.write_bytes(original)
    real_open = builtins.open

    def terminal_open(path: object, *args: object, **kwargs: object) -> object:
        if path == "/dev/tty":

            class Terminal:
                def __enter__(self) -> "Terminal":
                    return self

                def __exit__(self, *args: object) -> None:
                    pass

                def write(self, text: str) -> int:
                    return len(text)

                def flush(self) -> None:
                    pass

                def readline(self) -> str:
                    return answer

            return Terminal()
        return real_open(path, *args, **kwargs)  # type: ignore[call-overload]

    monkeypatch.setattr(builtins, "open", terminal_open)
    out = io.StringIO()
    code = cli.main(
        ["approve", "method", "token", "--accept-weaker", "--file", str(base)],
        env={"HOME": str(tmp_path), "SAFO_AGENTS": str(base)},
        out=out,
        err=io.StringIO(),
    )
    assert code == expected
    if expected == 0:
        assert "note: no root policy floor is set;" in out.getvalue()
    assert base.read_bytes() == (original.replace(b"method: key", b"method: token") if expected == 0 else original)


def test_method_report_unknown_key_count(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: None)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "agents.yaml"
    base.write_text("version: 1\nagents: {}\nshapes: {}\n")
    out = io.StringIO()
    assert (
        cli.main(["approve", "method", "--agents", str(base)], env={"HOME": str(tmp_path)}, out=out, err=io.StringIO())
        == 0
    )
    assert "With ONE key a lost, reset or blocked key locks approvals." in out.getvalue()


def test_method_reports_and_rejects_invalid_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "agents.yaml"
    base.write_bytes(b"version: 1\nagents: {}\nshapes: {}\n")
    env = {"HOME": str(tmp_path), "SAFO_AGENTS": str(base)}
    out = io.StringIO()
    assert cli.main(["approve", "method"], env=env, out=out, err=io.StringIO()) == 0
    assert "effective method: token; source: default" in out.getvalue()
    original = b"version: [broken\n"
    base.write_bytes(original)
    assert cli.main(["approve", "method", "key"], env=env, out=io.StringIO(), err=io.StringIO()) != 0
    assert base.read_bytes() == original


def test_method_adds_to_empty_hooks_mapping(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "agents.yaml"
    base.write_text("version: 1\nagents: {}\nshapes: {}\n")
    overlay = tmp_path / ".config" / "safo" / "agents.local.yaml"
    overlay.parent.mkdir(parents=True)
    overlay.write_text("hooks: {} # preserve\n")
    err = io.StringIO()
    assert (
        cli.main(
            ["approve", "method", "key", "--agents", str(base)],
            env={"HOME": str(tmp_path)},
            out=io.StringIO(),
            err=err,
        )
        == 0
    ), err.getvalue()
    assert "# preserve" in overlay.read_text()


def test_method_refuses_environment_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "agents.yaml"
    original = b"version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: token\n"
    base.write_bytes(original)
    err = io.StringIO()
    assert (
        cli.main(
            ["approve", "method", "key"],
            env={"HOME": str(tmp_path), "SAFO_AGENTS": str(base)},
            out=io.StringIO(),
            err=err,
        )
        != 0
    )
    assert "SAFO_AGENTS or SAFO_AGENTS_LOCAL is set" in err.getvalue()
    assert base.read_bytes() == original


@pytest.mark.parametrize("names", [("SAFO_AGENTS",), ("SAFO_AGENTS_LOCAL",), ("SAFO_AGENTS", "SAFO_AGENTS_LOCAL")])
def test_method_override_refusal_and_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, names: tuple[str, ...]
) -> None:
    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    base = tmp_path / "agents.yaml"
    base.write_text("version: 1\nagents: {}\nshapes: {}\n")
    local = tmp_path / "agents.local.yaml"
    local.write_text("hooks: {}\n")
    env = {"HOME": str(tmp_path), **{name: str(base if name == "SAFO_AGENTS" else local) for name in names}}
    before = (base.read_bytes(), local.read_bytes())
    err = io.StringIO()
    assert cli.main(["approve", "method", "key"], env=env, out=io.StringIO(), err=err) != 0
    assert (
        "SAFO_AGENTS or SAFO_AGENTS_LOCAL is set; the guard reads its own configuration, "
        "so edit it explicitly: pass --file PATH or unset the variable" in err.getvalue()
    )
    assert (base.read_bytes(), local.read_bytes()) == before
    out = io.StringIO()
    assert (
        cli.main(
            ["approve", "method", "--agents", str(base), "--agents-local", str(local)],
            env=env,
            out=out,
            err=io.StringIO(),
        )
        == 0
    )
    assert "note: SAFO_AGENTS or SAFO_AGENTS_LOCAL is set" in out.getvalue()


def test_method_explicit_file_and_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "agents.yaml"
    base.write_text("version: 1\nagents: {}\nshapes: {}\n")
    local = tmp_path / "agents.local.yaml"
    local.write_text("hooks: {}\n")
    env = {"HOME": str(tmp_path), "SAFO_AGENTS": "/missing"}
    out, err = io.StringIO(), io.StringIO()
    assert cli.main(["approve", "method", "key", "--file", str(local)], env=env, out=out, err=err) == 0, err.getvalue()
    assert "approval_method: key" in local.read_text()
    assert "file: ~/" in out.getvalue() and "backup: ~/" in out.getvalue()
    assert str(tmp_path) not in out.getvalue()
    link = tmp_path / "link"
    link.symlink_to(base)
    for path in ("relative", str(link), str(tmp_path / "missing")):
        assert (
            cli.main(["approve", "method", "key", "--file", path], env=env, out=io.StringIO(), err=io.StringIO()) != 0
        )


def test_method_refuses_change_before_replace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from safo.modes import approve

    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "agents.yaml"
    base.write_text("version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: token\n")
    concurrent = b"concurrent change\n"
    real_write = approve._atomic_method_write

    def race(path: Path, content: bytes, mode: int, expected: bytes | None = None) -> None:
        path.write_bytes(concurrent)
        real_write(path, content, mode, expected)

    monkeypatch.setattr(approve, "_atomic_method_write", race)
    code = cli.main(
        ["approve", "method", "key", "--agents", str(base), "--agents-local", str(tmp_path / "local")],
        env={"HOME": str(tmp_path)},
        out=io.StringIO(),
        err=io.StringIO(),
    )
    assert code != 0
    assert base.read_bytes() == concurrent


def test_method_unchanged_file_is_written(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "agents.yaml"
    base.write_text("version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: token\n")
    code = cli.main(
        ["approve", "method", "key", "--file", str(base)],
        env={"HOME": str(tmp_path)},
        out=io.StringIO(),
        err=io.StringIO(),
    )
    assert code == 0
    assert "approval_method: key" in base.read_text()


def test_method_refuses_symlink_before_replace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from safo.modes import approve

    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "agents.yaml"
    base.write_text("version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: token\n")
    other = tmp_path / "other"
    other.write_text("untouched")
    real_write = approve._atomic_method_write

    def race(path: Path, content: bytes, mode: int, expected: bytes | None = None) -> None:
        path.unlink()
        path.symlink_to(other)
        real_write(path, content, mode, expected)

    monkeypatch.setattr(approve, "_atomic_method_write", race)
    err = io.StringIO()
    code = cli.main(
        ["approve", "method", "key", "--file", str(base)], env={"HOME": str(tmp_path)}, out=io.StringIO(), err=err
    )
    assert code != 0
    assert "configuration path changed while editing; nothing was written" in err.getvalue()
    assert base.is_symlink() and other.read_text() == "untouched"


def test_method_lock_timeout_and_stale_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import fcntl
    import os

    from safo.modes import approve

    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    monkeypatch.setattr(approve, "METHOD_LOCK_TIMEOUT", 0.05, raising=False)
    base = tmp_path / "agents.yaml"
    base.write_text("version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: token\n")
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    fcntl.flock(fd, fcntl.LOCK_EX)
    err = io.StringIO()
    argv = ["approve", "method", "key", "--file", str(base)]
    try:
        assert cli.main(argv, env={"HOME": str(tmp_path)}, out=io.StringIO(), err=err) != 0
        assert "another edit is in progress" in err.getvalue()
    finally:
        os.close(fd)
    assert cli.main(argv, env={"HOME": str(tmp_path)}, out=io.StringIO(), err=io.StringIO()) == 0
    assert ".method.lock" not in {item.name for item in tmp_path.iterdir()}


def test_method_restore_preserves_concurrent_change(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from safo.modes import approve

    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "agents.yaml"
    original = b"version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: token\n"
    base.write_bytes(original)
    real_write = approve._atomic_method_write
    concurrent = b"another edit\n"

    calls = 0

    def race(path: Path, content: bytes, mode: int, expected: bytes | None = None) -> None:
        nonlocal calls
        calls += 1
        real_write(path, content, mode, expected)
        path.write_bytes(concurrent)

    monkeypatch.setattr(approve, "_atomic_method_write", race)
    out, err = io.StringIO(), io.StringIO()
    assert (
        cli.main(["approve", "method", "key", "--file", str(base)], env={"HOME": str(tmp_path)}, out=out, err=err) != 0
    )
    assert base.read_bytes() == concurrent and calls == 1
    assert "backup: ~/safo-config-backup/" in out.getvalue() + err.getvalue()


def test_method_writers_serialize(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import multiprocessing
    import time

    from safo.modes import approve

    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "agents.yaml"
    base.write_text("version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: token\n")
    mp = multiprocessing.get_context("fork")
    entered = mp.Event()
    release = mp.Event()
    results = mp.Queue()
    real_write = approve._atomic_method_write

    def slow(path: Path, content: bytes, mode: int, expected: bytes | None = None) -> None:
        if content.endswith(b"approval_method: key\n"):
            entered.set()
            assert release.wait(3)
        real_write(path, content, mode, expected)

    monkeypatch.setattr(approve, "_atomic_method_write", slow)

    def run(value: str) -> None:
        results.put(
            cli.main(
                ["approve", "method", value, "--file", str(base)],
                env={"HOME": str(tmp_path)},
                out=io.StringIO(),
                err=io.StringIO(),
            )
        )

    first = mp.Process(target=run, args=("key",))
    second = mp.Process(target=run, args=("token",))
    first.start()
    assert entered.wait(3)
    second.start()
    time.sleep(0.15)
    assert second.is_alive()
    release.set()
    first.join(4)
    second.join(4)
    assert first.exitcode == second.exitcode == 0
    assert sorted([results.get(timeout=1), results.get(timeout=1)]) == [0, 0]
    results.close()
    results.join_thread()
    first.close()
    second.close()
    assert base.read_text().count("approval_method: token") == 1
    assert ".method.lock" not in {item.name for item in tmp_path.iterdir()}


def test_method_refuses_swapped_parent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from safo.modes import approve

    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    directory = tmp_path / "config"
    directory.mkdir()
    base = directory / "agents.yaml"
    original = b"version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: token\n"
    base.write_bytes(original)
    real_write = approve._atomic_method_write

    def swap(path: Path, content: bytes, mode: int, expected: bytes | None = None) -> None:
        directory.rename(tmp_path / "old-config")
        directory.mkdir()
        base.write_bytes(original)
        real_write(path, content, mode, expected)

    monkeypatch.setattr(approve, "_atomic_method_write", swap)
    err = io.StringIO()
    assert (
        cli.main(
            ["approve", "method", "key", "--file", str(base)], env={"HOME": str(tmp_path)}, out=io.StringIO(), err=err
        )
        != 0
    )
    assert "configuration path changed while editing; nothing was written" in err.getvalue()
    assert base.read_bytes() == original


def test_method_process_swaps_locked_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import multiprocessing

    from safo.modes import approve

    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    directory = tmp_path / "config"
    directory.mkdir()
    base = directory / "agents.yaml"
    original = b"version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: token\n"
    base.write_bytes(original)
    mp = multiprocessing.get_context("fork")
    entered = mp.Event()
    swapped = mp.Event()

    def swap() -> None:
        assert entered.wait(3)
        directory.rename(tmp_path / "old-config")
        directory.mkdir()
        base.write_bytes(original)
        swapped.set()

    def before_exchange() -> None:
        entered.set()
        assert swapped.wait(3)

    monkeypatch.setattr(approve, "_before_method_exchange", before_exchange)
    process = mp.Process(target=swap)
    process.start()
    err = io.StringIO()
    result = cli.main(
        ["approve", "method", "key", "--file", str(base)], env={"HOME": str(tmp_path)}, out=io.StringIO(), err=err
    )
    process.join(4)
    assert process.exitcode == 0
    process.close()
    assert result != 0
    assert "configuration path changed while editing; nothing was written" in err.getvalue()
    assert base.read_bytes() == original
    assert ".method.lock" not in {item.name for item in directory.iterdir()}
    assert ".method.lock" not in {item.name for item in (tmp_path / "old-config").iterdir()}


@pytest.mark.parametrize("defect", ["mode", "owner", "link"])
def test_method_refuses_unsafe_backup_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, defect: str) -> None:
    import os

    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "agents.yaml"
    original = b"version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: token\n"
    base.write_bytes(original)
    backup = tmp_path / "safo-config-backup"
    if defect == "link":
        backup.symlink_to(tmp_path, target_is_directory=True)
    else:
        backup.mkdir(mode=0o700)
        if defect == "mode":
            backup.chmod(0o755)
        else:
            monkeypatch.setattr(os, "getuid", lambda: backup.lstat().st_uid + 1)
    err = io.StringIO()
    assert (
        cli.main(
            ["approve", "method", "key", "--file", str(base)], env={"HOME": str(tmp_path)}, out=io.StringIO(), err=err
        )
        != 0
    )
    assert "unsafe backup directory" in err.getvalue()
    assert base.read_bytes() == original


def test_method_refuses_backup_collision(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import datetime as dt

    from safo.modes import approve

    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "agents.yaml"
    original = b"version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: token\n"
    base.write_bytes(original)
    backup = tmp_path / "safo-config-backup"
    backup.mkdir(mode=0o700)
    real_datetime = dt.datetime

    class Clock:
        UTC = dt.UTC

        class datetime:
            @staticmethod
            def now(tz: object) -> object:
                return real_datetime(2020, 1, 1, tzinfo=dt.UTC)

    monkeypatch.setattr(approve, "dt", Clock)
    collision = backup / "agents.yaml.20200101T000000000000Z"
    collision.write_bytes(b"untouched")
    assert (
        cli.main(
            ["approve", "method", "key", "--file", str(base)],
            env={"HOME": str(tmp_path)},
            out=io.StringIO(),
            err=io.StringIO(),
        )
        != 0
    )
    assert base.read_bytes() == original and collision.read_bytes() == b"untouched"


def test_method_refuses_corrupt_backup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "agents.yaml"
    original = b"version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: token\n"
    base.write_bytes(original)
    read_bytes = Path.read_bytes

    def corrupt(path: Path) -> bytes:
        if path.parent.name == "safo-config-backup":
            return b"corrupt"
        return read_bytes(path)

    monkeypatch.setattr(Path, "read_bytes", corrupt)
    err = io.StringIO()
    assert (
        cli.main(
            ["approve", "method", "key", "--file", str(base)], env={"HOME": str(tmp_path)}, out=io.StringIO(), err=err
        )
        != 0
    )
    assert "backup verification failed" in err.getvalue()
    assert base.read_bytes() == original


def test_method_final_window_preserves_concurrent_edit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from safo.modes import approve

    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "agents.yaml"
    base.write_text("version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: token\n")
    concurrent = b"concurrent edit\n"
    monkeypatch.setattr(approve, "_before_method_exchange", lambda: base.write_bytes(concurrent), raising=False)
    err = io.StringIO()
    code = cli.main(
        ["approve", "method", "key", "--file", str(base)], env={"HOME": str(tmp_path)}, out=io.StringIO(), err=err
    )
    assert code != 0
    assert "configuration changed while editing; nothing was written" in err.getvalue()
    assert base.read_bytes() == concurrent
    assert not list(tmp_path.glob(".safo-method-*"))


@pytest.mark.parametrize("allow", [False, True])
@pytest.mark.parametrize("error", [38, 22, 95])
def test_method_exchange_unavailable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, allow: bool, error: int) -> None:
    from safo.modes import approve

    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "agents.yaml"
    original = "version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: token\n"
    base.write_text(original)

    def unavailable(dirfd: int, source: str, target: str) -> None:
        raise OSError(error, "unavailable")

    monkeypatch.setattr(approve, "_method_exchange", unavailable)
    out, err = io.StringIO(), io.StringIO()
    argv = ["approve", "method", "key", "--file", str(base)]
    if allow:
        argv.append("--allow-unlocked-replace")
    code = cli.main(argv, env={"HOME": str(tmp_path)}, out=out, err=err)
    if allow:
        assert code == 0
        assert "a concurrent edit in the last instant could be lost" in out.getvalue()
        assert "approval_method: key" in base.read_text()
    else:
        assert code != 0
        assert (
            "atomic exchange is not available here; edit the file by hand: see docs/key-approval.md" in err.getvalue()
        )
        assert base.read_text() == original
    assert not list(tmp_path.glob(".safo-method-*"))


@pytest.mark.parametrize("fallback", [False, True])
@pytest.mark.parametrize("concurrent", [False, True])
def test_method_absent_final_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fallback: bool, concurrent: bool
) -> None:
    import errno

    from safo.modes import approve

    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "agents.yaml"
    base.write_text("version: 1\nagents: {}\nshapes: {}\n")
    overlay = tmp_path / "agents.local.yaml"
    if concurrent:
        monkeypatch.setattr(approve, "_before_method_exchange", lambda: overlay.write_text("concurrent\n"))
    if fallback:

        def unavailable(dirfd: int, source: str, target: str) -> None:
            raise OSError(errno.ENOSYS, "unavailable")

        monkeypatch.setattr(approve, "_method_noreplace", unavailable, raising=False)
    err = io.StringIO()
    code = cli.main(
        ["approve", "method", "key", "--agents", str(base), "--agents-local", str(overlay)],
        env={"HOME": str(tmp_path)},
        out=io.StringIO(),
        err=err,
    )
    if concurrent:
        assert code != 0
        assert "configuration changed while editing; nothing was written" in err.getvalue()
        assert overlay.read_text() == "concurrent\n"
    else:
        assert code == 0
        assert "approval_method: key" in overlay.read_text()
        assert stat.S_IMODE(overlay.stat().st_mode) == 0o600
    assert not list(tmp_path.glob(".safo-method-*"))


@pytest.mark.parametrize("unsupported", [False, True])
def test_method_syncs_directories(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, unsupported: bool) -> None:
    import errno
    import os

    from safo.modes import approve

    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    base = config_dir / "agents.yaml"
    base.write_text("version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: token\n")
    events: list[tuple[str, int, int]] = []
    real_exchange = approve._method_exchange

    def sync(fd: int) -> None:
        info = os.fstat(fd)
        events.append(("sync", info.st_dev, info.st_ino))
        if unsupported and stat.S_ISDIR(info.st_mode):
            raise OSError(errno.EINVAL, "unsupported")

    def exchange(dirfd: int, source: str, target: str) -> None:
        info = os.fstat(dirfd)
        events.append(("exchange", info.st_dev, info.st_ino))
        real_exchange(dirfd, source, target)

    monkeypatch.setattr(os, "fsync", sync)
    monkeypatch.setattr(approve, "_method_exchange", exchange)
    err = io.StringIO()
    assert (
        cli.main(
            ["approve", "method", "key", "--file", str(base)], env={"HOME": str(tmp_path)}, out=io.StringIO(), err=err
        )
        == 0
    ), err.getvalue()
    config = config_dir.stat()
    backup = (tmp_path / "safo-config-backup").stat()
    config_sync = ("sync", config.st_dev, config.st_ino)
    backup_sync = ("sync", backup.st_dev, backup.st_ino)
    exchange_event = ("exchange", config.st_dev, config.st_ino)
    assert backup_sync in events
    assert config_sync in events[events.index(backup_sync) + 1 :]
    assert config_sync in events[events.index(exchange_event) + 1 :]
    assert events.count(config_sync) >= 3


@pytest.mark.parametrize("allow", [False, True])
def test_method_concurrent_unlocked_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, allow: bool) -> None:
    import errno

    from safo.modes import approve

    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "agents.yaml"
    base.write_text("version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: token\n")
    concurrent = b"third party edit\n"

    def unavailable(dirfd: int, source: str, target: str) -> None:
        base.write_bytes(concurrent)
        raise OSError(errno.ENOSYS, "unavailable")

    monkeypatch.setattr(approve, "_method_exchange", unavailable)
    out, err = io.StringIO(), io.StringIO()
    args = ["approve", "method", "key", "--file", str(base)]
    if allow:
        args.append("--allow-unlocked-replace")
    code = cli.main(args, env={"HOME": str(tmp_path)}, out=out, err=err)
    if allow:
        assert code == 0
        assert "a concurrent edit in the last instant could be lost" in out.getvalue()
        assert base.read_bytes() != concurrent
    else:
        assert code != 0
        assert base.read_bytes() == concurrent


def test_method_failed_rollback_keeps_displaced_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from safo.modes import approve

    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "agents.yaml"
    base.write_text("version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: token\n")
    first, second = b"first third-party edit\n", b"second third-party edit\n"
    monkeypatch.setattr(approve, "_before_method_exchange", lambda: base.write_bytes(first))
    exchange = approve._method_exchange
    calls = 0

    def race(dirfd: int, source: str, target: str) -> None:
        nonlocal calls
        calls += 1
        if calls == 2:
            base.write_bytes(second)
            raise OSError("rollback failed")
        exchange(dirfd, source, target)

    monkeypatch.setattr(approve, "_method_exchange", race)
    err = io.StringIO()
    code = cli.main(
        ["approve", "method", "key", "--file", str(base)], env={"HOME": str(tmp_path)}, out=io.StringIO(), err=err
    )
    assert code != 0
    assert "rollback failed" in err.getvalue()
    assert base.read_bytes() == second
    (temp,) = tmp_path.glob(".safo-method-*")
    assert temp.read_bytes() == first


@pytest.mark.parametrize("persistent", [False, True])
def test_method_reconciliation_keeps_foreign_edits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, persistent: bool
) -> None:
    from safo.modes import approve

    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "agents.yaml"
    base.write_text("version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: token\n")
    first, second = b"first foreign edit\n", b"second foreign edit\n"
    monkeypatch.setattr(approve, "_before_method_exchange", lambda: base.write_bytes(first))
    exchange = approve._method_exchange
    calls = 0

    def race(dirfd: int, source: str, target: str) -> None:
        nonlocal calls
        calls += 1
        if calls == 2 or (persistent and calls > 2):
            base.write_bytes(second)
        exchange(dirfd, source, target)

    monkeypatch.setattr(approve, "_method_exchange", race)
    err = io.StringIO()
    code = cli.main(
        ["approve", "method", "key", "--file", str(base)], env={"HOME": str(tmp_path)}, out=io.StringIO(), err=err
    )
    assert code != 0
    temps = list(tmp_path.glob(".safo-method-*"))
    if persistent:
        assert "concurrent edits could not be reconciled; the other copy was kept at " in err.getvalue()
        assert len(temps) == 1 and temps[0].read_bytes() == second
        assert str(temps[0]) in err.getvalue()
    else:
        assert base.read_bytes() == second or any(temp.read_bytes() == second for temp in temps)


def test_method_cleanup_retains_unknown_digest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from safo.modes import approve

    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "agents.yaml"
    base.write_text("version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: token\n")
    exchange = approve._method_exchange
    sync = approve._sync_method_directory

    def replace_before_cleanup(fd: int) -> None:
        next(tmp_path.glob(".safo-method-*")).write_bytes(b"unrelated contents\n")
        monkeypatch.setattr(approve, "_sync_method_directory", sync)
        sync(fd)

    def exchange_then_replace(dirfd: int, source: str, target: str) -> None:
        exchange(dirfd, source, target)
        monkeypatch.setattr(approve, "_sync_method_directory", replace_before_cleanup)

    monkeypatch.setattr(approve, "_method_exchange", exchange_then_replace)
    err = io.StringIO()
    code = cli.main(
        ["approve", "method", "key", "--file", str(base)], env={"HOME": str(tmp_path)}, out=io.StringIO(), err=err
    )
    (temp,) = tmp_path.glob(".safo-method-*")
    assert code != 0
    assert temp.read_bytes() == b"unrelated contents\n"
    assert "the other copy was kept at " in err.getvalue()
    assert str(temp) in err.getvalue()


@pytest.mark.parametrize("replacement", ["symlink", "hardlink", "regular", "normal"])
def test_method_temp_identity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, replacement: str) -> None:
    import os

    from safo.modes import approve

    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "config"
    original = b"version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: token\n"
    base.write_bytes(original)
    inode = 0

    def swap() -> None:
        nonlocal inode
        temp = next(tmp_path.glob(".safo-method-*"))
        inode = temp.stat().st_ino
        if replacement == "normal":
            return
        other = tmp_path / "other"
        if replacement == "hardlink":
            os.link(temp, other)
        else:
            other.write_bytes(temp.read_bytes())
            temp.unlink()
            if replacement == "symlink":
                temp.symlink_to(other)
            else:
                temp.write_bytes(other.read_bytes())

    monkeypatch.setattr(approve, "_before_method_exchange", swap)
    err = io.StringIO()
    code = cli.main(
        ["approve", "method", "key", "--file", str(base)], env={"HOME": str(tmp_path)}, out=io.StringIO(), err=err
    )
    if replacement == "normal":
        assert code == 0, err.getvalue()
        assert base.lstat().st_ino == inode
    else:
        assert code != 0
        assert "temporary file changed while editing; nothing was written" in err.getvalue()
        assert base.read_bytes() == original and not base.is_symlink()


@pytest.mark.parametrize("new", [False, True])
@pytest.mark.parametrize("concurrent", [False, True])
def test_method_directory_sync_failure_keeps_live(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, new: bool, concurrent: bool
) -> None:
    import errno
    import os

    from safo.modes import approve

    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    base = tmp_path / "base"
    target = tmp_path / "overlay" if new else base
    base.write_text("version: 1\nagents: {}\nshapes: {}\n" + ("" if new else "hooks:\n  approval_method: token\n"))
    real_sync = approve._sync_method_directory
    real_replace, real_unlink = os.replace, os.unlink
    swapped = False
    touched: list[str] = []
    real_exchange, real_noreplace = approve._method_exchange, approve._method_noreplace

    def exchange(fd: int, source: str, dest: str) -> None:
        nonlocal swapped
        real_exchange(fd, source, dest)
        swapped = True

    def noreplace(fd: int, source: str, dest: str) -> None:
        nonlocal swapped
        real_noreplace(fd, source, dest)
        swapped = True

    def sync(fd: int) -> None:
        nonlocal swapped
        if swapped:
            swapped = False
            if concurrent:
                other = tmp_path / "other"
                other.write_text("third writer\n")
                real_replace(other, target)
            raise OSError(errno.EIO, "failure")
        real_sync(fd)

    def replace(src: object, dst: object, *args: object, **kwargs: object) -> None:
        if str(dst) == target.name or str(dst) == str(target):
            touched.append("replace")
        real_replace(src, dst, *args, **kwargs)  # type: ignore[arg-type]

    def unlink(path: object, *args: object, **kwargs: object) -> None:
        if str(path) == target.name or str(path) == str(target):
            touched.append("unlink")
        real_unlink(path, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(approve, "_method_exchange", exchange)
    monkeypatch.setattr(approve, "_method_noreplace", noreplace)
    monkeypatch.setattr(approve, "_sync_method_directory", sync)
    monkeypatch.setattr(os, "replace", replace)
    monkeypatch.setattr(os, "unlink", unlink)
    err = io.StringIO()
    code = cli.main(
        ["approve", "method", "key", "--agents", str(base), "--agents-local", str(tmp_path / "overlay")],
        env={"HOME": str(tmp_path)},
        out=io.StringIO(),
        err=err,
    )
    assert code != 0
    assert "written, but syncing the directory failed (EIO); the file is in place, check it" in err.getvalue()
    assert target.read_text() == (
        "third writer\n"
        if concurrent
        else (
            "hooks:\n  approval_method: key\n"
            if new
            else "version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: key\n"
        )
    )
    assert not touched
    assert list((tmp_path / "safo-config-backup").iterdir())


def test_method_unguarded_replace_refused(tmp_path: Path) -> None:
    from safo.errors import ConfigError
    from safo.modes import approve

    target = tmp_path / "config"
    target.write_bytes(b"original")
    with pytest.raises(ConfigError, match="internal error: unguarded replace refused"):
        approve._atomic_method_write(target, b"replacement", 0o600)
    assert target.read_bytes() == b"original"


@pytest.mark.parametrize("scenario", ["normal", "readback", "sync", "concurrent"])
def test_method_never_replaces_live_without_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scenario: str
) -> None:
    import os

    from safo.modes import approve

    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", lambda path, limit: path.read_bytes())
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    target = tmp_path / "config"
    original = b"version: 1\nagents: {}\nshapes: {}\nhooks:\n  approval_method: token\n"
    target.write_bytes(original)
    replace = os.replace
    destinations: list[str] = []

    def record(src: object, dst: object, *args: object, **kwargs: object) -> None:
        destinations.append(str(dst))
        replace(src, dst, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "replace", record)
    if scenario == "readback":
        write = approve._atomic_method_write
        calls = 0

        def fail_readback(path: Path, content: bytes, mode: int, expected: bytes | None = None) -> None:
            nonlocal calls
            calls += 1
            write(path, content, mode, expected)
            if calls == 1:
                raise OSError("read-back failed")

        monkeypatch.setattr(approve, "_atomic_method_write", fail_readback)
    elif scenario == "sync":
        sync = approve._sync_method_directory
        calls = 0

        def fail_sync(fd: int) -> None:
            nonlocal calls
            calls += 1
            if calls == 3:
                raise OSError("sync failed")
            sync(fd)

        monkeypatch.setattr(approve, "_sync_method_directory", fail_sync)
    elif scenario == "concurrent":
        monkeypatch.setattr(approve, "_before_method_exchange", lambda: target.write_bytes(b"concurrent"))
    err = io.StringIO()
    code = cli.main(
        ["approve", "method", "key", "--file", str(target)],
        env={"HOME": str(tmp_path)},
        out=io.StringIO(),
        err=err,
    )
    assert (code == 0) == (scenario == "normal"), err.getvalue()
    assert all(Path(destination).name.startswith(".safo-method-") for destination in destinations)
    if scenario == "readback":
        assert target.read_bytes() == original
    if scenario == "concurrent":
        assert target.read_bytes() == b"concurrent"


def test_method_warning_default_is_silent(capsys: pytest.CaptureFixture[str]) -> None:
    from safo.modes import approve

    approve._METHOD_WARNING.get()("warning")
    assert capsys.readouterr().out == ""
