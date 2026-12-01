# SPDX-License-Identifier: Apache-2.0
"""A trusted agents file is opened once, without a link, and parsed from that descriptor (#762)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

import safo.guardlog
import safo.trust
from agentsdata import agents_dict
from safo import agentsfile
from safo.agentsfile import load_agents_merged
from safo.errors import ConfigError


def write(path: Path, repos: Any) -> Path:
    data = agents_dict()
    data["repos"] = repos
    path.write_text(yaml.safe_dump(data))
    path.chmod(0o600)
    docs = path.parent / "docs"
    docs.mkdir(exist_ok=True)
    (docs / "lessons.md").write_bytes((Path(__file__).parent.parent / "docs" / "lessons.md").read_bytes())
    return path


def private(tmp_path: Path) -> Path:
    d = tmp_path / "cfg"
    d.mkdir(mode=0o700)
    return d


def test_a_symlink_swapped_for_a_regular_file_between_two_reads_is_never_accepted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = private(tmp_path)
    evil = write(cfg / "evil.yaml", {"o/r": {"stage": "development"}})
    link = cfg / "agents.yaml"
    link.symlink_to(evil)
    real_bounded = safo.guardlog.bounded_read
    calls: list[str] = []

    def swap_after_read(path: Path, *a: Any, **k: Any) -> bytes:
        data = real_bounded(path, *a, **k)  # the old code read through the link first ...
        calls.append("bounded_read")
        link.unlink()  # ... then the attacker put a regular file with the same bytes in its place
        link.write_bytes(data)
        link.chmod(0o600)
        return data

    monkeypatch.setattr(safo.guardlog, "bounded_read", swap_after_read)
    with pytest.raises(ConfigError):
        load_agents_merged(link, cfg / "none.yaml", trusted=True)
    assert calls == []  # the trusted path has no separate path-based first read


def test_the_trusted_read_never_uses_the_path_based_first_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = private(tmp_path)
    path = write(cfg / "agents.yaml", {"o/r": {"stage": "development"}})
    overlay = cfg / "agents.local.yaml"
    overlay.write_text(yaml.safe_dump({"repos": {"o/s": {"stage": "development"}}}))
    overlay.chmod(0o600)
    first_reads: list[Path] = []
    real = safo.guardlog.bounded_read

    def watched_read(p: Path, *a: Any, **k: Any) -> bytes:
        first_reads.append(p)
        return real(p, *a, **k)

    monkeypatch.setattr(safo.guardlog, "bounded_read", watched_read)
    opened: list[Path] = []
    real_open = safo.trust._open_checked

    def watched_open(p: Path, *a: Any, **k: Any) -> Any:
        opened.append(p)
        return real_open(p, *a, **k)

    monkeypatch.setattr(safo.trust, "_open_checked", watched_open)
    agents = load_agents_merged(path, overlay, trusted=True)
    assert {s.repo for s in agents.repos} == {"o/r", "o/s"}
    assert first_reads == []  # no second, path-based look at the file
    assert opened == [path, overlay]  # one checked open per file, and the bytes come from that descriptor


def test_the_overlay_is_opened_once_and_a_dangling_overlay_link_is_refused(tmp_path: Path) -> None:
    cfg = private(tmp_path)
    base = write(cfg / "agents.yaml", {})
    overlay = cfg / "agents.local.yaml"
    overlay.symlink_to(cfg / "nowhere.yaml")  # exists() is False for a dangling link: it must still not be ignored
    with pytest.raises(ConfigError):
        load_agents_merged(base, overlay, trusted=True)


def test_a_symlinked_overlay_is_refused(tmp_path: Path) -> None:
    cfg = private(tmp_path)
    base = write(cfg / "agents.yaml", {})
    real = cfg / "real-overlay.yaml"
    real.write_text(yaml.safe_dump({"repos": {"o/r": {"stage": "development"}}}))
    real.chmod(0o600)
    overlay = cfg / "agents.local.yaml"
    overlay.symlink_to(real)
    with pytest.raises(ConfigError):
        load_agents_merged(base, overlay, trusted=True)


def test_an_oversized_trusted_file_is_refused_from_the_descriptor(tmp_path: Path) -> None:
    cfg = private(tmp_path)
    path = cfg / "agents.yaml"
    path.write_text("# " + "x" * 1_100_000 + "\n")
    path.chmod(0o600)
    with pytest.raises(ConfigError):
        load_agents_merged(path, None, trusted=True)


def test_the_untrusted_checkout_path_is_unchanged() -> None:
    root = Path(__file__).parent.parent / "agents.yaml"
    assert agentsfile.load_agents_merged(root, None, trusted=False).agents


@pytest.mark.parametrize("overlay", [False, True])
def test_trusted_read_error_names_the_file_kind(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, overlay: bool) -> None:
    base = tmp_path / "base.yaml"
    local = tmp_path / "local.yaml"
    local.touch()

    def read(path: Path, limit: int) -> bytes:
        if overlay and path == base:
            return yaml.safe_dump(agents_dict()).encode()
        raise ConfigError("original diagnostic")

    monkeypatch.setattr(agentsfile, "read_trusted_regular_file", read)
    prefix = "agents local file" if overlay else "agents file"
    with pytest.raises(ConfigError, match=f"^{prefix}: original diagnostic$"):
        load_agents_merged(base, local if overlay else None)
