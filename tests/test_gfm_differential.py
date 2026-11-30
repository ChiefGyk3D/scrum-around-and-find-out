# SPDX-License-Identifier: Apache-2.0
"""Offline replay of GitHub's rendering of the link corpus (scripts/gfm_differential.py) against the draft rules.

The fixture holds what GitHub's Markdown endpoint returned for each synthetic case; no test here uses the network.
Refresh it by hand (docs/local-draft.md).
"""

from __future__ import annotations

import importlib.util
import json
import os
from collections.abc import Callable
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).parent.parent


def load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("gfm_differential", ROOT / "scripts" / "gfm_differential.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gd = load_script()
FIXTURE = gd.load_fixture()
CASES = FIXTURE["cases"]


def test_fixture_and_generator_have_the_same_case_ids_and_text() -> None:
    corpus = gd.build_corpus()
    assert set(corpus) == set(CASES)
    assert {i: c["text"] for i, c in CASES.items()} == corpus
    assert FIXTURE["corpus_version"] == gd.CORPUS_VERSION
    assert FIXTURE["corpus_sha256"] == gd.corpus_digest(corpus)


def test_fixture_records_the_renderer() -> None:
    assert FIXTURE["date"]
    assert FIXTURE["renderer"].get("x-commonmarker-version")
    assert FIXTURE["requests"] >= 1


def test_corpus_uses_only_reserved_hosts() -> None:
    assert all(host.endswith((".example.invalid", ".example.test", ".example.com")) for host in gd.HOSTS)


def test_fixture_is_not_trivial() -> None:
    """Loose collection, strict assertion: GitHub linked something in a real share of the cases."""
    outside = [i for i, c in CASES.items() if gd.outside_links(c["links"])]
    assert len(CASES) > 1000
    assert len(outside) > 200


def test_no_fail_open_against_github_rendering() -> None:
    bad = [i for i, c in CASES.items() if gd.classify(c["text"], c["links"]) == "fail-open"]
    assert bad == []


def test_guard_bites_on_a_synthetic_fail_open() -> None:
    """Negative case: a rendered outside link for text the rules pass must classify as fail-open."""
    link = [{"tag": "a", "attr": "href", "url": "https://x.example.invalid/p"}]
    assert gd.classify("plain words", link) == "fail-open"
    assert gd.classify("see https://x.example.invalid/p", link) == "ok-blocked"
    assert gd.classify("see https://x.example.invalid/p", []) == "over-block"


@pytest.mark.parametrize(
    ("url", "outside"),
    [
        ("https://github.com/o/r", False),
        ("https://evil.example.invalid/x", True),
        ("//evil.example.invalid/x", True),
        ("javascript:alert(1)", True),
        ("mailto:a@example.test", True),
        ("#fn-1", False),
        ("relative/path", False),
    ],
)
def test_is_outside(url: str, outside: bool) -> None:
    assert gd.is_outside(url) is outside


# F-04 and F-05 of the round 1 review: the replay path and the write path of the script itself.
def _good() -> dict[str, object]:
    copy: dict[str, object] = json.loads(json.dumps(FIXTURE))
    return copy


def _dump(tmp_path: Path, data: object, name: str = "f.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_replay_of_the_checked_in_fixture_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    assert gd.main(["--replay"]) == 0
    assert "cases:" in capsys.readouterr().out


@pytest.mark.parametrize("data", [{}, {"cases": {}}, [], "text", None])
def test_replay_rejects_an_empty_or_malformed_fixture(tmp_path: Path, data: object) -> None:
    assert gd.main(["--replay", "--fixture", str(_dump(tmp_path, data))]) != 0


def test_replay_rejects_unreadable_or_non_json_fixture(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert gd.main(["--replay", "--fixture", str(bad)]) != 0
    assert gd.main(["--replay", "--fixture", str(tmp_path / "missing.json")]) != 0


def _mut_version(d: dict[str, object]) -> None:
    d["corpus_version"] = 999


def _mut_digest(d: dict[str, object]) -> None:
    d["corpus_sha256"] = "0" * 64


def _mut_drop_case(d: dict[str, object]) -> None:
    cases = d["cases"]
    assert isinstance(cases, dict)
    del cases[next(iter(cases))]


def _mut_extra_case(d: dict[str, object]) -> None:
    cases = d["cases"]
    assert isinstance(cases, dict)
    cases["extra__case"] = {"text": "x", "links": []}


def _mut_text(d: dict[str, object]) -> None:
    cases = d["cases"]
    assert isinstance(cases, dict)
    cases[next(iter(cases))]["text"] = "changed"


def _mut_renderer(d: dict[str, object]) -> None:
    d["renderer"] = {}


def _mut_requests(d: dict[str, object]) -> None:
    d["requests"] = 0


def _mut_date(d: dict[str, object]) -> None:
    d["date"] = ""


def _mut_links_shape(d: dict[str, object]) -> None:
    cases = d["cases"]
    assert isinstance(cases, dict)
    cases[next(iter(cases))]["links"] = "none"


def _mut_no_outside(d: dict[str, object]) -> None:
    cases = d["cases"]
    assert isinstance(cases, dict)
    for case in cases.values():
        case["links"] = []


@pytest.mark.parametrize(
    "mutate",
    [
        _mut_version,
        _mut_digest,
        _mut_drop_case,
        _mut_extra_case,
        _mut_text,
        _mut_renderer,
        _mut_requests,
        _mut_date,
        _mut_links_shape,
        _mut_no_outside,
    ],
)
def test_load_fixture_validates_every_property(tmp_path: Path, mutate: Callable[[dict[str, object]], None]) -> None:
    data = _good()
    gd.validate_fixture(data)  # the unmodified copy is valid, so the failure below is the mutation
    mutate(data)
    path = _dump(tmp_path, data)
    with pytest.raises(gd.FixtureError):
        gd.load_fixture(path)
    assert gd.main(["--replay", "--fixture", str(path)]) != 0


def test_write_refuses_a_custom_path_before_any_network_call(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def no_live(corpus: dict[str, str]) -> object:
        raise AssertionError("live run started")

    monkeypatch.setattr(gd, "run_live", no_live)
    target = tmp_path / "out.json"
    assert gd.main(["--write", "--fixture", str(target)]) != 0
    assert not target.exists()


def test_write_fixture_refuses_symlink_and_non_regular_targets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    victim = tmp_path / "victim.txt"
    victim.write_text("keep", encoding="utf-8")
    link = tmp_path / "fixture.json"
    link.symlink_to(victim)
    monkeypatch.setattr(gd, "FIXTURE", link)
    with pytest.raises(gd.FixtureError):
        gd.write_fixture(_good(), link)
    assert victim.read_text(encoding="utf-8") == "keep"
    directory = tmp_path / "dir.json"
    directory.mkdir()
    monkeypatch.setattr(gd, "FIXTURE", directory)
    with pytest.raises(gd.FixtureError):
        gd.write_fixture(_good(), directory)


def test_write_fixture_replaces_atomically_in_the_same_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "fixture.json"
    target.write_text("old", encoding="utf-8")
    monkeypatch.setattr(gd, "FIXTURE", target)
    seen: list[tuple[str, str]] = []
    real = os.replace

    def spy(src: str, dst: str) -> None:
        seen.append((str(src), str(dst)))
        real(src, dst)

    monkeypatch.setattr(gd.os, "replace", spy)
    gd.write_fixture(_good(), target)
    assert json.loads(target.read_text(encoding="utf-8"))["corpus_version"] == gd.CORPUS_VERSION
    assert len(seen) == 1 and Path(seen[0][0]).parent == tmp_path and seen[0][1] == str(target)
    assert [p.name for p in tmp_path.iterdir()] == ["fixture.json"]  # no temp file left behind


def test_write_fixture_will_not_write_an_invalid_fixture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "fixture.json"
    monkeypatch.setattr(gd, "FIXTURE", target)
    with pytest.raises(gd.FixtureError):
        gd.write_fixture({"cases": {}}, target)
    assert not target.exists()


# F-08 of the round 2 review: replay opens the fixture without blocking, without following links, and bounded.
def _no_hang(seconds: int = 10) -> None:
    import signal

    def boom(*_: object) -> None:
        raise AssertionError("replay blocked")

    signal.signal(signal.SIGALRM, boom)
    signal.alarm(seconds)


def test_replay_refuses_a_fifo_without_blocking(tmp_path: Path) -> None:
    fifo = tmp_path / "f.json"
    os.mkfifo(fifo)
    _no_hang()
    try:
        assert gd.main(["--replay", "--fixture", str(fifo)]) != 0
    finally:
        import signal

        signal.alarm(0)


def test_replay_refuses_a_symlinked_fixture(tmp_path: Path) -> None:
    link = tmp_path / "link.json"
    link.symlink_to(gd.FIXTURE)
    with pytest.raises(gd.FixtureError):
        gd.load_fixture(link)
    assert gd.main(["--replay", "--fixture", str(link)]) != 0


def test_replay_refuses_an_oversized_fixture_before_reading(tmp_path: Path) -> None:
    big = tmp_path / "big.json"
    with big.open("wb") as handle:
        handle.truncate(gd.MAX_FIXTURE_BYTES + 1)  # sparse: nothing is written, the size alone is refused
    with pytest.raises(gd.FixtureError, match="larger than"):
        gd.load_fixture(big)
    assert gd.main(["--replay", "--fixture", str(big)]) != 0


def test_real_fixture_fits_the_limit_with_headroom() -> None:
    assert gd.FIXTURE.stat().st_size * 4 < gd.MAX_FIXTURE_BYTES
    assert gd.main(["--replay"]) == 0


def test_replay_refuses_a_fixture_reached_through_a_symlinked_parent(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    (real / "f.json").write_bytes(gd.FIXTURE.read_bytes())
    (tmp_path / "linkdir").symlink_to(real, target_is_directory=True)
    assert gd.load_fixture(real / "f.json")  # the same file through real directories is fine
    with pytest.raises(gd.FixtureError):
        gd.load_fixture(tmp_path / "linkdir" / "f.json")
    assert gd.main(["--replay", "--fixture", str(tmp_path / "linkdir" / "f.json")]) != 0


def _valid_with(extra: str) -> str:
    """A fixture that validates today, with one extra member spliced in as raw text (unknown members are ignored)."""
    base = json.dumps(FIXTURE)
    assert base.endswith("}")
    return base[:-1] + ", " + extra + "}"


def test_the_spliced_fixture_is_valid_before_the_hostile_member(tmp_path: Path) -> None:
    path = tmp_path / "ok.json"
    path.write_text(_valid_with('"extra": 1'), encoding="utf-8")
    assert gd.load_fixture(path) == gd.validate_fixture({**FIXTURE, "extra": 1})


@pytest.mark.parametrize(
    "member",
    ['"extra": NaN', f'"corpus_version": {FIXTURE["corpus_version"]}', '"extra": ' + "[" * 100 + "]" * 100],
    ids=["nonfinite", "duplicate-key", "too-deep"],
)
def test_load_fixture_uses_the_strict_bounded_parser(tmp_path: Path, member: str) -> None:
    path = tmp_path / "strict.json"
    path.write_text(_valid_with(member), encoding="utf-8")
    with pytest.raises(gd.FixtureError):
        gd.load_fixture(path)
    assert gd.main(["--replay", "--fixture", str(path)]) != 0
