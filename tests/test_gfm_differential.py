# SPDX-License-Identifier: Apache-2.0
"""Offline replay of GitHub's rendering of the link corpus (scripts/gfm_differential.py) against the draft rules.

The fixture holds what GitHub's Markdown endpoint returned for each synthetic case; no test here uses the network.
Refresh it by hand (docs/local-draft.md).
"""

from __future__ import annotations

import importlib.util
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
