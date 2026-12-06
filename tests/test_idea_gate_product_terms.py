# SPDX-License-Identifier: Apache-2.0
"""Per-repository product vocabulary at the public filing boundary."""

import random
from pathlib import Path

import pytest

from safo import idea_gate_routes as routes
from safo.errors import SafoError
from test_idea_gate import Fakes
from test_idea_gate_real import Box
from test_idea_gate_routes import write_routes


def table() -> routes.RouteTable:
    return routes._merge({"repos": {"o/pub": {"product_terms": ["runner", "prompt", "side-project", "infra"]}}})


def file(
    f: Fakes, title: str, *, repo: str = "o/pub", working: str = "o/pub", vocabulary: routes.RouteTable | None = None
) -> tuple[int, str]:
    deps = f.deps()
    deps.routes = lambda: vocabulary or table()
    deps.is_public = lambda _: True
    from argparse import Namespace

    from safo import idea_gate

    args = Namespace(repo=repo, working_repo=working, title=title, body="ordinary", route_class=None)
    _, _, _, reason = idea_gate.issue_verdict(args, deps)
    return (1 if reason else 0), reason


def test_allowed_and_remaining(tmp_path: Path) -> None:
    f = Fakes(tmp_path)
    assert file(f, "runner prompt")[0] == 0
    code, err = file(f, "runner proxmox")
    assert code == 1 and "keyword proxmox" in err and "keyword runner" not in err


@pytest.mark.parametrize(("repo", "working"), [("o/other", "o/other"), ("o/pub", "o/other")])
def test_scope(tmp_path: Path, repo: str, working: str) -> None:
    code, err = file(Fakes(tmp_path), "runner", repo=repo, working=working)
    assert code == 1 and "keyword runner" in err


@pytest.mark.parametrize("text", ["SIDE PROJECT", "side_project", "side.project", "side-project"])
def test_normalization(tmp_path: Path, text: str) -> None:
    assert file(Fakes(tmp_path), text)[0] == 0


def test_path_not_dropped(tmp_path: Path) -> None:
    code, err = file(Fakes(tmp_path), "infra/main.tf")
    assert code == 1 and "path infra" in err and "keyword infra" not in err


def test_message_limit_and_table_only(tmp_path: Path) -> None:
    cls = routes.RouteClass("custom", "o/x", True, tuple(f"word{i}" for i in range(25)), ())
    t = routes.RouteTable((cls,))
    code, err = file(Fakes(tmp_path), " ".join(cls.keywords) + " extra", vocabulary=t)
    assert code == 1
    assert all(f"keyword word{i}" in err for i in range(20))
    assert "keyword word20" not in err and "keyword extra" not in err


@pytest.mark.parametrize("text", ["runner" + chr(0x200B), "runner " + chr(0x43E)])
def test_hazards(tmp_path: Path, text: str) -> None:
    code, err = file(Fakes(tmp_path), text)
    assert code == 1 and "cannot be classified" in err


@pytest.mark.parametrize(
    "data",
    [
        {"oops": {}},
        {"repos": {"o/r": {"oops": []}}},
        {"repos": {"o/r": {"private": False}}},
        {"classes": {"homelab": {"private": False}}},
        {"repos": {"o/r": {"product_terms": "runner"}}},
        {"repos": {"o/r": {"product_terms": [1]}}},
        {"repos": {"o/r": {"product_terms": [""]}}},
        {"repos": {"o/r": {"product_terms": ["a" * 65]}}},
        {"repos": {"o/r": {"product_terms": ["a"] * (routes.MAX_TERMS + 1)}}},
        {"repos": {"bad": {}}},
        {"repos": {f"o/r{i}": {} for i in range(33)}},
    ],
)
def test_invalid(data: dict[str, object]) -> None:
    with pytest.raises(SafoError, match="routes file"):
        routes._merge(data)


def test_randomized_oracle(tmp_path: Path) -> None:
    rng = random.Random(849)  # noqa: S311 -- deterministic test data
    words = ["runner", "prompt", "proxmox", "firewall", "filler"]
    for _ in range(500):
        chosen = set(rng.choices(words, k=5))
        code, err = file(Fakes(tmp_path), " ".join(sorted(chosen)))
        expected = chosen & {"proxmox", "firewall"}
        assert (code == 1) == bool(expected)
        for word in words[:-1]:
            assert (f"keyword {word}" in err) == (word in expected)


def test_real_entry_with_fake_dependencies(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    box = Box(tmp_path, monkeypatch)
    write_routes(box, '[repos."o/r"]\nproduct_terms = ["runner"]\n')
    from test_idea_gate_routes import go_real

    args = ("issue", "--repo", "o/r", "--working-repo", "o/r", "--body", "ordinary")
    # Fake gh reports private=false, so the target is public.
    (box.bin / "gh").write_text((box.bin / "gh").read_text().replace("echo true; exit 0", "echo false; exit 0"))
    assert go_real(box, *args, "--title", "runner")[0] == 0
    assert go_real(box, *args, "--title", "runner proxmox")[0] == 1
    assert (box.log / "ledger.jsonl").exists()
