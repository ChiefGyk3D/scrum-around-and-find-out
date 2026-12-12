# SPDX-License-Identifier: Apache-2.0
"""The guard-fix gate (#1019): a guard change must touch its corpus or test, and a corpus cannot shrink silently."""

from __future__ import annotations

import importlib.util
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]


def load_tool(name: str) -> Any:
    """tools/ is not a package: load a script by path."""
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gate = load_tool("guard_fix_gate")

CONFIG = {
    "contracts": [
        {
            "name": "demo",
            "guards": ["guards/demo.py"],
            "companions": ["tests/test_demo*.py"],
            "corpus": {"path": "corpus/demo.json", "kind": "json-cases", "key": "cases", "floor": 3},
        },
        {"name": "plain", "guards": ["guards/plain.py"], "companions": ["tests/test_plain.py"]},
    ]
}


def git(repo: Path, *args: str) -> str:
    out = subprocess.run(  # noqa: S603 - fixed argv in a temporary repository, no shell
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com", *args],  # noqa: S607 - git on PATH
        check=True,
        capture_output=True,
        text=True,
    )
    return out.stdout


def write(repo: Path, rel: str, text: str) -> None:
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def cases(n: int) -> str:
    return json.dumps({"cases": [{"name": f"c{i}"} for i in range(n)]})


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    git(tmp_path, "init", "-q", "-b", "main")
    write(tmp_path, "guard_gate.json", json.dumps(CONFIG))
    write(tmp_path, "guards/demo.py", "v = 1\n")
    write(tmp_path, "guards/plain.py", "v = 1\n")
    write(tmp_path, "tests/test_demo.py", "x = 1\n")
    write(tmp_path, "tests/test_plain.py", "x = 1\n")
    write(tmp_path, "corpus/demo.json", cases(3))
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-q", "-m", "base")
    git(tmp_path, "tag", "base")
    return tmp_path


def commit(repo: Path, **files: str) -> None:
    for rel, text in files.items():
        write(repo, rel.replace("__", "/").replace("_dot_", "."), text)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "change")


def run(repo: Path, *extra: str) -> tuple[int, str]:
    lines: list[str] = []
    code = gate.main(["--repo", str(repo), "--config", "guard_gate.json", "--base", "base", *extra], out=lines.append)
    return code, "\n".join(lines)


def test_clean_tree_passes(repo: Path) -> None:
    code, text = run(repo)
    assert code == 0, text


def test_guard_change_without_corpus_or_test_fails(repo: Path) -> None:
    write(repo, "guards/demo.py", "v = 2\n")
    git(repo, "commit", "-qam", "fix")
    code, text = run(repo)
    assert code == 1
    assert "guards/demo.py" in text and "demo" in text


def test_guard_change_with_test_but_without_corpus_fails_when_a_corpus_exists(repo: Path) -> None:
    write(repo, "guards/demo.py", "v = 2\n")
    write(repo, "tests/test_demo.py", "x = 2\n")
    git(repo, "commit", "-qam", "fix")
    code, text = run(repo)
    assert code == 1
    assert "corpus/demo.json" in text


def test_guard_change_with_a_new_corpus_case_and_test_passes(repo: Path) -> None:
    write(repo, "guards/demo.py", "v = 2\n")
    write(repo, "tests/test_demo.py", "x = 2\n")
    write(repo, "corpus/demo.json", cases(4))
    git(repo, "commit", "-qam", "fix")
    code, text = run(repo)
    assert code == 0, text


def test_plain_contract_needs_only_a_companion(repo: Path) -> None:
    write(repo, "guards/plain.py", "v = 2\n")
    git(repo, "commit", "-qam", "fix")
    assert run(repo)[0] == 1
    write(repo, "tests/test_plain.py", "x = 2\n")
    git(repo, "commit", "-qam", "test")
    assert run(repo)[0] == 0


def test_corpus_below_floor_fails(repo: Path) -> None:
    write(repo, "corpus/demo.json", cases(2))
    git(repo, "commit", "-qam", "drop")
    code, text = run(repo)
    assert code == 1
    assert "below the floor" in text


def test_corpus_shrinking_above_the_floor_still_fails_against_base(repo: Path) -> None:
    write(repo, "corpus/demo.json", cases(6))
    git(repo, "commit", "-qam", "grow")
    git(repo, "tag", "-f", "base")
    write(repo, "corpus/demo.json", cases(4))  # above the floor of 3, below the base of 6
    git(repo, "commit", "-qam", "shrink")
    code, text = run(repo)
    assert code == 1
    assert "fewer entries than the base" in text


def test_lowering_a_floor_fails(repo: Path) -> None:
    lowered = json.loads(json.dumps(CONFIG))
    lowered["contracts"][0]["corpus"]["floor"] = 1
    write(repo, "guard_gate.json", json.dumps(lowered))
    git(repo, "commit", "-qam", "lower")
    code, text = run(repo)
    assert code == 1
    assert "floor was lowered" in text


def test_removing_a_contract_or_its_corpus_fails(repo: Path) -> None:
    trimmed = {"contracts": [CONFIG["contracts"][1]]}
    write(repo, "guard_gate.json", json.dumps(trimmed))
    git(repo, "commit", "-qam", "trim")
    code, text = run(repo)
    assert code == 1
    assert "removed" in text


def test_missing_corpus_file_fails_loudly(repo: Path) -> None:
    git(repo, "rm", "-q", "corpus/demo.json")
    git(repo, "commit", "-qm", "gone")
    code, text = run(repo)
    assert code == 1
    assert "corpus/demo.json" in text


def test_unreadable_base_ref_fails_not_passes(repo: Path) -> None:
    lines: list[str] = []
    code = gate.main(["--repo", str(repo), "--config", "guard_gate.json", "--base", "nope"], out=lines.append)
    assert code == 2
    assert "base" in "\n".join(lines)


def test_malformed_config_is_exit_2(repo: Path) -> None:
    write(repo, "guard_gate.json", "{not json")
    lines: list[str] = []
    code = gate.main(["--repo", str(repo), "--config", "guard_gate.json"], out=lines.append)
    assert code == 2


def test_floor_only_mode_needs_no_base(repo: Path) -> None:
    lines: list[str] = []
    assert gate.main(["--repo", str(repo), "--config", "guard_gate.json"], out=lines.append) == 0
    write(repo, "corpus/demo.json", cases(1))
    assert gate.main(["--repo", str(repo), "--config", "guard_gate.json"], out=lines.append) == 1


def test_counting_kinds(tmp_path: Path) -> None:
    write(tmp_path, "a.jsonl", '{"a":1}\n\n{"b":2}\n')
    write(tmp_path, "d/one.txt", "x")
    write(tmp_path, "d/two.txt", "x")
    assert gate.count_entries(tmp_path, {"path": "a.jsonl", "kind": "jsonl"}) == 2
    assert gate.count_entries(tmp_path, {"path": "d/*.txt", "kind": "files"}) == 2
    with pytest.raises(gate.GateError):
        gate.count_entries(tmp_path, {"path": "a.jsonl", "kind": "bogus"})
    with pytest.raises(gate.GateError):
        gate.count_entries(tmp_path, {"path": "d/*.nothing", "kind": "files"})


# The repository's own contracts: collected loosely, asserted strictly.
def test_the_committed_config_is_valid_and_its_paths_exist() -> None:
    config = gate.load_config(ROOT / "tools" / "guard_fix_gate.json")
    contracts = config["contracts"]
    assert len(contracts) >= 5, "contracts were not collected"
    for contract in contracts:
        assert list(ROOT.glob(contract["guards"][0])) or (ROOT / contract["guards"][0]).exists(), contract["name"]
        assert any(list(ROOT.glob(pattern)) for pattern in contract["companions"]), contract["name"]


def test_the_committed_corpora_meet_their_floors() -> None:
    config = gate.load_config(ROOT / "tools" / "guard_fix_gate.json")
    with_corpus = [c for c in config["contracts"] if "corpus" in c]
    assert with_corpus, "no corpus contract was collected"
    lines: list[str] = []
    assert gate.main(["--repo", str(ROOT), "--config", "tools/guard_fix_gate.json"], out=lines.append) == 0, lines
    for contract in with_corpus:
        assert gate.count_entries(ROOT, contract["corpus"]) >= contract["corpus"]["floor"]


def test_the_ai_shit_example_config_loads() -> None:
    config = gate.load_config(ROOT / "tools" / "guard_fix_gate.ai-shit.json")
    names = {c["name"] for c in config["contracts"]}
    assert {"lead-text-guard", "stop-idle-guard"} <= names
