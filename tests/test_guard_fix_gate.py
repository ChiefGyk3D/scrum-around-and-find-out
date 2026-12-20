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


def set_floor(repo: Path, floor: int) -> None:
    config = json.loads(json.dumps(CONFIG))
    config["contracts"][0]["corpus"]["floor"] = floor
    write(repo, "guard_gate.json", json.dumps(config))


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
    set_floor(repo, 4)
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


def test_a_grown_corpus_must_raise_the_floor(repo: Path) -> None:  # 6
    write(repo, "guards/demo.py", "v = 2\n")
    write(repo, "tests/test_demo.py", "x = 2\n")
    write(repo, "corpus/demo.json", cases(4))
    git(repo, "commit", "-qam", "grow without the pin")
    code, text = run(repo)
    assert code == 1 and "floor" in text and "4" in text
    set_floor(repo, 4)
    git(repo, "commit", "-qam", "pin")
    assert run(repo)[0] == 0


def test_replacing_a_case_is_not_an_added_case(repo: Path) -> None:  # 7
    write(repo, "guards/demo.py", "v = 2\n")
    write(repo, "tests/test_demo.py", "x = 2\n")
    write(repo, "corpus/demo.json", json.dumps({"cases": [{"name": f"other{i}"} for i in range(3)]}))
    git(repo, "commit", "-qam", "swap a case")
    code, text = run(repo)
    assert code == 1 and "added case" in text


def mutate(repo: Path, key: str, value: object) -> None:
    config = json.loads(json.dumps(CONFIG))
    config["contracts"][0][key] = value
    write(repo, "guard_gate.json", json.dumps(config))
    git(repo, "commit", "-qam", "edit")


def test_removing_a_guard_or_companion_pattern_fails(repo: Path) -> None:  # 1
    mutate(repo, "guards", ["guards/other.py"])
    code, text = run(repo)
    assert code == 1 and "guards" in text and "guards/demo.py" in text
    git(repo, "reset", "-q", "--hard", "base")
    mutate(repo, "companions", ["tests/test_other.py"])
    code, text = run(repo)
    assert code == 1 and "companions" in text


def test_adding_a_guard_pattern_is_allowed(repo: Path) -> None:
    mutate(repo, "guards", ["guards/demo.py", "guards/new.py"])
    assert run(repo)[0] == 0


def test_changing_the_corpus_path_or_kind_fails(repo: Path) -> None:  # 2
    config = json.loads(json.dumps(CONFIG))
    config["contracts"][0]["corpus"]["path"] = "corpus/moved.json"
    write(repo, "guard_gate.json", json.dumps(config))
    write(repo, "corpus/moved.json", cases(3))
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "move")
    code, text = run(repo)
    assert code == 1 and "corpus definition" in text
    git(repo, "reset", "-q", "--hard", "base")
    config["contracts"][0]["corpus"] = {"path": "corpus/demo.json", "kind": "jsonl", "floor": 1}
    write(repo, "guard_gate.json", json.dumps(config))
    git(repo, "commit", "-qam", "kind")
    code, text = run(repo)
    assert code == 1 and "corpus definition" in text


def test_a_malformed_corpus_at_the_base_is_exit_2_not_a_skip(repo: Path) -> None:  # 3
    write(repo, "corpus/demo.json", "{broken")
    git(repo, "commit", "-qam", "break the base")
    git(repo, "tag", "-f", "base")
    write(repo, "corpus/demo.json", cases(3))
    git(repo, "commit", "-qam", "repair")
    lines: list[str] = []
    code = gate.main(["--repo", str(repo), "--config", "guard_gate.json", "--base", "base"], out=lines.append)
    assert code == 2 and "corpus" in "\n".join(lines)


@pytest.mark.parametrize("key", [[], 5, None, {"a": 1}])
def test_a_non_string_key_is_exit_2_not_a_traceback(repo: Path, key: object) -> None:  # 4
    config = json.loads(json.dumps(CONFIG))
    config["contracts"][0]["corpus"]["key"] = key
    write(repo, "guard_gate.json", json.dumps(config))
    lines: list[str] = []
    assert gate.main(["--repo", str(repo), "--config", "guard_gate.json"], out=lines.append) == 2


def test_an_unexpected_exception_is_exit_2(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args: object) -> int:
        raise TypeError("boom")

    monkeypatch.setattr(gate, "count_entries", boom)
    lines: list[str] = []
    assert gate.main(["--repo", str(repo), "--config", "guard_gate.json"], out=lines.append) == 2
    assert "boom" in "\n".join(lines)


@pytest.mark.parametrize(
    ("pattern", "name", "expected"),
    [
        ("src/**/tests/*.py", "src/a/tests/x.py", True),
        ("src/**/tests/*.py", "src/a/b/tests/x.py", True),
        ("src/**/tests/*.py", "src/tests/x.py", True),
        ("src/**/tests/*.py", "src/other/not-tests/x.py", False),
        ("src/**/tests/*.py", "src/a/tests/sub/x.py", False),
        ("src/**", "src/a/b/c.py", True),
        ("src/**", "src/c.py", True),
        ("src/**", "other/c.py", False),
        ("**/x.py", "x.py", True),
        ("**/x.py", "a/b/x.py", True),
        ("tests/test_*.py", "tests/sub/test_a.py", False),
        ("tests/test_*.py", "tests/test_a.py", True),
        ("a/b.py", "a/b.py", True),
    ],
)
def test_glob_is_segment_aware(pattern: str, name: str, expected: bool) -> None:  # 5
    assert gate.glob_match(name, pattern) is expected


def test_trailing_double_star_counts_files_in_a_corpus(tmp_path: Path) -> None:
    write(tmp_path, "c/a/1.txt", "x")
    write(tmp_path, "c/b/d/2.txt", "x")
    write(tmp_path, "other/3.txt", "x")
    assert gate.count_entries(tmp_path, {"path": "c/**", "kind": "files"}) == 2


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


def run_env(repo: Path, env: dict[str, str], *extra: str) -> tuple[int, str]:
    lines: list[str] = []
    code = gate.main(
        ["--repo", str(repo), "--config", "guard_gate.json", "--base-from-env", *extra],
        out=lines.append,
        env=env,
    )
    return code, "\n".join(lines)


def test_base_from_env_pull_request_runs_base_diff(repo: Path) -> None:
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    code, text = run_env(repo, {"EVENT_NAME": "pull_request", "BASE_REF": "main"})
    assert code == 0 and "base origin/main" in text, text
    write(repo, "guards/plain.py", "v = 2\n")
    git(repo, "commit", "-qam", "guard change without companion")
    code, text = run_env(repo, {"EVENT_NAME": "pull_request", "BASE_REF": "main"})
    assert code == 1 and "guards/plain.py" in text, text


def test_base_from_env_uses_github_env_fallback(repo: Path) -> None:
    git(repo, "update-ref", "refs/remotes/origin/release/1.0", "HEAD")
    code, text = run_env(repo, {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_BASE_REF": "release/1.0"})
    assert code == 0 and "base origin/release/1.0" in text, text


def test_base_from_env_reads_os_environ_by_default(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    monkeypatch.setenv("EVENT_NAME", "pull_request")
    monkeypatch.setenv("BASE_REF", "main")
    lines: list[str] = []
    code = gate.main(["--repo", str(repo), "--config", "guard_gate.json", "--base-from-env"], out=lines.append)
    assert code == 0 and "base origin/main" in "\n".join(lines), lines


@pytest.mark.parametrize(
    "bad_ref",
    [
        "",
        "   ",
        "-main",
        "--all",
        "../main",
        "main..HEAD",
        "a/..",
        "main\x00evil",
        "main evil",
        "main\n",
        "main\r",
        "main^0",
        "main~1",
        "main:file",
        "/main",
        "main/",
        "a//b",
        "a/.hidden",
        "main.",
        "main.lock",
        "a" * 257,
    ],
)
def test_base_from_env_pull_request_rejects_invalid_base_ref(repo: Path, bad_ref: str) -> None:
    code, text = run_env(repo, {"EVENT_NAME": "pull_request", "BASE_REF": bad_ref})
    assert code == 2 and "BASE_REF" in text, text


def test_base_from_env_pull_request_missing_base_ref_fails_closed(repo: Path) -> None:
    code, text = run_env(repo, {"EVENT_NAME": "pull_request"})
    assert code == 2 and "BASE_REF" in text, text


@pytest.mark.parametrize(
    "env",
    [
        {},
        {"EVENT_NAME": ""},
        {"EVENT_NAME": "", "GITHUB_EVENT_NAME": "push"},
        {"EVENT_NAME": "   "},
        {"EVENT_NAME": "PULL_REQUEST", "BASE_REF": "main"},
        {"EVENT_NAME": "push\n"},
        {"EVENT_NAME": "push;id"},
    ],
)
def test_base_from_env_missing_or_invalid_event_name_fails_closed(repo: Path, env: dict[str, str]) -> None:
    code, text = run_env(repo, env)
    assert code == 2 and "EVENT_NAME" in text, text


@pytest.mark.parametrize(
    "env",
    [
        {"EVENT_NAME": "pull_request_target"},
        {"EVENT_NAME": "pull_request_target", "BASE_REF": ""},
        {"EVENT_NAME": "pull_request_target", "BASE_REF": "-main"},
        {"EVENT_NAME": "pull_request_target", "BASE_REF": "main..HEAD"},
    ],
)
def test_base_from_env_pull_request_target_without_valid_base_fails_closed(repo: Path, env: dict[str, str]) -> None:
    code, text = run_env(repo, env)
    assert code == 2 and "BASE_REF" in text, text


def test_base_from_env_pull_request_target_with_valid_base_diffs_against_base(repo: Path) -> None:
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    write(repo, "guards/plain.py", "v = 2\n")
    git(repo, "commit", "-qam", "guard change without companion")
    code, text = run_env(repo, {"EVENT_NAME": "pull_request_target", "BASE_REF": "main"})
    assert code == 1 and "guards/plain.py" in text, text


@pytest.mark.parametrize("event_name", ["push", "workflow_dispatch", "schedule", "merge_group"])
def test_base_from_env_non_pr_events_run_floor_only(repo: Path, event_name: str) -> None:
    write(repo, "guards/plain.py", "v = 2\n")
    git(repo, "commit", "-qam", "guard change on non-pr event")
    code, text = run_env(repo, {"EVENT_NAME": event_name, "BASE_REF": "main"})
    assert code == 0 and "base " not in text, text
    write(repo, "corpus/demo.json", cases(1))
    code, text = run_env(repo, {"EVENT_NAME": event_name, "BASE_REF": "main"})
    assert code == 1 and "below the floor" in text, text


@pytest.mark.parametrize("base_arg", ["base", ""])
def test_base_and_base_from_env_are_mutually_exclusive(repo: Path, base_arg: str) -> None:
    code, text = run_env(repo, {"EVENT_NAME": "push"}, "--base", base_arg)
    assert code == 2 and "mutually exclusive" in text, text
