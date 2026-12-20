# SPDX-License-Identifier: Apache-2.0
"""Write surface (#1104): every client edit shape maps to (path, old, new) or is reported unsupported."""

import json
import os
import shutil
from pathlib import Path
from typing import Any

import pytest

from safo import writesurface as ws

KEY = "continue-on-error"  # the YAML key under test, named once so each fixture reads as key plus value
WF = ".github/workflows/x.yml"
HEAD = "on: push\njobs:\n  t:\n    runs-on: x\n"
OLD = "    steps:\n      - run: make test\n"
NEW = f"    {KEY}: true\n    steps:\n      - run: make test\n"
BASE = HEAD + OLD


@pytest.fixture(autouse=True)
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A scratch repository as the working directory, with one workflow on disk that the edits below change."""
    root = tmp_path / "repo"
    (root / ".git").mkdir(parents=True)
    monkeypatch.chdir(root)
    put(BASE)
    return root


def put(text: str, path: str = WF) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)


def edit(old: str, new: str, path: str = WF) -> str:
    return ws.check("claude-code", "Edit", {"file_path": path, "old_string": old, "new_string": new}).status


CLAUDE_SHAPES: dict[str, dict[str, Any]] = {
    "Edit": {"file_path": WF, "old_string": OLD, "new_string": NEW},
    "Write": {"file_path": WF, "content": HEAD + NEW},
    "MultiEdit": {"file_path": WF, "edits": [{"old_string": OLD, "new_string": NEW}]},
    "NotebookEdit": {"notebook_path": WF, "new_source": HEAD + NEW, "edit_mode": "replace"},
}


@pytest.mark.parametrize("tool", sorted(CLAUDE_SHAPES))
def test_claude_shape_adding_the_key_is_flagged(tool: str) -> None:
    verdict = ws.check("claude-code", tool, CLAUDE_SHAPES[tool])
    assert verdict.status == "flagged", verdict
    assert KEY in verdict.detail
    assert verdict.edits and verdict.edits[0].path == WF


def test_claude_edit_normalizes_to_path_old_new() -> None:
    assert ws.normalize("claude-code", "Edit", CLAUDE_SHAPES["Edit"]) == (ws.Edit(WF, OLD, NEW),)


def test_claude_multiedit_keeps_every_pair() -> None:
    shape = {"file_path": WF, "edits": [{"old_string": "a", "new_string": "b"}, {"old_string": "c", "new_string": "d"}]}
    assert ws.normalize("claude-code", "MultiEdit", shape) == (ws.Edit(WF, "a", "b"), ws.Edit(WF, "c", "d"))


def test_claude_write_old_is_unknown() -> None:
    result = ws.normalize("claude-code", "Write", CLAUDE_SHAPES["Write"])
    assert isinstance(result, tuple) and result[0].old is None


@pytest.mark.parametrize(
    "shape",
    [
        {},
        {"file_path": WF},
        {"file_path": 3, "old_string": "a", "new_string": "b"},
        {"file_path": WF, "old_string": "a", "new_string": None},
    ],
)
def test_malformed_claude_edit_is_unsupported_never_clean(shape: dict[str, Any]) -> None:
    assert ws.check("claude-code", "Edit", shape).status == "unsupported"


def test_malformed_multiedit_is_unsupported() -> None:
    assert ws.check("claude-code", "MultiEdit", {"file_path": WF, "edits": "x"}).status == "unsupported"
    assert ws.check("claude-code", "MultiEdit", {"file_path": WF, "edits": [1]}).status == "unsupported"


def test_multiedit_applies_each_pair_in_order() -> None:
    first = {"old_string": "runs-on: x", "new_string": "runs-on: y"}
    second = {"old_string": "runs-on: y", "new_string": f"runs-on: y\n    {KEY}: true"}
    shape = {"file_path": WF, "edits": [first, second]}
    assert ws.check("claude-code", "MultiEdit", shape).status == "flagged"


def test_edit_that_does_not_add_it_is_clean() -> None:
    put(BASE.replace("runs-on: x", f"runs-on: x\n    {KEY}: true"))
    assert edit("make test", "make build") == "clean"
    assert edit(f"{KEY}: true", f"{KEY}: false") == "clean"


def test_same_text_outside_a_workflow_is_clean() -> None:
    put("a", "docs/notes.txt")
    assert edit("a", NEW, "docs/notes.txt") == "clean"


@pytest.mark.parametrize("value", ["true", "'true'", "${{ matrix.exp }}", "yes", "'false'", "1"])
def test_non_false_values_are_flagged(value: str) -> None:
    assert edit("runs-on: x", f"runs-on: x\n    {KEY}: {value}") == "flagged"


def test_step_and_with_input_are_flagged_and_other_extension_works() -> None:
    assert edit("- run: make test", f"- run: make test\n        {KEY}: true") == "flagged"
    assert edit("- run: make test", f"- uses: a/b@v1\n        with:\n          lint-{KEY}: true") == "flagged"
    put(BASE, ".github/workflows/y.yaml")
    assert edit("runs-on: x", f"runs-on: x\n    {KEY}: true", ".github/workflows/y.yaml") == "flagged"


def test_in_place_conditional_to_true_is_flagged() -> None:
    put(BASE.replace("runs-on: x", f"runs-on: x\n    {KEY}: ${{{{ matrix.experimental }}}}"))
    assert edit("${{ matrix.experimental }}", "true") == "flagged"
    assert edit("make test", "make build") == "flagged"  # fail closed: an expression and a change elsewhere


def test_moving_the_key_to_another_job_is_flagged() -> None:
    old = f"jobs:\n  build:\n    {KEY}: true\n    runs-on: x\n  test:\n    runs-on: x\n"
    new = f"jobs:\n  build:\n    runs-on: x\n  test:\n    {KEY}: true\n    runs-on: x\n"
    put(old)
    assert edit(old, new) == "flagged"
    put(old)
    assert edit(old, old) == "clean"


@pytest.mark.parametrize(
    "line",
    [f"    # {KEY}: true", f"    #{KEY}: true", f"    x: []  # {KEY}: true", f"    x: 1 # {KEY}: yes"],
)
def test_comments_of_any_kind_are_ignored_by_the_parser(line: str) -> None:
    assert edit("runs-on: x", f"runs-on: x\n{line}") == "clean"


def test_parent_line_with_a_comment_does_not_confuse_the_location() -> None:
    put(f"on: push\njobs:\n  a:  # note\n    {KEY}: true\n  b:  # note\n    runs-on: x\n")
    assert (
        edit(f"  a:  # note\n    {KEY}: true\n  b:  # note\n", f"  a:  # note\n  b:  # note\n    {KEY}: true\n")
        == "flagged"
    )


def test_false_with_an_inline_comment_is_false() -> None:
    assert edit("runs-on: x", f"runs-on: x\n    {KEY}: false  # strict") == "clean"
    assert edit("runs-on: x", f"runs-on: x\n    {KEY}: False") == "clean"


def test_escaped_quote_lines_cannot_hide_a_real_key() -> None:
    assert edit("runs-on: x", f'runs-on: x\n    x: "a\\" # b"\n    {KEY}: true') == "flagged"
    assert edit("runs-on: x", f"runs-on: x\n    x: 'it''s' # '\n    {KEY}: true") == "flagged"


def test_quoted_hash_value_is_a_value_not_a_comment() -> None:
    assert edit("runs-on: x", f"runs-on: x\n    {KEY}: '#1 true'") == "flagged"


def test_unparsable_or_hostile_yaml_is_unsupported() -> None:
    assert edit("runs-on: x", "runs-on: [x") == "unsupported"
    assert edit("runs-on: x", "runs-on: x\n    runs-on: y") == "unsupported"  # duplicate key
    assert edit("runs-on: x", "runs-on: &a x\n    other: *a") == "unsupported"  # anchor and alias
    put("jobs: [")
    assert edit("jobs", "jobs") == "unsupported"  # the file before the edit does not parse


def test_old_text_not_found_or_found_twice_is_unsupported() -> None:
    assert edit("no such text", "x") == "unsupported"
    put(BASE + "# runs-on: x\n")
    assert edit("runs-on: x", f"runs-on: x\n    {KEY}: true") == "unsupported"


def test_edit_of_a_missing_workflow_is_unsupported_but_write_creates_it() -> None:
    Path(WF).unlink()
    assert edit("a", "b") == "unsupported"
    assert ws.check("claude-code", "Write", CLAUDE_SHAPES["Write"]).status == "flagged"
    clean = {"file_path": WF, "content": HEAD}
    assert ws.check("claude-code", "Write", clean).status == "clean"


def test_a_symlinked_or_escaping_workflow_is_unsupported(repo: Path, tmp_path_factory: pytest.TempPathFactory) -> None:
    outside = tmp_path_factory.mktemp("outside")
    (outside / "z.yml").write_text(BASE)
    Path(".github/workflows/link.yml").symlink_to(outside / "z.yml")
    assert edit("runs-on: x", f"runs-on: x\n    {KEY}: true", ".github/workflows/link.yml") == "unsupported"
    shutil.rmtree(".github/workflows")
    Path(".github/workflows").symlink_to(outside, target_is_directory=True)
    assert edit("runs-on: x", f"runs-on: x\n    {KEY}: true") == "unsupported"


def test_unmapped_tool_and_unknown_client_are_unsupported() -> None:
    assert ws.check("claude-code", "SomeNewWriter", {}).status == "unsupported"
    assert ws.check("unknown", "Edit", CLAUDE_SHAPES["Edit"]).status == "unsupported"
    bad_name: Any = 7
    assert ws.check("claude-code", bad_name, {}).status == "unsupported"


@pytest.mark.parametrize(
    ("client", "tool"),
    [("codex-cli", "apply_patch"), ("codex-cli", "shell"), ("antigravity-cli", "edit_file")],
)
def test_other_client_edit_is_reported_unsupported_not_clean(client: str, tool: str) -> None:
    verdict = ws.check(client, tool, {"input": f"*** Begin Patch\n+{KEY}: true\n*** End Patch"})
    assert verdict.status == "unsupported"
    assert verdict.detail


def test_coverage_lists_every_client_and_no_silent_gap() -> None:
    rows = ws.coverage()
    assert {row.client for row in rows} == {"claude-code", "codex-cli", "antigravity-cli"}
    covered = {(r.client, r.tool) for r in rows if r.status == "covered"}
    assert covered == {("claude-code", t) for t in ("Edit", "Write", "MultiEdit", "NotebookEdit")}
    for row in rows:
        assert row.status in ("covered", "unsupported")
        if row.status == "unsupported":
            assert row.reason
    assert {r.tool for r in rows if r.client == "codex-cli"} >= {"apply_patch", "shell"}


def test_every_covered_row_has_a_working_normalizer() -> None:
    covered = [row for row in ws.coverage() if row.status == "covered"]
    assert covered
    for row in covered:
        assert ws.check(row.client, row.tool, CLAUDE_SHAPES[row.tool]).status == "flagged"


def test_report_text_names_uncovered_surfaces() -> None:
    text = ws.report_text(ws.coverage())
    assert "claude-code" in text and "UNSUPPORTED" in text
    assert "codex-cli" in text and "apply_patch" in text


def test_cli_report_and_check(capsys: pytest.CaptureFixture[str]) -> None:
    from safo.cli import main

    assert main(["write-surface"]) == 0
    assert "UNSUPPORTED" in capsys.readouterr().out
    payload = json.dumps(CLAUDE_SHAPES["Edit"])
    assert main(["write-surface", "--check", "claude-code", "Edit", "--input", payload]) != 0
    assert "flagged" in capsys.readouterr().out
    assert main(["write-surface", "--check", "codex-cli", "apply_patch", "--input", "{}"]) != 0
    assert "unsupported" in capsys.readouterr().out


@pytest.mark.parametrize(
    "raw",
    ['{"file_path": "a", "file_path": "b"}', '{"x": NaN}', "{not json", "[" * 200 + "]" * 200],
)
def test_check_refuses_hostile_input_never_clean(raw: str, capsys: pytest.CaptureFixture[str]) -> None:
    from safo.cli import main

    assert main(["write-surface", "--check", "claude-code", "Edit", "--input", raw]) != 0
    assert capsys.readouterr().out.startswith("unsupported:")


def test_claude_bash_is_listed_as_unsupported() -> None:
    rows = [r for r in ws.coverage() if (r.client, r.tool) == ("claude-code", "Bash")]
    assert len(rows) == 1 and rows[0].status == "unsupported" and rows[0].reason
    assert "Bash: UNSUPPORTED" in ws.report_text(ws.coverage())
    assert ws.check("claude-code", "Bash", {"command": f"echo {KEY}: true >> {WF}"}).status == "unsupported"


def _outside_repo(repo: Path) -> Path:
    """A workflow outside the repository that would be flagged if it were read (its old text exists there)."""
    other = repo.parent / "other"
    (other / ".github" / "workflows").mkdir(parents=True)
    (other / ".github" / "workflows" / "ci.yml").write_text(BASE)
    return other


@pytest.fixture
def opened(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every name the reader opens (the outside file is called ci.yml, the repository's own is x.yml)."""
    seen: list[str] = []
    real = os.open

    def spy(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        seen.append(str(path))
        return real(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", spy)
    return seen


def test_absolute_path_outside_the_repository_is_unsupported_and_never_opened(repo: Path, opened: list[str]) -> None:
    other = _outside_repo(repo)
    target = str(other / ".github" / "workflows" / "ci.yml")
    assert edit("runs-on: x", f"runs-on: x\n    {KEY}: true", target) == "unsupported"
    assert "ci.yml" not in opened


def test_relative_escape_is_unsupported_and_never_opened(repo: Path, opened: list[str]) -> None:
    _outside_repo(repo)
    assert edit("runs-on: x", f"runs-on: x\n    {KEY}: true", "../other/.github/workflows/ci.yml") == "unsupported"
    assert "ci.yml" not in opened


@pytest.mark.parametrize(
    "path",
    [
        "sub/../.github/workflows/ci.yml",
        "./.github/workflows/ci.yml",
        ".github/./workflows/ci.yml",
        ".github//workflows/ci.yml",
    ],
)
def test_dot_or_empty_segments_are_refused_as_written(repo: Path, opened: list[str], path: str) -> None:
    # Normalizing first would judge one file while the client writes through `sub`, which may be a symlink.
    assert edit("runs-on: x", f"runs-on: x\n    {KEY}: true", path) == "unsupported"
    assert "ci.yml" not in opened


def test_symlinked_github_directory_pointing_outside_is_unsupported_and_never_opened(
    repo: Path, opened: list[str]
) -> None:
    other = _outside_repo(repo)
    shutil.rmtree(".github")
    Path(".github").symlink_to(other / ".github", target_is_directory=True)
    assert edit("runs-on: x", f"runs-on: x\n    {KEY}: true") == "unsupported"
    assert "ci.yml" not in opened


def test_the_root_is_the_callers_not_the_path_s(repo: Path, tmp_path: Path) -> None:
    other = _outside_repo(repo)
    shape = {
        "file_path": ".github/workflows/ci.yml",
        "old_string": "runs-on: x",
        "new_string": f"runs-on: x\n    {KEY}: true",
    }
    verdict = ws.check("claude-code", "Edit", shape, root=other)
    assert verdict.status == "flagged", verdict
    assert ws.check("claude-code", "Edit", shape, root=repo).status == "unsupported"  # no such file in this root


def test_repo_root_is_the_nearest_git_work_tree_or_an_error(tmp_path: Path, repo: Path) -> None:
    deep = repo / "a" / "b"
    deep.mkdir(parents=True)
    assert ws.repo_root(deep) == repo.resolve()
    plain = tmp_path / "plain"
    plain.mkdir()
    if any((folder / ".git").exists() for folder in (plain.resolve(), *plain.resolve().parents)):
        assert ws.repo_root(plain).exists()  # the scratch area itself sits inside a work tree
    else:
        with pytest.raises(ValueError):
            ws.repo_root(plain)


STEPS = f"    steps:\n      - run: a\n        {KEY}: true\n      - run: b\n        {KEY}: true\n"


def test_reordering_steps_under_the_same_index_and_value_is_flagged() -> None:
    put(HEAD + STEPS)
    swapped = f"    steps:\n      - run: b\n        {KEY}: true\n      - run: a\n        {KEY}: true\n"
    assert edit(STEPS, swapped) == "flagged"
    assert edit(STEPS, STEPS.replace("run: b", "run: b2")) == "flagged"  # the holder changed
    assert edit("on: push", "on: pull_request") == "clean"  # holders untouched, values are booleans


def test_unchanged_expression_with_a_change_elsewhere_is_flagged() -> None:
    expr = "${{ matrix.e }}"
    doc = (
        f"on: push\njobs:\n  t:\n    runs-on: x\n    strategy:\n      matrix:\n        e: [false]\n    {KEY}: {expr}\n"
    )
    put(doc)
    assert edit("e: [false]", "e: [true]") == "flagged"
    assert edit("on: push", "on: pull_request") == "flagged"  # fail closed: any change next to an expression


@pytest.mark.parametrize("name", ["Continue-On-Error", "Jobs", "STEPS", "With", "lint-Continue-On-Error"])
def test_keys_that_differ_only_in_case_are_unsupported(name: str) -> None:
    assert edit("runs-on: x", f"runs-on: x\n    {name}: true") == "unsupported"


def test_unrelated_edit_with_only_false_values_stays_clean() -> None:
    put(BASE.replace("runs-on: x", f"runs-on: x\n    {KEY}: false"))
    assert edit("make test", "make build") == "clean"
    assert edit("on: push", "on: pull_request") == "clean"


MODE = f"    steps:\n      - run: a\n        {KEY}: true\n        with:\n          mode: 1\n"


@pytest.mark.parametrize("new", ["mode: true", "mode: 1.0"])
def test_a_scalar_that_equals_the_old_one_in_python_but_not_in_type_is_flagged(new: str) -> None:
    put(HEAD + MODE)
    assert edit("mode: 1", new) == "flagged"


def test_zero_to_false_inside_an_enabled_holder_is_flagged() -> None:
    put(HEAD + MODE.replace("mode: 1", "mode: 0"))
    assert edit("mode: 0", "mode: false") == "flagged"


def test_a_truly_unchanged_enabled_holder_stays_clean() -> None:
    put(HEAD + MODE)
    assert edit("mode: 1", "mode: 1") == "clean"
    assert edit("on: push", "on: pull_request") == "clean"


def test_strict_equal_requires_the_same_type_at_every_node() -> None:
    assert ws._strict_equal({"a": [1, {"b": "x"}]}, {"a": [1, {"b": "x"}]})
    assert not ws._strict_equal({"a": [1]}, {"a": [True]})
    assert not ws._strict_equal([0], [False])
    assert not ws._strict_equal({"a": 1}, {"b": 1})


def test_symlinked_workflows_directory_and_symlinked_file_are_unsupported(repo: Path, opened: list[str]) -> None:
    other = _outside_repo(repo)
    link = Path(".github/workflows/link.yml")
    link.symlink_to(other / ".github" / "workflows" / "ci.yml")
    assert edit("runs-on: x", f"runs-on: x\n    {KEY}: true", ".github/workflows/link.yml") == "unsupported"
    shutil.rmtree(".github/workflows")
    Path(".github/workflows").symlink_to(other / ".github" / "workflows", target_is_directory=True)
    assert edit("runs-on: x", f"runs-on: x\n    {KEY}: true", ".github/workflows/ci.yml") == "unsupported"
    assert "ci.yml" not in opened


def test_swapping_the_directory_for_a_symlink_mid_walk_cannot_redirect_the_read(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """After the `workflows` descriptor is open, its folder is replaced by a link to an outside folder whose x.yml
    would give a different verdict. The file is still read through the descriptor, so the swap changes nothing."""
    other = repo.parent / "swap"
    (other / "workflows").mkdir(parents=True)
    (other / "workflows" / "x.yml").write_text("on: push\n")  # old text absent: reading it would be unsupported
    real = os.open
    state = {"swapped": False}

    def swapping(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        fd = real(path, flags, *args, **kwargs)
        if path == "workflows" and not state["swapped"]:
            state["swapped"] = True
            os.rename(".github/workflows", ".github/workflows.real")
            os.symlink(other / "workflows", ".github/workflows")
        return fd

    monkeypatch.setattr(os, "open", swapping)
    assert edit("runs-on: x", f"runs-on: x\n    {KEY}: true") == "flagged"
    assert state["swapped"]


def test_dictionary_keys_are_paired_by_type_as_well_as_value() -> None:
    assert not ws._strict_equal({1: "x"}, {True: "x"})
    assert not ws._strict_equal({1: "x"}, {1.0: "x"})
    assert not ws._strict_equal({"a": {0: 1}}, {"a": {False: 1}})
    assert ws._strict_equal({1: "x", "k": [2]}, {"k": [2], 1: "x"})


def test_non_string_keys_in_a_workflow_are_never_clean() -> None:
    expr = "${{ matrix.e }}"
    put(f"on: push\njobs:\n  t:\n    runs-on: x\n    env:\n      1: x\n    {KEY}: {expr}\n")
    assert edit("      1: x", "      true: x") != "clean"
