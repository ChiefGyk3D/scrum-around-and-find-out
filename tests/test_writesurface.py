# SPDX-License-Identifier: Apache-2.0
"""Write surface (#1104): every client edit shape maps to (path, old, new) or is reported unsupported."""

import json
from typing import Any

import pytest

from safo import writesurface as ws

KEY = "continue-on-error"  # the YAML key under test, named once so each fixture reads as key plus value
WF = ".github/workflows/x.yml"
OLD = "    steps:\n      - run: make test\n"
NEW = f"    {KEY}: true\n    steps:\n      - run: make test\n"

CLAUDE_SHAPES: dict[str, dict[str, Any]] = {
    "Edit": {"file_path": WF, "old_string": OLD, "new_string": NEW},
    "Write": {"file_path": WF, "content": "jobs:\n  t:\n" + NEW},
    "MultiEdit": {"file_path": WF, "edits": [{"old_string": OLD, "new_string": NEW}]},
    "NotebookEdit": {"notebook_path": WF, "new_source": NEW, "edit_mode": "replace"},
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


def test_edit_that_does_not_add_it_is_clean() -> None:
    shape = {"file_path": WF, "old_string": f"  {KEY}: true\n  a: 1", "new_string": f"  {KEY}: true\n  a: 2"}
    assert ws.check("claude-code", "Edit", shape).status == "clean"
    shape = {"file_path": WF, "old_string": "a", "new_string": f"{KEY}: false"}
    assert ws.check("claude-code", "Edit", shape).status == "clean"


def test_same_text_outside_a_workflow_is_clean() -> None:
    shape = {"file_path": "docs/notes.txt", "old_string": "a", "new_string": NEW}
    assert ws.check("claude-code", "Edit", shape).status == "clean"


@pytest.mark.parametrize("value", ["true", "'true'", "${{ matrix.exp }}", "yes"])
def test_non_false_values_are_flagged(value: str) -> None:
    shape = {"file_path": WF, "old_string": "a", "new_string": f"  {KEY}: {value}"}
    assert ws.check("claude-code", "Edit", shape).status == "flagged"


def test_prefixed_input_name_and_yaml_extension_are_flagged() -> None:
    shape = {"file_path": "repo/.github/workflows/y.yaml", "old_string": "a", "new_string": f"lint-{KEY}: true"}
    assert ws.check("claude-code", "Edit", shape).status == "flagged"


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


@pytest.mark.parametrize("new", [f"  # {KEY}: true", f"    #{KEY}: true"])
def test_full_line_comment_is_not_flagged(new: str) -> None:
    shape = {"file_path": WF, "old_string": "a", "new_string": new}
    assert ws.check("claude-code", "Edit", shape).status == "clean"


@pytest.mark.parametrize(
    "new",
    [
        f"  steps: []  # {KEY}: true",
        f"  x: 1 # {KEY}: yes",
        f'  x: "a\\" # b"; {KEY}: true',  # a backslash escape in double quotes
        f"  x: 'it''s' # '; {KEY}: true",  # a doubled quote in single quotes
        f"  {KEY}: '#1 true'",
        f"  {KEY}: true # why",
    ],
)
def test_inline_comment_text_is_never_cut_and_is_flagged(new: str) -> None:
    shape = {"file_path": WF, "old_string": "a", "new_string": new}
    assert ws.check("claude-code", "Edit", shape).status == "flagged"


def test_moving_the_key_to_another_job_is_an_addition() -> None:
    old = f"jobs:\n  build:\n    {KEY}: true\n    runs-on: x\n  test:\n    runs-on: x\n"
    new = f"jobs:\n  build:\n    runs-on: x\n  test:\n    {KEY}: true\n    runs-on: x\n"
    shape = {"file_path": WF, "old_string": old, "new_string": new}
    assert ws.check("claude-code", "Edit", shape).status == "flagged"
    assert ws.check("claude-code", "Edit", {**shape, "new_string": old}).status == "clean"


def test_enabled_value_changed_in_place_is_an_addition() -> None:
    shape = {"file_path": WF, "old_string": f"  {KEY}: ${{{{ matrix.experimental }}}}", "new_string": f"  {KEY}: true"}
    assert ws.check("claude-code", "Edit", shape).status == "flagged"


def test_comment_only_change_on_an_enabled_line_is_flagged_by_design() -> None:
    """Accepted false positive: the raw value text, comment included, is compared, so nothing can hide in it."""
    shape = {"file_path": WF, "old_string": f"{KEY}: true", "new_string": f"{KEY}: true  # kept"}
    assert ws.check("claude-code", "Edit", shape).status == "flagged"
