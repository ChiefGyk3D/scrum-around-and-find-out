# SPDX-License-Identifier: Apache-2.0
"""#1357: three live false positives of the brief guard on prompts that run no Gemini step, found by the sister
repository's reviews, with every hostile bypass kept blocked.

1. A review prompt that names `safo` in prose, runs `python3 scripts/x.py` on another line and quotes a regular
   expression with a noncapturing group after `exec` on a third was refused as "the broker client module".
   The whole-text dynamic-import rule read regex group syntax and an empty call mention as calls with arguments.
2. GitHub Actions expression syntax in Markdown inline code (`${{ inputs.name }}`) at the start of a brief line was read
   as an expansion at the command position. (Fixed on main by #1339 Batch B; pinned here with the sanitized shape.)
3. An inlined `git diff` of a shell script was refused for "a variable or escape sequence that is the command": the
   `case` pattern line `+ "$a" | "$a"/*) ;;` made the word after `|` look like a pipeline command.

Every fixture is a sanitized shape of the saved reproducer, never the saved text itself.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from codexrundata import make_world
from safo import codexrun, dispatchcheck
from safo import geminibrief as gb
from safo.gemini import PaidOnlyThroughBroker
from safo.geminibrief import (
    _BM_DYNAMIC,
    Tok,
    _expansion_at_command,
    _lex,
    _views,
    broker_module_route,
    findings,
)
from test_dispatch_check import write_tracked_agents


def _rules(brief: str, prose: bool = True) -> set[str]:
    return {rule for rule, _ in findings(brief, PaidOnlyThroughBroker(), (), None, prose=prose)}


def _route(text: str) -> bool:
    views: list[str] = []
    for line in text.splitlines():
        _, _, low, pre_low, _ = _views(line)
        views.extend((low, pre_low))
    return broker_module_route(views)


# -- 1. "the broker client module" with no Gemini, broker or client word in the text ---------------------------------

SAFO_PROSE = "- the reusable workflow is a thin wrapper: the inputs callers pass, the pinned safo call and the egress\n"
PYTHON_SCRIPT = "- gate command: `python3 scripts/check_docs.py --check && ruff check --no-cache .`\n"
REGEX_EXEC = "- if any(re.match(r'^exec" + "(?:s|$)', line) for line in code_lines[:-1]):\n"
REGEX_EVAL = "- re.search(r'eval" + "(?=x)', text)\n"
EMPTY_EXEC = "- the builtin exec" + "() is never used by the wrapper\n"
EMPTY_EVAL_SPACED = "- the builtin eval" + "( ) is never used by the wrapper\n"

BENIGN_ROUTE_TEXT = [
    SAFO_PROSE + PYTHON_SCRIPT + REGEX_EXEC,
    SAFO_PROSE + PYTHON_SCRIPT + REGEX_EVAL,
    SAFO_PROSE + PYTHON_SCRIPT + EMPTY_EXEC,
    SAFO_PROSE + PYTHON_SCRIPT + EMPTY_EVAL_SPACED,
    SAFO_PROSE + PYTHON_SCRIPT + REGEX_EXEC + EMPTY_EXEC + REGEX_EVAL,
]


@pytest.mark.parametrize("brief", BENIGN_ROUTE_TEXT)
@pytest.mark.parametrize("prose", [True, False])
def test_regex_group_and_empty_exec_mentions_do_not_name_the_broker_module(brief: str, prose: bool) -> None:
    assert _rules(brief, prose=prose) == set()
    assert _route(brief) is False


def test_large_review_prompt_with_the_three_pieces_on_distant_lines_passes_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = make_world(tmp_path)
    write_tracked_agents(world.home / ".config" / "safo" / "agents.yaml")
    monkeypatch.setattr(dispatchcheck, "make_resolver", lambda ctx: lambda ref: "open")
    filler = "- neutral review note about a workflow input and its default value\n" * 40
    body = (
        "issue: owner/repo#7\n"
        "local-llm: n/a - code and implementation work\n"
        "research: n/a - local diff review\n\n" + PYTHON_SCRIPT + filler + SAFO_PROSE + filler + REGEX_EXEC + filler
    )
    prompt = world.write_prompt(body, "security-review.md")
    loaded = codexrun.read_prompt(str(prompt), str(world.home))
    codexrun.require_dispatch_ok(loaded, "security", str(world.home), data_class="public")
    assert _rules(body, prose=True) == set()
    assert _rules(body, prose=False) == set()


@pytest.mark.parametrize(
    "line",
    [
        "- exec" + "(payload)\n",
        "- eval" + "(payload)\n",
        "- exec (payload)\n",
        "- exec" + "((payload))\n",
        "- exec" + "(compile(src, 'x', 'exec'))\n",
        "- importlib.import_module(name)\n",
        "- runpy.run_module(name)\n",
        "- __import__(name)\n",
        REGEX_EXEC + "- exec" + "(code)\n",
    ],
)
@pytest.mark.parametrize("prose", [True, False])
def test_real_dynamic_calls_beside_safo_and_python_stay_blocked(line: str, prose: bool) -> None:
    brief = SAFO_PROSE + PYTHON_SCRIPT + line
    assert _rules(brief, prose=prose) != set()
    assert _route(brief) is True


HOSTILE_BROKER_BUILDS = [
    "python3 - <<EOF\nimport importlib\nn = 'safo.' + 'broker'\nm = importlib.import_module(n + '.cl' + 'ient')\nEOF\n",
    "python3 - <<EOF\nn = 'safo.' + 'broker'\nexec" + "('import ' + n + '.cl' + 'ient')\nEOF\n",
    'python3 -c "exec' + "('import safo.' + 'broker.client')\"\n",
    'python3 -I -c \'import importlib; importlib.import_module("saf" + "o.br" + "oker.client")\'\n',
    "python3 -I -m safo.broker.client paid --model m --job j\n",
]


@pytest.mark.parametrize("brief", HOSTILE_BROKER_BUILDS)
@pytest.mark.parametrize("prose", [True, False])
def test_broker_module_builds_stay_blocked(brief: str, prose: bool) -> None:
    assert "gemini-paid" in _rules(brief, prose=prose)
    assert _route(brief) is True


def test_dynamic_pattern_matches_calls_with_an_argument_only() -> None:
    for benign in ("r^exec" + "(?:s|$)", "eval" + "(?=x)", "exec" + "()", "eval" + "( )", "exec" + "(?!y)"):
        assert _BM_DYNAMIC.search(benign) is None, benign
    for hostile in ("exec" + "(x)", "eval (x)", "exec" + "((x))", "exec" + "(compile(a, b, c))", "x; eval" + "(y)"):
        assert _BM_DYNAMIC.search(hostile) is not None, hostile


# -- 2. GitHub Actions expression syntax in Markdown inline code --------------------------------------------------

GHA_SURFACE = (
    "Record the receipt via `safo-review-gate record --worktree . --base origin/main` "
    "and do NOT put .gemini inside the prompt text itself!\n"
    "Commit with `Co-Authored-By: Gemini <noreply@google.com>` and American English only.\n"
)
GHA_BENIGN_LINES = [
    "`${{ github.event.inputs.name }}` must reach the script through env only.\n",
    "`${{ inputs.cmd }} --flag` would run an attacker string.\n",
    "- `${{ secrets.TOKEN }}` stays in `env:` and never in a `run:` body.\n",
    "Use `${{ matrix.os }}` and `${{ runner.temp }}` only in `with:` keys.\n",
    "   - Reusable `workflow_call` workflow with `permissions: contents: read`, `disable-sudo: true`, `shell: bash`, "
    "zero `${{ }}` in `run:` blocks (`env:`-only wiring), SHA-pinned actions with `# vX.Y.Z` comments.\n",
]


@pytest.mark.parametrize("line", GHA_BENIGN_LINES)
@pytest.mark.parametrize("prose", [True, False])
def test_github_actions_expression_in_inline_code_is_not_a_command(line: str, prose: bool) -> None:
    assert _rules(GHA_SURFACE + line, prose=prose) == set()


GHA_HOSTILE_LINES = [
    "`${{ inputs.x }}` safo gemini paid --model m --prompt-file p.md\n",
    "run: ${{ inputs.x }} gemini ask --paid --model m --prompt-file p.md\n",
    "$CMD gemini ask --paid --model m\n",
    "- $TOOL ask --paid --model m\n",
    "${{ inputs.cmd }} --paid --model m\n",
    "`$CMD gemini ask --paid --model m`\n",
    "`${{ inputs.cmd }} gemini ask --paid --model m`\n",
]


@pytest.mark.parametrize("line", GHA_HOSTILE_LINES)
@pytest.mark.parametrize("prose", [True, False])
def test_expression_or_variable_built_gemini_commands_stay_blocked(line: str, prose: bool) -> None:
    assert "gemini-paid" in _rules(GHA_SURFACE + line, prose=prose)


# -- 3. shell variables inside an inlined git diff -----------------------------------------------------------------

DIFF_HEAD = "Review this diff for the safo security gate. Report only real findings.\n\n```diff\n"
DIFF_TAIL = "```\n"
DIFF_BASE = (
    '+  real_temp=$(cd -P -- "$rtemp" 2>/dev/null && pwd -P)\n'
    '+  real_parent=$(cd -P -- "$parent" 2>/dev/null && pwd -P)\n'
    "+  case $real_parent in\n"
)
DIFF_PATTERN = '+    "$real_temp" | "$real_temp"/*) ;;\n'
DIFF_END = "+    *) return 2 ;;\n+  esac\n"


def _diff(body: str) -> str:
    lines = body.splitlines()
    old = sum(line.startswith(("-", " ")) for line in lines)
    new = sum(line.startswith(("+", " ")) for line in lines)
    return DIFF_HEAD + f"@@ -1,{old} +1,{new} @@\n" + body + DIFF_TAIL


BENIGN_DIFFS = [
    _diff(DIFF_BASE + DIFF_PATTERN + DIFF_END),
    'Review safo.\ncase $real_parent in\n    "$real_temp" | "$real_temp"/*) ;;\nesac\n',
    _diff(DIFF_BASE + '+    "$real_temp"|"$real_temp"/*);;\n' + DIFF_END),
    _diff(DIFF_BASE + '+    "$real_temp" | "$real_temp"/* | "$other") ;;\n' + DIFF_END),
    _diff('-  case $real_parent in\n-    "$real_temp" | "$real_temp"/*) ;;\n-  esac\n'),
    _diff(DIFF_BASE + "+    inner)\n+      case $x in\n+        one) : ;;\n+      esac ;;\n" + DIFF_PATTERN + DIFF_END),
    _diff("+  out=$(\n+    date\n+  )\n" + DIFF_BASE + DIFF_PATTERN + DIFF_END),
    _diff(DIFF_BASE + "+  x=$(date)\n" + DIFF_PATTERN + DIFF_END),
    _diff("+# a note (see below\n" + DIFF_BASE + DIFF_PATTERN + DIFF_END),
    _diff("+  _helper() {\n+    :\n+  }\n" + DIFF_BASE + DIFF_PATTERN + DIFF_END),
]


@pytest.mark.parametrize("brief", BENIGN_DIFFS)
@pytest.mark.parametrize("prose", [True, False])
def test_case_pattern_lines_in_an_inlined_diff_do_not_false_positive(brief: str, prose: bool) -> None:
    assert _rules(brief, prose=prose) == set()


def test_security_class_dispatch_accepts_an_inlined_shell_diff(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    world = make_world(tmp_path)
    write_tracked_agents(world.home / ".config" / "safo" / "agents.yaml")
    monkeypatch.setattr(dispatchcheck, "make_resolver", lambda ctx: lambda ref: "open")
    body = (
        "issue: owner/repo#7\n"
        "local-llm: n/a - code and implementation work\n"
        "research: n/a - local diff review\n\n" + BENIGN_DIFFS[0]
    )
    prompt = world.write_prompt(body, "security-review.md")
    loaded = codexrun.read_prompt(str(prompt), str(world.home))
    codexrun.require_dispatch_ok(loaded, "security", str(world.home), data_class="public")


HOSTILE_DIFFS = [
    # A Markdown bullet outside a diff hunk has no deletion marker.
    'Review safo.\ncase $real_parent in\n-    "$real_temp" | "$real_temp"/*) ;;\nesac\n',
    # the same words as a plain line (no diff prefix) are a pipeline into a variable command
    _diff(DIFF_BASE + '    "$real_temp" | "$real_temp"/*) ;;\n' + DIFF_END),
    # a real pipeline into a variable command, not a pattern list
    _diff(DIFF_BASE + '+    echo hi | "$real_temp" arg\n' + DIFF_END),
    # the closer is followed by a command that is built from a variable
    _diff(DIFF_BASE + '+    "$a" | "$b") "$real_temp" arg ;;\n' + DIFF_END),
    # an earlier line left a command substitution open, so the `)` closes it and the word after `|` runs
    _diff("+  out=$(\n" + DIFF_BASE + DIFF_PATTERN + DIFF_END),
    _diff("+  out=$(\n+    date\n-  )\n" + DIFF_BASE + DIFF_PATTERN + DIFF_END),
    _diff('+  out=$(\n+    true | "$real_temp")\n' + DIFF_BASE),
    _diff("+  (\n" + '+    true | "$real_temp")\n' + DIFF_BASE),
    # a `case` pattern earlier on the line must not hide the open command substitution
    _diff('+  out=$( case y in a) ;; esac\n+    true | "$real_temp")\n' + DIFF_BASE),
    _diff('+  case y in\n+    a) out=$(\n+    true | "$real_temp")\n' + DIFF_BASE),
    # an unterminated quote, then a long line, may hide an opener
    _diff('+  out="$(\n+    true | "$real_temp")"\n' + DIFF_BASE),
    _diff("+  x=$(" + "a" * 4100 + '\n+    true | "$real_temp")\n' + DIFF_BASE),
]


@pytest.mark.parametrize("brief", HOSTILE_DIFFS)
@pytest.mark.parametrize("prose", [True, False])
def test_variable_commands_in_a_diff_stay_blocked(brief: str, prose: bool) -> None:
    assert "gemini-paid" in _rules(brief, prose=prose)


def _tokens(text: str) -> list[Tok]:
    tokens = _lex(text)
    assert tokens is not None
    return tokens


@pytest.mark.parametrize(
    ("text", "closer"),
    [
        ('"$a" | "$b"/*) ;;', 3),
        ('"$a")', 1),
        ('"$a");;', 1),
        ("*.txt | *.md)", 3),
    ],
)
def test_case_pattern_end_finds_only_a_pure_pattern_list(text: str, closer: int) -> None:
    assert gb._case_pattern_end(_tokens(text), text) == closer


@pytest.mark.parametrize(
    "text",
    [
        'echo hi | "$a")',
        '"$a" && "$b")',
        '"$a" "$b")',
        '"$(evil)" | x)',
        '"$a" | `evil`)',
        '"$a" |',
        '"$a" | "$b"',
        '(a) "$b"',
        "",
    ],
)
def test_case_pattern_end_refuses_anything_else(text: str) -> None:
    assert gb._case_pattern_end(_tokens(text), text) is None


@pytest.mark.parametrize(
    "text",
    [
        'real_temp=$(cd -P -- "$rtemp" 2>/dev/null && pwd -P)',
        "# a note (see below",
        "_helper() {",
        "diff <(ls a) <(ls b)",
        "echo $((1 + 2))",
        "plain words only",
        "case $x in a) y=1 ;; esac",
    ],
)
def test_lines_that_leave_nothing_open(text: str) -> None:
    assert gb._paren_balance(text, prose=True) == 0


@pytest.mark.parametrize(
    "text",
    [
        "out=$(",
        "(",
        "cat <(",
        'out="$(',
        "case y in a) out=$(",
        "out=$( case y in a) ;; esac",
        "echo $(( 1 +",
    ],
)
def test_lines_that_may_leave_a_paren_open(text: str) -> None:
    assert gb._paren_balance(text, prose=True) != 0


def test_expansion_at_command_requires_case_context_and_matching_prefix() -> None:
    pattern = '+    "$a" | "$a"/*) ;;'
    assert _expansion_at_command(pattern) is True
    assert _expansion_at_command(pattern, case_ok=True) is True
    assert _expansion_at_command('    "$a" | "$a"/*) ;;', case_ok=True) is False
    assert _expansion_at_command(pattern, case_ok=True, in_hunk=True) is False
    assert _expansion_at_command('    "$a" | "$a"/*) ;;', case_ok=True, in_hunk=True) is True
    assert _expansion_at_command('+    "$a" | "$b") "$c" x ;;', case_ok=True, in_hunk=True) is True
    assert _expansion_at_command('+    echo | "$a" x', case_ok=True, in_hunk=True) is True
