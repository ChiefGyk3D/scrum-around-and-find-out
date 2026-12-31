# SPDX-License-Identifier: Apache-2.0
"""Only visible shell case context can justify skipping a diff pattern (#1357)."""

import pytest

from safo.gemini import PaidOnlyThroughBroker
from safo.geminibrief import findings


def _blocked(body: str, prose: bool, side: str = "+") -> bool:
    brief = f'Review this diff for the safo security gate.\n```diff\n{body}{side}    true | "$CMD")\n```\n'
    return any(rule == "gemini-paid" for rule, _ in findings(brief, PaidOnlyThroughBroker(), (), None, prose=prose))


@pytest.mark.parametrize("prose", [True, False])
@pytest.mark.parametrize(
    "body",
    [
        "@@ -8,0 +9 @@\n",
        "@@ -8,0 +9,2 @@\n+# case $x in\n",
        "@@ -8,0 +9,2 @@\n+  # case $x in\n",
        '@@ -8,0 +9,2 @@\n+  echo "case $x in"\n',
        "@@ -8,0 +9,2 @@\n+  'case' $x in\n",
        "@@ -8,0 +9,2 @@\n+  case $x 'in'\n",
        "@@ -8,0 +9,2 @@\n+  case $x inside\n",
        "@@ -8,0 +9,2 @@\n+  echo case $x in\n",
        "@@ -1 +1 @@\n case $x in\n@@ -8,0 +9 @@\n",
        "case $x in\n```\n```diff\n",
        "+case $x in\ndiff --git a/foo b/foo\n",
        "+case $x in\n+esac\n",
        "+case $x in a) : ;; esac\n",
        "+case $x in\n+  out=$(\n",
        "+case $x in\n+  (\n",
    ],
)
def test_partial_diff_blocks_variable_command(body: str, prose: bool) -> None:
    assert _blocked(body, prose)


@pytest.mark.parametrize("prose", [True, False])
@pytest.mark.parametrize("header,side", [("-", "+"), ("+", "-")])
def test_opposite_side_case_blocks_variable_command(header: str, side: str, prose: bool) -> None:
    assert _blocked(f"@@ -8 +9 @@\n{header}case $x in\n", prose, side)
    assert _blocked(f"{header}  case $x in\n", prose, side)


@pytest.mark.parametrize("prose", [True, False])
@pytest.mark.parametrize("side", ["+", "-"])
def test_plain_case_cannot_authorize_markdown_bullet(side: str, prose: bool) -> None:
    assert _blocked("  case $x in\n", prose, side)


@pytest.mark.parametrize("prose", [True, False])
@pytest.mark.parametrize("side", ["+", "-"])
def test_completed_hunk_cannot_authorize_markdown_bullet(side: str, prose: bool) -> None:
    assert _blocked("@@ -1 +1 @@\n case $x in\n", prose, side)


@pytest.mark.parametrize("prose", [True, False])
def test_both_nested_cases_close_on_one_line(prose: bool) -> None:
    body = "@@ -1,0 +1,6 @@\n+case $x in\n+  outer)\n+    case $y in\n+      inner) : ;;\n+    esac ;; esac\n"
    assert _blocked(body, prose)


@pytest.mark.parametrize("prose", [True, False])
@pytest.mark.parametrize(
    "prefix,side",
    [
        ("@@ -8,0 +9,2 @@\n+", "+"),
        ("@@ -8,2 +9,0 @@\n-", "-"),
        ("@@ -8 +9,2 @@\n ", "+"),
        ("@@ -8,2 +9 @@\n ", "-"),
    ],
)
def test_visible_case_allows_pattern(prefix: str, side: str, prose: bool) -> None:
    assert not _blocked(prefix + "  case $x in\n", prose, side)


@pytest.mark.parametrize("prose", [True, False])
@pytest.mark.parametrize(
    "body",
    [
        "+cat <<'EOF'\n+case $x in\n+EOF\n",
        '+cat <<"EOF"\n+case $x in\n+EOF\n',
        "+cat <<EOF\n+case $x in\n+EOF\n",
        "+cat <<\\EOF\n+case $x in\n+EOF\n",
        "+cat <<\n+case $x in\n",
        "+cat <<'EOF\n+case $x in\n+EOF\n",
        "+cat <<-EOF\n+\tcase $x in\n+\tEOF\n",
        "+cat <<EOF\n+case $x in\n",
    ],
)
def test_heredoc_case_cannot_authorize_pattern(body: str, prose: bool) -> None:
    assert _blocked(f"@@ -8,0 +9,{len(body.splitlines()) + 1} @@\n{body}", prose)


@pytest.mark.parametrize("prose", [True, False])
def test_heredoc_only_masks_context_header_on_its_own_side(prose: bool) -> None:
    body = "-cat <<EOF\n case $x in\n"
    assert _blocked("@@ -8,3 +9 @@\n" + body, prose, "-")
    assert not _blocked("@@ -8,2 +9,2 @@\n" + body, prose, "+")


@pytest.mark.parametrize("prose", [True, False])
@pytest.mark.parametrize(
    "prefix",
    [
        "@@ -8,0 +9,3 @@\n+cat <<<EOF\n",
        "@@ -8,0 +9,3 @@\n+echo '<<EOF'\n",
        "@@ -8,0 +9,3 @@\n+echo ok # <<EOF\n",
        "@@ -8,0 +9,4 @@\n+cat <<-EOF\n+\tEOF\n",
        "@@ -8,0 +9,4 @@\n+cat <<\\EOF\n+EOF\n",
        "@@ -1,0 +1 @@\n+cat <<EOF\n@@ -8,0 +9,2 @@\n",
        "+cat <<EOF\n```\n```diff\n@@ -8,0 +9,2 @@\n",
        "+cat <<EOF\ndiff --git a/foo b/foo\n@@ -8,0 +9,2 @@\n",
    ],
)
def test_real_case_after_heredoc_or_here_string_allows_pattern(prefix: str, prose: bool) -> None:
    assert not _blocked(prefix + "+case $x in\n", prose)
