# SPDX-License-Identifier: Apache-2.0
"""Only visible shell case context can justify skipping a diff pattern (#1357)."""

import pytest

from safo.gemini import PaidOnlyThroughBroker
from safo.geminibrief import findings


def _blocked(body: str, prose: bool) -> bool:
    brief = "Review this diff for the safo security gate.\n```diff\n" + body + '+    true | "$CMD")\n```\n'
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
        "+case $x in\n+esac\n",
        "+case $x in a) : ;; esac\n",
        "+case $x in\n+  out=$(\n",
        "+case $x in\n+  (\n",
    ],
)
def test_partial_diff_blocks_variable_command(body: str, prose: bool) -> None:
    assert _blocked(body, prose)


@pytest.mark.parametrize("prose", [True, False])
@pytest.mark.parametrize("prefix", ["@@ -8,0 +9,2 @@\n+", "@@ -8 +9,2 @@\n ", "@@ -8 +9 @@\n-", ""])
def test_visible_case_allows_pattern(prefix: str, prose: bool) -> None:
    assert not _blocked(prefix + "  case $x in\n", prose)
