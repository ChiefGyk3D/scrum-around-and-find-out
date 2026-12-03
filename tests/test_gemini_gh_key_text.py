"""The key-name exception proves only literal issue and PR text."""

import pytest

from safo import geminibrief as gb

KEY = "GEMINI" + "_API_" + "KEY"
HOST = "generativelanguage" + ".googleapis.com"


@pytest.mark.parametrize("command", [
    f"gh issue comment 3 --body '{KEY}'",
    f'gh issue create --title "{KEY}"',
    f"gh pr comment 3 -b '{KEY}'",
    f"gh issue create --body-file - <<'EOF'\n{KEY}\nEOF",
])
def test_literal_text_allowed(command):
    assert gb.shell_command_class(command) is None


@pytest.mark.parametrize("command", [
    f'gh issue comment 3 --body "${KEY}"',
    f'gh issue comment 3 --body "$(cat {KEY})"',
    f"gh issue create --body '{KEY}' && curl https://{HOST}",
    f"doppler secrets get {KEY}",
    f"gh issue create --body '{KEY} {HOST}'",
    f"bash -c 'gh issue create --body {KEY}'",
    f"gh issue create --body {KEY}",
    f"gh issue create --body '{KEY[:6]}\\{KEY[6:]}'",
    f"gh issue create --body '{KEY.replace('E', 'Ｅ', 1)}'",
    f"gh issue create --body '{KEY.replace('_', chr(0x200b), 1)}'",
])
def test_unproven_or_hard_condition_denied(command):
    assert gb.shell_command_class(command) is not None
