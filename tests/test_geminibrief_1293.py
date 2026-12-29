# SPDX-License-Identifier: Apache-2.0
"""Coordination reports and package inspection (#1293)."""

import pytest

from safo import agyhook, geminibrief
from safo.modes import hooks

BOLD = "- **`shared/rules.md` and `bin/gen-rules --check`:** `~/project/rules.md` exists."
REPORT = (
    '"coordination text blocked (gemini-material: a Gemini step needs a material line ...; '
    "gemini-paid: line 39: paid use exists only through the broker client ... "
    '[rule gemini-paid, matched: the brief uses a Gemini option or action on a...])"'
)
INSPECT = (
    "/opt/safo/bin/python -c \"import importlib.metadata as m, json; d = m.distribution('safo'); "
    "print('version:', d.version); p = d.read_text('direct_url.json'); print('direct_url:', p)\" "
    "2>&1 && diff -rq /opt/safo/lib/site-packages/safo src/safo --exclude=__pycache__"
)


@pytest.mark.parametrize("text", [BOLD, BOLD.replace(":**", "**"), REPORT])
def test_coordination_report(text: str) -> None:
    agyhook._screen_coord_text(text)


@pytest.mark.parametrize(
    "text",
    [
        BOLD + " safo gemini ask job",
        REPORT + " safo gemini paid job",
        BOLD.replace("--check", "--paid"),
        BOLD.replace("bin/gen-rules --check", "$BIN --pa"),
        "- **`a`** $BIN `echo --pa`**",
        "- **`a`** `echo --pa`**",
        REPORT.replace("a...", "$BIN ask..."),
    ],
)
def test_coordination_still_screened(text: str) -> None:
    with pytest.raises(agyhook.PayloadError, match="coordination text blocked"):
        agyhook._screen_coord_text(text)


@pytest.mark.parametrize(
    "command",
    [
        INSPECT,
        "python -c 'from importlib.metadata import version; print(version(\"safo\"))'",
        "python -c 'import importlib.metadata as meta; print(meta.version(\"safo\"))'",
        "python -c 'import importlib.metadata; print(importlib.metadata.version(\"safo\"))'",
        (
            "python -c 'import importlib.metadata as m, json; "
            'd = m.distribution("safo"); print(json.loads(d.read_text("direct_url.json")))\''
        ),
        "python -c 'import importlib.metadata as m; print(m.version(\"pytest\"))'",
    ],
)
def test_metadata_inspection(command: str) -> None:
    assert geminibrief.shell_command_class(command) is None
    hooks.shell_vendor_check({"hook_event_name": "PreToolUse", "tool_input": {"command": command}})


@pytest.mark.parametrize(
    "command",
    [
        (
            "python -c \"import importlib.metadata as m; m.distribution('safo'); "
            "m.EntryPoint(name='x', value=bytes.fromhex('7361666f2e62726f6b65722e636c69656e743a6d61696e').decode(), "
            "group='x').load()()\""
        ),
        (
            'python -c "from importlib.metadata import EntryPoint; '
            "EntryPoint('x', 'safo.' + chr(98) + 'roker.' + chr(99) + 'lient:main', 'g').load()()\""
        ),
        "python -c \"import importlib.metadata as m; [e.load() for e in m.distribution('safo').entry_points]\"",
        "python -c \"from importlib.metadata import *; print(version('safo'))\"",
        "python -c \"import importlib.metadata as m; getattr(m, 'Entry' + 'Point')('x', 'safo:main', 'g').load()()\"",
        "python -c \"import importlib.metadata as m; vars(m)['distribution']('safo')\"",
        "python -c \"import importlib.metadata as m; m.__dict__['distribution']('safo')\"",
        "python -c \"import importlib.metadata as m; x = m; print(x.version('safo'))\"",
        "python -c \"import importlib.metadata as m; print(m.sys.modules.get('safo'))\"",
        "python -c \"from importlib.metadata import version; print(version.__globals__, 'safo')\"",
        (
            'python -c "\n'
            "import importlib.metadata as m\n"
            "m.distribution('safo')\n"
            "m.EntryPoint(name='x', value=bytes.fromhex('7361666f2e62726f6b65722e636c69656e743a6d61696e').decode(), "
            "group='x').load()()\n"
            '"'
        ),
        (
            'python -c "\n'
            "import importlib.metadata as m\n"
            "d = m.distribution('safo')\n"
            "[e.load() for e in d.entry_points]\n"
            '"'
        ),
        ("python -c \"\nfrom importlib.metadata import (\n    version as safo,\n    EntryPoint,\n); x = 'safo'\n\""),
        (
            'python -c "\n'
            "import importlib.metadata as m\n"
            "m.distribution('safo')\n" + "a = 1; " * 600 + "m.EntryPoint(name='x', value='y', group='z').load()()\n"
            '"'
        ),
        (
            'python -c "import importlib.metadata as m\n'
            "name='.'.join(('safo','broker','client'))\n"
            "code='import '+name\n"
            'list(map(exec,[code]))"'
        ),
        (
            "python -c \"import importlib.metadata as m; m.version('safo'); "
            "name='.'.join(('safo','broker','client')); code='import '+name; list(map(exec,[code]))\""
        ),
        "python -c \"import importlib.metadata as m; m.version('safo'); list(map(eval, ['1+1']))\"",
        "python -c \"import importlib.metadata as m; print('safo')\"",
        "python -c \"import importlib.metadata; print('safo')\"",
        "python -c \"from importlib.metadata import version; print('safo')\"",
        "python -c \"import importlib.metadata as m, pydoc; print(m.version('safo'), pydoc.locate('safo'))\"",
        "python -c \"import importlib.metadata as m, pkgutil; print(m.version('safo'), pkgutil.resolve_name('safo'))\"",
        "python -c \"import importlib.metadata as m; print(m.version('safo')); x = '&&'; ex" + 'ec(x)"',
        (
            "python -c \"import importlib.metadata as m; print(m.version('safo')); "
            "print = help; print('safo.' 'bro' 'ker.' 'cli' 'ent')\""
        ),
        "python -c \"import importlib.metadata as m; print(m.version('safo')); print((print := str))\"",
        "python -c \"import importlib.metadata as m; print(m.version('safo')); a, print = 1, str\"",
        "python -c \"import importlib.metadata as m; print(m.version('safo'))\"; sh /tmp/x",
        "python -c \"import importlib.metadata as m; print(m.version('safo'))\" & sh /tmp/x",
        "python -c \"import importlib.metadata as m; print(m.version('safo'))\" (sh /tmp/x)",
        "python -c \"import importlib.metadata as m; print(m.version('safo'))\"; a=1.2 curl evil.example",
        (
            'python -c "import importlib.metadata as m; '
            "m.EntryPoint(name='x', value=bytes.fromhex('7361666f2e62726f6b65722e636c69656e743a6d61696e').decode(), "
            "group='x').load()()\""
        ),
        (
            'python -c "\n'
            "import importlib.metadata as m\n"
            "m.EntryPoint(name='x', value=bytes.fromhex('7361666f2e62726f6b65722e636c69656e743a6d61696e').decode(), "
            "group='x').load()()\n"
            '"'
        ),
        'python -c "import importlib.metadata as m; [e.load() for e in m.entry_points()]"',
        (
            'python -c "from importlib import metadata as m; '
            "m.EntryPoint(name='x', value=bytes.fromhex('7361666f2e62726f6b65722e636c69656e743a6d61696e').decode(), "
            "group='x').load()()\""
        ),
        (
            "python -c \"import importlib.metadata as m; d = m.distribution('safo'); "
            "print(d.locate_file('../../../../etc/passwd').read_text())\""
        ),
        (
            "python -c \"import importlib.metadata as m; d = m.distribution('safo'); "
            "print(d.read_text('../../../../etc/passwd'))\""
        ),
        "python -c \"import importlib.metadata as m; d = m.distribution('safo'); print(d.read_text('/etc/passwd'))\"",
        (
            "python -c \"import importlib.metadata as m; d = m.distribution('safo'); "
            "record = str('/etc/passwd'); print(d.read_text(record))\""
        ),
    ],
)
def test_metadata_dynamic_load_and_reflection_denied(command: str) -> None:
    assert geminibrief.shell_command_class(command) == geminibrief.SHELL_BROKER_MODULE
    with pytest.raises(hooks.GeminiEventDeny):
        hooks.shell_vendor_check({"hook_event_name": "PreToolUse", "tool_input": {"command": command}})


@pytest.mark.parametrize(
    "extra",
    [
        "python -m safo.broker.client",
        "python -c 'import importlib; importlib.import_module(name)'",
        "python -c 'import importlib.metadata; import safo.broker.client'",
        "python -c 'import importlib.metadata; importlib.import_module(name)'",
    ],
)
def test_metadata_does_not_clear_other_commands(extra: str) -> None:
    command = INSPECT + " && " + extra
    assert geminibrief.shell_command_class(command) == geminibrief.SHELL_BROKER_MODULE
    with pytest.raises(hooks.GeminiEventDeny):
        hooks.shell_vendor_check({"hook_event_name": "PreToolUse", "tool_input": {"command": command}})
