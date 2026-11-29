# SPDX-License-Identifier: Apache-2.0
"""The OpenSSH client (`ssh-keygen`) is optional for the test suite.

A test that only needs some key material makes it in process (`geminidata.make_key`, `installdata.make_key`) and runs
without the binary. A test that really runs the binary, or checks a signature with it, carries the `needs_ssh_keygen`
marker: when the binary is absent it is skipped with a stated reason (never passed, never an error), and the run ends
with a line that counts the skips. The candidate paths are the ones `safo.geminisign.ssh_keygen` accepts.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Sequence
from typing import Any

import pytest

MARKER = "needs_ssh_keygen"
CANDIDATES = ("/usr/bin/ssh-keygen", "/bin/ssh-keygen", "/usr/local/bin/ssh-keygen")
REASON = "needs the OpenSSH client (ssh-keygen), which is not installed in a system directory"


SIMULATE_ENV = "SAFO_TEST_NO_SSH_KEYGEN"


def simulating_absence() -> bool:
    return os.environ.get(SIMULATE_ENV) == "1"


def resolve() -> str | None:
    """The first candidate that is an executable file (the lookup `safo.geminisign.ssh_keygen` makes), else None."""
    if simulating_absence():
        return None
    return next((path for path in CANDIDATES if os.path.isfile(path) and os.access(path, os.X_OK)), None)


def binary_present() -> bool:
    return resolve() is not None


def skip_marked_absent(items: Sequence[Any], *, present: bool) -> int:
    """Add a skip to every item that carries the marker when the binary is absent; return how many were marked."""
    if present:
        return 0
    marked = 0
    for item in items:
        if item.get_closest_marker(MARKER) is not None:
            item.add_marker(pytest.mark.skip(reason=REASON))
            marked += 1
    return marked


def install_absence_simulation() -> None:
    """Make the binary look absent to this process (test seam, only when SAFO_TEST_NO_SSH_KEYGEN=1): the production
    lookup finds no candidate, and starting a program named ssh-keygen fails as it would without the file. A test that
    needs the binary but carries no marker then fails loudly here instead of passing on a machine that has it. A child
    process (git) still finds it through PATH: run without it in PATH as well, see docs/prerequisites.md."""
    from safo import geminisign

    gone = "/nonexistent/ssh-keygen"  # test seam: nothing is found at any of the three candidate paths
    geminisign._SSH_KEYGEN = (gone, gone, gone)
    real_init = subprocess.Popen.__init__

    def guarded(self: Any, args: Any, *rest: Any, **kwargs: Any) -> None:
        first = args if isinstance(args, (str, bytes, os.PathLike)) else (args[0] if args else "")
        if os.path.basename(os.fsdecode(first)) == "ssh-keygen":
            raise FileNotFoundError(2, "No such file or directory (simulated: no ssh-keygen)", os.fsdecode(first))
        real_init(self, args, *rest, **kwargs)

    subprocess.Popen.__init__ = guarded  # type: ignore[method-assign]  # test seam, installed once per process
