# SPDX-License-Identifier: Apache-2.0
"""Verify lazy conftest fixtures preserve per-test isolation without unused temp trees (#1239)."""

from __future__ import annotations

from pathlib import Path

import pytest

pytest_plugins = ["pytester"]
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def _setup_pytester(pytester: pytest.Pytester) -> None:
    pytester.makeconftest((HERE / "conftest.py").read_text())
    pytester.makeini(
        "[pytest]\n"
        "markers =\n"
        "    needs_ssh_keygen: x\n"
        "    real_pace: x\n"
        f'pythonpath = "{ROOT / "src"}" "{HERE}" "{ROOT / "packaging"}"\n'
    )


def test_lazy_gemini_locations_materialization_and_isolation(pytester: pytest.Pytester) -> None:
    """Lazy gemini_locations creates zero dirs when unused and fresh isolated dirs on demand."""
    _setup_pytester(pytester)
    pytester.makepyfile(
        test_lazy_gemini="""
import os
import pwd
import stat
from pathlib import Path

from safo import gemini

_SEEN: list[Path] = []


def test_01_unused_creates_no_gemini_dirs(tmp_path_factory) -> None:
    base = tmp_path_factory.getbasetemp()
    assert list(base.glob("gemini-keys*")) == []
    assert list(base.glob("gemini-fixed*")) == []


def test_02_direct_call_materializes_and_caches_within_test() -> None:
    real_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    loc1 = gemini.fixed_locations()
    loc2 = gemini.fixed_locations()
    assert loc1 is loc2
    assert loc1.home != real_home
    assert loc1.signers != Path("/etc/safo/gemini-allowed-signers")
    assert stat.S_IMODE((loc1.home / "key").stat().st_mode) == 0o600
    assert stat.S_IMODE(loc1.signers.stat().st_mode) == 0o644
    (loc1.home / "marker.txt").write_text("only-test-2\\n")
    _SEEN.append(loc1.home)


def test_03_requested_fixture_gets_fresh_tree(gemini_locations) -> None:
    assert gemini_locations is gemini.fixed_locations()
    assert gemini_locations.home not in _SEEN
    assert not (gemini_locations.home / "marker.txt").exists()
    _SEEN.append(gemini_locations.home)


def test_04_next_direct_call_never_reuses_paths() -> None:
    loc = gemini.fixed_locations()
    assert loc.home not in _SEEN
"""
    )
    result = pytester.runpytest_subprocess("-p", "no:cacheprovider", "-p", "no:xdist", "-p", "no:cov", "-q")
    result.assert_outcomes(passed=4, failed=0, errors=0, skipped=0)


def test_approval_paths_guard_lazy_tmp_path_and_enforcement(pytester: pytest.Pytester) -> None:
    """_approval_paths_guard skips tmp_path on non-approval tests and still guards matching modules."""
    _setup_pytester(pytester)
    approval_probe = """
import os
import pwd
import subprocess
from pathlib import Path

import pytest

from safo import hooks


def test_blocks_real_approval_paths() -> None:
    real_key = Path(pwd.getpwuid(os.getuid()).pw_dir) / ".ssh" / "safo-model-approval"
    assert not str(hooks.MODEL_SIGNERS).startswith("/etc/safo")
    with pytest.raises(AssertionError, match="real approval path accessed: /etc/safo/model-allowed-signers"):
        open("/etc/safo/model-allowed-signers")
    with pytest.raises(AssertionError, match="real approval path accessed:.*safo-model-approval"):
        real_key.stat()
    with pytest.raises(AssertionError, match="real approval path accessed: /etc/safo/model-allowed-signers"):
        subprocess.run(["ssh-keygen", "-Y", "sign", "-f", "/etc/safo/model-allowed-signers"], check=False)
"""
    pytester.makepyfile(
        test_non_approval="""
def test_no_unused_tmp_path(request, tmp_path_factory) -> None:
    assert "tmp_path" not in request.fixturenames
    assert list(tmp_path_factory.getbasetemp().glob("test_no_unused_tmp_path*")) == []
""",
        test_keyapproval_probe=approval_probe,
        test_askpass_probe=approval_probe,
        test_approve_command=approval_probe,
    )
    result = pytester.runpytest_subprocess("-p", "no:cacheprovider", "-p", "no:xdist", "-p", "no:cov", "-q")
    result.assert_outcomes(passed=4, failed=0, errors=0, skipped=0)
