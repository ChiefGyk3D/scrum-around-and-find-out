# SPDX-License-Identifier: Apache-2.0
"""Shared data for the per-machine heavy-work mode tests (#1356)."""

from __future__ import annotations

from pathlib import Path

LOCAL_DISABLED = "version: 1\nheavy_work:\n  enabled: false\n"
LOCAL_TARGET = "version: 1\nheavy_work:\n  enabled: true\n  target: local\n"
REMOTE = "version: 1\nheavy_work:\n  enabled: true\n  target: runner-ra-remote\n"
BAD_BODIES = (
    "version: 1\nheavy_work:\n  enabled: [false\n",  # malformed YAML
    "version: 2\nheavy_work:\n  enabled: false\n",  # wrong version
    "version: 1\nheavy_work:\n  enabled: maybe\n",  # not a bool
    "version: 1\nheavy_work:\n  enabled: false\n  bogus: 1\n",  # unknown key
    "version: 1\nheavy_work:\n  target: 'a b'\n",  # bad target name
    "",  # empty file
    "- just\n- a list\n",  # wrong top-level shape
    "version: 1\nheavy_work:\n  enabled: &a false\n  preflight: *a\n",  # alias
)


def put_heavy(home: Path, body: str | bytes, mode: int = 0o600) -> Path:
    folder = home / ".config" / "safo"
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = folder / "heavy.yaml"
    if isinstance(body, bytes):
        path.write_bytes(body)
    else:
        path.write_text(body, encoding="utf-8")
    path.chmod(mode)
    return path


def env_for(home: Path, **extra: str) -> dict[str, str]:
    return {"HOME": str(home), **extra}


def marker_script(tmp_path: Path, code: int = 1) -> tuple[str, Path]:
    marker = tmp_path / f"ran-{code}"
    script = tmp_path / f"status-{code}"
    script.write_text(f"#!/bin/sh\n: > '{marker}'\nexit {code}\n")
    script.chmod(0o700)
    return str(script), marker
