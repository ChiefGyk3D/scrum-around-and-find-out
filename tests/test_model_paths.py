# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import ast
from pathlib import Path

from safo.model_paths import MODEL_PATHS, SAFE_PRIVILEGES

ROOT = Path(__file__).parents[1]
SOURCE = ROOT / "src" / "safo"
MODEL_CALL_NAMES = {"call_local", "generate", "run_codex"}


def _module(path: Path) -> str:
    return ".".join(path.relative_to(ROOT / "src").with_suffix("").parts)


def _model_primitive_modules(root: Path = SOURCE) -> set[str]:
    found: set[str] = set()
    for path in root.rglob("*.py"):
        module = _module(path)
        source = path.read_text()
        tree = ast.parse(source, filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = (
                node.func.id
                if isinstance(node.func, ast.Name)
                else node.func.attr
                if isinstance(node.func, ast.Attribute)
                else ""
            )
            if name in MODEL_CALL_NAMES:
                found.add(module)
        if any(marker in source for marker in ("/api/generate", ":generateContent", ".transport.send(")):
            found.add(module)
        if "llm-local" in source and ("subprocess.run(" in source or "runner(" in source):
            found.add(module)
    return found


def test_code_model_primitives_match_registered_modules() -> None:
    registered = {path.module for path in MODEL_PATHS}
    assert _model_primitive_modules() == registered


def test_closed_paths_have_no_model_privileges_and_a_guard() -> None:
    for path in MODEL_PATHS:
        assert path.guard.strip(), path.id
        if path.status == "CLOSED":
            assert path.privileges == SAFE_PRIVILEGES, path.id


def test_open_paths_name_the_gap() -> None:
    for path in MODEL_PATHS:
        if path.status == "OPEN":
            assert path.open_reason.strip(), path.id
