# SPDX-License-Identifier: Apache-2.0
"""The repository's own workflows follow GYST's rules: pinned by commit, read-only by default, one pin."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).parent.parent
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
GYST_USE = re.compile(
    r"ChiefGyk3D/git-your-ship-together/\.github/workflows/([a-z-]+\.yml)@([0-9a-f]{40}) # (v\d+\.\d+\.\d+)$"
)
ANY_USE = re.compile(r"^\s*(?:- )?uses:\s+\S+")


def load(path: Path) -> dict[Any, Any]:
    loaded = yaml.safe_load(path.read_text())
    assert isinstance(loaded, dict)
    return loaded


def uses_lines(path: Path) -> list[str]:
    return [line.strip().removeprefix("- ") for line in path.read_text().splitlines() if ANY_USE.match(line)]


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_every_reference_is_pinned_by_commit_with_a_version_comment(path: Path) -> None:
    for line in uses_lines(path):
        target = line.removeprefix("uses:").strip()
        if target.startswith("./"):
            continue
        assert re.search(r"@[0-9a-f]{40} # v\d+\.\d+\.\d+$", target), f"{path.name}: {line}"


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_permissions_start_read_only_and_secrets_are_never_inherited(path: Path) -> None:
    doc = load(path)
    assert doc["permissions"] == {"contents": "read"}, path.name
    assert "secrets: inherit" not in path.read_text()
    assert "pull_request_target" not in path.read_text()


def test_one_gyst_pin_in_every_caller() -> None:
    pins = {m[2] for path in WORKFLOWS for line in uses_lines(path) if (m := GYST_USE.search(line))}
    versions = {m[3] for path in WORKFLOWS for line in uses_lines(path) if (m := GYST_USE.search(line))}
    assert len(pins) == 1 and len(versions) == 1, "a GYST bump moves every caller together"


CLASSIFYING_WORKFLOWS = ("python-ci.yml", "bash-ci.yml", "tofu-ci.yml")


def jobs_missing_pull_requests_read(doc: dict[str, Any]) -> list[str]:
    """Callers of a GYST workflow whose classify job needs pull-requests: read, that do not grant it at job level."""
    missing = []
    for name, job in doc.get("jobs", {}).items():
        called = str(job.get("uses", "")).split("@", 1)[0].rsplit("/", 1)[-1]
        if called in CLASSIFYING_WORKFLOWS and (job.get("permissions") or {}).get("pull-requests") != "read":
            missing.append(name)
    return missing


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_a_caller_of_a_classifying_gyst_workflow_grants_pull_requests_read(path: Path) -> None:
    assert jobs_missing_pull_requests_read(load(path)) == [], path.name


def test_the_pull_requests_read_guard_collects_the_ci_callers_and_bites() -> None:
    doc = load(ROOT / ".github" / "workflows" / "ci.yml")
    assert {n for n, j in doc["jobs"].items() if "python-ci.yml@" in str(j.get("uses", ""))} == {"ci"}
    assert {n for n, j in doc["jobs"].items() if "bash-ci.yml@" in str(j.get("uses", ""))} == {"shell"}
    assert jobs_missing_pull_requests_read(doc) == []
    negative = {
        "jobs": {
            "ci": {
                "uses": "ChiefGyk3D/git-your-ship-together/.github/workflows/python-ci.yml@x",
                "permissions": {"contents": "read"},
            }
        }
    }
    assert jobs_missing_pull_requests_read(negative) == ["ci"]


def test_the_ci_gates_are_named_ci_green_through_python_ci_and_bash_ci() -> None:
    jobs = load(ROOT / ".github" / "workflows" / "ci.yml")["jobs"]
    assert set(jobs) == {"ci", "shell"}
    assert "python-ci.yml@" in jobs["ci"]["uses"] and "bash-ci.yml@" in jobs["shell"]["uses"]
    assert all("steps" not in job for job in jobs.values())


def test_the_ci_test_budget_is_45_minutes() -> None:
    """Keep 45m headroom for coverage legs (#1237, GYST #527)."""
    job = load(ROOT / ".github" / "workflows" / "ci.yml")["jobs"]["ci"]
    assert job["with"]["timeout-minutes"] == 45


def test_the_ci_python_matrix_is_313_and_314() -> None:
    job = load(ROOT / ".github" / "workflows" / "ci.yml")["jobs"]["ci"]
    assert json.loads(job["with"]["python-versions"]) == ["3.13", "3.14"]
    assert json.loads(job["with"]["pr-python-versions"]) == ["3.13", "3.14"]
    assert job["with"]["coverage-python-version"] == "3.14"


def test_the_guard_gate_workflow_is_pinned_blocked_and_has_no_expression_in_run() -> None:
    path = ROOT / ".github" / "workflows" / "guard-gate.yml"
    assert path.exists(), "guard-gate.yml workflow is missing"
    doc = load(path)
    assert doc["permissions"] == {"contents": "read"}
    triggers = doc.get("on") or doc.get(True) or {}
    assert set(triggers) == {"push", "pull_request", "workflow_dispatch"}
    assert triggers["push"] == {"branches": ["main"]}
    jobs = doc["jobs"]
    assert set(jobs) == {"guard-gate"}
    job = jobs["guard-gate"]
    assert job["permissions"] == {"contents": "read"}
    uses = uses_lines(path)
    assert len(uses) >= 2, "guard-gate uses lines were not collected"
    for line in uses:
        target = line.removeprefix("uses:").strip()
        assert re.search(r"@[0-9a-f]{40} # v\d+\.\d+\.\d+$", target), line
    steps = job["steps"]
    harden = [s for s in steps if str(s.get("uses", "")).startswith("step-security/harden-runner@")]
    assert len(harden) == 1 and harden[0]["with"]["egress-policy"] == "block"
    checkout = [s for s in steps if str(s.get("uses", "")).startswith("actions/checkout@")]
    assert len(checkout) == 1 and checkout[0]["with"]["fetch-depth"] == 0
    assert checkout[0]["with"]["persist-credentials"] is False
    run_steps = [s for s in steps if "run" in s]
    assert len(run_steps) == 1
    assert "${{" not in run_steps[0]["run"], "no expression expands into a shell"
    assert set(run_steps[0]["env"]) == {"EVENT_NAME", "BASE_REF"}
    assert run_steps[0]["run"].strip() == (
        "python3 -I tools/guard_fix_gate.py --config tools/guard_fix_gate.json --base-from-env"
    )


def test_the_live_audit_never_runs_on_a_pull_request() -> None:
    path = ROOT / ".github" / "workflows" / "live-audit.yml"
    if not path.exists():
        pytest.skip("live-audit.yml arrives with the dogfood task")
    triggers = load(path).get("on") or load(path).get(True) or {}
    assert set(triggers) == {"workflow_dispatch"}


def test_the_wiki_caller_is_pinned_and_only_the_publish_call_can_write() -> None:
    path = ROOT / ".github" / "workflows" / "wiki.yml"
    doc = load(path)
    assert doc["permissions"] == {"contents": "read"}
    jobs = doc["jobs"]
    assert set(jobs) == {"wiki"}
    uses = [line for line in uses_lines(path) if GYST_USE.search(line)]
    assert len(uses) == 1, "pinned by commit with a version comment"
    match = GYST_USE.search(uses[0])
    assert match and match[1] == "wiki-publish.yml"
    assert jobs["wiki"]["permissions"] == {"contents": "write"}
    triggers = doc.get("on") or doc.get(True) or {}
    assert set(triggers) == {"push", "workflow_dispatch"}
    assert triggers["push"] == {"branches": ["main"], "paths": ["docs/**", "scripts/gen_wiki.py"]}
    command = jobs["wiki"]["with"]["generate-command"]
    assert command == 'python scripts/gen_wiki.py --out "$OUT_DIR" --commit "$SOURCE_SHA"'
    assert "${{" not in command, "no expression expands into a shell"


def audited_lock_files(path: Path) -> set[str]:
    """The requirement files the GYST security caller gives pip-audit: the input plus any extra `--requirement`."""
    inputs = load(path)["jobs"]["security"]["with"]
    named = {str(inputs["pip-audit-requirements"])}
    extra = str(inputs.get("pip-audit-extra-args", "")).split()
    named |= {extra[i + 1] for i, word in enumerate(extra[:-1]) if word in ("--requirement", "-r")}
    return named


def shipped_runtime_locks() -> set[str]:
    """Every hash-locked runtime requirements file at the root (the dev lock is tooling and is not shipped)."""
    return {
        p.name
        for p in ROOT.glob("requirements*.txt")
        if p.name != "requirements-dev.txt" and "--hash=" in p.read_text()
    }


def test_pip_audit_covers_every_shipped_lock_file() -> None:
    locks = shipped_runtime_locks()
    assert {"requirements.txt", "requirements-passkey.txt"} <= locks, "the locks the guard exists for were collected"
    audited = audited_lock_files(ROOT / ".github" / "workflows" / "security.yml")
    assert locks <= audited, f"not audited by pip-audit: {sorted(locks - audited)}"


def test_the_lock_audit_guard_bites(tmp_path: Path) -> None:
    caller = tmp_path / "security.yml"
    caller.write_text(
        "jobs:\n  security:\n    with:\n      pip-audit-requirements: requirements.txt\n"
        "      pip-audit-extra-args: --ignore-vuln X\n"
    )
    assert audited_lock_files(caller) == {"requirements.txt"}
    caller.write_text(
        "jobs:\n  security:\n    with:\n      pip-audit-requirements: requirements.txt\n"
        "      pip-audit-extra-args: --requirement requirements-passkey.txt\n"
    )
    assert audited_lock_files(caller) == {"requirements.txt", "requirements-passkey.txt"}
